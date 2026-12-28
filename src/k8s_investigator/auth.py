# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Google OIDC operator authentication and application-level authorization."""

from __future__ import annotations

import hmac
import json
import logging
import math
import os
import re
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from typing import Any, TypeGuard

import anyio
import requests
from google.auth import crypt, jwt
from google.auth import exceptions as google_auth_exceptions
from google.auth import transport as google_auth_transport
from google.oauth2 import id_token as google_id_token
from starlette.authentication import BaseUser

AUTH_MODE_ENV = "K8S_AGENT_AUTH_MODE"
OIDC_AUDIENCE_ENV = "K8S_AGENT_OIDC_AUDIENCE"
OPERATOR_POLICY_ENV = "K8S_AGENT_OPERATOR_POLICY"

AUTH_MODE_LOCAL_KIND = "local-kind"
AUTH_MODE_GOOGLE_OIDC = "google-oidc"

ROLE_INVESTIGATOR = "investigator"
ROLE_MEMORY_OPERATOR = "memory-operator"
SUPPORTED_ROLES = frozenset({ROLE_INVESTIGATOR, ROLE_MEMORY_OPERATOR})

CANONICAL_GOOGLE_ISSUER = "https://accounts.google.com"
ACCEPTED_GOOGLE_ISSUERS = frozenset({"accounts.google.com", CANONICAL_GOOGLE_ISSUER})
GOOGLE_OAUTH2_CERTS_URL = "https://www.googleapis.com/oauth2/v1/certs"

MEMORY_ACTION_HEADER = "x-investigation-memory"
MEMORY_ACTIONS = frozenset(
    {"remember", "agent", "OOMKilled", "CrashLoopBackOff", "ImagePullBackOff"}
)

MAX_AUTH_HEADER_BYTES = 8192
MAX_TOKEN_BYTES = 4096
MAX_AUDIENCE_LENGTH = 256
MAX_SUBJECT_LENGTH = 255
MAX_POLICY_BYTES = 32768
MAX_POLICY_ENTRIES = 256
MAX_TOKEN_LIFETIME_SECONDS = 3900
CLOCK_SKEW_SECONDS = 5

CERT_TIMEOUT_SECONDS = 5.0
CERT_MAX_BYTES = 65536
CERT_ROTATION_SECONDS = 60
CERT_MAX_CACHE_SECONDS = 3600
CERT_FAILURE_COOLDOWN_SECONDS = 15

_AUDIENCE_PATTERN = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9_-]*\.apps\.googleusercontent\.com"
)
_JWT_PATTERN = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", re.ASCII)
_CACHE_MAX_AGE_PATTERN = re.compile(r"(?:^|,)\s*max-age\s*=\s*(\d+)\s*(?:,|$)", re.I)

_LOGGER = logging.getLogger(__name__)


class AuthConfigError(ValueError):
    """Raised when serving authentication configuration is missing or invalid."""


class AuthenticationError(Exception):
    """Raised when request credentials are missing, malformed, or unverified."""


class AuthUnavailableError(Exception):
    """Raised when certificate verification infrastructure is unavailable."""


class AuthorizationError(Exception):
    """Raised when an authenticated principal lacks permission."""


class InvalidMemoryActionError(Exception):
    """Raised when X-Investigation-Memory is duplicated or unsupported."""


def canonical_issuer(issuer: Any) -> str:
    """Validate and canonicalize a trusted Google OIDC issuer."""
    if not isinstance(issuer, str) or issuer not in ACCEPTED_GOOGLE_ISSUERS:
        raise AuthenticationError("Untrusted token issuer.")
    return CANONICAL_GOOGLE_ISSUER


def validate_subject(subject: Any) -> str:
    """Validate a non-empty OIDC subject without whitespace, delimiter, or email."""
    if (
        not isinstance(subject, str)
        or not subject
        or len(subject) > MAX_SUBJECT_LENGTH
        or "|" in subject
        or "@" in subject
        or not all(0x21 <= ord(ch) <= 0x7E for ch in subject)
    ):
        raise AuthenticationError("Invalid token subject.")
    return subject


def canonical_principal_id(issuer: Any, subject: Any) -> str:
    """Derive a stable canonical principal ID from verified issuer and subject."""
    return f"{canonical_issuer(issuer)}|{validate_subject(subject)}"


def _validate_policy_principal_id(value: Any) -> str:
    """Require exact canonical Google issuer + subject keys in operator policy."""
    if not isinstance(value, str) or value.count("|") != 1:
        raise AuthConfigError("Operator policy keys must be canonical principal IDs.")
    issuer, subject = value.split("|", 1)
    if issuer != CANONICAL_GOOGLE_ISSUER:
        raise AuthConfigError(
            "Operator policy keys must use the canonical Google issuer."
        )
    try:
        validated_subject = validate_subject(subject)
    except AuthenticationError as exc:
        raise AuthConfigError("Operator policy contains an invalid subject.") from exc
    return f"{CANONICAL_GOOGLE_ISSUER}|{validated_subject}"


def validate_audience(audience: Any) -> str:
    """Require an explicit, bounded OAuth client audience with no wildcards."""
    if (
        not isinstance(audience, str)
        or not audience
        or audience != audience.strip()
        or len(audience) > MAX_AUDIENCE_LENGTH
        or not _AUDIENCE_PATTERN.fullmatch(audience)
    ):
        raise AuthConfigError(
            f"{OIDC_AUDIENCE_ENV} must be a single explicit OAuth client ID."
        )
    return audience


def _load_json_no_duplicates(raw: str) -> Any:
    """Parse JSON while rejecting duplicate object keys."""

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise AuthConfigError("Operator policy contains duplicate keys.")
            result[key] = value
        return result

    try:
        return json.loads(raw, object_pairs_hook=reject_duplicates)
    except AuthConfigError:
        raise
    except (TypeError, ValueError) as exc:
        raise AuthConfigError("Operator policy must be valid JSON.") from exc


def parse_operator_policy(raw: str | None) -> dict[str, str]:
    """Parse and strictly validate the canonical-principal-to-role JSON policy."""
    if not isinstance(raw, str) or not raw.strip():
        raise AuthConfigError(f"{OPERATOR_POLICY_ENV} must be set in google-oidc mode.")
    if len(raw.encode("utf-8")) > MAX_POLICY_BYTES:
        raise AuthConfigError(f"{OPERATOR_POLICY_ENV} exceeds the maximum size.")
    parsed = _load_json_no_duplicates(raw)
    if (
        not isinstance(parsed, dict)
        or not parsed
        or "keys" in parsed
        or len(parsed) > 32
    ):
        raise AuthConfigError(f"{OPERATOR_POLICY_ENV} must be a non-empty JSON object.")
    if len(parsed) > MAX_POLICY_ENTRIES:
        raise AuthConfigError(f"{OPERATOR_POLICY_ENV} exceeds the maximum entry count.")
    policy: dict[str, str] = {}
    for key, role in parsed.items():
        canonical = _validate_policy_principal_id(key)
        if not isinstance(role, str) or role not in SUPPORTED_ROLES:
            raise AuthConfigError(
                f"{OPERATOR_POLICY_ENV} contains an unsupported role."
            )
        policy[canonical] = role
    return policy


class OperatorPrincipal(BaseUser):
    """Authenticated Starlette-compatible principal with canonical identity."""

    def __init__(self, *, issuer: str, subject: str, role: str) -> None:
        if role not in SUPPORTED_ROLES:
            raise AuthorizationError("Unsupported principal role.")
        self._issuer = canonical_issuer(issuer)
        self._subject = validate_subject(subject)
        self._role = role
        self._identity = f"{self._issuer}|{self._subject}"

    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def identity(self) -> str:
        return self._identity

    @property
    def display_name(self) -> str:
        return self._identity

    @property
    def issuer(self) -> str:
        return self._issuer

    @property
    def subject(self) -> str:
        return self._subject

    @property
    def role(self) -> str:
        return self._role


@dataclass(frozen=True)
class AuthSettings:
    """Validated authentication and authorization settings for the serving app."""

    mode: str
    audience: str | None = None
    policy: Mapping[str, str] = field(default_factory=dict, repr=False)


def load_auth_settings(env: Mapping[str, str] | None = None) -> AuthSettings:
    """Load and validate serving authentication configuration, failing closed."""
    source = os.environ if env is None else env
    backend_mode = source.get("K8S_AGENT_BACKEND", "kind")
    if backend_mode not in ("kind", "in-cluster"):
        raise AuthConfigError("Invalid K8S_AGENT_BACKEND setting.")

    raw_mode = source.get(AUTH_MODE_ENV)
    if backend_mode == "in-cluster":
        if raw_mode != AUTH_MODE_GOOGLE_OIDC:
            raise AuthConfigError(
                f"In-cluster mode requires {AUTH_MODE_ENV}={AUTH_MODE_GOOGLE_OIDC}."
            )
        resolved_mode = AUTH_MODE_GOOGLE_OIDC
    elif raw_mode is None or raw_mode == AUTH_MODE_LOCAL_KIND:
        return AuthSettings(mode=AUTH_MODE_LOCAL_KIND)
    elif raw_mode == AUTH_MODE_GOOGLE_OIDC:
        resolved_mode = AUTH_MODE_GOOGLE_OIDC
    else:
        raise AuthConfigError(
            f"{AUTH_MODE_ENV} must be {AUTH_MODE_LOCAL_KIND} or {AUTH_MODE_GOOGLE_OIDC}."
        )

    audience = validate_audience(source.get(OIDC_AUDIENCE_ENV))
    policy = parse_operator_policy(source.get(OPERATOR_POLICY_ENV))
    return AuthSettings(mode=resolved_mode, audience=audience, policy=policy)


def _header_values(
    headers: Sequence[tuple[bytes, bytes]], target: bytes
) -> list[bytes]:
    """Collect all raw header values matching target (ASCII lowercase)."""
    return [value for name, value in headers if name.lower() == target]


def extract_bearer_token(headers: Sequence[tuple[bytes, bytes]]) -> str:
    """Accept only one strict, bounded Authorization Bearer token header."""
    values = _header_values(headers, b"authorization")
    if not values:
        raise AuthenticationError("Missing Authorization header.")
    if len(values) > 1:
        raise AuthenticationError("Duplicate Authorization header.")
    raw = values[0]
    if len(raw) > MAX_AUTH_HEADER_BYTES:
        raise AuthenticationError("Authorization header exceeds size limit.")
    try:
        header = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise AuthenticationError("Invalid Authorization header encoding.") from exc
    parts = header.split(" ")
    if len(parts) != 2 or parts[0] != "Bearer":
        raise AuthenticationError("Invalid Authorization header scheme.")
    token = parts[1]
    if not token or len(token) > MAX_TOKEN_BYTES or not _JWT_PATTERN.fullmatch(token):
        raise AuthenticationError("Invalid bearer token format.")
    return token


def parse_memory_action(headers: Sequence[tuple[bytes, bytes]]) -> str | None:
    """Validate at most one allowlisted X-Investigation-Memory header."""
    values = _header_values(headers, MEMORY_ACTION_HEADER.encode("ascii"))
    if not values:
        return None
    if len(values) > 1:
        raise InvalidMemoryActionError("Duplicate X-Investigation-Memory header.")
    try:
        action = values[0].decode("ascii")
    except UnicodeDecodeError as exc:
        raise InvalidMemoryActionError(
            "Invalid X-Investigation-Memory header encoding."
        ) from exc
    if action not in MEMORY_ACTIONS:
        raise InvalidMemoryActionError("Unsupported X-Investigation-Memory header.")
    return action


def authorize_memory_action(principal: OperatorPrincipal, action: str | None) -> None:
    """Require memory-operator role for all historical memory actions."""
    if action is None:
        return
    if principal.role != ROLE_MEMORY_OPERATOR:
        raise AuthorizationError(
            "Principal is not authorized for investigation memory actions."
        )


def _is_finite_number(value: Any) -> TypeGuard[int | float]:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and 0 <= value < 10**12
        and math.isfinite(value)
    )


def _cache_ttl(headers: Mapping[str, str]) -> int:
    """Compute a bounded cache TTL from Cache-Control max-age."""
    normalized = {k.lower(): v.lower() for k, v in headers.items()}
    control = normalized.get("cache-control", "")
    directives = [item.partition("=")[0].strip() for item in control.split(",")]
    if any(key in directives for key in ("no-store", "no-cache", "private")):
        return 0
    match = _CACHE_MAX_AGE_PATTERN.search(control)
    age = normalized.get("age", "0")
    if not match or directives.count("max-age") != 1 or not age.isdecimal():
        return 0
    try:
        remaining = int(match[1]) - int(age)
        if "s-maxage" in directives:
            shared = re.search(r"(?:^|,)\s*s-maxage\s*=\s*(\d+)\s*(?:,|$)", control)
            if not shared or directives.count("s-maxage") != 1:
                return 0
            remaining = min(remaining, int(shared[1]) - int(age))
        return max(0, min(CERT_MAX_CACHE_SECONDS, remaining))
    except ValueError:
        return 0


class _BytesResponse(google_auth_transport.Response):
    """Minimal google.auth.transport.Response backed by bounded cached bytes."""

    def __init__(self, status: int, headers: dict[str, str], data: bytes) -> None:
        self._status = status
        self._headers = headers
        self._data = data

    @property
    def status(self) -> int:
        return self._status

    @property
    def headers(self) -> dict[str, str]:
        return self._headers

    @property
    def data(self) -> bytes:
        return self._data


class CachingGoogleCertsRequest(google_auth_transport.Request):
    """Bounded, TTL-cached certificate fetcher pinned to Google's OAuth2 certs URL."""

    def __init__(
        self,
        *,
        session: requests.Session | None = None,
        timeout: float = CERT_TIMEOUT_SECONDS,
        max_bytes: int = CERT_MAX_BYTES,
        failure_cooldown: float = CERT_FAILURE_COOLDOWN_SECONDS,
    ) -> None:
        self._session = session if session is not None else requests.Session()
        self._session.trust_env = False
        self._owns_session = session is None
        self._timeout = timeout
        self._max_bytes = max_bytes
        self._failure_cooldown = failure_cooldown
        self._lock = threading.Lock()
        self._cached_response: _BytesResponse | None = None
        self._expires_at = 0.0
        self._key_ids: set[str] = set()
        self._refresh_after = 0.0
        self._retry_after = 0.0

    def close(self) -> None:
        if self._owns_session:
            self._session.close()

    def __call__(
        self,
        url: str,
        method: str = "GET",
        body: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
        key_id: str | None = None,
        **kwargs: Any,
    ) -> google_auth_transport.Response:
        if url != GOOGLE_OAUTH2_CERTS_URL or method.upper() != "GET":
            raise AuthUnavailableError("Unexpected certificate retrieval request.")

        if not self._lock.acquire(timeout=self._timeout):
            raise AuthUnavailableError("Certificate retrieval busy.")
        try:
            now = time.monotonic()
            fresh = self._cached_response is not None and now < self._expires_at
            unknown = key_id is not None and key_id not in self._key_ids
            if (
                fresh
                and self._cached_response is not None
                and (not unknown or now < self._refresh_after)
            ):
                return self._cached_response
            if now < self._retry_after:
                raise AuthUnavailableError(
                    "Certificate verification temporarily unavailable."
                )

            bounded_timeout = (
                min(float(timeout), self._timeout)
                if timeout is not None
                else self._timeout
            )
            try:
                with self._session.get(
                    GOOGLE_OAUTH2_CERTS_URL,
                    timeout=bounded_timeout,
                    allow_redirects=False,
                    stream=True,
                    headers={"Accept-Encoding": "identity"},
                ) as response:
                    if (
                        response.status_code != 200
                        or response.headers.get("Content-Encoding", "identity")
                        != "identity"
                    ):
                        raise AuthUnavailableError(
                            "Certificate endpoint returned an unexpected status."
                        )
                    chunks: list[bytes] = []
                    total = 0
                    for chunk in response.iter_content(chunk_size=4096):
                        if time.monotonic() - now > bounded_timeout:
                            raise AuthUnavailableError("Certificate deadline exceeded.")
                        if not chunk:
                            continue
                        total += len(chunk)
                        if total > self._max_bytes:
                            raise AuthUnavailableError(
                                "Certificate response exceeded size limit."
                            )
                        chunks.append(chunk)
                    data = b"".join(chunks)
                    parsed = json.loads(data.decode("utf-8"))
                    if (
                        not isinstance(parsed, dict)
                        or not parsed
                        or "keys" in parsed
                        or len(parsed) > 32
                    ):
                        raise AuthUnavailableError(
                            "Certificate response was malformed."
                        )
                    for kid, pem in parsed.items():
                        if (
                            not kid
                            or not isinstance(pem, str)
                            or not pem.startswith("-----BEGIN CERTIFICATE-----")
                        ):
                            raise AuthUnavailableError("Invalid signing certificate.")
                        crypt.RSAVerifier.from_string(pem)
                    response_headers = {
                        k: v
                        for k, v in response.headers.items()
                        if k.lower() in {"cache-control", "age"}
                    }
                    ttl = _cache_ttl(response_headers)
                    cached = _BytesResponse(200, response_headers, data)
                    self._cached_response = cached if ttl else None
                    self._key_ids = set(parsed) if ttl else set()
                    self._refresh_after = now + CERT_ROTATION_SECONDS
                    self._expires_at = now + ttl
                    self._retry_after = 0.0
                    return cached
            except AuthUnavailableError:
                self._retry_after = time.monotonic() + self._failure_cooldown
                _LOGGER.warning("Authentication infrastructure unavailable.")
                raise
            except (
                requests.RequestException,
                OSError,
                ValueError,
                RecursionError,
                google_auth_exceptions.GoogleAuthError,
            ) as exc:
                self._retry_after = time.monotonic() + self._failure_cooldown
                _LOGGER.warning("Authentication infrastructure unavailable.")
                raise AuthUnavailableError(
                    "Certificate verification unavailable."
                ) from exc

        finally:
            self._lock.release()


def validate_verified_claims(
    claims: Mapping[str, Any], *, expected_audience: str, now: float | None = None
) -> tuple[str, str]:
    """Validate issuer, audience, azp, subject and time bounds on verified claims."""
    issuer = canonical_issuer(claims.get("iss"))
    audience = claims.get("aud")
    if (
        not isinstance(audience, str)
        or not audience.isascii()
        or not hmac.compare_digest(audience, expected_audience)
    ):
        raise AuthenticationError("Token audience mismatch.")

    if "azp" in claims:
        azp = claims["azp"]
        if (
            not isinstance(azp, str)
            or not azp
            or not azp.isascii()
            or not hmac.compare_digest(azp, expected_audience)
        ):
            raise AuthenticationError("Token authorized party mismatch.")

    subject = validate_subject(claims.get("sub"))

    iat = claims.get("iat")
    exp = claims.get("exp")
    if not _is_finite_number(iat) or not _is_finite_number(exp):
        raise AuthenticationError("Token time claims are invalid.")
    if exp <= iat or (exp - iat) > MAX_TOKEN_LIFETIME_SECONDS:
        raise AuthenticationError("Token lifetime is invalid.")

    current = time.time() if now is None else now
    if current < (iat - CLOCK_SKEW_SECONDS):
        raise AuthenticationError("Token issued in the future.")
    if current > (exp + CLOCK_SKEW_SECONDS):
        raise AuthenticationError("Token has expired.")

    if "nbf" in claims:
        nbf = claims["nbf"]
        if not _is_finite_number(nbf) or current < (nbf - CLOCK_SKEW_SECONDS):
            raise AuthenticationError("Token is not yet valid.")

    return issuer, subject


class GoogleOidcVerifier:
    """Verify Google ID tokens and map canonical principals to approved roles."""

    def __init__(
        self,
        settings: AuthSettings,
        *,
        request: google_auth_transport.Request | None = None,
    ) -> None:
        if settings.mode != AUTH_MODE_GOOGLE_OIDC or not settings.audience:
            raise AuthConfigError("Google OIDC verifier requires google-oidc settings.")
        self._audience = validate_audience(settings.audience)
        self._policy = dict(settings.policy)
        if not self._policy:
            raise AuthConfigError("Google OIDC verifier requires a non-empty policy.")
        self._request: google_auth_transport.Request = (
            request if request is not None else CachingGoogleCertsRequest()
        )
        self._owns_request = request is None

    def close(self) -> None:
        if self._owns_request and isinstance(self._request, CachingGoogleCertsRequest):
            self._request.close()

    def verify_token_sync(self, token: str) -> tuple[str, str]:
        """Verify signature and standard claims using google-auth, then enforce policy checks."""
        try:
            # Unverified kid only selects when to refresh the fixed Google key set.
            header = jwt.decode_header(token)
            kid = header.get("kid")
            if header.get("alg") != "RS256" or not isinstance(kid, str) or not kid:
                raise AuthenticationError("Invalid signing header.")
            request = self._request
            if isinstance(request, CachingGoogleCertsRequest):
                request = partial(request, key_id=kid)
            claims = google_id_token.verify_oauth2_token(
                token,
                request,
                audience=self._audience,
                clock_skew_in_seconds=CLOCK_SKEW_SECONDS,
            )
        except AuthUnavailableError:
            raise
        except (google_auth_exceptions.TransportError, OSError) as exc:
            _LOGGER.warning("Authentication infrastructure unavailable.")
            raise AuthUnavailableError("Certificate verification unavailable.") from exc
        except (
            google_auth_exceptions.GoogleAuthError,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            OverflowError,
            RecursionError,
        ) as exc:
            raise AuthenticationError("Invalid bearer token.") from exc

        if not isinstance(claims, Mapping):
            raise AuthenticationError("Invalid token claims.")
        return validate_verified_claims(claims, expected_audience=self._audience)

    async def authenticate(
        self, headers: Sequence[tuple[bytes, bytes]]
    ) -> OperatorPrincipal:
        """Authenticate and authorize an operator from raw ASGI headers."""
        token = extract_bearer_token(headers)
        try:
            with anyio.fail_after(CERT_TIMEOUT_SECONDS + 1):
                issuer, subject = await anyio.to_thread.run_sync(
                    self.verify_token_sync, token, abandon_on_cancel=True
                )
        except TimeoutError as exc:
            raise AuthUnavailableError("Authentication timed out.") from exc
        principal_id = canonical_principal_id(issuer, subject)
        role = self._policy.get(principal_id)
        if role is None:
            raise AuthorizationError("Principal is not authorized.")
        return OperatorPrincipal(issuer=issuer, subject=subject, role=role)
