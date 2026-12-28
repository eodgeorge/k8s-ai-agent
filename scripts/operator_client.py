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

"""Authenticated operator client using Google OAuth desktop flow with PKCE."""

from __future__ import annotations

import argparse
import hmac
import json
import os
import re
import secrets
import stat
import sys
import tempfile
import webbrowser
import wsgiref.simple_server
from collections.abc import Mapping, Sequence
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from google.oauth2 import id_token as google_id_token
from google_auth_oauthlib.flow import InstalledAppFlow

from k8s_investigator.auth import (
    MEMORY_ACTIONS,
    CachingGoogleCertsRequest,
    canonical_principal_id,
    extract_bearer_token,
    validate_audience,
    validate_verified_claims,
)

RAW_ROOT = Path(__file__).resolve().parents[1] / "reports" / "raw"
DEFAULT_TARGET_URL = "http://127.0.0.1:8000/investigate"
DEFAULT_REQUEST_TEXT = (
    "Investigate unhealthy workloads in the live cluster, "
    "including any recent Deployment rollout changes."
)
MINIMAL_SCOPES = ("openid",)
MAX_CLIENT_CONFIG_BYTES = 16384
CALLBACK_TIMEOUT_SECONDS = 180
REQUEST_TIMEOUT_SECONDS = 300
REQUIRED_HEADINGS = frozenset(
    {
        "## Incident summary",
        "## Affected resources",
        "## Supporting evidence",
        "## Probable root cause",
        "## Recommended remediation",
        "## Missing evidence and uncertainty",
    }
)


class OperatorClientError(Exception):
    """Safe, operator-facing error that never embeds credentials or tokens."""


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_target_url(url: str) -> str:
    """Restrict operator calls strictly to loopback /investigate endpoints."""
    match = re.fullmatch(
        r"http://(?:127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})/investigate", url
    )
    if not match or int(match[1]) > 65535:
        raise OperatorClientError(
            "Use http://127.0.0.1:<port>/investigate or IPv6 [::1]."
        )
    return url


def validate_memory_action(action: str | None) -> str | None:
    """Validate optional memory header against the server allowlist."""
    if action is None:
        return None
    if action not in MEMORY_ACTIONS:
        raise OperatorClientError("Unsupported memory action.")
    return action


def validate_callback_query(
    query_params: Mapping[str, Sequence[str]], expected_state: str
) -> str:
    """Validate single-valued OAuth callback state and authorization code."""
    if not expected_state:
        raise OperatorClientError("Missing expected OAuth state.")
    for key in ("state", "code", "error"):
        values = query_params.get(key)
        if values and len(values) != 1:
            raise OperatorClientError("Duplicate OAuth callback parameter.")

    if query_params.get("error"):
        raise OperatorClientError("OAuth authorization was denied or failed.")

    states = query_params.get("state") or []
    if (
        not states
        or not states[0].isascii()
        or not hmac.compare_digest(states[0], expected_state)
    ):
        raise OperatorClientError("OAuth callback state validation failed.")

    codes = query_params.get("code") or []
    if not codes or not codes[0].strip():
        raise OperatorClientError(
            "OAuth callback did not include an authorization code."
        )
    return codes[0]


def load_desktop_client_config(path: Path) -> tuple[dict[str, Any], str]:
    """Load and validate an explicit Google OAuth Desktop (installed) client JSON."""
    try:
        if path.is_symlink():
            raise OperatorClientError("Client config must not be a link.")
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0)
        )
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise OperatorClientError("Client config path must be a regular file.")
            raw = handle.read(MAX_CLIENT_CONFIG_BYTES + 1)
    except OperatorClientError:
        raise
    except OSError as exc:
        raise OperatorClientError("Could not read OAuth client config file.") from exc

    if len(raw) > MAX_CLIENT_CONFIG_BYTES:
        raise OperatorClientError("OAuth client config exceeds maximum size.")
    try:
        config = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise OperatorClientError("OAuth client config must be valid JSON.") from exc

    if (
        not isinstance(config, dict)
        or set(config.keys()) != {"installed"}
        or not isinstance(config["installed"], dict)
    ):
        raise OperatorClientError(
            "OAuth client config must be a Google Desktop (installed) client JSON."
        )
    installed = config["installed"]
    try:
        client_id = validate_audience(installed.get("client_id"))
    except ValueError as exc:
        raise OperatorClientError(
            "OAuth client config has an invalid client_id."
        ) from exc
    if (
        installed.get("auth_uri")
        not in (
            "https://accounts.google.com/o/oauth2/auth",
            "https://accounts.google.com/o/oauth2/v2/auth",
        )
        or installed.get("token_uri") != "https://oauth2.googleapis.com/token"
        or not isinstance(installed.get("client_secret"), str)
        or not installed["client_secret"].strip()
    ):
        raise OperatorClientError(
            "Invalid Google Desktop OAuth endpoints or client secret."
        )
    return config, client_id


class _CallbackApp:
    """Single-request WSGI app that captures only the OAuth callback query string."""

    def __init__(self) -> None:
        self.query_string: str | None = None
        self.host = ""
        self.path: str | None = None

    def __call__(self, environ, start_response):
        if (
            environ.get("REQUEST_METHOD") != "GET"
            or environ.get("HTTP_HOST") != self.host
            or environ.get("PATH_INFO") != "/"
        ):
            start_response("400 Bad Request", [("Cache-Control", "no-store")])
            return [b"Invalid callback"]
        self.path = environ.get("PATH_INFO", "")
        self.query_string = environ.get("QUERY_STRING", "")
        body = b"Authentication response received. You may close this browser tab."
        start_response(
            "200 OK",
            [
                ("Content-Type", "text/plain; charset=utf-8"),
                ("Cache-Control", "no-store"),
                ("Content-Length", str(len(body))),
            ],
        )
        return [body]


class _QuietHandler(wsgiref.simple_server.WSGIRequestHandler):
    def handle(self):
        self.connection.settimeout(10)
        super().handle()

    def log_message(self, format: str, *args: Any) -> None:
        # Never log callback request lines containing authorization codes or state.
        return


def acquire_id_token(
    client_config_path: Path,
    *,
    open_browser: bool = True,
    timeout_seconds: int = CALLBACK_TIMEOUT_SECONDS,
) -> tuple[str, str]:
    """Run PKCE desktop OAuth flow on loopback and return (in-memory id_token, client_id)."""
    client_config, client_id = load_desktop_client_config(client_config_path)
    flow = InstalledAppFlow.from_client_config(
        client_config,
        scopes=list(MINIMAL_SCOPES),
        autogenerate_code_verifier=True,
    )
    flow.oauth2session.trust_env = False

    def reject_redirect(response, **kwargs):
        if 300 <= response.status_code < 400:
            response.close()
            raise OperatorClientError("OAuth exchange redirect rejected.")

    flow.oauth2session.hooks["response"].append(reject_redirect)
    wsgi_app = _CallbackApp()
    server = wsgiref.simple_server.make_server(
        "127.0.0.1",
        0,
        wsgi_app,
        handler_class=_QuietHandler,
    )
    try:
        server.timeout = timeout_seconds
        port = server.server_port
        wsgi_app.host = f"127.0.0.1:{port}"
        flow.redirect_uri = f"http://127.0.0.1:{port}/"
        state = secrets.token_urlsafe(32)
        auth_url, returned_state = flow.authorization_url(
            state=state,
            access_type="online",
            prompt="select_account",
        )
        if not hmac.compare_digest(returned_state, state):
            raise OperatorClientError("Failed to establish OAuth state.")
        if not open_browser or not webbrowser.open(auth_url, new=1, autoraise=True):
            print("Open this one-time Google URL privately:", file=sys.stderr)
            print(auth_url, file=sys.stderr)
        server.handle_request()
        if wsgi_app.path != "/" or wsgi_app.query_string is None:
            raise OperatorClientError("Timed out waiting for OAuth callback.")
        query_params = parse_qs(wsgi_app.query_string, keep_blank_values=True)
        code = validate_callback_query(query_params, state)
        flow.fetch_token(code=code, timeout=15)
        token = getattr(flow.credentials, "id_token", None)
        if not isinstance(token, str) or not token:
            raise OperatorClientError(
                "OAuth token exchange did not return a Google ID token."
            )
        return token, client_id
    except OperatorClientError:
        raise
    except Exception as exc:
        raise OperatorClientError("OAuth desktop authentication failed.") from exc
    finally:
        server.server_close()
        flow.oauth2session.close()


def verify_own_principal(id_token: str, client_id: str) -> str:
    """Verify the acquired ID token and return only the canonical issuer|subject."""
    transport = CachingGoogleCertsRequest()
    try:
        extract_bearer_token(
            [(b"authorization", b"Bearer " + id_token.encode("ascii"))]
        )
        claims = google_id_token.verify_oauth2_token(
            id_token, transport, audience=client_id, clock_skew_in_seconds=5
        )
        issuer, subject = validate_verified_claims(claims, expected_audience=client_id)
        return canonical_principal_id(issuer, subject)
    except Exception as exc:
        raise OperatorClientError(
            "Could not verify the acquired Google ID token."
        ) from exc
    finally:
        transport.close()


def _send_investigation(
    target_url: str,
    id_token: str,
    request_text: str,
    *,
    require_live: bool,
    memory_action: str | None,
    metadata: dict[str, Any],
) -> int:
    """Submit one authenticated investigation without logging tokens or headers."""
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {id_token}",
    }
    if memory_action is not None:
        headers["X-Investigation-Memory"] = memory_action
    request = Request(
        validate_target_url(target_url),
        data=json.dumps({"request": request_text, "require_live": require_live}).encode(
            "utf-8"
        ),
        headers=headers,
        method="POST",
    )
    try:
        opener = build_opener(ProxyHandler({}), _NoRedirectHandler())
        try:
            response = opener.open(request, timeout=REQUEST_TIMEOUT_SECONDS)
        except HTTPError as exc:
            response = exc
            print(f"Investigation API returned HTTP {exc.code}.", file=sys.stderr)
        with response:
            metadata["http_status"] = response.code
            payload = response.read(1_048_577)
            if len(payload) > 1_048_576:
                raise ValueError
            result = json.loads(payload)
            if id_token in json.dumps(result):
                raise ValueError
        if not isinstance(result, dict):
            raise ValueError
    except (URLError, OSError, ValueError, AttributeError):
        metadata["failure_reason"] = (
            "Could not retrieve investigation results from the API."
        )
        print(metadata["failure_reason"], file=sys.stderr)
        return 1

    if isinstance(result.get("metadata"), dict):
        for key in metadata:
            if key != "http_status" and key in result["metadata"]:
                metadata[key] = result["metadata"][key]
    if memory_action is not None:
        for field in ("memory_status", "historical_memory"):
            if field in result:
                metadata[field] = result[field]
    report = result.get("report")
    if isinstance(report, str):
        sys.stdout.write(report)
        if report and not report.endswith("\n"):
            sys.stdout.write("\n")

    failure = metadata.get("failure_reason")
    if not failure:
        if not 200 <= metadata["http_status"] < 300:
            failure = "The investigation API returned a failure status."
        elif require_live and result.get("live_collected") is not True:
            failure = "The agent did not complete live workload discovery."
        elif (
            metadata.get("report_complete") is not True
            or not isinstance(report, str)
            or not REQUIRED_HEADINGS.issubset(
                line.strip() for line in report.splitlines()
            )
        ):
            failure = "The report is incomplete or missing required sections."
    if failure:
        metadata["failure_reason"] = failure
        print(failure, file=sys.stderr)
        return 1
    return 0


def _capture_investigation(
    target_url: str,
    id_token: str,
    request_text: str,
    *,
    require_live: bool,
    memory_action: str | None,
) -> int:
    try:
        if RAW_ROOT.is_symlink() or RAW_ROOT.parent.is_symlink():
            raise OSError("Unsafe report destination")
        RAW_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        date = datetime.now(UTC).strftime("%Y%m%d")
        directory = Path(tempfile.mkdtemp(prefix=f"auth-{date}.", dir=RAW_ROOT))
        metadata: dict[str, Any] = dict.fromkeys(
            (
                "http_status",
                "model",
                "limits",
                "model_call_count",
                "tools_invoked",
                "token_counts",
                "model_calls",
                "completion_reason",
                "live_attempted",
                "live_collected",
                "report_complete",
                "failure_reason",
            )
        )
        with (
            (directory / "investigation.md").open("x", encoding="utf-8") as report,
            (directory / "stderr.log").open("x", encoding="utf-8") as errors,
            redirect_stdout(report),
            redirect_stderr(errors),
        ):
            try:
                status = _send_investigation(
                    target_url,
                    id_token,
                    request_text,
                    require_live=require_live,
                    memory_action=memory_action,
                    metadata=metadata,
                )
            except KeyboardInterrupt:
                status = 130
                metadata["failure_reason"] = "Investigation interrupted."
                print(metadata["failure_reason"], file=sys.stderr)
            except Exception:
                status = 1
                metadata["failure_reason"] = "Investigation failed unexpectedly."
                print(metadata["failure_reason"], file=sys.stderr)
        (directory / "metadata.json").write_text(
            json.dumps(metadata, indent=2) + "\n", encoding="utf-8"
        )
        (directory / "exit-status").write_text(f"{status}\n", encoding="utf-8")
    except OSError:
        print("Could not write the private investigation capture.", file=sys.stderr)
        return 1
    print(f"Investigation report: {directory / 'investigation.md'} (exit {status})")
    return status


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Authenticate with Google OAuth Desktop PKCE flow and call a "
            "loopback k8s-ai-agent endpoint without persisting tokens."
        )
    )
    sub = parser.add_subparsers(dest="command", required=True)

    whoami = sub.add_parser(
        "whoami",
        help="Verify and print only your canonical issuer|subject principal ID.",
    )
    whoami.add_argument(
        "--client-config",
        type=Path,
        required=True,
        help="Path to the Google OAuth Desktop (installed) client JSON file.",
    )
    whoami.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not open a browser automatically (useful in WSL).",
    )

    inv = sub.add_parser(
        "investigate",
        help="Submit one authenticated request to a loopback /investigate endpoint.",
    )
    inv.add_argument(
        "--client-config",
        type=Path,
        required=True,
        help="Path to the Google OAuth Desktop (installed) client JSON file.",
    )
    inv.add_argument(
        "--target-url",
        default=DEFAULT_TARGET_URL,
        help="Loopback endpoint (default: http://127.0.0.1:8000/investigate).",
    )
    inv.add_argument(
        "--request",
        default=DEFAULT_REQUEST_TEXT,
        help="Investigation request text.",
    )
    inv.add_argument(
        "--require-live",
        action="store_true",
        help="Require live Kubernetes diagnostic collection.",
    )
    inv.add_argument(
        "--memory-action",
        default=None,
        help="Optional allowlisted X-Investigation-Memory action (memory-operator only).",
    )
    inv.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not open a browser automatically (useful in WSL).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "whoami":
            token, client_id = acquire_id_token(
                args.client_config, open_browser=not args.no_browser
            )
            principal_id = verify_own_principal(token, client_id)
            print(principal_id)
            return 0
        target_url = validate_target_url(args.target_url)
        memory_action = validate_memory_action(args.memory_action)
        token, client_id = acquire_id_token(
            args.client_config, open_browser=not args.no_browser
        )
        verify_own_principal(token, client_id)
        return _capture_investigation(
            target_url,
            token,
            args.request,
            require_live=bool(args.require_live),
            memory_action=memory_action,
        )
    except OperatorClientError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except Exception:
        print("Operator authentication failed.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
