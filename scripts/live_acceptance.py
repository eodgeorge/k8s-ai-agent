"""Request one live investigation and print the original final report."""

import json
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

RAW_ROOT = Path(__file__).resolve().parents[1] / "reports" / "raw"


def _investigate(metadata: dict[str, Any]) -> int:
    """Capture the API envelope on both HTTP success and investigation failure."""
    request = Request(
        "http://127.0.0.1:8000/investigate",
        data=json.dumps(
            {
                "request": "Investigate unhealthy workloads in the live Kind cluster, including any recent Deployment rollout changes.",
                "require_live": True,
            }
        ).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        try:
            response = build_opener(ProxyHandler({})).open(request, timeout=300)
        except HTTPError as exc:
            response = exc
            print(f"Investigation API returned HTTP {exc.code}.", file=sys.stderr)
        with response:
            metadata["http_status"] = response.code
            result = json.load(response)
        if not isinstance(result, dict):
            raise ValueError
    except (URLError, OSError, ValueError, AttributeError):
        metadata["failure_reason"] = (
            "Could not retrieve investigation results from the API."
        )
        print(metadata["failure_reason"], file=sys.stderr)
        return 1

    # The server produces a safelisted metadata object with no request or tool payload.
    if isinstance(result.get("metadata"), dict):
        metadata.update(result["metadata"])
    report = result.get("report")
    if isinstance(report, str):
        sys.stdout.write(report)
        if report and not report.endswith("\n"):
            sys.stdout.write("\n")

    headings = {
        "## Incident summary",
        "## Affected resources",
        "## Supporting evidence",
        "## Probable root cause",
        "## Recommended remediation",
        "## Missing evidence and uncertainty",
    }
    failure = metadata.get("failure_reason")
    if not failure:
        if not 200 <= metadata["http_status"] < 300:
            failure = "The investigation API returned a failure status."
        elif result.get("live_collected") is not True:
            failure = "The agent did not complete live workload discovery."
        elif (
            metadata.get("report_complete") is not True
            or not isinstance(report, str)
            or not headings.issubset(line.strip() for line in report.splitlines())
        ):
            failure = "The report is incomplete or missing required sections."
    if failure:
        metadata["failure_reason"] = failure
        print(failure, file=sys.stderr)
        return 1
    return 0


def main() -> int:
    """Capture one investigation and persist the same status returned to the shell."""
    try:
        if RAW_ROOT.is_symlink() or RAW_ROOT.parent.is_symlink():
            raise OSError("Unsafe report destination")
        RAW_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        date = datetime.now(UTC).strftime("%Y%m%d")
        directory = Path(tempfile.mkdtemp(prefix=f"live-{date}.", dir=RAW_ROOT))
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
                status = _investigate(metadata)
            except KeyboardInterrupt:
                status = 130
                metadata["failure_reason"] = "Investigation interrupted."
                print(metadata["failure_reason"], file=sys.stderr)
            except Exception:
                status = 1
                metadata["failure_reason"] = "Investigation failed unexpectedly."
                print(metadata["failure_reason"], file=sys.stderr)
        (directory / "metadata.json").write_text(
            json.dumps(metadata, indent=2) + "\n",
            encoding="utf-8",
        )
        (directory / "exit-status").write_text(f"{status}\n", encoding="utf-8")
    except OSError:
        print("Could not write the private investigation capture.", file=sys.stderr)
        return 1
    print(f"Investigation report: {directory / 'investigation.md'} (exit {status})")
    return status


if __name__ == "__main__":
    sys.exit(main())
