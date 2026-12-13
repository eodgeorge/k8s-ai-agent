"""Cover the advisory workflow without GitHub or Cloud Run requests."""

import subprocess
from copy import deepcopy
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

import yaml

from scripts import pr_review

REPO = "eodgeorge/k8s-ai-agent"
SERVICE = "https://fixture.a.run.app"
BASE, MERGE, HEAD = (char * 40 for char in "abc")
BRANCH = "ai-proj/feature"
EVENT = {
    "action": "synchronize",
    "number": 5,
    "repository": {"id": 42, "full_name": REPO},
    "pull_request": {
        "state": "open",
        "head": {"sha": HEAD, "ref": BRANCH, "repo": {"id": 42, "fork": False}},
        "base": {"sha": BASE, "ref": "main", "repo": {"id": 42}},
    },
}
COMPARISON = {"base_commit": {"sha": BASE}, "merge_base_commit": {"sha": MERGE}}
RESPONSE = {
    "base": "main",
    "head": BRANCH,
    "base_sha": BASE,
    "merge_base_sha": MERGE,
    "head_sha": HEAD,
    "recommendation": "<img src=x> [link](https://example.invalid)\n::warning::untrusted",
}


class PullRequestReviewTests(TestCase):
    """Keep cloud calls restricted to one current, eligible comparison."""

    def review(self, event: dict = EVENT) -> str:
        return pr_review.run(
            event, REPO, SERVICE, "k8s-ai-agent", "fixture-gh", "fixture-reviewer"
        )

    def test_wrong_target_never_makes_requests(self) -> None:
        for repo, alias, service in (
            ("other/k8s-ai-agent", "k8s-ai-agent", SERVICE),
            (REPO, "git-ai-agent", SERVICE),
            (REPO, "k8s-ai-agent", "https://fixture.a.run.app.invalid"),
        ):
            event = deepcopy(EVENT)
            event["repository"]["full_name"] = repo
            with (
                self.subTest(repo=repo, alias=alias),
                patch.object(pr_review, "get_json") as request,
            ):
                with self.assertRaises(pr_review.ReviewError):
                    pr_review.run(
                        event, repo, service, alias, "fixture-gh", "fixture-reviewer"
                    )
                request.assert_not_called()

    def test_ineligible_events_do_not_make_requests(self) -> None:
        for key, value in (
            ("fork", True),
            ("head repository", 51),
            ("base branch", "other"),
            ("state", "closed"),
        ):
            with self.subTest(key=key), patch.object(pr_review, "get_json") as request:
                event = deepcopy(EVENT)
                pr = event["pull_request"]
                target, field = {
                    "fork": (pr["head"]["repo"], "fork"),
                    "head repository": (pr["head"]["repo"], "id"),
                    "base branch": (pr["base"], "ref"),
                    "state": (pr, "state"),
                }[key]
                target[field] = value
                with self.assertRaisesRegex(pr_review.ReviewError, "eligible"):
                    self.review(event)
                request.assert_not_called()

    def test_review_is_verified_and_rendered_as_literal_text(self) -> None:
        current = EVENT["pull_request"]
        tip = {"commit": {"sha": BASE}}
        with patch.object(
            pr_review,
            "get_json",
            side_effect=[COMPARISON, current, tip, RESPONSE, current, tip],
        ) as request:
            summary = self.review()
        self.assertEqual(
            sum(call.kwargs.get("hosted", False) for call in request.call_args_list), 1
        )
        self.assertEqual(
            request.call_args_list[3].args,
            (
                f"{SERVICE}/review/k8s-ai-agent?head=ai-proj%2Ffeature",
                "fixture-reviewer",
            ),
        )
        self.assertIn(f"/compare/{BASE}...{HEAD}", request.call_args_list[0].args[0])
        self.assertIn("&lt;img src=x&gt;", summary)
        self.assertNotIn("<img", summary)
        self.assertIn(
            "<pre>&lt;img src=x&gt; [link](https://example.invalid)\n::warning::untrusted</pre>",
            summary,
        )
        self.assertIn(f"| Base | `main` | `{BASE}` |", summary)
        self.assertIn(f"| Merge-base | — | `{MERGE}` |", summary)
        self.assertIn(f"| Head | `{BRANCH}` | `{HEAD}` |", summary)
        for sha in (BASE, MERGE, HEAD):
            self.assertIn(sha, summary)

    def test_untrusted_recommendations_stay_inside_one_literal_block(self) -> None:
        current = EVENT["pull_request"]
        tip = {"commit": {"sha": BASE}}
        for report, expected in (
            ("intro `\n---\n![pixel](https://example.invalid/p.png)\n`", None),
            (
                "[click][id]\n\n[id]: https://example.invalid\n\n```\nwww.example.invalid",
                None,
            ),
            (
                '</pre><img src="x"> & <script>alert(1)</script>',
                "&lt;/pre&gt;&lt;img src=&quot;x&quot;&gt; &amp; &lt;script&gt;alert(1)&lt;/script&gt;",
            ),
        ):
            with (
                self.subTest(report=report),
                patch.object(
                    pr_review,
                    "get_json",
                    side_effect=[
                        COMPARISON,
                        current,
                        tip,
                        {**RESPONSE, "recommendation": report},
                        current,
                        tip,
                    ],
                ),
            ):
                summary = self.review()
                self.assertEqual(
                    summary.split("### Findings\n\n", 1)[1],
                    f"<pre>{expected or report}</pre>\n",
                )

    def test_stale_events_and_reviews_are_rejected(self) -> None:
        current = EVENT["pull_request"]
        old_tip = {"commit": {"sha": BASE}}
        new_tip = {"commit": {"sha": "d" * 40}}
        moved_head = deepcopy(current)
        moved_head["head"]["sha"] = "e" * 40
        for replies, count in (
            ([COMPARISON, current, new_tip], 0),
            (
                [
                    COMPARISON,
                    current,
                    old_tip,
                    {**RESPONSE, "merge_base_sha": "f" * 40},
                ],
                1,
            ),
            ([COMPARISON, current, old_tip, RESPONSE, moved_head, old_tip], 1),
        ):
            with (
                self.subTest(count=count),
                patch.object(pr_review, "get_json", side_effect=replies) as request,
            ):
                with self.assertRaisesRegex(
                    pr_review.ReviewError, "changed|mismatched"
                ):
                    self.review()
                self.assertEqual(
                    sum(
                        call.kwargs.get("hosted", False)
                        for call in request.call_args_list
                    ),
                    count,
                )

    def test_recommendation_validates_each_sha_and_report(self) -> None:
        for field in ("base_sha", "head_sha", "merge_base_sha"):
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(pr_review.ReviewError, "mismatched"),
            ):
                pr_review.recommendation(
                    {**RESPONSE, field: "d" * 40}, BRANCH, BASE, MERGE, HEAD
                )
        for report in (" ", None, "x" * (32 * 1024 + 1), "bad\x00text"):
            with (
                self.subTest(report_type=type(report)),
                self.assertRaisesRegex(pr_review.ReviewError, "recommendation"),
            ):
                pr_review.recommendation(
                    {**RESPONSE, "recommendation": report}, BRANCH, BASE, MERGE, HEAD
                )

    def test_http_errors_timeout_and_invalid_json_never_retry(self) -> None:
        for status, body, code, error in (
            (401, b"private detail", 0, "authentication"),
            (403, b"private detail", 0, "authorisation"),
            (429, b"private detail", 0, "HTTP 429"),
            (502, b"private detail", 0, "HTTP 502"),
            (200, b"not JSON", 0, "invalid JSON"),
            (200, b"[]", 0, "invalid response"),
            (0, b"", 28, "timed out"),
            (0, b"", 63, "bounded response"),
        ):
            fixture = subprocess.CompletedProcess(
                [], code, stdout=body + f"\n{status}".encode(), stderr=b""
            )
            with (
                self.subTest(status=status, code=code),
                patch.object(subprocess, "run", return_value=fixture) as curl,
            ):
                with self.assertRaisesRegex(pr_review.ReviewError, error) as failure:
                    pr_review.get_json(SERVICE, "fixture-reviewer", hosted=True)
                curl.assert_called_once()
                args = curl.call_args.args[0]
                self.assertNotIn("fixture-reviewer", args)
                self.assertIn(b"fixture-reviewer", curl.call_args.kwargs["input"])
                self.assertNotIn("private detail", str(failure.exception))


def test_review_workflow_trust_boundary() -> None:
    """Only reviewed base code may run with the short-lived identity."""
    path = Path(__file__).resolve().parents[2] / ".github/workflows/pr-review.yml"
    workflow = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
    assert workflow["on"] == {
        "pull_request_target": {
            "branches": ["main"],
            "types": ["opened", "reopened", "synchronize"],
        }
    }
    assert workflow["permissions"] == {}
    (job,) = workflow["jobs"].values()
    permissions = job["permissions"]
    assert set(permissions) == {"contents", "pull-requests", "id-token"}
    assert permissions["contents"] == "read"
    assert permissions["pull-requests"] == "read"
    assert permissions["id-token"] == "write"
    for condition in (
        "vars.GIT_AI_PR_REVIEW_ENABLED == 'true'",
        "github.event.pull_request.head.repo.id == github.event.repository.id",
        "github.event.pull_request.head.repo.fork == false",
    ):
        assert condition in job["if"]
    checkout, auth, review = job["steps"]
    assert checkout["uses"].startswith("actions/checkout@")
    assert checkout["with"] == {
        "ref": "${{ github.sha }}",
        "persist-credentials": "false",
    }
    assert auth["uses"].startswith("google-github-actions/auth@")
    assert auth["with"]["create_credentials_file"] == "false"
    assert auth["with"]["export_environment_variables"] == "false"
    assert auth["with"]["token_format"] == "id_token"
    assert review["run"] == "python3 -I scripts/pr_review.py"
