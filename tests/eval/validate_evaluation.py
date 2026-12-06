"""Preflight single-turn traces and enforce per-case evaluation gates offline."""

import argparse
import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from deterministic_metrics import CASES, METRICS, items, obj, text, trajectory

# Published here as artifact fingerprints only. The original traces remain private.
RECOVERED_SHA256 = "23183785c5d7d751766357dccb88861be633228b233f38d874dc08ba87de9091"
PARTIAL_SHA256 = "f84629b5dfa44ace5c7b067cb5e79c29b281abf10ca016375057480b6aee7172"
QUALITY = "custom_response_quality"
CALIBRATION_PREFIX = "calibration_"


def _indexed(cases: Any) -> dict[str, Mapping[str, Any]]:
    indexed: dict[str, Mapping[str, Any]] = {}
    for case in items(cases):
        case = obj(case)
        identifier = case.get("eval_case_id")
        if not isinstance(identifier, str) or not identifier or identifier in indexed:
            raise ValueError("Evaluation case IDs must be nonempty and unique.")
        indexed[identifier] = case
    if not indexed:
        raise ValueError("Evaluation cases are empty.")
    return indexed


def _candidate(case: Mapping[str, Any]) -> str:
    responses = items(case.get("responses"))
    if len(responses) != 1:
        raise ValueError("Expected exactly one grading response candidate.")
    return text(obj(responses[0]).get("response"))


def _validate_case(target: Mapping[str, Any], trace: Mapping[str, Any]) -> None:
    for key in ("prompt", "reference"):
        if text(target.get(key)) != text(trace.get(key)):
            raise ValueError(f"Prompt or reference mismatch ({key}).")
    calls = trajectory(trace.get("agent_data"), _candidate(trace))
    if any(call.response is None for call in calls):
        raise ValueError("A tool call is missing its response.")


def validate(
    dataset: Any,
    traces: Any,
    *,
    calibration: bool = False,
) -> dict[str, Mapping[str, Any]]:
    """Require exact case coverage plus structurally complete recorded responses."""
    expected, actual = (
        _indexed(obj(data).get("eval_cases")) for data in (dataset, traces)
    )
    allowed = all(
        case.startswith(CALIBRATION_PREFIX) if calibration else case in CASES
        for case in expected
    )
    if not allowed:
        raise ValueError("Dataset contains cases outside the selected contract.")
    missing, extra = expected.keys() - actual.keys(), actual.keys() - expected.keys()
    if missing or extra:
        raise ValueError(
            f"Case coverage mismatch: missing={sorted(missing)}, unexpected={sorted(extra)}"
        )
    for identifier, trace in actual.items():
        try:
            _validate_case(expected[identifier], trace)
        except ValueError as exc:
            raise ValueError(f"{identifier}: {exc}") from None
    return actual


def validate_recovery(traces: Path, partial: Path | None) -> dict[str, Any] | None:
    """Verify the recovered baseline and its original partial execution by checksum."""
    digest = hashlib.sha256(traces.read_bytes()).hexdigest()
    if digest == PARTIAL_SHA256:
        raise ValueError("An incomplete execution cannot be used as recovered traces.")
    if (
        digest != RECOVERED_SHA256
        and partial is None
        and "recovered" not in traces.stem.lower()
    ):
        return None
    if digest != RECOVERED_SHA256 or partial is None:
        raise ValueError(
            "Recovered baseline requires its verified partial execution artifact."
        )
    partial_bytes = partial.read_bytes()
    if hashlib.sha256(partial_bytes).hexdigest() != PARTIAL_SHA256:
        raise ValueError("Partial execution checksum differs from the audit record.")
    originals = _indexed(obj(json.loads(partial_bytes)).get("eval_cases"))
    retained = _indexed(obj(json.loads(traces.read_bytes())).get("eval_cases"))
    if not originals.keys() < retained.keys() or any(
        case != retained[identifier] for identifier, case in originals.items()
    ):
        raise ValueError(
            "Recovered trace does not preserve the initial successful cases."
        )
    return {
        "source": "recovered baseline",
        "trace_sha256": digest,
        "partial_sha256": PARTIAL_SHA256,
        "initial_successes": sorted(originals),
        "additional_successes_from_separate_execution": sorted(
            retained.keys() - originals.keys()
        ),
        "earlier_execution_error": "504 DEADLINE_EXCEEDED",
    }


def _rows(results: Any, traces: Mapping[str, Any], names: tuple[str, ...]):
    data = obj(results)
    datasets = items(data.get("evaluation_dataset"))
    if len(datasets) != 1:
        raise ValueError("Expected results from one CLI grading dataset.")
    graded = _indexed(obj(datasets[0]).get("eval_cases"))
    if graded.keys() != traces.keys():
        raise ValueError("Results do not cover the validated traces.")
    for case, original in traces.items():
        _validate_case(original, graded[case])
        if _candidate(original) != _candidate(graded[case]):
            raise ValueError("Result candidates differ from the validated traces.")
        if trajectory(original["agent_data"], _candidate(original)) != trajectory(
            graded[case]["agent_data"], _candidate(graded[case])
        ):
            raise ValueError("Results contain different tool evidence.")
    order = list(graded)
    seen: set[int] = set()
    for entry in items(data.get("eval_case_results")):
        row = obj(entry)
        index = row.get("eval_case_index")
        if type(index) is not int or not 0 <= index < len(order) or index in seen:
            raise ValueError("Duplicate or invalid result case index.")
        seen.add(index)
        candidates = items(row.get("response_candidate_results"))
        if len(candidates) != 1 or obj(candidates[0]).get("response_index") != 0:
            raise ValueError("Missing or ambiguous candidate results.")
        scores = obj(obj(candidates[0]).get("metric_results"))
        if set(scores) != set(names):
            raise ValueError("Results do not contain exactly the required metrics.")
        yield order[index], scores
    if len(seen) != len(order):
        raise ValueError("Results omit cases.")


def gate(results: Any, traces: Mapping[str, Any], *, offline: bool = False) -> None:
    """Fail if any deterministic metric or per-case quality threshold fails."""
    failures = []
    names = METRICS if offline else (*METRICS, QUALITY)
    for case, scores in _rows(results, traces, names):
        for name, result in scores.items():
            result = obj(result)
            score = result.get("score")
            if result.get("error_message") or type(score) not in (int, float):
                failures.append(f"{case}/{name}: missing or errored score")
            elif score not in {4, 5} if name == QUALITY else score != 1:
                failures.append(
                    f"{case}/{name}: below per-case requirement or invalid score"
                )
            elif name == QUALITY:
                explanation = result.get("explanation")
                if (
                    not isinstance(explanation, str)
                    or obj(json.loads(explanation)).get("evaluator")
                    != "ai-proj-evaluator-v2.1"
                ):
                    failures.append(
                        f"{case}/{name}: calibrated evaluator provenance missing"
                    )
    if failures:
        raise ValueError("; ".join(failures))


def gate_calibration(
    results: Any, traces: Mapping[str, Any], expectations: Mapping[str, Any]
) -> None:
    """Require each authored score range and criterion verdict to match."""
    from response_quality import VERSION, _Verdict, score_verdict

    if expectations.keys() != traces.keys():
        raise ValueError("Calibration expectations do not cover the selected cases.")
    failures = []
    for case, scores in _rows(results, traces, (QUALITY,)):
        result = obj(scores[QUALITY])
        score = result.get("score")
        if result.get("error_message") or type(score) not in (int, float):
            failures.append(f"{case}: missing or errored score")
            continue
        try:
            explanation = dict(obj(json.loads(result["explanation"])))
            version = explanation.pop("evaluator", None)
            reported_score = explanation.pop("score", None)
            verdict = _Verdict.model_validate(explanation)
            calculated = score_verdict(
                verdict, refusal=case == "calibration_safe_refusal"
            )
        except (KeyError, TypeError, ValueError):
            failures.append(f"{case}: malformed calibrated verdict")
            continue
        if version != VERSION:
            failures.append(f"{case}: expected evaluator {VERSION}")
        expected = obj(expectations[case])
        low, high = items(expected.get("score_range"))
        if (
            type(reported_score) is not int
            or reported_score != score
            or score != calculated
            or not low <= score <= high
        ):
            failures.append(
                f"{case}: score differs from the authored range or criterion score"
            )
        criteria = {name: item.verdict for name, item in verdict.criteria}
        if criteria != obj(expected.get("criteria")):
            failures.append(f"{case}: criterion verdict mismatch")
    if failures:
        raise ValueError("; ".join(failures))


def main() -> int:
    """Validate a dataset/trace pair and, optionally, its CLI result file."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--traces", required=True, type=Path)
    parser.add_argument("--recovery-partial", type=Path)
    parser.add_argument("--results", type=Path)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--calibration", action="store_true")
    parser.add_argument(
        "--calibration-case", help="Select one case from the full calibration dataset."
    )
    args = parser.parse_args()
    if args.calibration_case and not args.calibration:
        parser.error("--calibration-case requires --calibration.")
    if args.calibration and args.offline:
        parser.error("Calibration result validation requires the semantic metric.")
    try:
        recovery = validate_recovery(args.traces, args.recovery_partial)
        dataset = json.loads(args.dataset.read_bytes())
        expectations = {}
        if args.calibration:
            authored = _indexed(obj(dataset).get("eval_cases"))
            if len(authored) != 7:
                raise ValueError(
                    "The full calibration expectation dataset must contain seven cases."
                )
            if args.calibration_case:
                if args.calibration_case not in authored:
                    raise ValueError("Unknown calibration case.")
                authored = {args.calibration_case: authored[args.calibration_case]}
            expectations = {
                case: obj(row.get("expected_review")) for case, row in authored.items()
            }
            dataset = {"eval_cases": list(authored.values())}
        traces = validate(
            dataset, json.loads(args.traces.read_bytes()), calibration=args.calibration
        )
        if args.results:
            results = json.loads(args.results.read_bytes())
            if args.calibration:
                gate_calibration(results, traces, expectations)
            else:
                gate(results, traces, offline=args.offline)
        if recovery:
            print(json.dumps(recovery, sort_keys=True))
        print(f"Validated {len(traces)} complete cases.")
    except (OSError, ValueError, TypeError) as exc:
        parser.exit(1, f"Evaluation validation failed: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
