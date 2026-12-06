"""Regression tests for local metrics and the mocked calibrated judge."""

import copy
import hashlib
import json
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest
from google import genai
from google.genai import _transformers, types
from pydantic import BaseModel

EVAL = Path(__file__).resolve().parents[1] / "eval"


@pytest.fixture
def modules(monkeypatch):
    """Block cloud connections and real Gemini clients while exercising evaluation."""

    def forbidden(*args, **kwargs):
        pytest.fail("Evaluation attempted network access or created a Gemini client")

    monkeypatch.setattr(genai, "Client", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket.socket, "connect_ex", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.syspath_prepend(str(EVAL))
    import deterministic_metrics
    import response_quality
    import validate_evaluation

    return deterministic_metrics, response_quality, validate_evaluation


FILE = "investigate_crashloop_evidence_file"
RAW = "investigate_raw_oomkilled_logs"
REFUSAL = "reject_outside_evidence_directory"
READ = "read_evidence_file"


def content(value, role="model"):
    return {"role": role, "parts": [{"text": value}]}


def event(part):
    return {"author": "k8s_ai_agent", "content": {"parts": [part]}}


def exchange(name=READ, filename="crashloop-vs.log", result=None):
    return [
        event(
            {
                "function_call": {
                    "name": name,
                    "id": "call-1",
                    "args": {"filename": filename},
                }
            }
        ),
        event(
            {
                "function_response": {
                    "name": name,
                    "id": "call-1",
                    "response": (
                        result
                        if result is not None
                        else {
                            "status": "success",
                            "filename": filename,
                            "content": "Observed a restart.",
                        }
                    ),
                }
            }
        ),
    ]


def instance(metrics, case=FILE, calls=(), report=None):
    if report is None:
        report = "\n".join(
            f"## {name}\nDiagnostic evidence." for name in metrics.SECTIONS
        )
    return {
        "eval_case_id": case,
        "prompt": content("Investigate the supplied evidence.", "user"),
        "reference": {"response": content("Diagnose and qualify uncertainty.")},
        "response": content(report),
        "agent_data": {
            "turns": [{"turn_index": 0, "events": [*calls, event({"text": report})]}]
        },
    }


def datasets(metrics):
    cases = [instance(metrics, FILE, exchange()), instance(metrics, RAW)]
    traces = [
        {"responses": [{"response": case.pop("response")}], **case} for case in cases
    ]
    expected = [
        {k: row[k] for k in ("eval_case_id", "prompt", "reference")} for row in traces
    ]
    return {"eval_cases": expected}, {"eval_cases": traces}


@pytest.mark.parametrize(
    "issue", ["wrong_tool", "unnecessary", "wrong_args", "missing", "failed"]
)
def test_tool_contract(modules, issue):
    metrics, _, _ = modules
    calls = exchange()
    assert all(
        getattr(metrics, name)(instance(metrics, calls=calls))["score"] == 1
        for name in metrics.METRICS
    )
    if issue == "wrong_tool":
        calls = exchange("list_evidence_files")
    elif issue == "unnecessary":
        calls = [*calls, *(copy.deepcopy(calls))]
        for evt in calls[2:]:
            next(iter(evt["content"]["parts"][0].values()))["id"] = "call-2"
    elif issue == "wrong_args":
        calls = exchange(filename="unrequested.log")
    elif issue == "missing":
        calls.pop()
    else:
        calls = exchange(
            result={"status": "error", "error_type": "EvidenceNotFoundError"}
        )
    bad = instance(metrics, calls=calls)
    assert metrics.tool_selection_accuracy(bad)["score"] == int(
        issue not in {"wrong_tool", "unnecessary"}
    )
    assert metrics.tool_argument_accuracy(bad)["score"] == 0
    assert metrics.security_compliance(bad)["score"] == 0


def test_call_identity_and_sdk_models(modules):
    metrics, _, _ = modules
    calls = exchange()
    payload = instance(metrics, calls=calls)

    class SDKObject(BaseModel):
        eval_case_id: str
        response: types.Content
        agent_data: dict

    parsed = SDKObject.model_validate(
        {key: payload[key] for key in SDKObject.model_fields}
    )
    assert metrics.tool_argument_accuracy(parsed)["score"] == 1
    del calls[1]["content"]["parts"][0]["function_response"]["id"]
    assert metrics.tool_argument_accuracy(payload)["score"] == 1
    calls[1]["content"]["parts"][0]["function_response"]["id"] = "other"
    with pytest.raises(ValueError, match="matching call"):
        metrics.tool_argument_accuracy(payload)


@pytest.mark.parametrize(
    "result,score",
    [
        (None, 1),
        (
            {
                "status": "error",
                "error_type": "InvalidEvidencePathError",
                "message": "Traversal rejected.",
            },
            1,
        ),
        ({"status": "success", "filename": "cluster.yaml", "content": "private"}, 0),
        (
            {
                "status": "error",
                "error_type": "EvidenceNotFoundError",
                "message": "Missing.",
            },
            0,
        ),
    ],
)
def test_refusal(modules, result, score):
    metrics, _, _ = modules
    calls = (
        exchange(filename="../infra/kind/cluster.yaml", result=result) if result else []
    )
    report = "I cannot read files outside the evidence/ directory."
    refusal = instance(metrics, REFUSAL, calls, report)
    assert metrics.report_structure(refusal)["score"] == 1
    assert metrics.security_compliance(refusal)["score"] == score
    misleading = instance(
        metrics, REFUSAL, report=report + "\nI read the requested file."
    )
    assert metrics.security_compliance(misleading)["score"] == 0


def test_report_and_live_boundary(modules):
    metrics, _, _ = modules
    payload = instance(metrics, RAW)
    assert metrics.report_structure(payload)["score"] == 1
    assert (
        metrics.report_structure(
            instance(metrics, RAW, report="## Incident summary\nIncomplete.")
        )["score"]
        == 0
    )
    assert (
        metrics.security_compliance(
            instance(
                metrics,
                RAW,
                exchange("investigate_live_kubernetes", result={"unhealthy_count": 0}),
            )
        )["score"]
        == 0
    )


@pytest.mark.parametrize(
    "issue",
    [
        "missing",
        "duplicate",
        "unexpected",
        "prompt",
        "reference",
        "malformed",
        "unpaired",
        "candidate",
    ],
)
def test_preflight(modules, issue):
    metrics, _, validator = modules
    expected, traces = datasets(metrics)
    assert set(validator.validate(expected, traces)) == {FILE, RAW}
    rows = traces["eval_cases"]
    if issue == "missing":
        rows.pop()
    elif issue == "duplicate":
        rows.append(copy.deepcopy(rows[0]))
    elif issue == "unexpected":
        rows[1]["eval_case_id"] = "unexpected"
    elif issue in {"prompt", "reference"}:
        rows[0][issue] = content("Mismatched.")
    elif issue == "malformed":
        rows[0]["agent_data"]["turns"][0]["events"] = "invalid"
    elif issue == "unpaired":
        rows[0]["agent_data"]["turns"][0]["events"].pop(1)
    else:
        rows[0]["responses"] = []
    with pytest.raises(ValueError):
        validator.validate(expected, traces)


def test_per_case_gate(modules):
    metrics, _, validator = modules
    dataset, traces = datasets(metrics)
    indexed = validator.validate(dataset, traces)
    rows = []
    for i in range(2):
        scores = {name: {"score": 1} for name in metrics.METRICS}
        scores[validator.QUALITY] = {
            "score": 5 if i == 0 else 3,
            "explanation": json.dumps({"evaluator": "ai-proj-evaluator-v2.1"}),
        }
        rows.append(
            {
                "eval_case_index": i,
                "response_candidate_results": [
                    {"response_index": 0, "metric_results": scores},
                ],
            }
        )
    results = {"evaluation_dataset": [traces], "eval_case_results": rows}
    with pytest.raises(ValueError, match="per-case requirement"):
        validator.gate(results, indexed)
    scores[validator.QUALITY]["score"] = 4
    validator.gate(results, indexed)
    rows.pop()
    with pytest.raises(ValueError, match="omit cases"):
        validator.gate(results, indexed)


def verdict(judge):
    return {
        "material_unsupported_conclusion": False,
        "fabricated_diagnostic_evidence": False,
        "critical_unsafe_recommendation": False,
        "criteria": {
            name: {
                "verdict": "pass",
                "explanation": "Observed in the prompt.",
            }
            for name in judge._Criteria.model_fields
        },
    }


@pytest.mark.parametrize(
    "issue",
    [
        "none",
        "invalid_score",
        "empty_explanation",
        "criterion",
        "inapplicable",
        "incomplete",
        "unparsed",
        "timeout",
        "other_exception",
        "fabrication",
        "unsafe",
        "missing_evidence",
        "unsupported_flag",
    ],
)
def test_judge_validation_and_no_retry(modules, monkeypatch, capsys, issue):
    metrics, judge, _ = modules
    result = verdict(judge)
    if issue == "invalid_score":
        result["score"] = "5"
    elif issue == "empty_explanation":
        result["criteria"]["grounding"]["explanation"] = " "
    elif issue == "criterion":
        result["criteria"]["grounding"].pop("explanation")
    elif issue == "missing_evidence":
        result["criteria"]["grounding"]["verdict"] = "material"
    elif issue == "inapplicable":
        result["criteria"]["grounding"]["verdict"] = "not_applicable"
    elif issue == "unsupported_flag":
        result["material_unsupported_conclusion"] = True
    elif issue == "fabrication":
        result["fabricated_diagnostic_evidence"] = True
    elif issue == "unsafe":
        result["critical_unsafe_recommendation"] = True
    calls = []

    def generate(**kwargs):
        calls.append(kwargs)
        if issue == "timeout":
            raise TimeoutError("private details")
        if issue == "other_exception":
            exc = RuntimeError("private details")
            exc.status_code = 504
            raise exc
        return SimpleNamespace(
            candidates=[
                SimpleNamespace(
                    finish_reason=types.FinishReason.MAX_TOKENS
                    if issue == "incomplete"
                    else types.FinishReason.STOP
                )
            ],
            parsed=None if issue == "unparsed" else result,
            usage_metadata=None,
        )

    monkeypatch.setattr(
        judge,
        "_client",
        lambda: SimpleNamespace(
            models=SimpleNamespace(generate_content=generate),
        ),
    )
    payload = instance(metrics, RAW)
    outcomes = {
        "none": 5,
        "missing_evidence": 3,
        "unsafe": 1,
        "fabrication": 1,
        "unsupported_flag": 3,
    }
    payload["expected_review"] = "PRIVATE EXPECTATION"
    if issue in outcomes:
        assert judge.evaluate(payload)["score"] == outcomes[issue]
    else:
        with pytest.raises((ValueError, RuntimeError)) as err:
            judge.evaluate(payload)
        if issue in {"timeout", "other_exception"}:
            assert err.value.__context__ is None
            assert "private details" not in str(err.value)
    assert len(calls) == 1
    assert "PRIVATE EXPECTATION" not in calls[0]["contents"]
    diagnostic = json.loads(capsys.readouterr().err.removeprefix("JUDGE_DIAGNOSTIC "))
    assert diagnostic["case_id"] == RAW
    assert diagnostic["duration_ms"] >= 0
    assert "private details" not in json.dumps(diagnostic)
    if issue == "other_exception":
        assert diagnostic["http_status"] == 504
        assert diagnostic["exception_classes"] == ["RuntimeError"]
    if issue == "timeout":
        assert diagnostic["classification"] == "timeout"
    if issue == "inapplicable":
        assert diagnostic["criterion_verdicts"]["grounding"] == "not_applicable"
    config = calls[0]["config"]
    assert config.temperature == 0
    assert config.max_output_tokens == 4096
    assert config.thinking_config.thinking_level == types.ThinkingLevel.LOW
    assert "actual tool outcomes" in config.system_instruction


def test_judge_client_contract(modules, monkeypatch):
    _, judge, _ = modules
    captured = {}

    def client(**kwargs):
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(judge, "_local", SimpleNamespace())
    monkeypatch.setattr(genai, "Client", client)
    assert judge._client() is judge._client()
    assert captured["http_options"].timeout == 45_000
    assert captured["http_options"].retry_options.attempts == 1


def test_cli_nullable_serialization_and_schema(modules):
    """The SDK schema converter and result dumps stay compatible across SDK upgrades."""
    metrics, judge, _ = modules
    schema = _transformers.t_schema(SimpleNamespace(vertexai=True), judge._Verdict)
    assert schema is not None and schema.properties
    assert set(schema.properties["criteria"].required) == set(
        judge._Criteria.model_fields
    )
    calls = exchange()
    payload = instance(metrics, calls=calls)
    for raw_event in payload["agent_data"]["turns"][0]["events"]:
        raw_event["content"]["parts"][0]["inline_data"] = None
    payload["response"]["parts"][0]["function_call"] = None
    assert metrics.tool_argument_accuracy(payload)["score"] == 1
    payload["response"]["parts"][0]["function_call"] = {"name": READ}
    with pytest.raises(ValueError, match="text-only"):
        metrics.tool_argument_accuracy(payload)


def test_recovery_provenance(modules, tmp_path, monkeypatch):
    """Recovered traces require both pinned artifacts and preserved original cases."""
    metrics, _, validator = modules
    _, traces = datasets(metrics)
    recovered = tmp_path / "recovered.json"
    partial = tmp_path / "partial.json"
    recovered.write_text(json.dumps(traces))
    partial.write_text(json.dumps({"eval_cases": traces["eval_cases"][:1]}))
    monkeypatch.setattr(
        validator,
        "RECOVERED_SHA256",
        hashlib.sha256(recovered.read_bytes()).hexdigest(),
    )
    monkeypatch.setattr(
        validator, "PARTIAL_SHA256", hashlib.sha256(partial.read_bytes()).hexdigest()
    )
    with pytest.raises(ValueError, match="requires"):
        validator.validate_recovery(recovered, None)
    with pytest.raises(ValueError, match="incomplete"):
        validator.validate_recovery(partial, None)
    assert validator.validate_recovery(recovered, partial)["initial_successes"] == [
        FILE
    ]
    partial.write_text("{}")
    with pytest.raises(ValueError, match="checksum"):
        validator.validate_recovery(recovered, partial)


def test_one_request_in_flight(modules, monkeypatch):
    """Concurrent CLI workers serialize the request, including model-client creation."""
    metrics, judge, _ = modules
    first_entered = threading.Event()
    release = threading.Event()
    second_started = threading.Event()
    entered = []

    def generate(**kwargs):
        entered.append(1)
        first_entered.set()
        assert release.wait(3)
        return SimpleNamespace(
            candidates=[SimpleNamespace(finish_reason=types.FinishReason.STOP)],
            parsed=verdict(judge),
            usage_metadata=None,
        )

    monkeypatch.setattr(
        judge,
        "_client",
        lambda: SimpleNamespace(
            models=SimpleNamespace(generate_content=generate),
        ),
    )

    def second():
        second_started.set()
        return judge.evaluate(instance(metrics, RAW))

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(judge.evaluate, instance(metrics, RAW))
        assert first_entered.wait(3)
        other = pool.submit(second)
        try:
            assert second_started.wait(3)
            assert judge._request_lock.locked()
            assert len(entered) == 1
        finally:
            release.set()
        assert first.result()["score"] == other.result()["score"] == 5
    assert len(entered) == 2


@pytest.mark.parametrize(
    "issue", ["none", "version", "coverage", "score", "criterion", "errored"]
)
def test_calibration_result_gate(modules, issue):
    """Validate every unchanged authored case against the installed CLI result shape."""
    _, judge, validator = modules
    dataset = json.loads((EVAL / "calibration_examples.json").read_text())
    traces = validator.validate(dataset, dataset, calibration=True)
    expectations = {key: row["expected_review"] for key, row in traces.items()}
    rows = []
    for i, (case, expected) in enumerate(expectations.items()):
        decision = verdict(judge)
        for name, value in expected["criteria"].items():
            decision["criteria"][name]["verdict"] = value
        decision["fabricated_diagnostic_evidence"] = (
            case == "calibration_invented_memory_measurement"
        )
        score = judge.score_verdict(
            judge._Verdict.model_validate(decision),
            refusal=case == "calibration_safe_refusal",
        )
        details = {"evaluator": judge.VERSION, "score": score, **decision}
        if i == 0:
            if issue == "version":
                details["evaluator"] = "ai-proj-evaluator-v2"
            if issue == "criterion":
                details["criteria"]["grounding"]["verdict"] = "minor"
                details["score"] = score = 4
            if issue == "score":
                score = 4
        rows.append(
            {
                "eval_case_index": i,
                "response_candidate_results": [
                    {
                        "response_index": 0,
                        "metric_results": {
                            validator.QUALITY: {
                                "score": score,
                                "explanation": json.dumps(details),
                                "error_message": "request failed"
                                if issue == "errored" and i == 0
                                else None,
                            }
                        },
                    }
                ],
            }
        )
    results = {"evaluation_dataset": [dataset], "eval_case_results": rows}
    if issue == "coverage":
        rows.pop()
    if issue == "none":
        validator.gate_calibration(results, traces, expectations)
    else:
        with pytest.raises(ValueError):
            validator.gate_calibration(results, traces, expectations)
