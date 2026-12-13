"""Dispatcher/report integration; the real import predictor is tested separately."""
import json
import sys
import types

import pytest

from agent_rf.agent import analyze_sample
from agent_rf.features import SCHEMA_VERSION
from agent_rf.tools import StaticTools
from helpers import make_pe


CANDIDATE = "features_v2_import_presence_v1"


def setup_case(tmp_path, monkeypatch, *, failure=False):
    sample = tmp_path / "label-and-path-stay-local.exe"
    sample.write_bytes(make_pe())
    model = tmp_path / "candidate.joblib"
    model.write_bytes(b"dispatcher fixture; never deserialized")
    model.with_suffix(".json").write_text(json.dumps({"schema_version": CANDIDATE}))
    calls = []
    prediction = {"model_id": "rf-import-fixture", "domain": "course_lab", "schema_version": CANDIDATE,
                  "status": "candidate_not_frozen", "feature_count": 56, "import_feature_count": 35,
                  "rf_score": .545, "binary_prediction": 1}
    module = types.ModuleType("agent_rf.import_candidate")
    module.CANDIDATE_SCHEMA = CANDIDATE

    def load(path):
        assert path == model
        calls.append("load")
        return {"fixture_bundle": True}

    def predict(bundle, selected, measured):
        assert bundle == {"fixture_bundle": True} and selected == sample
        assert measured["status"] == "ok" and measured["sha256"]
        calls.append("predict")
        if failure:
            raise ValueError("Sample SHA-256 changed before import parsing")
        return dict(prediction)

    module.load_import_candidate = load
    module.predict_import_candidate = predict
    monkeypatch.setitem(sys.modules, "agent_rf.import_candidate", module)
    return sample, model, calls, prediction


def test_dispatcher_routes_candidate_once_and_keeps_score_immutable(tmp_path, monkeypatch):
    sample, model, calls, expected = setup_case(tmp_path, monkeypatch)
    tools = StaticTools(sample, model, "course_lab")
    first = tools.run("predict_rf")
    assert first == {"status": "ok", "prediction": expected}
    assert tools.run("predict_rf") == first
    assert calls == ["load", "predict"]


def test_candidate_report_distinguishes_base_and_rf_schemas_without_prompt_leak(tmp_path, monkeypatch):
    sample, model, _, expected = setup_case(tmp_path, monkeypatch)

    class Finish:
        name, model = "test_backend", None

        def next_action(self, sample_id, observations):
            context = json.dumps(observations)
            assert sample.name not in context and str(tmp_path) not in context
            assert "import_vocabulary" not in context and "train_labels" not in context
            assert observations[1]["prediction"] == {"rf_score": .545, "binary_prediction": 1}
            return {"tool": "finish", "reason": "Report the measured RF output.",
                    "arguments": {"sample_id": sample_id, "claims": [
                        {"text": "RF returned a class-1 score of 0.545.", "evidence_ids": ["o2"]}
                    ]}}

    report = analyze_sample(sample, tmp_path, model, tmp_path / "report", backend=Finish())
    assert report["status"] == "completed"
    assert report["prediction"] == expected
    assert report["schema_version"] == SCHEMA_VERSION
    assert report["rf_schema_version"] == CANDIDATE
    assert report["rf_feature_count"] == 56
    assert any("not frozen" in text for text in report["limitations"])
    markdown = (tmp_path / "report/report.md").read_text()
    assert CANDIDATE in markdown and "56" in markdown and "candidate_not_frozen" in markdown
    trace = [json.loads(line) for line in (tmp_path / "report/agent_trace.jsonl").read_text().splitlines()]
    assert trace[-1]["rf_schema_version"] == CANDIDATE
    assert report["evidence"]["o2"]["rf_score"] == .545


def test_candidate_hash_or_parse_error_keeps_review_state(tmp_path, monkeypatch):
    sample, model, calls, _ = setup_case(tmp_path, monkeypatch, failure=True)
    result = StaticTools(sample, model, "course_lab").run("predict_rf")
    assert result["status"] == "model_error"
    assert "prediction" not in result and "SHA-256" in result["error"]
    assert calls == ["load", "predict"]


def test_candidate_domain_mismatch_is_not_accepted(tmp_path, monkeypatch):
    sample, model, _, _ = setup_case(tmp_path, monkeypatch)
    result = StaticTools(sample, model, "other_domain").run("predict_rf")
    assert result["status"] == "model_error" and "prediction" not in result


@pytest.mark.parametrize("raw", [b"[]", b"{broken", b"x" * 1_048_577])
def test_bad_sidecar_is_rejected_before_any_loader(tmp_path, monkeypatch, raw):
    sample, model, calls, _ = setup_case(tmp_path, monkeypatch)
    model.with_suffix(".json").write_bytes(raw)
    result = StaticTools(sample, model, "course_lab").run("predict_rf")
    assert result["status"] == "model_error" and calls == []


def test_legacy_model_still_uses_legacy_predictor(tmp_path, monkeypatch):
    from agent_rf import model as legacy
    sample, path, calls, _ = setup_case(tmp_path, monkeypatch)
    path.with_suffix(".json").write_text(json.dumps({"schema_version": SCHEMA_VERSION}))
    monkeypatch.setattr(legacy, "load_model", lambda selected: {"legacy": True})
    expected = {"model_id": "legacy", "domain": "course_lab", "schema_version": SCHEMA_VERSION,
                "rf_score": .1, "binary_prediction": 0}
    monkeypatch.setattr(legacy, "predict", lambda bundle, features: dict(expected))
    assert StaticTools(sample, path, "course_lab").run("predict_rf") == {"status": "ok", "prediction": expected}
    assert calls == []


@pytest.mark.parametrize("metadata", [{}, {"schema_version": "unknown_v9"},
                                      {"schema_version": []}, {"schema_version": {}}])
def test_present_sidecar_requires_an_explicit_supported_schema(tmp_path, monkeypatch, metadata):
    from agent_rf import model as legacy
    sample, path, _, _ = setup_case(tmp_path, monkeypatch)
    path.with_suffix(".json").write_text(json.dumps(metadata))
    monkeypatch.setattr(legacy, "load_model", lambda selected: {"legacy": True})
    monkeypatch.setattr(legacy, "predict", lambda bundle, features: {
        "model_id": "legacy", "domain": "course_lab", "schema_version": SCHEMA_VERSION,
        "rf_score": .1, "binary_prediction": 0,
    })
    result = StaticTools(sample, path, "course_lab").run("predict_rf")
    assert result["status"] == "model_error" and "prediction" not in result
