"""Release/evaluation gates use trusted synthetic artifacts and harmless PE bytes."""

import copy
import csv
import importlib
import json
from collections import Counter
from hashlib import sha256
from pathlib import Path

import joblib
import pytest

from agent_rf.dataset import plan_e2
from agent_rf.model import split_fingerprint
from test_import_candidate import build_producer_candidate_fixture


def _module():
    path = Path(__file__).parents[1] / "src/agent_rf/candidate_evaluation.py"
    assert path.is_file(), "Candidate release/evaluation has not been implemented"
    return importlib.import_module("agent_rf.candidate_evaluation")


def _digest(path):
    return sha256(path.read_bytes()).hexdigest()


def _write_csv(path, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


@pytest.fixture(scope="module")
def source_candidate(tmp_path_factory):
    return build_producer_candidate_fixture(tmp_path_factory.mktemp("candidate_release_source"))


@pytest.fixture
def release_inputs(source_candidate, tmp_path):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    rows = copy.deepcopy(source_candidate["rows"])
    for index, row in enumerate(rows):
        if index < 45:
            row["origin_id"] = "course_positive" if row["label"] == "1" else "course_benign"
        else:
            positive = index < 60
            row.update(label="1" if positive else "0", generation="g2" if positive else "windows_baseline",
                       domain="synthetic_lab" if positive else "windows_baseline",
                       origin_id="course_positive" if positive else "windows_baseline")
        row["independent_review_status"] = "pending"
    assert [row["split_role"] for row in plan_e2(rows)] == [row["split_role"] for row in rows]
    bundle = copy.deepcopy(source_candidate["producer_bundle"])
    metadata = bundle["metadata"]
    metadata["train_origin_ids"] = [row["origin_id"] for row in rows[:45]]
    metadata["train_origins"] = {"course_positive": True, "course_benign": False}
    metadata["split_hash"] = metadata["split_fingerprint"] = split_fingerprint(rows)
    model = inputs / "candidate.joblib"
    joblib.dump(bundle, model)
    model.with_suffix(".json").write_text(json.dumps(metadata), encoding="utf-8")
    split = inputs / "split.csv"
    _write_csv(split, rows)
    config, review = inputs / "agent.json", inputs / "manual-review.md"
    config.write_text(json.dumps({"backend": "ollama", "ollama": {"model": "qwen2.5:3b-instruct", "mode": "schema"}}))
    review.write_text("Two DEV runs. Claims require manual review; this does not certify accuracy.")
    return {"model": model, "split": split, "config": config, "review": review, "rows": rows,
            "source_root": source_candidate["data_root"], "source_fixture": source_candidate,
            "output": tmp_path / "release", "data_root": tmp_path / "test-data"}


def _prepare(inputs, **kwargs):
    return _module().prepare_release(inputs["model"], inputs["split"], inputs["config"], inputs["review"], inputs["output"],
        expected_artifact_sha256=_digest(inputs["model"]),
        expected_metadata_sha256=_digest(inputs["model"].with_suffix(".json")), **kwargs)


def test_readiness_is_metadata_only_and_preserves_inputs(release_inputs, monkeypatch):
    inputs, module = release_inputs, _module()
    originals = {path: path.read_bytes() for path in inputs["model"].parent.iterdir()}
    original_open, original_stat, original_resolve = Path.open, Path.stat, Path.resolve
    def guard(path):
        assert path != inputs["source_root"] and inputs["source_root"] not in path.parents, "Readiness touched a source"
    def opened(path, *a, **k):
        guard(path)
        return original_open(path, *a, **k)
    def stated(path, *a, **k):
        guard(path)
        return original_stat(path, *a, **k)
    def resolved(path, *a, **k):
        guard(path)
        return original_resolve(path, *a, **k)
    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", opened)
        patch.setattr(Path, "stat", stated)
        patch.setattr(Path, "resolve", resolved)
        result = _prepare(inputs)
    record = json.loads(Path(result["record"]).read_text())
    assert result["record_sha256"] == _digest(Path(result["record"]))
    assert result["status"] == "frozen_for_course_e2" and result["held_out_sources_opened"] == 0
    assert record["candidate"]["artifact_status"] == "candidate_not_frozen"
    assert record["candidate"]["threshold"] == 0.5
    assert record["label_review"]["counts"] == {"pending": 140}
    assert not record["label_review"]["independent_review_complete"]
    assert "candidate_evaluation.py" in record["package_code"] and record["runtime_versions"]
    assert record["protocol"]["test_label_counts"] == {"0": 80, "1": 15}
    assert record["protocol"]["agent_claim_semantics"] == "manual_review_required_not_evaluated_here"
    assert all(path.read_bytes() == raw for path, raw in originals.items())
    assert not (inputs["output"] / "test-evaluation").exists()


@pytest.mark.parametrize("which", ["artifact", "metadata"])
def test_expected_hashes_checked_before_joblib_deserialization(release_inputs, monkeypatch, which):
    inputs, module = release_inputs, _module()
    def forbidden(*a, **k):
        raise AssertionError("Unverified candidate was deserialized")
    monkeypatch.setattr(module.joblib, "load", forbidden)
    with pytest.raises(ValueError, match="SHA-256"):
        module.prepare_release(inputs["model"], inputs["split"], inputs["config"], inputs["review"], inputs["output"],
            expected_artifact_sha256="0" * 64 if which == "artifact" else _digest(inputs["model"]),
            expected_metadata_sha256="0" * 64 if which == "metadata" else _digest(inputs["model"].with_suffix(".json")))
    assert not inputs["output"].exists()


@pytest.mark.parametrize("change", ["label", "hash", "id", "origin", "generation", "role", "unknown", "unapproved", "duplicate", "benign_overlap"])
def test_bad_provenance_or_protocol_is_rejected(release_inputs, change):
    inputs, rows = release_inputs, release_inputs["rows"]
    if change == "label": rows[0]["label"] = "0"
    elif change == "hash": rows[0]["sha256"] = "e" * 64
    elif change == "id": rows[0]["sample_id"] += "-changed"
    elif change == "origin": rows[0]["origin_id"] = "changed-origin"
    elif change == "generation": rows[0]["generation"] = "g2"
    elif change == "role": rows[0]["split_role"] = "test"
    elif change == "unknown": rows[45]["label"] = "unknown"
    elif change == "unapproved": rows[45]["label_status"] = "pending_review"
    elif change == "duplicate": rows[45]["sha256"] = rows[0]["sha256"]
    else: rows[60]["origin_id"] = "course_benign"
    _write_csv(inputs["split"], rows)
    with pytest.raises(ValueError): _prepare(inputs)
    assert not inputs["output"].exists()


def test_existing_and_protected_output_are_preserved(release_inputs):
    inputs = release_inputs
    inputs["output"].mkdir()
    sentinel = inputs["output"] / "keep.txt"
    sentinel.write_text("keep")
    with pytest.raises((ValueError, FileExistsError)): _prepare(inputs)
    assert sentinel.read_text() == "keep"
    inputs["output"] = inputs["model"].parent / "nested-release"
    with pytest.raises(ValueError): _prepare(inputs)
    assert not inputs["output"].exists()


def test_evaluation_needs_explicit_holdout_opt_in(release_inputs):
    prepared = _prepare(release_inputs)
    with pytest.raises(ValueError, match="include_test"):
        _module().evaluate_release(Path(prepared["record"]), release_inputs["data_root"],
                                   expected_record_sha256=prepared["record_sha256"])
    assert not (release_inputs["output"] / "test-evaluation").exists()


@pytest.mark.parametrize("changed", ["model", "metadata", "split", "config", "review", "record", "package", "runtime", "copied_record"])
def test_changed_lock_rejected_before_source_access(release_inputs, monkeypatch, changed):
    inputs, module = release_inputs, _module()
    prepared = _prepare(inputs)
    record_path = Path(prepared["record"])
    if changed in {"model", "split", "config", "review"}:
        inputs[changed].write_bytes(inputs[changed].read_bytes() + b"changed")
    elif changed == "metadata":
        path = inputs["model"].with_suffix(".json")
        path.write_bytes(path.read_bytes() + b"changed")
    elif changed == "record": record_path.write_text("{}")
    elif changed in {"package", "runtime"}:
        name = "_package_code" if changed == "package" else "_runtime_versions"
        monkeypatch.setattr(module, name, lambda: {"changed": "unexpected"})
    else:
        copydir = inputs["output"].parent / "copied"
        copydir.mkdir()
        copied = copydir / "release.json"
        copied.write_bytes(record_path.read_bytes())
        record_path = copied
    def forbidden(*a, **k):
        raise AssertionError("Source access before lock verification")
    monkeypatch.setattr(module, "resolve_sample", forbidden)
    with pytest.raises(ValueError):
        module.evaluate_release(record_path, inputs["data_root"], expected_record_sha256=prepared["record_sha256"], include_test=True)
    assert not (inputs["output"] / "test-evaluation").exists()


def test_missing_holdout_accounts_for_all_rows_and_blocks_second_attempt(release_inputs, monkeypatch):
    inputs, module = release_inputs, _module()
    prepared = _prepare(inputs)
    inputs["data_root"].mkdir()
    def no_fit(*a, **k): raise AssertionError("Evaluation must never fit")
    monkeypatch.setattr(module, "predict_import_candidate", no_fit)
    result = module.evaluate_release(Path(prepared["record"]), inputs["data_root"],
                                    expected_record_sha256=prepared["record_sha256"], include_test=True)
    assert result["counts"] == {"selected": 95, "scored": 0, "errors": 95}
    assert result["coverage"]["overall"] == 0
    assert result["metrics"]["accuracy"] is None and result["metrics"]["recall"] is None
    assert result["metrics"]["na_reasons"]
    assert result["always_negative_reference_accuracy"] == pytest.approx(80/95)
    assert len(result["errors"]) == 95 and not result["predictions"]
    assert result["by_domain"]["synthetic_lab"]["counts"]["errors"] == 15
    output = Path(result["output"])
    assert len((output / "observations.jsonl").read_text().splitlines()) == 95
    assert (output / "evaluation_attempt.json").is_file()
    with pytest.raises((ValueError, FileExistsError)):
        module.evaluate_release(Path(prepared["record"]), inputs["data_root"],
                                expected_record_sha256=prepared["record_sha256"], include_test=True)


def test_real_fixed_predictor_scores_only_valid_sources_and_keeps_failures(release_inputs, monkeypatch):
    inputs, module = release_inputs, _module()
    raw = inputs["source_fixture"]["sample"].read_bytes() + b"new-heldout-fixture"
    inputs["rows"][45]["sha256"] = sha256(raw).hexdigest()
    invalid_raw = b"This is a harmless non-PE fixture, not a valid executable."
    inputs["rows"][46]["sha256"] = sha256(invalid_raw).hexdigest()
    _write_csv(inputs["split"], inputs["rows"])
    # Only the split fingerprint changes in fixture metadata; the trained estimator/vocabulary are untouched.
    bundle = copy.deepcopy(inputs["source_fixture"]["producer_bundle"])
    metadata = json.loads(inputs["model"].with_suffix(".json").read_text())
    metadata["split_hash"] = metadata["split_fingerprint"] = split_fingerprint(inputs["rows"])
    bundle["metadata"] = metadata
    joblib.dump(bundle, inputs["model"])
    inputs["model"].with_suffix(".json").write_text(json.dumps(metadata))
    prepared = _prepare(inputs)
    sample = inputs["data_root"] / inputs["rows"][45]["relative_path"]
    sample.parent.mkdir(parents=True)
    sample.write_bytes(raw)
    invalid_sample = inputs["data_root"] / inputs["rows"][46]["relative_path"]
    invalid_sample.write_bytes(invalid_raw)
    def forbidden_fit(*a, **k): raise AssertionError("Evaluation attempted fitting")
    monkeypatch.setattr(type(bundle["estimator"]), "fit", forbidden_fit)
    result = module.evaluate_release(Path(prepared["record"]), inputs["data_root"],
                                    expected_record_sha256=prepared["record_sha256"], include_test=True)
    assert result["counts"] == {"selected": 95, "scored": 1, "errors": 94}
    assert result["coverage"]["positive"] == pytest.approx(1/15)
    assert result["coverage"]["negative"] == 0
    assert result["metrics"]["fpr"] is None
    assert result["predictions"][0]["sample_id"] == inputs["rows"][45]["sample_id"]
    assert result["predictions"][0]["binary_prediction"] in {0,1}
    assert result["candidate"]["feature_names"] == metadata["feature_names"]
    invalid_error = next(row for row in result["errors"] if row["sample_id"] == inputs["rows"][46]["sample_id"])
    assert "PE measurement" in invalid_error["error"] and "rf_score" not in invalid_error


def test_mutation_during_attempt_retains_observations_and_forbids_retry(release_inputs, monkeypatch):
    inputs, module = release_inputs, _module()
    prepared = _prepare(inputs)
    inputs["data_root"].mkdir()
    original = module.resolve_sample
    calls = []
    def change_config(sample, root):
        if not calls:
            inputs["config"].write_text('{"changed":"during attempt"}')
        calls.append(sample)
        return original(sample, root)
    monkeypatch.setattr(module, "resolve_sample", change_config)
    with pytest.raises(ValueError, match="SHA-256 changed"):
        module.evaluate_release(Path(prepared["record"]), inputs["data_root"],
                                expected_record_sha256=prepared["record_sha256"], include_test=True)
    output = inputs["output"] / "test-evaluation"
    assert len(calls) == 95
    assert len((output / "observations.jsonl").read_text().splitlines()) == 95
    assert not (output / "evaluation.json").exists()
    assert json.loads((output / "evaluation_attempt.json").read_text())["status"] == "started"
    inputs["config"].write_text(json.dumps({"backend": "ollama", "ollama": {"model": "qwen2.5:3b-instruct", "mode": "schema"}}))
    with pytest.raises(FileExistsError):
        module.evaluate_release(Path(prepared["record"]), inputs["data_root"],
                                expected_record_sha256=prepared["record_sha256"], include_test=True)


def test_negative_test_must_retain_predeclared_windows_domain(release_inputs):
    inputs, module = release_inputs, _module()
    rows = inputs["rows"]
    rows[60]["domain"] = "changed_negative_source"
    _write_csv(inputs["split"], rows)
    bundle = copy.deepcopy(inputs["source_fixture"]["producer_bundle"])
    metadata = json.loads(inputs["model"].with_suffix(".json").read_text())
    metadata["split_hash"] = metadata["split_fingerprint"] = split_fingerprint(rows)
    bundle["metadata"] = metadata
    joblib.dump(bundle, inputs["model"])
    inputs["model"].with_suffix(".json").write_text(json.dumps(metadata))
    with pytest.raises(ValueError, match="Windows"):
        _prepare(inputs)
    assert not inputs["output"].exists()


def test_deserialization_uses_the_verified_bytes_if_source_path_changes(release_inputs, monkeypatch):
    inputs, module = release_inputs, _module()
    original_load = module.joblib.load
    seen = []
    def changed_path_before_load(stream, *args, **kwargs):
        assert hasattr(stream, "read"), "Deserialization reopened a mutable artifact path"
        inputs["model"].write_bytes(b"changed after the verified buffer was captured")
        restored = original_load(stream, *args, **kwargs)
        seen.append(restored["metadata"]["model_id"])
        return restored
    monkeypatch.setattr(module.joblib, "load", changed_path_before_load)
    with pytest.raises(ValueError, match="SHA-256 changed"):
        _prepare(inputs)
    assert seen == [inputs["source_fixture"]["producer_bundle"]["metadata"]["model_id"]]
    assert not inputs["output"].exists()
