"""Core consumer compatibility with the actual producer, using harmless PE fixtures."""

import copy
import importlib
import json
from hashlib import sha256
from pathlib import Path
from struct import pack_into

import joblib
import numpy as np
import pytest

from agent_rf.features import MAX_FILE_BYTES, extract_features
from helpers import make_pe
from test_audit_rf_import_report import _audit
from test_experiment_rf_imports import _experiment, pe_baseline
from test_fit_rf_import_candidate import _candidate


def _consumer():
    path = Path(__file__).parents[1] / "src" / "agent_rf" / "import_candidate.py"
    assert path.is_file(), "The core import candidate consumer has not been implemented"
    return importlib.import_module("agent_rf.import_candidate")


def build_producer_candidate_fixture(directory):
    """Reusable fixture factory; exactly one experiment and candidate fit per call."""
    features, split, baseline, root, run, rows, _ = pe_baseline.__wrapped__(directory)
    experiment = _experiment().run_import_experiment(features, split, baseline, root, run)
    assert experiment["promising_gate"]["passed"] is True
    audit = directory / "audit"
    _audit().audit_saved_report(run, split, baseline / "dev_cv.json", audit)
    producer, candidate = _candidate(), directory / "candidate"
    producer.fit_candidate(features, split, baseline, root, run, audit, candidate)
    model_path = candidate / "rf_import_candidate.joblib"
    sample = root / rows[0]["relative_path"]
    return {"model_path": model_path, "sample": sample, "measured": extract_features(sample),
            "producer": producer, "producer_bundle": producer.load_candidate(model_path), "data_root": root,
            "features_csv": features, "split_csv": split, "baseline_run": baseline, "import_run": run,
            "audit_run": audit, "candidate_run": candidate, "rows": rows}


@pytest.fixture(scope="module")
def producer_candidate_fixture(tmp_path_factory):
    return build_producer_candidate_fixture(tmp_path_factory.mktemp("import_consumer_shared"))


def test_consumer_matches_producer_for_the_same_pe_and_keeps_training_details_private(producer_candidate_fixture, monkeypatch):
    fixture, module = producer_candidate_fixture, _consumer()
    bundle = module.load_import_candidate(fixture["model_path"])
    original = copy.deepcopy(bundle["metadata"])
    for row in fixture["rows"][:2]:
        sample = fixture["data_root"] / row["relative_path"]
        measured = extract_features(sample)
        tokens = fixture["producer"].exp.extract_import_tokens(sample.read_bytes(),
            expected_dlls=measured["features"]["so_dll"], expected_imports=measured["features"]["so_import"])
        expected = fixture["producer"].predict_candidate_features(fixture["producer_bundle"], measured["features"], tokens)
        def no_fit(*args, **kwargs):
            raise AssertionError("Consumer prediction must not fit a model")
        with monkeypatch.context() as patch:
            patch.setattr(module.RandomForestClassifier, "fit", no_fit)
            actual = module.predict_import_candidate(bundle, sample, measured)
        assert set(actual) == {"rf_score", "binary_prediction", "model_id", "schema_version", "domain", "status",
                               "feature_count", "import_feature_count"}
        assert actual["rf_score"] == pytest.approx(expected["rf_score"], abs=1e-12)
        assert {key: actual[key] for key in expected} == expected
        assert actual["schema_version"] == module.CANDIDATE_SCHEMA == "features_v2_import_presence_v1"
        assert actual["feature_count"] == 23 and actual["import_feature_count"] == 2
        assert actual["status"] == "candidate_not_frozen"
    assert bundle["metadata"] == original
    assert not (fixture["data_root"] / "never-created-heldout").exists()


def test_load_only_checks_training_paths_lexically(producer_candidate_fixture, monkeypatch):
    fixture, module = producer_candidate_fixture, _consumer()
    open_path, stat_path, resolve = Path.open, Path.stat, Path.resolve
    def guard(path):
        assert fixture["data_root"] not in path.parents, "Candidate loader accessed a training source"
    def guarded_open(path, *args, **kwargs):
        guard(path)
        return open_path(path, *args, **kwargs)
    def guarded_stat(path, *args, **kwargs):
        guard(path)
        return stat_path(path, *args, **kwargs)
    def guarded_resolve(path, *args, **kwargs):
        guard(path)
        return resolve(path, *args, **kwargs)
    monkeypatch.setattr(Path, "open", guarded_open)
    monkeypatch.setattr(Path, "stat", guarded_stat)
    monkeypatch.setattr(Path, "resolve", guarded_resolve)
    assert module.load_import_candidate(fixture["model_path"])["metadata"] == fixture["producer_bundle"]["metadata"]


@pytest.mark.parametrize("corruption", ["schema", "base_schema", "feature_order", "vocabulary", "encoder_version",
                                      "pefile_version", "numpy_version", "sklearn_version", "classes", "feature_count",
                                      "sidecar", "corrupt"])
def test_loader_rejects_incompatible_or_damaged_artifacts(producer_candidate_fixture, tmp_path, corruption):
    fixture, module = producer_candidate_fixture, _consumer()
    bundle = copy.deepcopy(fixture["producer_bundle"])
    metadata = bundle["metadata"]
    if corruption == "schema":
        metadata["schema_version"] = "features_v1_course"
    elif corruption == "base_schema":
        metadata["base_schema_version"] = "wrong"
    elif corruption == "feature_order":
        metadata["feature_names"] = list(reversed(metadata["feature_names"]))
    elif corruption == "vocabulary":
        metadata["import_vocabulary"][0]["df"] = 45
    elif corruption.endswith("version"):
        metadata[corruption] = "incompatible-version"
    elif corruption == "classes":
        bundle["estimator"].classes_ = np.array([1, 2])
    elif corruption == "feature_count":
        bundle["estimator"].n_features_in_ = 21
    path = tmp_path / "trusted-fixture.joblib"
    joblib.dump(bundle, path)
    sidecar = copy.deepcopy(metadata)
    if corruption == "sidecar":
        sidecar["model_id"] = "different"
    path.with_suffix(".json").write_text(json.dumps(sidecar))
    if corruption == "corrupt":
        path.write_bytes(b"not-a-joblib")
    with pytest.raises(ValueError):
        module.load_import_candidate(path)


def test_changed_sample_hash_is_rejected_before_pefile(producer_candidate_fixture, tmp_path, monkeypatch):
    fixture, module = producer_candidate_fixture, _consumer()
    sample = tmp_path / "changed.pe"
    sample.write_bytes(fixture["sample"].read_bytes() + b"changed")
    def forbidden_parse(*args, **kwargs):
        raise AssertionError("Unverified bytes reached pefile")
    monkeypatch.setattr(module.pefile, "PE", forbidden_parse)
    with pytest.raises(ValueError, match="SHA-256"):
        module.predict_import_candidate(fixture["producer_bundle"], sample, fixture["measured"])


@pytest.mark.parametrize("problem", ["bad_imports", "import_count", "status", "schema", "missing", "nonfinite", "oversize"])
def test_prediction_rejects_invalid_measurements_or_imports(producer_candidate_fixture, tmp_path, problem):
    fixture, module = producer_candidate_fixture, _consumer()
    measured = copy.deepcopy(fixture["measured"])
    sample = tmp_path / "input.pe"
    sample.write_bytes(fixture["sample"].read_bytes())
    if problem == "bad_imports":
        raw = bytearray(sample.read_bytes())
        pack_into("<II", raw, 0x100, 0x5000, 40)
        sample.write_bytes(raw)
        measured["sha256"] = sha256(raw).hexdigest()
    elif problem == "import_count":
        measured["features"]["so_import"] += 1
    elif problem == "status":
        measured["status"] = "parse_error"
    elif problem == "schema":
        measured["schema_version"] = "wrong"
    elif problem == "missing":
        measured["features"].pop("so_import")
    elif problem == "nonfinite":
        measured["features"]["entropy_max"] = float("nan")
    else:
        with sample.open("wb") as stream:
            stream.truncate(MAX_FILE_BYTES + 1)
    with pytest.raises(ValueError):
        module.predict_import_candidate(fixture["producer_bundle"], sample, measured)


def test_valid_empty_import_table_uses_fixed_vocabulary_without_fitting(producer_candidate_fixture, tmp_path):
    fixture, module = producer_candidate_fixture, _consumer()
    raw = bytearray(make_pe())
    pack_into("<II", raw, 0x100, 0x2028, 20)
    sample = tmp_path / "empty-imports.pe"
    sample.write_bytes(raw)
    measured = extract_features(sample)
    assert measured["status"] == "ok" and measured["features"]["so_import"] == 0
    expected = fixture["producer"].predict_candidate_features(fixture["producer_bundle"], measured["features"], set())
    actual = module.predict_import_candidate(fixture["producer_bundle"], sample, measured)
    assert actual["rf_score"] == pytest.approx(expected["rf_score"], abs=1e-12)
    assert actual["binary_prediction"] == expected["binary_prediction"]
