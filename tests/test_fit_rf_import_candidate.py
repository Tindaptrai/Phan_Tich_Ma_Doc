"""A shared, harmless PE experiment feeds separate candidate-artifact checks."""

import copy
import csv
import importlib.util
import json
from pathlib import Path

import joblib
import numpy as np
import pefile
import pytest
from sklearn.ensemble import RandomForestClassifier

from agent_rf.features import FEATURE_NAMES, SCHEMA_VERSION
from test_audit_rf_import_report import _audit
from test_experiment_rf_imports import _experiment, pe_baseline


def _candidate():
    path = Path(__file__).parents[1] / "scripts" / "fit_rf_import_candidate.py"
    assert path.is_file(), "The separate import candidate fitter has not been implemented"
    spec = importlib.util.spec_from_file_location("fit_rf_import_candidate", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def approved_experiment(tmp_path_factory):
    directory = tmp_path_factory.mktemp("candidate_shared")
    features, split, baseline, root, experiment, rows, _ = pe_baseline.__wrapped__(directory)
    result = _experiment().run_import_experiment(features, split, baseline, root, experiment)
    assert result["promising_gate"]["passed"] is True
    audit = directory / "audit"
    _audit().audit_saved_report(experiment, split, baseline / "dev_cv.json", audit)
    return features, split, baseline, root, experiment, audit, rows


@pytest.fixture
def candidate_inputs(approved_experiment, tmp_path):
    *paths, rows = approved_experiment
    # Mutating rejection cases restore only these known fixture inputs; no fixture refit.
    originals = {path: path.read_bytes() for path in paths[0].parent.rglob("*") if path.is_file()}
    yield (*paths, tmp_path / "candidate"), rows, originals
    for path, raw in originals.items():
        path.write_bytes(raw)


def test_candidate_has_separate_ordered_schema_and_roundtrip_without_touching_baseline_or_holdout(candidate_inputs, monkeypatch):
    args, rows, originals = candidate_inputs
    module = _candidate()
    result = module.fit_candidate(*args)
    output = args[-1]
    bundle = module.load_candidate(output / "rf_import_candidate.joblib")
    metadata = bundle["metadata"]
    assert isinstance(bundle["estimator"], RandomForestClassifier)
    assert metadata["schema_version"] == "features_v2_import_presence_v1"
    assert metadata["base_schema_version"] == SCHEMA_VERSION
    assert metadata["base_feature_names"] == list(FEATURE_NAMES)
    assert metadata["import_vocabulary"] == [
        {"token": "api:fixture.dll!SafeApi00", "df": 30},
        {"token": "api:fixture.dll!FamilyApi", "df": 15},
    ]
    assert metadata["feature_names"] == [*FEATURE_NAMES,
        "import_presence:api:fixture.dll!SafeApi00", "import_presence:api:fixture.dll!FamilyApi"]
    assert metadata["domain"] == "course_lab"
    assert metadata["encoder_version"] == "ordinary_named_import_presence_v1"
    assert metadata["pefile_version"] == pefile.__version__
    assert metadata["numpy_version"] == np.__version__
    assert metadata["status"] == result["status"] == "candidate_not_frozen"
    assert metadata["settings"] == {"n_estimators": 200, "random_state": 198, "n_jobs": 2, "max_features": "sqrt"}
    assert metadata["train_sample_ids"] == [row["sample_id"] for row in rows[:45]]
    assert metadata["train_sha256"] == [row["sha256"] for row in rows[:45]]
    assert metadata["train_origin_ids"] == [row["origin_id"] for row in rows[:45]]
    assert bundle["estimator"].n_features_in_ == result["feature_count"] == 23
    assert result["roundtrip_decisions_identical"] is True
    assert result["roundtrip_rows"] == 45
    assert "training_accuracy" not in result and "training_metrics" not in result
    assert any("same-origin" in text for text in metadata["warnings"])
    assert (output / "fresh_audit" / "audit_summary.json").is_file()
    assert (output / "fresh_audit" / "token_audit.csv").is_file()
    vocabulary = json.loads((output / "vocabulary_report.json").read_text())
    assert vocabulary["vocabulary"] == metadata["import_vocabulary"]
    assert vocabulary["train_ids"] == metadata["train_sample_ids"]
    assert json.loads((output / "rf_import_candidate.json").read_text()) == metadata
    assert json.loads((output / "candidate_summary.json").read_text()) == result
    with args[0].open(newline="") as stream:
        first = next(csv.DictReader(stream))
    measured = {name: float(first[name]) for name in FEATURE_NAMES}
    report = json.loads((args[4] / "import_experiment_summary.json").read_text())
    tokens = next(record["tokens"] for record in report["source_audit"] if record["sample_id"] == first["sample_id"])
    resolve, stat = Path.resolve, Path.stat
    def forbid_source_resolution(path, *more, **kwargs):
        assert args[3] not in path.parents, "Feature-only prediction must not consult training-source paths"
        return resolve(path, *more, **kwargs)
    def forbid_source_stat(path, *more, **kwargs):
        assert args[3] not in path.parents, "Candidate load/prediction must not stat training-source paths"
        return stat(path, *more, **kwargs)
    with monkeypatch.context() as patch:
        patch.setattr(Path, "resolve", forbid_source_resolution)
        patch.setattr(Path, "stat", forbid_source_stat)
        reloaded = module.load_candidate(output / "rf_import_candidate.joblib")
        assert reloaded["metadata"] == metadata
        predicted = module.predict_candidate_features(reloaded, measured, tokens)
    vector = [*[measured[name] for name in FEATURE_NAMES], int("api:fixture.dll!SafeApi00" in tokens),
              int("api:fixture.dll!FamilyApi" in tokens)]
    score = bundle["estimator"].predict_proba([vector])[0, 1]
    assert predicted["rf_score"] == pytest.approx(score, abs=1e-12)
    assert predicted["binary_prediction"] == int(score >= 0.5)
    with pytest.raises(ValueError):
        module.predict_candidate_features(bundle, {**measured, FEATURE_NAMES[0]: float("nan")}, tokens)
    assert all(path.read_bytes() == raw for path, raw in originals.items())
    assert not (args[3] / "never-created-heldout").exists()
    # New artifacts here are locally generated and trusted; malformed variants never come from a sample.
    for corruption in ("schema", "vocabulary", "feature_count", "classes", "encoder_version", "numpy_version", "pefile_version"):
        invalid = copy.deepcopy(bundle)
        if corruption == "schema":
            invalid["metadata"]["schema_version"] = SCHEMA_VERSION
        elif corruption == "vocabulary":
            invalid["metadata"]["import_vocabulary"][0]["df"] = 45
        elif corruption == "feature_count":
            invalid["estimator"].n_features_in_ = 21
        elif corruption == "classes":
            invalid["estimator"].classes_ = np.array([1, 2])
        else:
            invalid["metadata"][corruption] = "incompatible-version"
        path = output.parent / f"invalid-{corruption}.joblib"
        joblib.dump(invalid, path)
        path.with_suffix(".json").write_text(json.dumps(invalid["metadata"]))
        with pytest.raises(ValueError):
            module.load_candidate(path)


@pytest.mark.parametrize("corruption", ["source", "tokens", "audit", "labels", "schema", "output", "late_source", "late_report"])
def test_candidate_rejects_changed_sources_reports_audit_or_existing_output(candidate_inputs, corruption, monkeypatch):
    args, rows, _ = candidate_inputs
    module = _candidate()
    first = args[3] / rows[0]["relative_path"]
    output = args[-1]
    if corruption == "source":
        first.write_bytes(first.read_bytes() + b"changed")
    elif corruption in {"tokens", "schema"}:
        path = args[4] / "import_experiment_summary.json"
        report = json.loads(path.read_text())
        if corruption == "tokens":
            # A forged constant leaves every retained vocabulary and the prior audit unchanged.
            # Only re-extracting identities from the approved PE bytes can reject it.
            ghost = "api:fixture.dll!Ghost"
            for source in report["source_audit"]:
                source["tokens"] = sorted([*source["tokens"], ghost])
            encodings = list(report["full_dev_selection"]["fold_encodings"])
            for outer in report["outer_selections"]:
                encodings.extend([outer["outer_encoding"], *outer["inner_folds"]])
            for encoding in encodings:
                encoding["training_token_df"][ghost] = len(encoding["train_ids"])
        else:
            report["schema_version"] = "wrong-schema"
        path.write_text(json.dumps(report))
        if corruption == "tokens":
            metadata_check = module.auditor.audit_saved_report(args[4], args[1], args[2] / "dev_cv.json",
                                                               output.parent / "metadata-only-check")
            assert metadata_check["status"] == "saved_report_audit_passed_no_model_published"
    elif corruption == "audit":
        path = args[5] / "audit_summary.json"
        audit = json.loads(path.read_text())
        audit["status"] = "not_approved"
        path.write_text(json.dumps(audit))
    elif corruption == "labels":
        with args[1].open(newline="") as stream:
            changed = list(csv.DictReader(stream))
        changed[0]["label"] = "0"
        with args[1].open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(changed[0]))
            writer.writeheader()
            writer.writerows(changed)
    elif corruption == "output":
        output.mkdir()
        sentinel = output / "keep.txt"
        sentinel.write_text("preserve")
        with pytest.raises(FileExistsError):
            module.fit_candidate(*args)
        assert sentinel.read_text() == "preserve"
        return
    else:
        dump = module.joblib.dump
        def mutate_after_staged_dump(*more, **kwargs):
            returned = dump(*more, **kwargs)
            target = first if corruption == "late_source" else args[4] / "paired_oof.csv"
            with target.open("ab") as stream:
                stream.write(b"late mutation")
            return returned
        monkeypatch.setattr(module.joblib, "dump", mutate_after_staged_dump)
    with pytest.raises(ValueError):
        module.fit_candidate(*args)
    assert not output.exists()
