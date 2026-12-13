"""Harmless numeric fixtures for the report-only development experiment."""

import csv
import hashlib
import importlib.util
import json
from pathlib import Path

import numpy as np
import pytest

from agent_rf import model
from agent_rf.features import FEATURE_NAMES, SCHEMA_VERSION


def _experiment():
    script = Path(__file__).parents[1] / "scripts" / "experiment_rf_dev.py"
    assert script.is_file(), "The DEV-only experiment has not been implemented"
    spec = importlib.util.spec_from_file_location("experiment_rf_dev", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write_csv(path, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


@pytest.fixture
def numeric_baseline(tmp_path, request):
    # The relative paths are deliberately nonexistent. Nothing may open samples.
    rng = np.random.default_rng(42)
    domain = getattr(request, "param", "synthetic_fixture")
    rows, features = [], []
    for index in range(140):
        label = int(index % 3 == 0) if index < 45 else int(index % 2 == 0)
        row = {
            "sample_id": f"numeric-{index:03}", "sha256": f"{index + 1:064x}",
            "relative_path": f"never-open/numeric-{index:03}.exe",
            "source": "synthetic_fixture",
            "domain": domain if domain == "synthetic_fixture" else ("synthetic_lab" if label else "benign_lab"),
            "label": str(label),
            "label_evidence": "synthetic numeric fixture", "label_status": "approved",
            "reviewer": "unit test", "origin_id": f"origin-{index}",
            "generation": "g1" if label else "benign_lab", "split_role": "dev" if index < 45 else "test",
        }
        rows.append(row)
        if index < 45:
            features.append({
                "sample_id": row["sample_id"], "sha256": row["sha256"],
                "domain": row["domain"], "split_role": "dev", "schema_version": SCHEMA_VERSION,
                **dict(zip(FEATURE_NAMES, rng.normal(size=21) + label * 0.3)),
            })
    features_path, split_path = tmp_path / "dev.csv", tmp_path / "split.csv"
    # Feature order differs from core training order, so accidental CSV-order training fails.
    _write_csv(features_path, list(reversed(features)))
    _write_csv(split_path, rows)
    baseline = tmp_path / "baseline"
    baseline.mkdir()
    cv = model.cross_validate_dev(features, rows, folds=3, domain=domain)
    fingerprint = model.split_fingerprint(rows)
    audit = {
        "input_hashes": {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in (features_path, split_path)},
        "split_fingerprint": fingerprint, "dev_ids": sorted(row["sample_id"] for row in rows[:45]),
    }
    metadata = {
        "model_id": "numeric-baseline", "schema_version": SCHEMA_VERSION,
        "feature_names": list(FEATURE_NAMES), "domain": domain,
        "train_sample_ids": [row["sample_id"] for row in rows[:45]],
        "train_sha256": [row["sha256"] for row in rows[:45]],
        "excluded_dev_missing_features": [], "split_hash": fingerprint,
        "settings": {"n_estimators": 200, "random_state": 198, "n_jobs": 2},
    }
    for name, value in (
        ("input_audit.json", audit), ("dev_cv.json", cv), ("rf.json", metadata),
        ("baseline_summary.json", {"cv_metrics": cv["metrics"], "domain": domain}),
    ):
        _write_json(baseline / name, value)
    return features_path, split_path, baseline, tmp_path / "experiment", cv


@pytest.mark.parametrize("numeric_baseline", ["synthetic_fixture", "course_lab"], indirect=True)
def test_nested_report_reproduces_baseline_and_keeps_selection_inside_outer_training(numeric_baseline):
    features, split, baseline, output, cv = numeric_baseline
    originals = {path: path.read_bytes() for path in (features, split, *baseline.iterdir())}

    result = _experiment().run_experiment(features, split, baseline, output)

    assert result["domain"] == cv["domain"]
    assert result["baseline_metrics"] == cv["metrics"]
    assert result["baseline_reproduced"] is True
    assert result["nested_metrics"]["support_positive"] == 15
    assert result["nested_metrics"]["support_negative"] == 30
    assert result["metric_delta"]["f1"] == pytest.approx(result["nested_metrics"]["f1"] - cv["metrics"]["f1"])
    assert result["threshold"] == 0.5
    assert result["feature_count"] == 21
    assert "optimistic" in result["full_dev_selection"]["interpretation"]
    assert "not nested" in result["full_dev_selection"]["interpretation"]
    assert any("same-origin" in warning for warning in result["warnings"])
    assert result["fullDevchosenParams"]["n_estimators"] == 200
    assert result["fullDevchosenParams"]["random_state"] == 198
    assert result["fullDevchosenParams"]["n_jobs"] == 2
    seen = []
    for record in result["outer_selections"]:
        training, validation = set(record["train_ids"]), set(record["validation_ids"])
        assert len(training) == 30 and len(validation) == 15
        assert training.isdisjoint(validation)
        seen.extend(record["validation_ids"])
        inner_seen = []
        for inner in record["inner_folds"]:
            inner_train, inner_validation = set(inner["train_ids"]), set(inner["validation_ids"])
            assert len(inner_train) == 20 and len(inner_validation) == 10
            assert inner_train.isdisjoint(inner_validation)
            assert inner_train | inner_validation == training
            assert (inner_train | inner_validation).isdisjoint(validation)
            inner_seen.extend(inner["validation_ids"])
        assert len(inner_seen) == len(set(inner_seen)) == 30
    assert len(seen) == len(set(seen)) == 45
    with (output / "paired_oof.csv").open(encoding="utf-8-sig", newline="") as stream:
        paired = list(csv.DictReader(stream))
    assert len(paired) == 45
    saved = {record["sample_id"]: record for record in cv["predictions"]}
    for record in paired:
        expected = saved[record["sample_id"]]
        assert float(record["baseline_score"]) == pytest.approx(expected["rf_score"], abs=1e-12)
        assert int(record["baseline_prediction"]) == expected["binary_prediction"]
        assert int(record["fold"]) == expected["fold"]
    with (output / "candidate_inner_scores.csv").open(encoding="utf-8-sig", newline="") as stream:
        candidates = list(csv.DictReader(stream))
    assert len(candidates) == 32
    assert {row["scope"] for row in candidates} == {"outer_train_inner_cv", "full_dev_selection_cv"}
    assert len({row["config"] for row in candidates}) == 8
    assert {path.name for path in output.iterdir()} == {
        "experiment_summary.json", "candidate_inner_scores.csv", "selected_outer_configs.csv", "paired_oof.csv",
    }
    assert json.loads((output / "experiment_summary.json").read_text(encoding="utf-8")) == result
    assert all(path.read_bytes() == content for path, content in originals.items())
    with pytest.raises(FileExistsError):
        _experiment().run_experiment(features, split, baseline, output)


@pytest.mark.parametrize("problem", ["heldout_features", "changed_input", "wrong_fold", "wrong_score", "different_path"])
def test_experiment_rejects_untrusted_inputs_without_publishing(numeric_baseline, problem):
    features, split, baseline, output, _ = numeric_baseline
    if problem == "heldout_features":
        with features.open(encoding="utf-8", newline="") as stream:
            vectors = list(csv.DictReader(stream))
        vectors[0]["sample_id"] = "numeric-045"
        vectors[0]["sha256"] = f"{46:064x}"
        vectors[0]["split_role"] = "test"
        _write_csv(features, vectors)
        audit_path = baseline / "input_audit.json"
        audit = json.loads(audit_path.read_text(encoding="utf-8"))
        audit["input_hashes"][str(features)] = hashlib.sha256(features.read_bytes()).hexdigest()
        _write_json(audit_path, audit)
    elif problem == "changed_input":
        with features.open("a", encoding="utf-8") as stream:
            stream.write("\n")
    elif problem in {"wrong_fold", "wrong_score"}:
        path = baseline / "dev_cv.json"
        cv = json.loads(path.read_text(encoding="utf-8"))
        cv["predictions"][0]["fold" if problem == "wrong_fold" else "rf_score"] = 4 if problem == "wrong_fold" else 0.123456789
        _write_json(path, cv)
    else:
        copied = features.with_name("unrecorded-copy.csv")
        copied.write_bytes(features.read_bytes())
        features = copied

    with pytest.raises(ValueError):
        _experiment().run_experiment(features, split, baseline, output)

    assert not output.exists()
