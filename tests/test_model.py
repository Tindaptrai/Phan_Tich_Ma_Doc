import csv
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

import joblib
import pytest
from sklearn.ensemble import RandomForestClassifier

from agent_rf import model
from agent_rf.features import FEATURE_NAMES, SCHEMA_VERSION


def _split(sample_id, number, label, role, *, origin=None, generation="synthetic", status="approved"):
    return {
        "sample_id": sample_id,
        "sha256": f"{number:064x}",
        "source": "synthetic_fixture",
        "domain": "synthetic_test",
        "label": label,
        "label_status": status,
        "label_evidence": "synthetic numeric test vector",
        "reviewer": "unit test",
        "origin_id": origin or sample_id,
        "generation": generation,
        "split_role": role,
    }


def _features(sample_id, value):
    return {"sample_id": sample_id, **dict.fromkeys(FEATURE_NAMES, value)}


@pytest.fixture
def synthetic_rows():
    split_rows = [
        _split("n1", 1, "0", "dev"),
        _split("n2", 2, "0", "dev"),
        _split("p1", 3, "1", "dev", origin="p-origin", generation="g1"),
        _split("p2", 4, "1", "dev", origin="p-origin", generation="g1"),
        _split("e2-negative", 5, "0", "test"),
        _split("e2-positive", 6, "1", "test", origin="p-origin", generation="g2"),
        _split("unknown", 7, "unknown", "dev"),
        _split("pending", 8, "1", "dev", status="pending"),
    ]
    feature_rows = [
        {**_features("n1", 0), "label": "999"}, _features("n2", 0), _features("p1", 10), _features("p2", 10),
        _features("e2-negative", 100), _features("e2-positive", 100),
        _features("unknown", 100), _features("pending", 100),
    ]
    return feature_rows, split_rows


@pytest.fixture
def artifact(synthetic_rows, tmp_path):
    path = tmp_path / "model.joblib"
    features, split = synthetic_rows
    metadata = model.train_model(features, split, path, n_estimators=32, domain="synthetic_test")
    return path, metadata


def _write_csv(path, columns, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def test_load_feature_rows_uses_the_schema_order_with_shuffled_csv_columns(tmp_path):
    path = tmp_path / "features.csv"
    values = dict(zip(FEATURE_NAMES, range(21)))
    _write_csv(path, ["label", *reversed(FEATURE_NAMES), "sample_id"], [
        {"label": "999", "sample_id": "sample", **values},
    ])

    rows = model.load_feature_rows(path)

    assert list(rows[0]) == ["sample_id", *FEATURE_NAMES]
    assert list(rows[0].values()) == ["sample", *range(21)]


@pytest.mark.parametrize("problem", ["missing", "nonfinite", "duplicate", "blank_id", "extra"])
def test_load_feature_rows_rejects_invalid_schema_or_values(tmp_path, problem):
    path = tmp_path / "features.csv"
    row = _features("x", 0)
    if problem == "missing":
        row.pop("so_import")
    elif problem == "nonfinite":
        row["so_import"] = "nan"
    elif problem == "blank_id":
        row["sample_id"] = ""
    elif problem == "extra":
        row["unversioned_feature"] = 100
    rows = [row, row] if problem == "duplicate" else [row]
    _write_csv(path, list(row), rows)

    with pytest.raises(ValueError):
        model.load_feature_rows(path)


def test_train_artifact_fits_only_approved_dev_rows_and_declared_features(artifact):
    path, metadata = artifact
    bundle = model.load_model(path)
    estimator = bundle["estimator"]

    assert isinstance(estimator, RandomForestClassifier)
    assert estimator.n_features_in_ == 21
    assert max(tree.tree_.threshold.max() for tree in estimator.estimators_) == 5
    assert metadata["feature_names"] == list(FEATURE_NAMES)
    assert metadata["schema_version"] == SCHEMA_VERSION
    assert metadata["train_sample_ids"] == ["n1", "n2", "p1", "p2"]
    assert metadata["train_sha256"] == [f"{i:064x}" for i in (1, 2, 3, 4)]
    assert metadata["settings"] == {"n_estimators": 32, "random_state": 198, "n_jobs": 2}
    assert len(metadata["split_hash"]) == 64
    assert any("generation transfer" in warning for warning in metadata["warnings"])
    assert metadata == json.loads(path.with_suffix(".json").read_text(encoding="utf-8"))


def test_training_does_not_publish_model_when_sidecar_is_a_directory(synthetic_rows, tmp_path):
    path = tmp_path / "model.joblib"
    sidecar = path.with_suffix(".json")
    sidecar.mkdir()
    sentinel = sidecar / "keep.txt"
    sentinel.write_text("existing data", encoding="utf-8")

    with pytest.raises(OSError):
        model.train_model(*synthetic_rows, path, n_estimators=8)

    assert not path.exists()
    assert sentinel.read_text(encoding="utf-8") == "existing data"


def test_training_preserves_existing_artifact_pair(synthetic_rows, artifact):
    path, _ = artifact
    sidecar = path.with_suffix(".json")
    previous_model, previous_metadata = path.read_bytes(), sidecar.read_bytes()

    with pytest.raises(FileExistsError, match="new path"):
        model.train_model(*synthetic_rows, path, n_estimators=8)

    assert path.read_bytes() == previous_model
    assert sidecar.read_bytes() == previous_metadata


@pytest.mark.parametrize("blocked_suffix", [".joblib", ".json"])
def test_failed_artifact_publish_leaves_no_output(synthetic_rows, tmp_path, monkeypatch, blocked_suffix):
    path = tmp_path / "model.joblib"
    replace = Path.replace

    def fail_publish(staged, target):
        if target.suffix == blocked_suffix:
            raise PermissionError("destination is locked")
        return replace(staged, target)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "replace", fail_publish)
        with pytest.raises(PermissionError, match="destination is locked"):
            model.train_model(*synthetic_rows, path, n_estimators=8)

    assert not list(tmp_path.iterdir())
    model.train_model(*synthetic_rows, path, n_estimators=8)
    assert path.is_file()
    assert path.with_suffix(".json").is_file()


def test_concurrent_training_reserves_shared_sidecar(synthetic_rows, tmp_path, monkeypatch):
    first, second = (tmp_path / name for name in ("model.joblib", "model.pkl"))
    staging, release = Event(), Event()
    dump = joblib.dump

    def pause_first(bundle, staged):
        if staged.name == first.name:
            staging.set()
            assert release.wait(timeout=10)
        return dump(bundle, staged)

    monkeypatch.setattr(joblib, "dump", pause_first)
    with ThreadPoolExecutor(max_workers=1) as pool:
        writer = pool.submit(model.train_model, *synthetic_rows, first, n_estimators=8)
        try:
            assert staging.wait(timeout=10)
            with pytest.raises(FileExistsError):
                model.train_model(*synthetic_rows, second, n_estimators=8)
        finally:
            release.set()
        winning_metadata = writer.result(timeout=10)

    assert not second.exists()
    assert model.load_model(first)["metadata"] == winning_metadata
    assert json.loads(first.with_suffix(".json").read_text(encoding="utf-8")) == winning_metadata


@pytest.mark.parametrize(("problem", "message"), [
    ("missing", "so_import"),
    ("one_class", "both classes"),
    ("unlisted", "split"),
    ("hash", "SHA-256"),
    ("role", "split_role"),
    ("duplicate_hash", "SHA-256"),
    ("benign_origin", "origin"),
    ("positive_origin", "origin"),
    ("g2_dev", "g2"),
    ("evidence", "label_evidence"),
])
def test_train_rejects_invalid_or_leaking_inputs(synthetic_rows, tmp_path, problem, message):
    features, split = synthetic_rows
    if problem == "missing":
        features[0].pop("so_import")
    elif problem == "one_class":
        split[2]["label_status"] = split[3]["label_status"] = "pending"
    elif problem == "unlisted":
        features.append(_features("unlisted", 0))
    elif problem == "hash":
        features[0]["sha256"] = split[1]["sha256"]
    elif problem == "role":
        features[0]["split_role"] = "test"
    elif problem == "duplicate_hash":
        split[4]["sha256"] = split[0]["sha256"].upper()
    elif problem == "benign_origin":
        split[4]["origin_id"] = split[0]["origin_id"]
    elif problem == "positive_origin":
        split[5]["generation"] = "synthetic"
    elif problem == "g2_dev":
        split[5]["split_role"] = "dev"
    elif problem == "evidence":
        split[0]["label_evidence"] = ""
    path = tmp_path / "model.joblib"

    with pytest.raises(ValueError, match=message):
        model.train_model(features, split, path, n_estimators=8)

    assert not path.exists()


def test_prediction_uses_class_one_and_retains_artifact_identity(artifact):
    path, metadata = artifact
    features = dict(reversed(list(_features("target", 10).items())))
    features["label"] = "0"
    bundle = model.load_model(path)
    scores = bundle["estimator"].predict_proba([[10] * 21])[0]

    assert model.predict(bundle, features) == {
        "rf_score": pytest.approx(scores[1]),
        "binary_prediction": 1,
        "model_id": metadata["model_id"],
        "schema_version": SCHEMA_VERSION,
        "domain": "synthetic_test",
    }
    assert scores[1] >= 0.5

    bundle["estimator"].classes_ = bundle["estimator"].classes_[::-1]
    assert model.predict(bundle, features)["rf_score"] == pytest.approx(scores[0])
    assert model.predict(model.load_model(path), features)["rf_score"] == pytest.approx(scores[1])


@pytest.mark.parametrize("value", [None, float("inf")])
def test_predict_rejects_missing_or_nonfinite_feature(artifact, value):
    path, _ = artifact
    features = _features("sample", 0)
    if value is None:
        features.pop("so_import")
    else:
        features["so_import"] = value

    with pytest.raises(ValueError, match="so_import"):
        model.predict(model.load_model(path), features)


@pytest.mark.parametrize("problem", ["features", "schema", "sklearn", "classes", "count"])
def test_load_model_rejects_incompatible_artifact(artifact, tmp_path, problem):
    path, _ = artifact
    bundle = joblib.load(path)
    if problem == "features":
        bundle["metadata"]["feature_names"].reverse()
    elif problem == "schema":
        bundle["metadata"]["schema_version"] = "unknown"
    elif problem == "sklearn":
        bundle["metadata"]["sklearn_version"] = "0.0"
    elif problem == "classes":
        bundle["estimator"].classes_[1] = 2
    elif problem == "count":
        bundle["estimator"].n_features_in_ = 22
    invalid = tmp_path / "invalid.joblib"
    joblib.dump(bundle, invalid)

    with pytest.raises(ValueError):
        model.load_model(invalid)


@pytest.mark.parametrize(("overlap", "message"), [("id", "sample_id"), ("hash", "SHA-256"), ("origin", "origin")])
def test_evaluate_rejects_train_overlap_in_a_different_split(artifact, overlap, message):
    path, metadata = artifact
    row = _split("unseen", 99, "0", "test")
    if overlap == "id":
        row["sample_id"] = metadata["train_sample_ids"][0]
    elif overlap == "hash":
        row["sha256"] = metadata["train_sha256"][0]
    else:
        row["origin_id"] = "n1"

    with pytest.raises(ValueError, match=message):
        model.evaluate_model(model.load_model(path), [_features(row["sample_id"], 0)], [row])


def test_evaluate_reports_confusion_support_breakdowns_and_errors(artifact):
    path, _ = artifact
    split = [
        _split("tn", 101, "0", "test"), _split("fp", 102, "0", "test"),
        _split("fn", 103, "1", "test"), _split("tp", 104, "1", "test"),
        _split("missing", 105, "1", "test"), _split("nonfinite", 106, "0", "test"),
        _split("unapproved", 107, "0", "test", status="pending"),
    ]
    features = [
        _features("tn", 0), _features("fp", 10), _features("fn", 0), _features("tp", 10),
        _features("nonfinite", float("nan")), _features("unapproved", 10),
    ]

    result = model.evaluate_model(model.load_model(path), features, split)

    assert result["counts"] == {"selected": 7, "unlabelled_or_unapproved": 1, "scored": 4, "errors": 2}
    assert [p["sample_id"] for p in result["predictions"]] == ["tn", "fp", "fn", "tp"]
    assert [p["sample_id"] for p in result["errors"]] == ["missing", "nonfinite"]
    assert result["metrics"] == dict.fromkeys(("tp", "fp", "tn", "fn"), 1) | {
        "precision": 0.5, "recall": 0.5, "f1": 0.5, "fpr": 0.5, "accuracy": 0.5,
        "support_positive": 2, "support_negative": 2, "na_reasons": {},
    }
    assert result["by_source"]["synthetic_fixture"] == result["metrics"]
    assert result["by_domain"]["synthetic_test"] == result["metrics"]


@pytest.mark.parametrize(("rows", "expected_na"), [(0, {"precision", "recall", "f1", "fpr", "accuracy"}), (1, {"precision", "fpr"})])
def test_evaluate_explains_undefined_metrics(artifact, rows, expected_na):
    path, _ = artifact
    row = _split("positive", 99, "1", "test")

    result = model.evaluate_model(model.load_model(path), [_features("positive", 0)] * rows, [row] * rows)
    metrics = result["metrics"]

    assert metrics["support_positive"] == rows
    assert metrics["support_negative"] == 0
    assert metrics["fn"] == rows
    assert set(metrics["na_reasons"]) == expected_na
    assert all(metrics[name] is None and metrics["na_reasons"][name] for name in expected_na)


def test_cross_validation_clamps_to_dev_class_counts(synthetic_rows):
    features, split = synthetic_rows

    result = model.cross_validate_dev(features, split, folds=5)

    assert result["folds"] == 2
    assert result["metrics"]["support_negative"] == 2
    assert result["metrics"]["support_positive"] == 2
    assert {row["sample_id"] for row in result["predictions"]} == {"n1", "n2", "p1", "p2"}
    assert "same-source" in result["warning"]


def test_cross_validation_rejects_one_example_in_a_dev_class(synthetic_rows):
    features, split = synthetic_rows
    split[2]["label_status"] = "pending"

    with pytest.raises(ValueError, match="at least two"):
        model.cross_validate_dev(features, split)
