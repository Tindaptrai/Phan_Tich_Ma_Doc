"""Saved JSON/CSV fixtures only: no PE files, analyzers, or RF fitting."""

import csv
import hashlib
import importlib.util
import json
from collections import Counter
from pathlib import Path

import pytest
from sklearn.model_selection import StratifiedKFold

from agent_rf.dataset import load_manifest
from agent_rf.model import split_fingerprint


def _audit():
    path = Path(__file__).parents[1] / "scripts/audit_rf_import_report.py"
    assert path.is_file(), "The saved-report audit has not been implemented"
    spec = importlib.util.spec_from_file_location("audit_rf_import_report", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def _csv(path, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _metrics(labels, predictions):
    counts = Counter(zip(labels, predictions))
    tp, fp, tn, fn = (counts[pair] for pair in ((1, 1), (0, 1), (0, 0), (1, 0)))
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "support_positive": tp + fn, "support_negative": tn + fp,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn), "f1": 2 * tp / (2 * tp + fp + fn),
            "fpr": fp / (fp + tn), "accuracy": (tp + tn) / len(labels),
            "na_reasons": {} if tp + fp else {"precision": "No predicted positives"}}


def saved_report_fixture(tmp_path):
    """Return (import_run, split_csv, baseline_cv_json, new_output), all synthetic."""
    run, baseline = tmp_path / "import-report", tmp_path / "baseline"
    run.mkdir()
    baseline.mkdir()
    split = tmp_path / "split.csv"
    rows = []
    for index in range(140):
        role, label = ("dev" if index < 45 else "test"), int(index % 3 == 0)
        sid = f"synthetic-{index:03}"
        rows.append({"sample_id": sid, "sha256": hashlib.sha256(sid.encode()).hexdigest(),
                     "relative_path": f"{role}/{sid}.exe", "source": "generated metadata",
                     "domain": "synthetic_fixture", "label": str(label),
                     "label_evidence": "synthetic metadata", "label_status": "approved",
                     "reviewer": "fixture", "origin_id": f"origin-{index}",
                     "generation": "g1" if role == "dev" else "g2", "split_role": role})
    _csv(split, rows)
    dev = rows[:45]
    ids = [row["sample_id"] for row in dev]
    labels = [int(row["label"]) for row in dev]
    tokens = {}
    for index, sid in enumerate(ids):
        values = {"dll:kernel32.dll", "api:msvcrt.dll!sin" if index % 3 == 0 else "api:msvcrt.dll!memcpy"}
        if index % 5 < 2:
            values.add("dll:user32.dll")
        if index % 4 == 0:
            values.update(f"api:fixture.dll!Api{number:03}" for number in range(70))
        if index == 0:
            values.add("api:kernel32.dll!Singleton")
        tokens[sid] = values

    def encoding(train, validation, fold):
        frequency = Counter(token for sid in train for token in tokens[sid])
        selected = sorted(((token, count) for token, count in frequency.items()
                           if 2 <= count < len(train)), key=lambda item: (-item[1], item[0]))[:64]
        return {"fold": fold, "train_ids": train, "validation_ids": validation,
                "training_token_df": dict(frequency), "vocabulary_size": len(selected),
                "vocabulary": [{"token": token, "df": count} for token, count in selected]}

    paired, predictions = [], []
    wrong = {0, 3, 6, 9, 1, 2, 4}
    for index, row in enumerate(dev):
        label = labels[index]
        prediction = 1 - label if index in wrong else label
        score = 0.75 if prediction else 0.25
        if index == 12:
            score = 0.5
        fold = index // 15 + 1
        predictions.append({"sample_id": ids[index], "label": label, "fold": fold,
                            "rf_score": score, "binary_prediction": prediction})
        paired.append({"sample_id": ids[index], "sha256": row["sha256"], "label": label,
                       "fold": fold, "baseline_score": score, "baseline_prediction": prediction,
                       "nested_score": (0.5 if index == 0 else 0.9) if label else 0.1,
                       "nested_prediction": label, "selected_representation": "baseline21_import_presence"})
    baseline_metrics = _metrics(labels, [row["baseline_prediction"] for row in paired])
    nested_metrics = _metrics(labels, labels)
    cv = {"folds": 3, "domain": "synthetic_fixture", "schema_version": "fixture-v1",
          "metrics": baseline_metrics, "predictions": predictions, "excluded_dev_missing_features": []}
    cv_path = baseline / "dev_cv.json"
    _json(cv_path, cv)
    outer, full_encodings = [], []
    for fold in (1, 2, 3):
        train = [sid for index, sid in enumerate(ids) if index // 15 + 1 != fold]
        validation = [sid for index, sid in enumerate(ids) if index // 15 + 1 == fold]
        full_encodings.append(encoding(train, validation, fold))
        inner = []
        local_labels = [labels[ids.index(sid)] for sid in train]
        splitter = StratifiedKFold(n_splits=3, shuffle=True, random_state=198)
        for number, (fit, score) in enumerate(splitter.split([[0]] * len(train), local_labels), 1):
            inner.append(encoding([train[index] for index in fit], [train[index] for index in score], number))
        outer.append({"outer_fold": fold, "representation": "baseline21_import_presence",
                      "train_ids": train, "validation_ids": validation,
                      "inner_folds": inner, "outer_encoding": encoding(train, validation, fold)})
    data_root = r"C:\missing-audit-sources"
    source_audit = [{"sample_id": row["sample_id"], "sha256": row["sha256"],
                     "path": data_root + "\\" + row["relative_path"].replace("/", "\\"),
                     "core_status": "ok", "core_features_match": True,
                     "tokens": sorted(tokens[row["sample_id"]])} for row in dev]
    report = {"status": "report_only_no_model_published", "domain": "synthetic_fixture", "dev_rows": 45,
              "data_root": data_root, "threshold": 0.5, "schema_version": "fixture-v1",
              "split_fingerprint": split_fingerprint(load_manifest(split)),
              "encoding": {"min_df": 2, "drop_training_constants": True, "max_tokens": 64},
              "source_audit": source_audit,
              "source_hashes": {row["path"]: row["sha256"] for row in source_audit},
              "input_hashes": {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in (split, cv_path)},
              "baseline_reproduced": True, "baseline_score_absolute_tolerance": 1e-12,
              "baseline_metrics": baseline_metrics, "nested_metrics": nested_metrics,
              "promising_gate": {"baseline_f1": baseline_metrics["f1"], "minimum_tp": 11,
                                 "maximum_fp": 3, "passed": True},
              "paired_correctness": {"baseline_only_correct": 0, "nested_only_correct": 7},
              "outer_selections": outer,
              "full_dev_selection": {"scope": "full_dev_selection_cv", "outer_fold": "",
                                     "representation": "baseline21_import_presence", "metrics": nested_metrics,
                                     "fold_encodings": full_encodings}}
    _json(run / "import_experiment_summary.json", report)
    _csv(run / "paired_oof.csv", paired)
    return run, split, cv_path, tmp_path / "audit"


def test_audit_recomputes_metrics_and_all_vocabularies_without_source_io(tmp_path, monkeypatch):
    args = saved_report_fixture(tmp_path)
    module = _audit()
    original_open, original_stat, original_resolve = Path.open, Path.stat, Path.resolve
    allowed_reads = {args[0] / "import_experiment_summary.json", args[0] / "paired_oof.csv", args[1], args[2]}

    def guarded_open(path, mode="r", *more, **kwargs):
        if "r" in mode:
            assert path in allowed_reads, f"Unexpected input opened: {path}"
        return original_open(path, mode, *more, **kwargs)

    def guarded_stat(path, *more, **kwargs):
        assert "missing-audit-sources" not in str(path) and path.suffix != ".exe"
        return original_stat(path, *more, **kwargs)

    def guarded_resolve(path, *more, **kwargs):
        assert "missing-audit-sources" not in str(path) and path.suffix != ".exe"
        return original_resolve(path, *more, **kwargs)

    monkeypatch.setattr(Path, "open", guarded_open)
    monkeypatch.setattr(Path, "stat", guarded_stat)
    monkeypatch.setattr(Path, "resolve", guarded_resolve)
    result = module.audit_saved_report(*args)

    assert result["status"] == "saved_report_audit_passed_no_model_published"
    assert result["vocabularies_verified"] == 15
    assert result["held_out_rows"] == 95
    assert {key: result["baseline_metrics"][key] for key in ("tp", "fp", "tn", "fn")} == {
        "tp": 11, "fp": 3, "tn": 27, "fn": 4,
    }
    assert {key: result["nested_metrics"][key] for key in ("tp", "fp", "tn", "fn")} == {
        "tp": 15, "fp": 0, "tn": 30, "fn": 0,
    }
    assert result["baseline_error_count"] == result["fixed_baseline_error_count"] == 7
    assert len(result["top_separating_tokens"]) <= 20
    assert result["token_audit_rows"] <= 192
    with original_open(args[3] / "token_audit.csv", encoding="utf-8-sig", newline="") as stream:
        token_rows = list(csv.DictReader(stream))
    math_row = next(row for row in token_rows if row["token"] == "api:msvcrt.dll!sin")
    assert math_row["dev_positive_present"] == "15"
    assert math_row["dev_negative_present"] == "0"
    assert math_row["outer_fold_count"] == "3"
    assert math_row["flag_math"] == math_row["flag_build_proxy"] == "True"
    assert not any(row["token"] in {"dll:kernel32.dll", "api:kernel32.dll!Singleton"} for row in token_rows)
    with original_open(args[3] / "audit_summary.json", encoding="utf-8") as stream:
        assert json.load(stream) == result


@pytest.mark.parametrize("corruption", ["vocabulary", "training_df", "inner_leak", "full_scope", "source_path", "source_path_swap", "metrics", "gate"])
def test_audit_rejects_corrupted_saved_report_before_publishing(tmp_path, corruption):
    args = saved_report_fixture(tmp_path)
    path = args[0] / "import_experiment_summary.json"
    report = json.loads(path.read_text())
    if corruption == "vocabulary":
        report["outer_selections"][0]["outer_encoding"]["vocabulary"][0]["df"] += 1
    elif corruption == "training_df":
        report["outer_selections"][0]["inner_folds"][0]["training_token_df"]["ghost"] = 2
    elif corruption == "inner_leak":
        record = report["outer_selections"][0]["inner_folds"][0]
        record["train_ids"][0] = record["validation_ids"][0]
    elif corruption == "full_scope":
        report["full_dev_selection"]["fold_encodings"][0]["validation_ids"][0] = "synthetic-044"
    elif corruption == "source_path":
        report["source_audit"][0]["path"] = r"C:\missing-audit-sources-escape\a.exe"
    elif corruption == "source_path_swap":
        report["source_audit"][0]["path"] = report["source_audit"][1]["path"]
    elif corruption == "metrics":
        report["nested_metrics"]["tp"] = 14
    else:
        report["promising_gate"]["passed"] = False
    _json(path, report)
    with pytest.raises(ValueError):
        _audit().audit_saved_report(*args)
    assert not args[3].exists()


@pytest.mark.parametrize("corruption", ["swapped_labels", "duplicate", "threshold", "fold", "sha256"])
def test_audit_rejects_paired_oof_corruption(tmp_path, corruption):
    args = saved_report_fixture(tmp_path)
    path = args[0] / "paired_oof.csv"
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if corruption == "swapped_labels":
        rows[0]["label"], rows[1]["label"] = rows[1]["label"], rows[0]["label"]
    elif corruption == "duplicate":
        rows[-1] = dict(rows[0])
    elif corruption == "threshold":
        rows[0]["nested_prediction"] = "0"
    elif corruption == "fold":
        rows[0]["fold"] = "2"
    else:
        rows[0]["sha256"] = "0" * 64
    _csv(path, rows)
    with pytest.raises(ValueError):
        _audit().audit_saved_report(*args)
    assert not args[3].exists()


def test_audit_preserves_existing_output(tmp_path):
    args = saved_report_fixture(tmp_path)
    args[3].mkdir()
    sentinel = args[3] / "existing.txt"
    sentinel.write_text("preserve", encoding="utf-8")
    with pytest.raises(FileExistsError):
        _audit().audit_saved_report(*args)
    assert sentinel.read_text() == "preserve"
