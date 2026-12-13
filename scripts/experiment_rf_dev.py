"""Report-only nested RF selection on the already measured 45 approved DEV rows.

No samples, held-out feature vectors, or serialized models are opened or written.
Usage: python scripts/experiment_rf_dev.py FEATURES SPLIT BASELINE_RUN NEW_OUTPUT
"""

import argparse
import csv
import hashlib
import json
import math
import sys
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedKFold

from agent_rf.dataset import load_manifest
from agent_rf.features import FEATURE_NAMES, SCHEMA_VERSION
from agent_rf.model import load_feature_rows, split_fingerprint


FIXED = {"n_estimators": 200, "random_state": 198, "n_jobs": 2}
CONFIGS = (
    ("baseline", {}),
    ("leaf2", {"min_samples_leaf": 2}),
    ("leaf3", {"min_samples_leaf": 3}),
    ("depth4", {"max_depth": 4}),
    ("depth4leaf2", {"max_depth": 4, "min_samples_leaf": 2}),
    ("balanced", {"class_weight": "balanced"}),
    ("balancedleaf2", {"class_weight": "balanced", "min_samples_leaf": 2}),
    ("balanceddepth4leaf2", {"class_weight": "balanced", "max_depth": 4, "min_samples_leaf": 2}),
)
METRICS = ("precision", "recall", "f1", "fpr", "accuracy")


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _verify_hashes(hashes):
    for path, expected in hashes.items():
        if _digest(path) != expected:
            raise ValueError(f"Input changed: {path}")


def _metrics(labels, predictions):
    counts = Counter(zip(map(int, labels), map(int, predictions)))
    tn, fp, fn, tp = (counts[pair] for pair in ((0, 0), (0, 1), (1, 0), (1, 1)))
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "support_positive": tp + fn, "support_negative": tn + fp,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn), "f1": 2 * tp / (2 * tp + fp + fn),
        "fpr": fp / (fp + tn), "accuracy": (tp + tn) / len(labels),
        "na_reasons": {} if tp + fp else {"precision": "No predicted positives"},
    }


def _score(matrix, labels, train, validation, settings):
    estimator = RandomForestClassifier(**FIXED, **settings)
    estimator.fit(matrix[train], labels[train])
    return estimator.predict_proba(matrix[validation])[:, list(estimator.classes_).index(1)]


def _rank(measures):
    return measures["f1"], measures["recall"], -measures["fpr"]


def _candidate_scores(matrix, labels, folds, scope, outer_fold):
    """Pool each candidate's OOF predictions; stable max preserves fixed-order ties."""
    results = []
    for name, settings in CONFIGS:
        scores = np.full(len(labels), np.nan)
        for train, validation in folds:
            scores[validation] = _score(matrix, labels, train, validation, settings)
        if not np.isfinite(scores).all():
            raise ValueError("Selection CV did not cover every training row")
        results.append({
            "scope": scope, "outer_fold": outer_fold, "config": name,
            "params": {**FIXED, **settings}, "metrics": _metrics(labels, scores >= 0.5),
        })
    return max(results, key=lambda record: _rank(record["metrics"])), results


def _validate(features_path, split_path, baseline):
    metadata_paths = [baseline / name for name in (
        "input_audit.json", "dev_cv.json", "rf.json", "baseline_summary.json",
    )]
    snapshots, reports = {}, []
    for path in metadata_paths:
        raw = path.read_bytes()
        snapshots[path] = hashlib.sha256(raw).hexdigest()
        reports.append(json.loads(raw.decode("utf-8-sig")))
    audit, cv, metadata, summary = reports
    recorded = audit.get("input_hashes", {})
    if len(recorded) != 2 or {Path(name).resolve() for name in recorded} != {features_path, split_path}:
        raise ValueError("Input paths differ from baseline input_audit.json")
    for name, expected in recorded.items():
        path = Path(name).resolve()
        if _digest(path) != expected:
            raise ValueError(f"Input changed from recorded baseline: {path}")
        snapshots[path] = expected

    # load_manifest validates metadata and relative paths lexically, without opening samples.
    split = load_manifest(split_path)
    fingerprint = split_fingerprint(split)
    if fingerprint != metadata.get("split_hash") or fingerprint != audit.get("split_fingerprint"):
        raise ValueError("Split fingerprint differs from the baseline")
    rows = [row for row in split if row.get("split_role") == "dev"
            and row.get("label_status") == "approved" and row["label"] in {"0", "1"}]
    ids = [row["sample_id"] for row in rows]
    if len(rows) != 45 or Counter(row["label"] for row in rows) != {"0": 30, "1": 15}:
        raise ValueError("Expected exactly 45 approved DEV rows: 15 positive and 30 negative")
    if len(audit.get("dev_ids", [])) != 45 or set(audit["dev_ids"]) != set(ids):
        raise ValueError("Baseline audit DEV IDs differ from the split")
    if metadata.get("train_sample_ids") != ids or metadata.get("train_sha256") != [row["sha256"] for row in rows]:
        raise ValueError("Baseline training IDs/order/SHA-256 differ from the approved DEV split")
    if metadata.get("feature_names") != list(FEATURE_NAMES) or metadata.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Baseline feature schema differs")
    if metadata.get("settings") != FIXED:
        raise ValueError("Baseline settings differ from the fixed RF baseline")
    domain = metadata.get("domain")
    if not isinstance(domain, str) or not domain.strip() or summary.get("domain") != domain:
        raise ValueError("Baseline aggregate domain is missing or inconsistent")
    source_domains = {row.get("domain") for row in rows}
    if (("synthetic_fixture" in source_domains and source_domains != {"synthetic_fixture"})
            or ((domain == "synthetic_fixture") != (source_domains == {"synthetic_fixture"}))):
        raise ValueError("Development data cannot mix synthetic_fixture provenance or declare a conflicting domain")
    if metadata.get("excluded_dev_missing_features") != [] or cv.get("excluded_dev_missing_features") != []:
        raise ValueError("Baseline omitted DEV vectors")

    features = load_feature_rows(features_path)
    if len(features) != 45 or {row["sample_id"] for row in features} != set(ids):
        raise ValueError("Feature CSV must contain exactly the approved 45 DEV vectors; held-out vectors are forbidden")
    indexed = {row["sample_id"]: row for row in features}
    for row in rows:
        measured = indexed[row["sample_id"]]
        if (measured.get("sha256") != row["sha256"] or measured.get("domain") != row.get("domain")
                or measured.get("split_role") != "dev"):
            raise ValueError("Feature SHA-256/domain/role differs from approved DEV provenance")
    # Preserve split insertion order exactly, as core _dev_vectors does (not feature CSV order).
    matrix = np.asarray([[indexed[sample_id][name] for name in FEATURE_NAMES] for sample_id in ids])
    labels = np.asarray([int(row["label"]) for row in rows])
    predictions = cv.get("predictions", [])
    if (cv.get("folds") != 3 or cv.get("domain") != domain or cv.get("schema_version") != SCHEMA_VERSION
            or len(predictions) != 45 or {row.get("sample_id") for row in predictions} != set(ids)):
        raise ValueError("Baseline CV must cover exactly the 45 DEV IDs in three folds")
    saved = {row["sample_id"]: row for row in predictions}
    for sample_id, label in zip(ids, labels):
        row = saved[sample_id]
        score, prediction, fold = row.get("rf_score"), row.get("binary_prediction"), row.get("fold")
        if (type(row.get("label")) is not int or row["label"] != int(label)
                or type(fold) is not int or fold not in (1, 2, 3)
                or not isinstance(score, (int, float)) or not math.isfinite(score) or not 0 <= score <= 1
                or type(prediction) is not int or prediction != int(score >= 0.5)):
            raise ValueError("Invalid baseline OOF label, fold, probability, or threshold decision")
    folds = []
    for number in (1, 2, 3):
        validation = np.asarray([index for index, sample_id in enumerate(ids) if saved[sample_id]["fold"] == number])
        if Counter(labels[validation]) != {0: 10, 1: 5}:
            raise ValueError("Baseline fold composition must be 5 positive and 10 negative")
        train = np.asarray([index for index, sample_id in enumerate(ids) if saved[sample_id]["fold"] != number])
        folds.append((train, validation))
    baseline_metrics = _metrics(labels, [saved[sample_id]["binary_prediction"] for sample_id in ids])
    if cv.get("metrics") != baseline_metrics or summary.get("cv_metrics") != baseline_metrics:
        raise ValueError("Baseline CV/summary metrics do not match its saved predictions")
    _verify_hashes(snapshots)
    return rows, matrix, labels, saved, folds, baseline_metrics, snapshots, fingerprint, domain


def _write_csv(path, fields, records):
    with path.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for record in records:
            writer.writerow({key: json.dumps(value, sort_keys=True) if isinstance(value, (dict, list)) else value
                             for key, value in record.items()})


def run_experiment(features_path, split_path, baseline_run, new_output_root) -> dict:
    """Return and publish a fresh four-file DEV report; never publish a model."""
    features_path, split_path, baseline, output = (
        Path(path).resolve() for path in (features_path, split_path, baseline_run, new_output_root)
    )
    if output.exists():
        raise FileExistsError(f"Use a fresh output directory: {output}")
    if output == baseline or baseline in output.parents:
        raise ValueError("Experiment output must be outside the preserved baseline run")
    print("[DEV RF] Validating recorded inputs and saved baseline folds", file=sys.stderr, flush=True)
    rows, matrix, labels, saved, outer_folds, baseline_metrics, snapshots, fingerprint, domain = _validate(
        features_path, split_path, baseline,
    )
    ids = [row["sample_id"] for row in rows]
    baseline_scores, nested_scores = np.full(45, np.nan), np.full(45, np.nan)
    # Verify all three baseline refits before any candidate selection.
    for number, (train, validation) in enumerate(outer_folds, start=1):
        scores = _score(matrix, labels, train, validation, {})
        expected = np.asarray([saved[ids[index]]["rf_score"] for index in validation])
        expected_predictions = [saved[ids[index]]["binary_prediction"] for index in validation]
        if (not np.allclose(scores, expected, rtol=0, atol=1e-12)
                or not np.array_equal(scores >= 0.5, expected_predictions)):
            raise ValueError(f"Baseline OOF reproduction failed for saved fold {number}")
        baseline_scores[validation] = scores

    selections, candidates = [], []
    for number, (train, validation) in enumerate(outer_folds, start=1):
        print(f"[DEV RF] Outer fold {number}/3: selecting eight fixed configs using training rows only", file=sys.stderr, flush=True)
        train_matrix, train_labels = matrix[train], labels[train]
        inner = list(StratifiedKFold(n_splits=3, shuffle=True, random_state=198).split(train_matrix, train_labels))
        chosen, results = _candidate_scores(train_matrix, train_labels, inner, "outer_train_inner_cv", number)
        candidates.extend(results)
        settings = dict(CONFIGS)[chosen["config"]]
        # This is the only selected-candidate evaluation of this outer validation fold.
        nested_scores[validation] = _score(matrix, labels, train, validation, settings)
        selections.append({
            "outer_fold": number, "config": chosen["config"], "params": chosen["params"],
            "inner_metrics": chosen["metrics"], "train_ids": [ids[index] for index in train],
            "validation_ids": [ids[index] for index in validation],
            "inner_folds": [{
                "fold": fold, "train_ids": [ids[train[index]] for index in inner_train],
                "validation_ids": [ids[train[index]] for index in inner_validation],
            } for fold, (inner_train, inner_validation) in enumerate(inner, start=1)],
        })
    if not np.isfinite(nested_scores).all():
        raise ValueError("Nested OOF did not cover all 45 DEV rows")
    nested_metrics = _metrics(labels, nested_scores >= 0.5)
    print("[DEV RF] Full DEV selection: comparing eight configs on the saved three folds", file=sys.stderr, flush=True)
    full_chosen, full_candidates = _candidate_scores(matrix, labels, outer_folds, "full_dev_selection_cv", "")
    candidates.extend(full_candidates)
    paired = [{
        "sample_id": sample_id, "sha256": rows[index]["sha256"], "label": int(labels[index]),
        "fold": saved[sample_id]["fold"], "baseline_score": float(baseline_scores[index]),
        "baseline_prediction": int(baseline_scores[index] >= 0.5),
        "nested_score": float(nested_scores[index]), "nested_prediction": int(nested_scores[index] >= 0.5),
        "selected_config": selections[saved[sample_id]["fold"] - 1]["config"],
    } for index, sample_id in enumerate(ids)]
    result = {
        "output": str(output), "baseline_run": str(baseline), "status": "report_only_no_model_published",
        "interpretation": "Internal nested-DEV estimate of the fixed selection procedure; not independent-family or test performance.",
        "dev_rows": 45, "feature_count": len(FEATURE_NAMES), "feature_names": list(FEATURE_NAMES),
        "threshold": 0.5, "split_fingerprint": fingerprint, "domain": domain,
        "input_hashes": {str(path): digest for path, digest in snapshots.items()},
        "baseline_reproduced": True, "baseline_score_absolute_tolerance": 1e-12,
        "baseline_metrics": baseline_metrics, "nested_metrics": nested_metrics,
        "metric_delta": {name: nested_metrics[name] - baseline_metrics[name]
                         if nested_metrics[name] is not None and baseline_metrics[name] is not None else None
                         for name in (*METRICS, "tp", "fp", "tn", "fn")},
        "selection_rule": "Pooled OOF positive-class F1, then higher recall, then lower FPR, then earlier fixed config order.",
        "predefined_configs": [{"config": name, "params": {**FIXED, **settings}} for name, settings in CONFIGS],
        "outer_selections": selections,
        "fullDevchosenParams": full_chosen["params"],
        "full_dev_selection": {
            "config": full_chosen["config"], "params": full_chosen["params"], "metrics": full_chosen["metrics"],
            "interpretation": "selection CV (optimistic), not nested estimate of this single final config; no final model fitted or published.",
        },
        "warnings": [
            "Only 45 DEV rows (15 positive, 30 negative): small same-origin lab data yield unstable estimates.",
            "Same-source/origin examples may share folds; neither nested DEV nor selection CV establishes independent-family generalization.",
            "The 95 held-out test feature vectors and sample bytes were never read; split metadata alone was validated.",
            "Full-DEV choice reuses selection folds and is optimistic; improvement is not guaranteed and the baseline is preserved.",
        ],
        "report_counts": {"candidate_scores": len(candidates), "outer_selections": 3, "paired_oof": 45},
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".rf-dev-stage-", dir=output.parent) as temporary:
        staged = Path(temporary) / "report"
        staged.mkdir()
        (staged / "experiment_summary.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        flattened = [{**{key: record[key] for key in ("scope", "outer_fold", "config", "params")},
                      **record["metrics"]} for record in candidates]
        _write_csv(staged / "candidate_inner_scores.csv", list(flattened[0]), flattened)
        selected = [{key: record[key] for key in (
            "outer_fold", "config", "params", "inner_metrics", "train_ids", "validation_ids",
        )} for record in selections]
        _write_csv(staged / "selected_outer_configs.csv", list(selected[0]), selected)
        _write_csv(staged / "paired_oof.csv", list(paired[0]), paired)
        _verify_hashes(snapshots)
        if output.exists():
            raise FileExistsError(f"Use a fresh output directory: {output}")
        staged.rename(output)
    print(f"[DEV RF] Published report only: {output}", file=sys.stderr, flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("features_path", "split_path", "baseline_run", "new_output_root"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    result = run_experiment(args.features_path, args.split_path, args.baseline_run, args.new_output_root)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
