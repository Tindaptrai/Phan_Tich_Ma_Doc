"""Report-only nested DEV comparison: baseline21 versus baseline21 + import presence.

Usage: python scripts/experiment_rf_imports.py FEATURES SPLIT BASELINE DATA_ROOT NEW_OUTPUT
Only the 45 approved DEV sources may be read; no model is published.
"""

import argparse
import csv
import hashlib
import json
import math
import stat
import sys
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np
import pefile
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedKFold

from agent_rf.dataset import load_manifest
from agent_rf.features import FEATURE_NAMES, MAX_FILE_BYTES, SCHEMA_VERSION, extract_features
from agent_rf.model import load_feature_rows, split_fingerprint


FIXED = {"n_estimators": 200, "random_state": 198, "n_jobs": 2}
REPRESENTATIONS = ("baseline21", "baseline21_import_presence")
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


def _source_path(root, row):
    """Resolve only a registered, approved DEV candidate inside the data root."""
    if row.get("split_role") != "dev" or row.get("label_status") != "approved" or row.get("label") not in {"0", "1"}:
        raise ValueError("Source candidate must be an approved DEV row")
    path = (root / row["relative_path"]).resolve(strict=True)
    if root not in path.parents or not path.is_file():
        raise ValueError("DEV source resolves outside the data root or is not a file")
    return path


def _read_source(path, expected):
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_BYTES:
        raise ValueError("DEV source must be a regular file within MAX_FILE_BYTES")
    with path.open("rb") as stream:
        raw = stream.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError("DEV source exceeds MAX_FILE_BYTES")
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError(f"DEV source SHA-256 changed: {path}")
    return raw


def extract_import_tokens(raw, *, expected_dlls, expected_imports):
    """Read only import-directory identities from an already hash-verified buffer."""
    tokens = set()
    try:
        with pefile.PE(data=raw, fast_load=True) as pe:
            index = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]
            entries = pe.OPTIONAL_HEADER.DATA_DIRECTORY
            header = b""
            if index < len(entries) and entries[index].VirtualAddress:
                header = pe.get_data(entries[index].VirtualAddress, 20)
                if len(header) != 20:
                    raise ValueError("Truncated import directory header")
            pe.parse_data_directories(directories=[index])
            dlls = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
            failures = ('Corrupt header "', "Error parsing the import directory", "Too many errors parsing the import directory",
                        "Damaged Import Table information", "Excessive number of imports")
            if (any(header) and not dlls) or any(warning.startswith(failures) for warning in pe.get_warnings()):
                raise ValueError("Incomplete import directory parse")
            if len(dlls) != expected_dlls or sum(len(dll.imports) for dll in dlls) != expected_imports:
                raise ValueError("Parsed DLL/import counts differ from the validated core measurements")
            for dll in dlls:
                name = dll.dll.decode("ascii", errors="strict").lower()
                if not name or any(ord(char) < 33 or ord(char) > 126 for char in name):
                    raise ValueError("Invalid ASCII import DLL identity")
                tokens.add(f"dll:{name}")
                for entry in dll.imports:
                    if entry.name is None:  # Ordinals still contribute to core so_import, not API identities.
                        if not isinstance(entry.ordinal, int):
                            raise ValueError("Import entry has neither a named API nor a valid ordinal")
                        continue
                    api = entry.name.decode("ascii", errors="strict")
                    if not api or any(ord(char) < 33 or ord(char) > 126 for char in api):
                        raise ValueError("Invalid ASCII named API identity")
                    tokens.add(f"api:{name}!{api}")
    except (pefile.PEFormatError, UnicodeError, AttributeError, TypeError, IndexError) as error:
        raise ValueError("Cannot completely parse ASCII import identities") from error
    return tokens


def _collect_sources(rows, matrix, root):
    tokens, audit, hashes = [], [], {}
    for index, row in enumerate(rows):
        path = _source_path(root, row)
        raw = _read_source(path, row["sha256"])  # Must precede every pefile parse.
        measured = extract_features(path, expected_sha256=row["sha256"])
        if measured.get("status") != "ok" or measured.get("sha256") != row["sha256"]:
            raise ValueError(f"DEV source core extraction failed for {row['sample_id']}: {measured.get('error')}")
        vector = [measured["features"][name] for name in FEATURE_NAMES]
        if not np.array_equal(matrix[index], vector):
            raise ValueError(f"Remeasured 21 features differ from baseline CSV for {row['sample_id']}")
        source_tokens = extract_import_tokens(raw, expected_dlls=measured["features"]["so_dll"],
                                             expected_imports=measured["features"]["so_import"])
        tokens.append(source_tokens)
        hashes[path] = row["sha256"]
        audit.append({"sample_id": row["sample_id"], "path": str(path), "sha256": row["sha256"],
                      "core_status": "ok", "core_features_match": True,
                      "dll_count": measured["features"]["so_dll"], "import_count": measured["features"]["so_import"],
                      "tokens": sorted(source_tokens)})
    return tokens, audit, hashes


def fit_vocabulary(training_tokens):
    """Learn DF without labels; discard singleton/constant terms and keep at most 64."""
    frequency = Counter(token for tokens in training_tokens for token in set(tokens))
    retained = [(token, count) for token, count in frequency.items() if 2 <= count < len(training_tokens)]
    retained.sort(key=lambda pair: (-pair[1], pair[0]))
    return [{"token": token, "df": count} for token, count in retained[:64]]


def encode_imports(token_sets, vocabulary):
    names = [item["token"] for item in vocabulary]
    retained = set(names)
    matrix = np.asarray([[int(name in tokens) for name in names] for tokens in token_sets], dtype=float)
    total = sum(len(set(tokens)) for tokens in token_sets)
    known = sum(len(set(tokens) & retained) for tokens in token_sets)
    return matrix, {"rows": len(token_sets), "token_occurrences": total, "known_token_occurrences": known,
                    "oov_token_occurrences": total - known, "known_fraction": known / total if total else None,
                    "rows_with_no_known_tokens": sum(not (set(tokens) & retained) for tokens in token_sets)}


def _encoding(tokens, ids, train, validation, number):
    training, scoring = [tokens[index] for index in train], [tokens[index] for index in validation]
    vocabulary = fit_vocabulary(training)
    train_matrix, train_coverage = encode_imports(training, vocabulary)
    validation_matrix, validation_coverage = encode_imports(scoring, vocabulary)
    df = Counter(token for items in training for token in items)
    unseen = sum(len(items - df.keys()) for items in scoring)
    record = {
        "fold": number, "train_ids": [ids[index] for index in train],
        "validation_ids": [ids[index] for index in validation], "vocabulary": vocabulary,
        "vocabulary_size": len(vocabulary), "training_token_df": dict(sorted(df.items())),
        "train_coverage": train_coverage, "validation_coverage": validation_coverage,
        "validation_unseen_in_training_occurrences": unseen,
    }
    return train_matrix, validation_matrix, record


def _rf_score(training, labels, validation):
    estimator = RandomForestClassifier(**FIXED).fit(training, labels)
    return estimator.predict_proba(validation)[:, list(estimator.classes_).index(1)]


def _select(matrix, labels, tokens, ids, folds, scope, outer_fold):
    encodings = [_encoding(tokens, ids, train, validation, number)
                 for number, (train, validation) in enumerate(folds, start=1)]
    candidates = []
    for representation in REPRESENTATIONS:
        scores = np.full(len(labels), np.nan)
        for (train, validation), (train_extra, validation_extra, _) in zip(folds, encodings):
            train_matrix, validation_matrix = matrix[train], matrix[validation]
            if representation != "baseline21":
                train_matrix = np.hstack((train_matrix, train_extra))
                validation_matrix = np.hstack((validation_matrix, validation_extra))
            scores[validation] = _rf_score(train_matrix, labels[train], validation_matrix)
        if not np.isfinite(scores).all():
            raise ValueError("Representation selection did not cover every training row")
        candidates.append({"scope": scope, "outer_fold": outer_fold, "representation": representation,
                           "metrics": _metrics(labels, scores >= 0.5)})
    chosen = max(candidates, key=lambda item: (item["metrics"]["f1"], item["metrics"]["recall"], -item["metrics"]["fpr"]))
    return chosen, candidates, [encoding[2] for encoding in encodings]


def run_import_experiment(feature_csv, split_csv, baseline_run, data_root, new_output) -> dict:
    """Compare two predefined representations on DEV and publish only fresh reports."""
    features, split, baseline, root, output = (Path(path).resolve() for path in
                                             (feature_csv, split_csv, baseline_run, data_root, new_output))
    if output.exists():
        raise FileExistsError(f"Use a fresh output directory: {output}")
    if output in (root, baseline) or root in output.parents or baseline in output.parents:
        raise ValueError("Output must be outside the data root and preserved baseline")
    if not root.is_dir():
        raise ValueError("data_root must be an existing directory")
    print("[DEV imports] Validating baseline provenance and the approved 45 DEV IDs", file=sys.stderr, flush=True)
    rows, matrix, labels, saved, folds, baseline_metrics, input_hashes, fingerprint, domain = _validate(features, split, baseline)
    print("[DEV imports] Reading/hash-checking only the 45 DEV sources and remeasuring all 21 features", file=sys.stderr, flush=True)
    tokens, source_audit, source_hashes = _collect_sources(rows, matrix, root)
    ids = [row["sample_id"] for row in rows]
    baseline_scores, nested_scores = np.full(45, np.nan), np.full(45, np.nan)
    for number, (train, validation) in enumerate(folds, start=1):
        scores = _rf_score(matrix[train], labels[train], matrix[validation])
        expected = [saved[ids[index]]["rf_score"] for index in validation]
        decisions = [saved[ids[index]]["binary_prediction"] for index in validation]
        if not np.allclose(scores, expected, rtol=0, atol=1e-12) or not np.array_equal(scores >= 0.5, decisions):
            raise ValueError(f"Baseline OOF reproduction failed for saved fold {number}")
        baseline_scores[validation] = scores
    candidates, selections = [], []
    for number, (train, validation) in enumerate(folds, start=1):
        print(f"[DEV imports] Outer fold {number}/3: training-only vocabulary and two-representation selection", file=sys.stderr, flush=True)
        local_tokens, local_ids = [tokens[index] for index in train], [ids[index] for index in train]
        inner = list(StratifiedKFold(n_splits=3, shuffle=True, random_state=198).split(matrix[train], labels[train]))
        chosen, scored, inner_records = _select(matrix[train], labels[train], local_tokens, local_ids, inner,
                                                 "outer_train_inner_cv", number)
        candidates.extend(scored)
        train_extra, validation_extra, outer_encoding = _encoding(tokens, ids, train, validation, number)
        training, validation_matrix = matrix[train], matrix[validation]
        if chosen["representation"] != "baseline21":
            training, validation_matrix = np.hstack((training, train_extra)), np.hstack((validation_matrix, validation_extra))
        nested_scores[validation] = _rf_score(training, labels[train], validation_matrix)
        selections.append({"outer_fold": number, "representation": chosen["representation"],
                           "inner_metrics": chosen["metrics"], "train_ids": local_ids,
                           "validation_ids": [ids[index] for index in validation],
                           "inner_folds": inner_records, "outer_encoding": outer_encoding})
    if not np.isfinite(nested_scores).all():
        raise ValueError("Nested OOF did not cover all 45 DEV rows")
    nested_metrics = _metrics(labels, nested_scores >= 0.5)
    print("[DEV imports] Full-DEV selection CV on the saved three folds; no final model fit", file=sys.stderr, flush=True)
    full_chosen, full_scores, full_encodings = _select(matrix, labels, tokens, ids, folds, "full_dev_selection_cv", "")
    candidates.extend(full_scores)
    paired = [{"sample_id": sample_id, "sha256": rows[index]["sha256"], "label": int(labels[index]),
               "fold": saved[sample_id]["fold"], "baseline_score": float(baseline_scores[index]),
               "baseline_prediction": int(baseline_scores[index] >= 0.5), "nested_score": float(nested_scores[index]),
               "nested_prediction": int(nested_scores[index] >= 0.5),
               "selected_representation": selections[saved[sample_id]["fold"] - 1]["representation"]}
              for index, sample_id in enumerate(ids)]
    promising = (nested_metrics["f1"] > baseline_metrics["f1"] and nested_metrics["tp"] >= baseline_metrics["tp"]
                 and nested_metrics["fp"] <= baseline_metrics["fp"])
    result = {
        "output": str(output), "baseline_run": str(baseline), "data_root": str(root), "domain": domain,
        "status": "report_only_no_model_published", "dev_rows": 45,
        "interpretation": "Exploratory nested-DEV comparison after adaptive reuse of DEV errors; not independent-family/test performance.",
        "representations": list(REPRESENTATIONS), "rf_settings": {**FIXED, "max_features": "sqrt"}, "threshold": 0.5,
        "base_feature_names": list(FEATURE_NAMES), "schema_version": SCHEMA_VERSION, "split_fingerprint": fingerprint,
        "encoding": {"family": "ordinary import DLL and named API binary presence", "min_df": 2,
                     "drop_training_constants": True, "max_tokens": 64, "order": "descending training DF, then lexical token",
                     "dll_case": "lowercase", "api_case": "exact, preserving A/W", "ordinal_api_tokens": False,
                     "coverage_basis": "Distinct tokens per sample, summed as sample-token occurrences; known means retained vocabulary. OOV includes filtered and unseen tokens; zero denominator has null known_fraction.",
                     "fit_scope": "Only the respective fold training rows; no labels enter the encoder."},
        "input_hashes": {str(path): digest for path, digest in input_hashes.items()},
        "source_hashes": {str(path): digest for path, digest in source_hashes.items()}, "source_audit": source_audit,
        "baseline_reproduced": True, "baseline_score_absolute_tolerance": 1e-12,
        "baseline_metrics": baseline_metrics, "nested_metrics": nested_metrics,
        "metric_delta": {name: nested_metrics[name] - baseline_metrics[name]
                         if nested_metrics[name] is not None and baseline_metrics[name] is not None else None
                         for name in (*METRICS, "tp", "fp", "tn", "fn")},
        "selection_rule": "Pooled OOF positive F1, higher recall, lower FPR, then baseline21 first on ties.",
        "outer_selections": selections,
        "full_dev_selection": {**full_chosen, "fold_encodings": full_encodings,
                               "interpretation": "selection CV (optimistic), not a nested estimate of this single final representation; no final model fitted."},
        "promising_gate": {"rule": "nested F1 > baseline F1 AND nested TP >= baseline TP AND nested FP <= baseline FP",
                           "baseline_f1": baseline_metrics["f1"], "minimum_tp": baseline_metrics["tp"],
                           "maximum_fp": baseline_metrics["fp"], "passed": promising},
        "paired_correctness": {"baseline_only_correct": sum(p["baseline_prediction"] == p["label"] and p["nested_prediction"] != p["label"] for p in paired),
                               "nested_only_correct": sum(p["nested_prediction"] == p["label"] and p["baseline_prediction"] != p["label"] for p in paired)},
        "warnings": [
            "Small same-origin DEV sample: 15 positive and 30 negative; no independent-family claim or 90% promise.",
            "Feature-family design followed observed DEV errors: adaptive DEV reuse remains exploratory even with training-only nested vocabularies.",
            "95 test source files and test feature vectors were never opened; only split metadata was validated.",
            "Adding columns changes sqrt feature subsampling; the comparison evaluates complete fixed pipelines, not causal API importance.",
            "Ordinary imports miss dynamically resolved and delayed APIs; parsing failure is rejected, never encoded as absence.",
            "Full-DEV selection CV is optimistic. No final model or production adoption is published; baseline files are preserved.",
        ],
        "report_counts": {"candidate_scores": len(candidates), "outer_selections": 3, "paired_oof": 45},
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".rf-import-stage-", dir=output.parent) as temporary:
        staged = Path(temporary) / "report"
        staged.mkdir()
        (staged / "import_experiment_summary.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        flattened = [{**{key: row[key] for key in ("scope", "outer_fold", "representation")}, **row["metrics"]} for row in candidates]
        _write_csv(staged / "candidate_representation_scores.csv", list(flattened[0]), flattened)
        selected = [{key: row[key] for key in ("outer_fold", "representation", "inner_metrics", "train_ids", "validation_ids")} for row in selections]
        _write_csv(staged / "selected_outer_representations.csv", list(selected[0]), selected)
        _write_csv(staged / "paired_oof.csv", list(paired[0]), paired)
        _verify_hashes(input_hashes)
        for path, digest in source_hashes.items():
            _read_source(path, digest)
        if output.exists():
            raise FileExistsError(f"Use a fresh output directory: {output}")
        staged.rename(output)
    print(f"[DEV imports] Published report only: {output}", file=sys.stderr, flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("feature_csv", "split_csv", "baseline_run", "data_root", "new_output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    result = run_import_experiment(args.feature_csv, args.split_csv, args.baseline_run, args.data_root, args.new_output)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
