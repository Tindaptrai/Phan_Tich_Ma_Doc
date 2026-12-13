"""Audit saved DEV import metadata without opening sources or fitting a model.

Usage: python scripts/audit_rf_import_report.py IMPORT_RUN SPLIT_CSV BASELINE_CV_JSON NEW_OUTPUT
"""

import argparse
import csv
import json
import math
import re
from collections import Counter
from pathlib import Path, PurePosixPath, PureWindowsPath
from tempfile import TemporaryDirectory

from sklearn.model_selection import StratifiedKFold

from agent_rf.dataset import load_manifest
from agent_rf.model import split_fingerprint


REPRESENTATIONS = {"baseline21", "baseline21_import_presence"}


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _indexed(records, ids, context):
    _require(isinstance(records, list) and len(records) == len(ids)
             and all(isinstance(row, dict) and isinstance(row.get("sample_id"), str) for row in records),
             f"Invalid {context} rows")
    result = {row["sample_id"]: row for row in records}
    _require(len(result) == len(ids) and set(result) == set(ids), f"Duplicate/missing {context} IDs")
    return result


def _metrics(labels, predictions):
    counts = Counter(zip(labels, predictions))
    tp, fp, tn, fn = (counts[pair] for pair in ((1, 1), (0, 1), (0, 0), (1, 0)))
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "support_positive": tp + fn, "support_negative": tn + fp,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn), "f1": 2 * tp / (2 * tp + fp + fn),
            "fpr": fp / (fp + tn), "accuracy": (tp + tn) / len(labels),
            "na_reasons": {} if tp + fp else {"precision": "No predicted positives"}}


def _check_metrics(actual, expected, context):
    _require(isinstance(actual, dict) and actual == expected
             and all(type(actual.get(key)) is int for key in
                     ("tp", "fp", "tn", "fn", "support_positive", "support_negative")),
             f"{context} metrics differ from saved decisions")


def _score(value):
    _require(not isinstance(value, bool), "Invalid probability")
    try:
        value = float(value)
    except (TypeError, ValueError) as error:
        raise ValueError("Invalid probability") from error
    _require(math.isfinite(value) and 0 <= value <= 1, "Invalid probability")
    return value


def _lexical_path(value):
    """Pure paths only: never resolve/stat any saved source or data-root path."""
    _require(isinstance(value, str) and bool(value), "Missing saved path")
    path = PureWindowsPath(value) if PureWindowsPath(value).drive or "\\" in value else PurePosixPath(value)
    _require(path.is_absolute() and ".." not in path.parts, "Invalid absolute saved path")
    return path


def _scope(record, train, validation, fold):
    _require(isinstance(record, dict) and record.get("train_ids") == train
             and record.get("validation_ids") == validation and record.get("fold") == fold,
             "Saved vocabulary fold scope differs from the registered partition")


def _encoding(record, train, validation, fold, tokens):
    _scope(record, train, validation, fold)
    frequency = Counter(token for sid in train for token in tokens[sid])
    recorded_df = record.get("training_token_df")
    _require(isinstance(recorded_df, dict) and recorded_df == frequency
             and all(type(count) is int for count in recorded_df.values()), "Training token DF differs")
    selected = sorted(((token, count) for token, count in frequency.items() if 2 <= count < len(train)),
                      key=lambda item: (-item[1], item[0]))[:64]
    expected = [{"token": token, "df": count} for token, count in selected]
    _require(record.get("vocabulary") == expected and record.get("vocabulary_size") == len(expected),
             "Saved vocabulary differs from training-only min_df/constants/top64 selection")
    return [item["token"] for item in expected]


def _flags(token):
    dll, _, api = token.removeprefix("api:").removeprefix("dll:").partition("!")
    dll, api = dll.lower(), api.lower()
    crt = any(name in dll for name in ("msvcr", "msvcp", "ucrt", "vcruntime", "api-ms-win-crt"))
    math_api = bool(re.fullmatch(r"_?(?:sin|cos|tan|asin|acos|atan|atan2|sinh|cosh|tanh|exp|log|log10|pow|sqrt|ceil|floor|fabs|fmod|round|trunc)[fl]?", api))
    math_flag = math_api or "crt-math" in dll
    runtime = crt or api in {"malloc", "calloc", "realloc", "free", "memcpy", "memset", "memcmp",
                            "strlen", "printf", "fprintf", "sprintf", "exit", "atexit", "abort"}
    build = crt or math_flag or runtime or any(name in dll for name in ("libgcc", "libstdc++", "libwinpthread"))
    return {"flag_crt": crt, "flag_math": math_flag, "flag_runtime": runtime, "flag_build_proxy": build}


def audit_saved_report(import_run, split_csv, baseline_cv_json, new_output) -> dict:
    """Verify four explicitly selected report inputs; publish two fresh audit files."""
    run, split_path, cv_path, output = (Path(value).absolute() for value in
                                       (import_run, split_csv, baseline_cv_json, new_output))
    report = json.loads((run / "import_experiment_summary.json").read_text(encoding="utf-8-sig"))
    cv = json.loads(cv_path.read_text(encoding="utf-8-sig"))
    split = load_manifest(split_path)  # Metadata validation is lexical; no sources are opened.
    rows = [row for row in split if row.get("split_role") == "dev" and row.get("label_status") == "approved"
            and row["label"] in {"0", "1"}]
    _require(len(rows) == 45 and Counter(row["label"] for row in rows) == {"0": 30, "1": 15},
             "Expected exactly 45 approved DEV rows: 15 positive and 30 negative")
    ids = [row["sample_id"] for row in rows]
    labels = {row["sample_id"]: int(row["label"]) for row in rows}
    fingerprint = split_fingerprint(split)
    _require(report.get("split_fingerprint") == fingerprint, "Split fingerprint differs")
    _require(report.get("status") == "report_only_no_model_published" and report.get("dev_rows") == 45
             and report.get("threshold") == 0.5, "Expected the report-only DEV experiment at threshold 0.5")
    _require(cv.get("folds") == 3 and cv.get("domain") == report.get("domain")
             and cv.get("schema_version") == report.get("schema_version")
             and cv.get("excluded_dev_missing_features") == [], "Baseline CV provenance differs")
    saved = _indexed(cv.get("predictions"), ids, "baseline CV")
    for sid in ids:
        row = saved[sid]
        score = _score(row.get("rf_score"))
        _require(type(row.get("label")) is int and row["label"] == labels[sid]
                 and type(row.get("fold")) is int and row["fold"] in (1, 2, 3)
                 and type(row.get("binary_prediction")) is int and row["binary_prediction"] == int(score >= 0.5),
                 "Baseline CV label/fold/threshold decision differs")
    for fold in (1, 2, 3):
        _require(Counter(labels[sid] for sid in ids if saved[sid]["fold"] == fold) == {0: 10, 1: 5},
                 "Baseline fold composition differs")

    root = _lexical_path(report.get("data_root"))
    source = _indexed(report.get("source_audit"), ids, "source audit")
    tokens = {}
    for row in rows:
        sid, entry = row["sample_id"], source[row["sample_id"]]
        path = _lexical_path(entry.get("path"))
        _require(path != root and path.is_relative_to(root), "Saved source path is outside its declared root")
        _require(path == root / row["relative_path"], "Saved source path differs from the approved relative path")
        values = entry.get("tokens")
        _require(entry.get("sha256") == row["sha256"] and entry.get("core_status") == "ok"
                 and entry.get("core_features_match") is True, "Source audit SHA/provenance differs")
        _require(isinstance(values, list) and all(isinstance(token, str) and token for token in values)
                 and values == sorted(set(values)), "Invalid source audit token list")
        tokens[sid] = set(values)
    # source_hashes and input_hashes contain saved paths; never follow them.
    with (run / "paired_oof.csv").open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        headers = reader.fieldnames or []
        _require(len(headers) == len(set(headers)) and "" not in headers, "Invalid paired CSV columns")
        paired = _indexed(list(reader), ids, "paired OOF")
    for row in rows:
        sid, pair = row["sample_id"], paired[row["sample_id"]]
        try:
            for key in ("label", "fold", "baseline_prediction", "nested_prediction"):
                pair[key] = int(pair[key])
            for key in ("baseline_score", "nested_score"):
                pair[key] = _score(pair[key])
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError("Invalid paired OOF values") from error
        _require(pair.get("sha256") == row["sha256"] and pair["label"] == labels[sid]
                 and pair["fold"] == saved[sid]["fold"], "Paired OOF SHA/label/fold differs")
        _require(all(pair[f"{name}_prediction"] == int(pair[f"{name}_score"] >= 0.5)
                     for name in ("baseline", "nested")), "Paired OOF threshold decision differs")
        _require(math.isclose(pair["baseline_score"], saved[sid]["rf_score"], rel_tol=0, abs_tol=1e-12)
                 and pair["baseline_prediction"] == saved[sid]["binary_prediction"], "Baseline reproduction differs")
    ordered = [paired[sid] for sid in ids]
    truth = [labels[sid] for sid in ids]
    baseline_metrics = _metrics(truth, [row["baseline_prediction"] for row in ordered])
    nested_metrics = _metrics(truth, [row["nested_prediction"] for row in ordered])
    _check_metrics(cv.get("metrics"), baseline_metrics, "Baseline CV")
    _check_metrics(report.get("baseline_metrics"), baseline_metrics, "Experiment baseline")
    _check_metrics(report.get("nested_metrics"), nested_metrics, "Nested")
    _require(report.get("baseline_reproduced") is True, "Baseline reproduction flag differs")
    promising = (nested_metrics["f1"] > baseline_metrics["f1"] and nested_metrics["tp"] >= baseline_metrics["tp"]
                 and nested_metrics["fp"] <= baseline_metrics["fp"])
    gate = report.get("promising_gate", {})
    _require(gate.get("passed") is promising and gate.get("baseline_f1") == baseline_metrics["f1"]
             and gate.get("minimum_tp") == baseline_metrics["tp"] and gate.get("maximum_fp") == baseline_metrics["fp"],
             "Promising gate differs from recomputed metrics")
    encoding = report.get("encoding", {})
    _require(encoding.get("min_df") == 2 and encoding.get("drop_training_constants") is True
             and encoding.get("max_tokens") == 64, "Encoding policy differs")
    outer = report.get("outer_selections")
    _require(isinstance(outer, list) and [row.get("outer_fold") for row in outer] == [1, 2, 3],
             "Expected three saved outer selections in fold order")
    full = report.get("full_dev_selection", {})
    _require(full.get("scope") == "full_dev_selection_cv" and full.get("outer_fold") == ""
             and full.get("representation") in REPRESENTATIONS, "Invalid full-DEV selection CV")
    full_encodings = full.get("fold_encodings")
    _require(isinstance(full_encodings, list) and len(full_encodings) == 3, "Expected three full-selection encodings")
    outer_tokens, verified = Counter(), 0
    for fold, selection in enumerate(outer, 1):
        train = [sid for sid in ids if saved[sid]["fold"] != fold]
        validation = [sid for sid in ids if saved[sid]["fold"] == fold]
        _scope({**selection, "fold": selection["outer_fold"]}, train, validation, fold)
        _require(selection.get("representation") in REPRESENTATIONS
                 and all(paired[sid].get("selected_representation") == selection["representation"] for sid in validation),
                 "Paired selected representation differs from outer selection")
        outer_tokens.update(_encoding(selection.get("outer_encoding"), train, validation, fold, tokens))
        _encoding(full_encodings[fold - 1], train, validation, fold, tokens)
        inner = selection.get("inner_folds")
        _require(isinstance(inner, list) and len(inner) == 3, "Expected three inner encodings")
        splitter = StratifiedKFold(n_splits=3, shuffle=True, random_state=198)
        for number, (fit, score) in enumerate(splitter.split([[0]] * len(train), [labels[sid] for sid in train]), 1):
            _encoding(inner[number - 1], [train[index] for index in fit], [train[index] for index in score], number, tokens)
        verified += 5
    token_rows = []
    for token, fold_count in sorted(outer_tokens.items()):
        positive = sum(token in tokens[sid] for sid in ids if labels[sid] == 1)
        negative = sum(token in tokens[sid] for sid in ids if labels[sid] == 0)
        token_rows.append({"token": token, "dev_positive_present": positive, "dev_negative_present": negative,
                           "outer_fold_count": fold_count, "absolute_prevalence_gap": abs(positive / 15 - negative / 30),
                           **_flags(token)})
    errors = [{**row, "error_type": "FN" if row["label"] else "FP",
               "nested_fixed": row["nested_prediction"] == row["label"]}
              for row in ordered if row["baseline_prediction"] != row["label"]]
    fixed = sum(row["nested_fixed"] for row in errors)
    correctness = {"baseline_only_correct": sum(row["baseline_prediction"] == row["label"]
                                               and row["nested_prediction"] != row["label"] for row in ordered),
                   "nested_only_correct": fixed}
    _require(report.get("paired_correctness") == correctness, "Paired correctness counts differ")
    held_out = sum(row.get("split_role") == "test" for row in split)
    result = {"output": str(output), "status": "saved_report_audit_passed_no_model_published",
              "domain": report["domain"], "dev_rows": 45, "held_out_rows": held_out,
              "split_fingerprint": fingerprint, "vocabularies_verified": verified,
              "baseline_metrics": baseline_metrics, "nested_metrics": nested_metrics,
              "baseline_reproduced": True, "promising_gate": gate,
              "outer_choices": [{"outer_fold": row["outer_fold"], "representation": row["representation"]} for row in outer],
              "full_dev_selection": {"representation": full["representation"], "metrics": full.get("metrics"),
                                     "interpretation": "Full-DEV selection CV is optimistic; not an independent nested estimate or fitted model."},
              "baseline_error_count": len(errors), "fixed_baseline_error_count": fixed, "baseline_error_cases": errors,
              "token_audit_rows": len(token_rows),
              "top_separating_tokens": sorted(token_rows, key=lambda row: (-row["absolute_prevalence_gap"],
                                                                           -row["outer_fold_count"], row["token"]))[:20],
              "warnings": ["Saved-metadata consistency audit only; import tokens and RF scores were not independently regenerated.",
                           "No sample paths were opened, resolved or statted; no RF fitting, analyzers, model publication or promotion.",
                           f"All {held_out} held-out source files remain unopened by this audit.",
                           "Adaptive DEV reuse and shared g1/benign templates remain exploratory; perfect DEV metrics do not establish held-out performance.",
                           "CRT/math/runtime/build-proxy flags are human review cues, not malware evidence or automatic removal/relabeling rules."]}
    output_pure = _lexical_path(str(output))
    _require(not output_pure.is_relative_to(root) and not output.is_relative_to(run), "Use an audit output outside sources and the saved import run")
    if output.exists():
        raise FileExistsError(f"Use a fresh audit output directory: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".rf-import-audit-", dir=output.parent) as temporary:
        staged = Path(temporary) / "report"
        staged.mkdir()
        (staged / "audit_summary.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        with (staged / "token_audit.csv").open("x", encoding="utf-8-sig", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=["token", "dev_positive_present", "dev_negative_present", "outer_fold_count",
                                                       "absolute_prevalence_gap", "flag_crt", "flag_math", "flag_runtime", "flag_build_proxy"])
            writer.writeheader()
            writer.writerows(token_rows)
        staged.rename(output)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("import_run", "split_csv", "baseline_cv_json", "new_output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    print(json.dumps(audit_saved_report(args.import_run, args.split_csv, args.baseline_cv_json, args.new_output), sort_keys=True))


if __name__ == "__main__":
    main()
