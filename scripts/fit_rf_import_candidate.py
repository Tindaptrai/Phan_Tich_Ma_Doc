"""Fit a separate, unfrozen import-presence candidate from an audited DEV run.

Usage: python scripts/fit_rf_import_candidate.py FEATURES SPLIT BASELINE DATA_ROOT IMPORT_RUN AUDIT_RUN NEW_OUTPUT
The two helper scripts must be siblings. No core consumer, freeze, or test evaluation is changed.
"""

import argparse
import csv
import hashlib
import importlib.util
import json
import math
import re
import sys
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import RandomForestClassifier


def _sibling(filename):
    """Load only an explicitly named helper beside this script, never from CWD."""
    path = Path(__file__).resolve().with_name(filename)
    spec = importlib.util.spec_from_file_location(f"_candidate_{path.stem}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


exp = _sibling("experiment_rf_imports.py")
auditor = _sibling("audit_rf_import_report.py")
CANDIDATE_SCHEMA = "features_v2_import_presence_v1"
ENCODER_VERSION = "ordinary_named_import_presence_v1"
SETTINGS = {**exp.FIXED, "max_features": "sqrt"}
POLICY = {"min_df": 2, "drop_training_constants": True, "max_tokens": 64}


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _snapshot_json(path, hashes):
    raw = path.read_bytes()
    hashes[path] = hashlib.sha256(raw).hexdigest()
    value = json.loads(raw.decode("utf-8-sig"))
    _require(isinstance(value, dict), f"Expected a JSON object: {path}")
    return value


def _write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def _csv_rows(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        headers = reader.fieldnames or []
        _require(headers and len(headers) == len(set(headers)) and "" not in headers, "Invalid audit CSV columns")
        rows = list(reader)
        _require(all(None not in row and None not in row.values() for row in rows), "Invalid audit CSV row")
        return headers, rows


def _normalized_hashes(mapping, *, lexical=False):
    _require(isinstance(mapping, dict) and all(isinstance(name, str) and isinstance(value, str)
             and re.fullmatch(r"[0-9a-f]{64}", value) for name, value in mapping.items()), "Invalid recorded hashes")
    normalized = {(auditor._lexical_path(name) if lexical else Path(name).resolve()): value
                  for name, value in mapping.items()}
    _require(len(normalized) == len(mapping), "Duplicate normalized input paths")
    return normalized


def _valid_token(token):
    if not isinstance(token, str) or not token or any(not 33 <= ord(char) <= 126 for char in token):
        return False
    if token.startswith("dll:"):
        dll = token[4:]
        return bool(dll) and dll == dll.lower() and "!" not in dll
    if token.startswith("api:"):
        dll, separator, api = token[4:].partition("!")
        return bool(dll and separator and api) and dll == dll.lower()
    return False


def _validate_bundle(bundle):
    _require(isinstance(bundle, dict) and isinstance(bundle.get("metadata"), dict), "Invalid candidate bundle")
    metadata, estimator = bundle["metadata"], bundle.get("estimator")
    _require(metadata.get("schema_version") == CANDIDATE_SCHEMA
             and metadata.get("base_schema_version") == exp.SCHEMA_VERSION
             and metadata.get("base_feature_names") == list(exp.FEATURE_NAMES), "Candidate feature schema differs")
    _require(metadata.get("status") == "candidate_not_frozen" and metadata.get("threshold") == 0.5
             and metadata.get("settings") == SETTINGS and metadata.get("encoding_policy") == POLICY,
             "Candidate status or fixed policy differs")
    _require(metadata.get("sklearn_version") == sklearn.__version__, "Candidate scikit-learn version differs")
    _require(metadata.get("encoder_version") == ENCODER_VERSION
             and metadata.get("pefile_version") == exp.pefile.__version__
             and metadata.get("numpy_version") == np.__version__, "Candidate encoder/parser/NumPy version differs")
    vocabulary = metadata.get("import_vocabulary")
    _require(isinstance(vocabulary, list) and 1 <= len(vocabulary) <= 64
             and all(isinstance(item, dict) and set(item) == {"token", "df"}
                     and _valid_token(item["token"]) and type(item["df"]) is int and 2 <= item["df"] < 45
                     for item in vocabulary), "Invalid candidate vocabulary/DF")
    _require(len({item["token"] for item in vocabulary}) == len(vocabulary)
             and vocabulary == sorted(vocabulary, key=lambda item: (-item["df"], item["token"])),
             "Candidate vocabulary order or uniqueness differs")
    names = [*exp.FEATURE_NAMES, *[f"import_presence:{item['token']}" for item in vocabulary]]
    _require(metadata.get("feature_names") == names, "Candidate complete feature order differs")
    ids, hashes = metadata.get("train_sample_ids"), metadata.get("train_sha256")
    _require(isinstance(ids, list) and len(ids) == 45 and all(isinstance(sid, str) and sid for sid in ids)
             and len(set(ids)) == 45 and isinstance(hashes, list) and len(hashes) == 45
             and all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) for value in hashes)
             and len(set(hashes)) == 45, "Invalid candidate training IDs/SHA-256")
    origins, labels, generations = (metadata.get(name) for name in ("train_origin_ids", "train_labels", "train_generations"))
    _require(isinstance(origins, list) and len(origins) == 45 and all(isinstance(value, str) and value for value in origins)
             and isinstance(labels, list) and len(labels) == 45 and all(type(value) is int for value in labels)
             and Counter(labels) == {0: 30, 1: 15} and isinstance(generations, list) and len(generations) == 45
             and all(isinstance(value, str) for value in generations), "Invalid candidate training provenance")
    expected_origins = {}
    for origin, label, generation in zip(origins, labels, generations):
        expected_origins[origin] = expected_origins.get(origin, True) and label == 1 and generation == "g1"
    _require(metadata.get("train_origins") == expected_origins, "Candidate origin provenance differs")
    _require(isinstance(metadata.get("split_fingerprint"), str)
             and re.fullmatch(r"[0-9a-f]{64}", metadata["split_fingerprint"])
             and metadata.get("split_hash") == metadata["split_fingerprint"], "Invalid candidate split fingerprint")
    _require(all(isinstance(metadata.get(name), str) and metadata[name].strip() for name in ("domain", "model_id")),
             "Candidate domain/model ID missing")
    sources = _normalized_hashes(metadata.get("source_hashes"), lexical=True)
    _require(len(sources) == 45 and sorted(sources.values()) == sorted(hashes), "Candidate source hashes differ")
    _require(isinstance(estimator, RandomForestClassifier)
             and getattr(estimator, "n_features_in_", None) == len(names)
             and getattr(estimator, "n_outputs_", None) == 1, "Candidate estimator type/feature count differs")
    classes = getattr(estimator, "classes_", None)
    _require(isinstance(classes, np.ndarray) and classes.shape == (2,) and set(classes) == {0, 1},
             "Candidate estimator classes must be 0 and 1")
    _require(estimator.get_params() == RandomForestClassifier(**SETTINGS).get_params()
             and len(getattr(estimator, "estimators_", [])) == 200, "Candidate RF settings/tree count differ")
    return estimator, metadata


def load_candidate(path):
    """Load only a locally trusted candidate: joblib/pickle can execute code."""
    path = Path(path)
    try:
        bundle = joblib.load(path)
        sidecar = json.loads(path.with_suffix(".json").read_text(encoding="utf-8-sig"))
    except Exception as error:
        raise ValueError("Cannot read the locally trusted candidate artifact/sidecar") from error
    _, metadata = _validate_bundle(bundle)
    _require(metadata == sidecar, "Candidate metadata differs from its JSON sidecar")
    return bundle


def predict_candidate_features(bundle, features, import_tokens):
    """Score explicit measured values and import identities; performs no file I/O."""
    estimator, metadata = _validate_bundle(bundle)
    _require(isinstance(features, dict) and set(features) == set(exp.FEATURE_NAMES), "Expected exactly the 21 base features")
    try:
        vector = [float(features[name]) for name in exp.FEATURE_NAMES]
    except (ValueError, TypeError, OverflowError) as error:
        raise ValueError("Base features must be numeric") from error
    _require(all(math.isfinite(value) for value in vector), "Base features must be finite")
    _require(isinstance(import_tokens, (set, frozenset, list, tuple)) and all(_valid_token(token) for token in import_tokens),
             "Expected import identity tokens without metadata")
    extra, _ = exp.encode_imports([set(import_tokens)], metadata["import_vocabulary"])
    score = float(estimator.predict_proba([vector + extra[0].tolist()])[0, list(estimator.classes_).index(1)])
    return {"rf_score": score, "binary_prediction": int(score >= 0.5), "model_id": metadata["model_id"],
            "schema_version": CANDIDATE_SCHEMA, "domain": metadata["domain"], "status": metadata["status"]}


def fit_candidate(features_csv, split_csv, baseline_run, data_root, import_run, audit_run, new_output):
    """Fit one full-DEV candidate only after a fresh saved-report audit and source recheck."""
    features, split, baseline, root, run, prior_audit, output = (Path(value).resolve() for value in
        (features_csv, split_csv, baseline_run, data_root, import_run, audit_run, new_output))
    if output.exists():
        raise FileExistsError(f"Use a fresh candidate output directory: {output}")
    _require(all(output != protected and protected not in output.parents for protected in (root, baseline, run, prior_audit)),
             "Candidate output must be outside sources and all preserved input runs")
    print("[RF candidate] Validating baseline inputs and prior approved DEV audit", file=sys.stderr, flush=True)
    rows, base_matrix, labels, _, _, baseline_metrics, input_hashes, fingerprint, domain = exp._validate(features, split, baseline)
    report = _snapshot_json(run / "import_experiment_summary.json", input_hashes)
    approved = _snapshot_json(prior_audit / "audit_summary.json", input_hashes)
    for path in (run / "paired_oof.csv", prior_audit / "token_audit.csv"):
        input_hashes[path] = exp._digest(path)
    baseline_inputs = {path: digest for path, digest in input_hashes.items()
                       if path in {features, split, *[baseline / name for name in ("input_audit.json", "dev_cv.json", "rf.json", "baseline_summary.json")]}}
    _require(_normalized_hashes(report.get("input_hashes")) == baseline_inputs, "Experiment baseline input hashes differ")
    _require(Path(report.get("output", "")).resolve() == run
             and Path(report.get("baseline_run", "")).resolve() == baseline
             and Path(report.get("data_root", "")).resolve() == root, "Experiment reference paths differ")
    _require(report.get("split_fingerprint") == approved.get("split_fingerprint") == fingerprint
             and report.get("domain") == approved.get("domain") == domain
             and report.get("schema_version") == exp.SCHEMA_VERSION
             and report.get("representations") == list(exp.REPRESENTATIONS)
             and report.get("rf_settings") == SETTINGS, "Experiment fingerprint/domain/schema/RF policy differs")
    _require(approved.get("status") == "saved_report_audit_passed_no_model_published"
             and approved.get("dev_rows") == 45 and approved.get("held_out_rows") == 95
             and approved.get("vocabularies_verified") == 15
             and Path(approved.get("output", "")).resolve() == prior_audit, "Expected the prior passed 45-DEV/15-vocabulary audit")
    _require(report.get("baseline_reproduced") is True and approved.get("baseline_reproduced") is True
             and report.get("baseline_metrics") == approved.get("baseline_metrics") == baseline_metrics
             and report.get("promising_gate", {}).get("passed") is True
             and approved.get("promising_gate", {}).get("passed") is True
             and report.get("full_dev_selection", {}).get("representation") == "baseline21_import_presence"
             and approved.get("full_dev_selection", {}).get("representation") == "baseline21_import_presence",
             "A passed DEV gate and full-DEV import selection are required")
    for filename in ("fit_rf_import_candidate.py", "experiment_rf_imports.py", "audit_rf_import_report.py"):
        path = Path(__file__).resolve().with_name(filename)
        input_hashes[path] = exp._digest(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".rf-candidate-stage-", dir=output.parent) as temporary:
        staged = Path(temporary) / "candidate"
        staged.mkdir()
        print("[RF candidate] Re-running saved-report audit inside staging", file=sys.stderr, flush=True)
        fresh = auditor.audit_saved_report(run, split, baseline / "dev_cv.json", staged / "fresh_audit")
        _require({key: value for key, value in fresh.items() if key != "output"}
                 == {key: value for key, value in approved.items() if key != "output"}, "Fresh audit differs from the approved audit")
        _require(_csv_rows(staged / "fresh_audit" / "token_audit.csv") == _csv_rows(prior_audit / "token_audit.csv"),
                 "Fresh token audit differs from the approved audit CSV")
        print("[RF candidate] Rehashing/remeasuring the 45 approved DEV sources and matching saved import identities", file=sys.stderr, flush=True)
        token_sets, sources, source_hashes = exp._collect_sources(rows, base_matrix, root)
        _require(sources == report.get("source_audit") and _normalized_hashes(report.get("source_hashes")) == source_hashes,
                 "Remeasured source/token identities differ from the saved experiment")
        vocabulary = exp.fit_vocabulary(token_sets)
        _require(vocabulary, "Full-DEV vocabulary must contain at least one nonconstant import identity")
        extra, coverage = exp.encode_imports(token_sets, vocabulary)
        matrix = np.hstack((base_matrix, extra))
        print("[RF candidate] Fitting one fixed RF with the full-DEV vocabulary", file=sys.stderr, flush=True)
        estimator = RandomForestClassifier(**SETTINGS).fit(matrix, labels)
        fitted_scores = estimator.predict_proba(matrix)[:, list(estimator.classes_).index(1)]
        origins = {}
        for row in rows:
            origin = row["origin_id"]
            origins[origin] = origins.get(origin, True) and row["label"] == "1" and row.get("generation") == "g1"
        references = {"baseline_run": str(baseline), "import_run": str(run), "approved_audit_run": str(prior_audit),
                      "fresh_audit": str(output / "fresh_audit")}
        warnings = [
            "candidate_not_frozen: separate schema only; no core consumer integration, production adoption or test evaluation.",
            "45 same-origin DEV rows after adaptive DEV reuse; perfect exploratory DEV estimates do not establish held-out or outside-lab performance.",
            "Import identities can encode compiler/runtime/template/source confounds; no API presence is treated as causal malware evidence.",
            "The final vocabulary is fitted on all 45 DEV rows and can differ from the union of outer-fold vocabularies.",
            "Round-trip predictions test serialization consistency only; no training-accuracy performance claim is reported.",
            "95 held-out source files and test feature vectors remain unopened; original labels/split/baseline are preserved.",
        ]
        metadata = {
            "model_id": f"rf-import-candidate-{uuid4().hex}", "status": "candidate_not_frozen", "domain": domain,
            "schema_version": CANDIDATE_SCHEMA, "base_schema_version": exp.SCHEMA_VERSION,
            "base_feature_names": list(exp.FEATURE_NAMES), "import_vocabulary": vocabulary,
            "feature_names": [*exp.FEATURE_NAMES, *[f"import_presence:{item['token']}" for item in vocabulary]],
            "encoding_policy": POLICY, "settings": SETTINGS, "threshold": 0.5, "sklearn_version": sklearn.__version__,
            "encoder_version": ENCODER_VERSION, "pefile_version": exp.pefile.__version__, "numpy_version": np.__version__,
            "train_sample_ids": [row["sample_id"] for row in rows], "train_sha256": [row["sha256"] for row in rows],
            "train_origin_ids": [row["origin_id"] for row in rows], "train_labels": [int(row["label"]) for row in rows],
            "train_generations": [row.get("generation", "") for row in rows], "train_origins": origins,
            "split_hash": fingerprint, "split_fingerprint": fingerprint, "references": references,
            "input_hashes": {str(path): digest for path, digest in input_hashes.items()},
            "source_hashes": {str(path): digest for path, digest in source_hashes.items()}, "warnings": warnings,
        }
        _validate_bundle({"metadata": metadata, "estimator": estimator})
        artifact = staged / "rf_import_candidate.joblib"
        joblib.dump({"metadata": metadata, "estimator": estimator}, artifact)
        _write_json(artifact.with_suffix(".json"), metadata)
        restored = load_candidate(artifact)
        _require(restored["metadata"] == metadata, "Candidate metadata round-trip differs")
        restored_scores = restored["estimator"].predict_proba(matrix)[:, list(restored["estimator"].classes_).index(1)]
        _require(np.allclose(fitted_scores, restored_scores, rtol=0, atol=1e-12)
                 and np.array_equal(fitted_scores >= 0.5, restored_scores >= 0.5), "Candidate prediction round-trip differs")
        # Rebase only the staging location in the fresh audit, retaining all substantive audit fields.
        fresh["output"] = str(output / "fresh_audit")
        (staged / "fresh_audit" / "audit_summary.json").write_text(json.dumps(fresh, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        frequency = Counter(token for values in token_sets for token in values)
        _write_json(staged / "vocabulary_report.json", {"schema_version": CANDIDATE_SCHEMA, "fit_scope": "all45approvedDEV",
                    "train_ids": metadata["train_sample_ids"], "policy": POLICY, "vocabulary": vocabulary,
                    "training_token_df": dict(sorted(frequency.items())), "coverage": coverage, "references": references})
        result = {"output": str(output), "status": "candidate_not_frozen", "model_id": metadata["model_id"],
                  "model": str(output / artifact.name), "metadata": str(output / artifact.with_suffix(".json").name),
                  "schema_version": CANDIDATE_SCHEMA, "domain": domain, "train_rows": 45,
                  "base_feature_count": 21, "import_feature_count": len(vocabulary), "feature_count": len(metadata["feature_names"]),
                  "split_fingerprint": fingerprint, "roundtrip_rows": 45, "roundtrip_decisions_identical": True,
                  "roundtrip_score_absolute_tolerance": 1e-12, "artifact_sha256": exp._digest(artifact),
                  "metadata_sha256": exp._digest(artifact.with_suffix(".json")), "references": references, "warnings": warnings}
        _write_json(staged / "candidate_summary.json", result)
        exp._verify_hashes(input_hashes)
        for path, digest in source_hashes.items():
            exp._read_source(path, digest)
        if output.exists():
            raise FileExistsError(f"Use a fresh candidate output directory: {output}")
        staged.rename(output)
    print(f"[RF candidate] Published separate candidate, not frozen: {output}", file=sys.stderr, flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("features_csv", "split_csv", "baseline_run", "data_root", "import_run", "audit_run", "new_output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    print(json.dumps(fit_candidate(args.features_csv, args.split_csv, args.baseline_run, args.data_root,
                                   args.import_run, args.audit_run, args.new_output), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
