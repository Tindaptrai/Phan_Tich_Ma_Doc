"""Freeze and evaluate the course import-presence RF through a separate record.

Preparation reads only trusted artifacts and metadata, never sample paths. The
record locks an experiment; it does not certify labels or free-text Agent claims.
Original producer artifacts retain their candidate_not_frozen metadata unchanged.
"""

import json
import platform
import re
import stat
from collections import Counter, defaultdict
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
from pathlib import Path

import joblib
import numpy as np
import pefile
import sklearn

from .dataset import load_manifest, plan_e2
from .features import extract_features
from .import_candidate import CANDIDATE_SCHEMA, _validate_bundle, predict_import_candidate
from .model import _check_origins, _metrics, split_fingerprint
from .tools import resolve_sample


RELEASE_SCHEMA = "agentrf_candidate_release_v1"
_HASH = re.compile(r"[0-9a-f]{64}")
_FILE_ROLES = {"model", "metadata", "split", "config", "manual_review"}
_WARNINGS = [
    "E2 shares a positive origin between g1 and g2; this is generation transfer within the lab, not independent-family validation.",
    "Positive samples are course lab simulations; negative test sources differ from benign DEV sources.",
    "Adaptive DEV reuse and import/compiler/template confounds limit interpretation.",
    "RF scores are uncalibrated model scores, not verified real-world malware probabilities.",
    "Freezing preserves experiment inputs; it does not certify labels or SLM claim semantics.",
]


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _timestamp():
    return datetime.now(timezone.utc).isoformat()


def _digest(path):
    value = sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def _check_digest(path, expected, description):
    _require(isinstance(expected, str) and _HASH.fullmatch(expected), f"Invalid expected {description} SHA-256")
    _require(_digest(path) == expected, f"{description} SHA-256 changed")


def _read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def _load_verified_candidate(model_path, expected_artifact, expected_metadata):
    """Deserialize the same immutable bytes whose trusted digests were checked.

    Reuse the consumer's full bundle contract; this adds the release's digest
    binding without reopening a mutable joblib path after the verification.
    """
    raw_model = Path(model_path).read_bytes()
    raw_metadata = Path(model_path).with_suffix(".json").read_bytes()
    _require(sha256(raw_model).hexdigest() == expected_artifact, "artifact SHA-256 changed before deserialization")
    _require(sha256(raw_metadata).hexdigest() == expected_metadata, "metadata SHA-256 changed before deserialization")
    sidecar = json.loads(raw_metadata.decode("utf-8-sig"))
    try:
        bundle = joblib.load(BytesIO(raw_model))
    except Exception as error:
        raise ValueError("Cannot deserialize the locally trusted candidate buffer") from error
    _, metadata = _validate_bundle(bundle)
    _require(metadata == sidecar, "Candidate metadata differs from its verified JSON sidecar")
    return bundle


def _write_json(path, value, *, mode="x"):
    with Path(path).open(mode, encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")


def _runtime_versions():
    return {"python": platform.python_version(), "numpy": np.__version__, "scikit_learn": sklearn.__version__,
            "pefile": pefile.__version__, "joblib": joblib.__version__}


def _package_code():
    # Only package implementation files, never paths saved in candidate metadata.
    return {path.name: _digest(path) for path in sorted(Path(__file__).parent.glob("*.py"))}


def _candidate_contract(metadata):
    return {"model_id": metadata["model_id"], "schema_version": metadata["schema_version"],
            "domain": metadata["domain"], "artifact_status": metadata["status"],
            "threshold": metadata["threshold"], "feature_names": metadata["feature_names"],
            "import_vocabulary": metadata["import_vocabulary"], "encoding_policy": metadata["encoding_policy"],
            "encoder_version": metadata["encoder_version"], "settings": metadata["settings"],
            "split_fingerprint": metadata["split_fingerprint"]}


def _protocol():
    return {"scope": "course_e2_rf_only", "test_rows": 95, "dev_rows": 45,
            "dev_label_counts": {"0": 30, "1": 15}, "test_label_counts": {"0": 80, "1": 15},
            "threshold": 0.5, "vocabulary": "stored_candidate_vocabulary_only_no_refit",
            "metrics": ["tp", "fp", "tn", "fn", "precision", "recall", "f1", "fpr", "accuracy"],
            "metric_population": "successfully_scored_rows_only_always_report_full_coverage_and_errors",
            "source_failures": "record_each_error_never_fabricate_scores_or_benign_decisions",
            "attempt_policy": "reserve_once_before_first_holdout_source_access_no_silent_retry",
            "agent_claim_semantics": "manual_review_required_not_evaluated_here",
            "baseline_comparison": "candidate_only_no_head_to_head_baseline_test_claim",
            "no_test_tuning": True}


def _validate_split(split_path, metadata):
    """Validate the exact course protocol without resolving any sample path."""
    rows = load_manifest(split_path)
    _require(len(rows) == 140, "Expected exactly 140 course split metadata rows")
    _require(all(row.get("label_status") == "approved" and row["label"] in {"0", "1"}
                 for row in rows), "Every protocol row must have an approved known label")
    planned = plan_e2(rows)
    _require({row["sample_id"]: row for row in rows} == {row["sample_id"]: row for row in planned},
             "Split roles differ from the approved E2 plan")
    dev = [row for row in rows if row["split_role"] == "dev"]
    test = [row for row in rows if row["split_role"] == "test"]
    _require(len(dev) == 45 and len(test) == 95
             and Counter(row["label"] for row in dev) == {"0": 30, "1": 15}
             and Counter(row["label"] for row in test) == {"0": 80, "1": 15},
             "Expected 45 DEV (15/30) and 95 test (15/80) metadata rows")
    _require(split_fingerprint(rows) == metadata["split_fingerprint"], "Candidate split fingerprint differs")
    by_id = {row["sample_id"]: row for row in dev}
    _require(set(by_id) == set(metadata["train_sample_ids"]), "Candidate training IDs differ from approved DEV")
    for sid, digest, label, origin, generation in zip(metadata["train_sample_ids"], metadata["train_sha256"],
            metadata["train_labels"], metadata["train_origin_ids"], metadata["train_generations"]):
        row = by_id[sid]
        _require((row["sha256"], int(row["label"]), row["origin_id"], row["generation"])
                 == (digest, label, origin, generation), "Candidate DEV provenance differs")
    train_ids, train_hashes = set(by_id), set(metadata["train_sha256"])
    _require(all(row["sample_id"] not in train_ids and row["sha256"] not in train_hashes for row in test),
             "Test ID/hash overlaps candidate training")
    _check_origins(metadata["train_origins"], test)
    _require(all(row["generation"] == "g2" for row in test if row["label"] == "1"),
             "Positive test rows must be course g2")
    _require(all(row["domain"] == "windows_baseline" and row["generation"] == "windows_baseline"
                 for row in test if row["label"] == "0"),
             "Negative test rows must retain the predeclared Windows baseline domain/generation")
    return rows, test


def _review_status(rows):
    counts = dict(sorted(Counter(row.get("independent_review_status") or "not_recorded" for row in rows).items()))
    return {"counts": counts, "independent_review_complete": all(
        row.get("independent_review_status") in {"approved", "completed"} for row in rows),
        "meaning": "Recorded status only; no independent reviewer or attestation is invented."}


def _snapshot_files(paths):
    result, identities = {}, set()
    for role, value in paths.items():
        path = Path(value).resolve(strict=True)
        info = path.lstat()
        _require(stat.S_ISREG(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400,
                 f"Expected regular {role} input")
        identity = (info.st_dev, info.st_ino)
        _require(identity not in identities, "Release inputs must be distinct files")
        identities.add(identity)
        result[role] = {"path": str(path), "sha256": _digest(path)}
    return result


def _verify_files(files):
    _require(isinstance(files, dict) and set(files) == _FILE_ROLES, "Invalid locked input roles")
    for role, value in files.items():
        _require(isinstance(value, dict) and set(value) == {"path", "sha256"}
                 and isinstance(value["path"], str) and Path(value["path"]).is_absolute(), "Invalid locked input path")
        _check_digest(Path(value["path"]), value["sha256"], role)


def prepare_release(model_path, split_path, config_path, review_path, output_dir, *,
                    expected_artifact_sha256, expected_metadata_sha256):
    """Lock a trusted candidate and metadata; never inspect any registered source."""
    model_path = Path(model_path)
    _check_digest(model_path, expected_artifact_sha256, "artifact")
    _check_digest(model_path.with_suffix(".json"), expected_metadata_sha256, "metadata")
    files = _snapshot_files({"model": model_path, "metadata": model_path.with_suffix(".json"),
        "split": split_path, "config": config_path, "manual_review": review_path})
    _require(files["model"]["sha256"] == expected_artifact_sha256
             and files["metadata"]["sha256"] == expected_metadata_sha256, "Candidate changed before deserialization")
    output = Path(output_dir).resolve()
    _require(not output.exists(), "Release output already exists; preserve it")
    protected = [Path(value["path"]).parent for value in files.values()] + [Path(__file__).parent.resolve()]
    _require(not any(output == path or output.is_relative_to(path) for path in protected),
             "Release output must be outside protected input directories")
    bundle = _load_verified_candidate(Path(files["model"]["path"]), expected_artifact_sha256, expected_metadata_sha256)
    metadata = bundle["metadata"]
    rows, _ = _validate_split(Path(files["split"]["path"]), metadata)
    _require(isinstance(_read_json(files["config"]["path"]), dict), "Agent config must be a JSON object")
    review_status = _review_status(rows)
    warnings = list(_WARNINGS)
    if not review_status["independent_review_complete"]:
        warnings.append("Independent label review is pending or not recorded; this release uses the existing single-reviewer approved labels.")
    record = {"schema": RELEASE_SCHEMA, "status": "frozen_for_course_e2", "created_at_utc": _timestamp(),
              "release_directory": str(output), "files": files, "candidate": _candidate_contract(metadata),
              "package_code": _package_code(), "runtime_versions": _runtime_versions(), "protocol": _protocol(),
              "label_review": review_status, "warnings": warnings, "held_out_sources_opened": 0}
    _verify_files(files)
    output.mkdir(parents=True, exist_ok=False)
    record_path = output / "release.json"
    _write_json(record_path, record)
    return {"record": str(record_path), "record_sha256": _digest(record_path), "output": str(output),
            "status": record["status"], "model_id": metadata["model_id"], "held_out_sources_opened": 0,
            "label_review": review_status, "warnings": warnings}


def _load_release(record_path, expected_record_sha256):
    _check_digest(record_path, expected_record_sha256, "release record")
    record_path = Path(record_path).resolve(strict=True)
    record = _read_json(record_path)
    _require(isinstance(record, dict) and record.get("schema") == RELEASE_SCHEMA
             and record.get("status") == "frozen_for_course_e2", "Invalid candidate release record")
    _require(record.get("release_directory") == str(record_path.parent), "Release record was copied or moved")
    _require(record.get("protocol") == _protocol(), "Frozen evaluation protocol differs")
    _require(record.get("package_code") == _package_code(), "Package implementation changed after freeze")
    _require(record.get("runtime_versions") == _runtime_versions(), "Dependency/runtime versions changed after freeze")
    _verify_files(record.get("files"))
    files = record["files"]
    bundle = _load_verified_candidate(Path(files["model"]["path"]), files["model"]["sha256"], files["metadata"]["sha256"])
    _require(record.get("candidate") == _candidate_contract(bundle["metadata"]), "Frozen candidate contract differs")
    rows, test = _validate_split(Path(files["split"]["path"]), bundle["metadata"])
    _require(record.get("label_review") == _review_status(rows), "Frozen label-review disclosure differs")
    _verify_files(files)
    _check_digest(record_path, expected_record_sha256, "release record")
    _require(record["package_code"] == _package_code() and record["runtime_versions"] == _runtime_versions(),
             "Implementation/runtime changed while validating the release")
    return record_path, record, bundle, test


def _coverage(selected, predictions):
    selected_labels = Counter(int(row["label"]) for row in selected)
    scored_labels = Counter(row["label"] for row in predictions)
    return {"overall": len(predictions) / len(selected) if selected else None,
            "positive": scored_labels[1] / selected_labels[1] if selected_labels[1] else None,
            "negative": scored_labels[0] / selected_labels[0] if selected_labels[0] else None,
            "selected_by_label": {str(key): selected_labels[key] for key in (0, 1)},
            "scored_by_label": {str(key): scored_labels[key] for key in (0, 1)}}


def _breakdown(selected, predictions, errors, key):
    groups = defaultdict(list)
    for row in selected:
        groups[row[key]].append(row)
    result = {}
    for name, rows in sorted(groups.items()):
        scored, failed = [row for row in predictions if row[key] == name], [row for row in errors if row[key] == name]
        result[name] = {"counts": {"selected": len(rows), "scored": len(scored), "errors": len(failed)},
                        "coverage": _coverage(rows, scored), "metrics": _metrics(scored)}
    return result


def evaluate_release(record_path, data_root, *, expected_record_sha256, include_test=False):
    """One explicitly authorized holdout attempt with a fixed, verified candidate."""
    _require(include_test is True, "Holdout evaluation requires include_test=True")
    record_path, record, bundle, test = _load_release(record_path, expected_record_sha256)
    # Every frozen binding above is verified before resolving/stat-ing data_root or any source.
    root = Path(data_root).resolve(strict=True)
    _require(root.is_dir(), "Data root must be a directory")
    release_dir = record_path.parent
    _require(not release_dir.is_relative_to(root) and not root.is_relative_to(release_dir),
             "Data root and release outputs must be disjoint directories")
    output = release_dir / "test-evaluation"
    output.mkdir(exist_ok=False)  # A reserved attempt remains even if evaluation is interrupted.
    attempt_path = output / "evaluation_attempt.json"
    attempt = {"status": "started", "started_at_utc": _timestamp(), "record": str(record_path),
               "record_sha256": expected_record_sha256, "selected": 95, "data_root": str(root)}
    _write_json(attempt_path, attempt)
    predictions, errors = [], []
    with (output / "observations.jsonl").open("x", encoding="utf-8", newline="\n") as observations:
        for row in test:
            identity = {"sample_id": row["sample_id"], "sha256": row["sha256"], "label": int(row["label"]),
                        "domain": row["domain"], "source": row["source"]}
            measured = None
            try:
                sample = resolve_sample(Path(row["relative_path"]), root)
                measured = extract_features(sample, expected_sha256=row["sha256"])
                _require(measured["status"] == "ok", f"PE measurement {measured['status']}: {measured.get('error')}")
                predicted = predict_import_candidate(bundle, sample, measured)
                scored = {**identity, "rf_score": predicted["rf_score"], "binary_prediction": predicted["binary_prediction"]}
                predictions.append(scored)
                observation = {**identity, "status": "scored", "prediction": predicted, "measurement": measured}
            except (OSError, ValueError, RuntimeError) as error:
                failed = {**identity, "error": str(error), "error_type": type(error).__name__}
                errors.append(failed)
                observation = {**failed, "status": "error", "measurement": measured}
            observations.write(json.dumps(observation, sort_keys=True, allow_nan=False) + "\n")
            observations.flush()
    # Detect mutation during the attempt; retain all partial outputs rather than publish silently.
    _verify_files(record["files"])
    _check_digest(record_path, expected_record_sha256, "release record")
    _require(record["package_code"] == _package_code() and record["runtime_versions"] == _runtime_versions(),
             "Implementation/runtime changed during evaluation")
    summary = {"status": "completed_with_errors" if errors else "completed", "output": str(output),
               "record": str(record_path), "record_sha256": expected_record_sha256,
               "model_id": bundle["metadata"]["model_id"], "schema_version": CANDIDATE_SCHEMA,
               "candidate": record["candidate"], "protocol": record["protocol"],
               "counts": {"selected": len(test), "scored": len(predictions), "errors": len(errors)},
               "coverage": _coverage(test, predictions), "metrics": _metrics(predictions),
               "always_negative_reference_accuracy": 80 / 95,
               "metric_interpretation": "Conditional on successfully scored rows; report coverage/errors alongside every metric.",
               "predictions": predictions, "errors": errors,
               "by_source": _breakdown(test, predictions, errors, "source"),
               "by_domain": _breakdown(test, predictions, errors, "domain"),
               "label_review": record["label_review"], "warnings": record["warnings"],
               "agent_claim_semantics": "manual_review_required_not_evaluated_here",
               "completed_at_utc": _timestamp()}
    _write_json(output / "evaluation.json", summary)
    attempt.update(status=summary["status"], completed_at_utc=summary["completed_at_utc"], counts=summary["counts"])
    _write_json(attempt_path, attempt, mode="w")
    return summary
