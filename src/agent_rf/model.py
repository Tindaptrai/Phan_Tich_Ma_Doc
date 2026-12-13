"""Train and evaluate the lab Random Forest with the fixed PE feature schema."""

import csv
import hashlib
import json
import math
import warnings
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.exceptions import InconsistentVersionWarning
from sklearn.model_selection import StratifiedKFold

from .dataset import _REQUIRED_COLUMNS, _SHA256, _approved, _label_and_hash
from .features import FEATURE_NAMES, SCHEMA_VERSION


_OBSERVATION_COLUMNS = ("sha256", "split_role", "schema_version", "parse_status", "status", "error", "domain")
_FEATURE_METADATA = set(_REQUIRED_COLUMNS) | set(_OBSERVATION_COLUMNS) | {"filename", "warnings"}
_FEATURE_COLUMNS = set(FEATURE_NAMES)
_E2_WARNING = "E2 shares a positive origin between g1 and g2. Results measure generation transfer within the lab."
_SYNTHETIC_FIXTURE = "synthetic_fixture"


def _sample_id(row: dict) -> str:
    sample_id = row.get("sample_id")
    if not isinstance(sample_id, str) or not sample_id.strip():
        raise ValueError("sample_id must be nonempty")
    return sample_id.strip()


def _feature_vector(row: dict) -> list[float]:
    unexpected = row.keys() - _FEATURE_METADATA - _FEATURE_COLUMNS
    if unexpected:
        raise ValueError(f"Unexpected feature columns: {', '.join(sorted(unexpected))}")
    if row.get("schema_version", SCHEMA_VERSION) != SCHEMA_VERSION:
        raise ValueError(f"Expected feature schema_version {SCHEMA_VERSION}")
    status = row.get("parse_status", row.get("status", "ok"))
    if status != "ok":
        raise ValueError(f"Feature extraction status is {status!r}: {row.get('error') or 'features unavailable'}")
    vector = []
    for name in FEATURE_NAMES:
        if name not in row:
            raise ValueError(f"Missing feature {name}")
        try:
            value = float(row[name])
        except (TypeError, ValueError, OverflowError) as error:
            raise ValueError(f"Feature {name} must be numeric") from error
        if not math.isfinite(value):
            raise ValueError(f"Feature {name} must be finite")
        vector.append(value)
    return vector


def load_feature_rows(path: Path) -> list[dict]:
    """Load named numeric vectors in schema order, preserving optional provenance."""
    rows = []
    seen_ids = set()
    try:
        with path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream, strict=True)
            headers = reader.fieldnames or []
            missing = (_FEATURE_COLUMNS | {"sample_id"}) - set(headers)
            if missing:
                raise ValueError(f"Feature CSV is missing columns: {', '.join(sorted(missing))}")
            if len(set(headers)) != len(headers):
                raise ValueError("Feature CSV has duplicate column names")
            unexpected = set(headers) - _FEATURE_METADATA - _FEATURE_COLUMNS
            if unexpected:
                raise ValueError(f"Unexpected feature columns: {', '.join(sorted(unexpected))}")
            for row in reader:
                try:
                    if None in row or any(value is None for value in row.values()):
                        raise ValueError("wrong number of CSV fields")
                    sample_id = _sample_id(row)
                    if sample_id in seen_ids:
                        raise ValueError(f"Duplicate sample_id {sample_id!r}")
                    retained = {key: row[key].strip() for key in _OBSERVATION_COLUMNS if row.get(key, "").strip()}
                    values = _feature_vector({**{name: row[name] for name in FEATURE_NAMES}, **retained})
                    rows.append({"sample_id": sample_id, **dict(zip(FEATURE_NAMES, values)), **retained})
                    seen_ids.add(sample_id)
                except ValueError as error:
                    raise ValueError(f"Feature CSV row {reader.line_num}: {error}") from error
    except csv.Error as error:
        raise ValueError(f"Invalid feature CSV: {error}") from error
    return rows


def _eligible(row: dict) -> bool:
    return _approved(row) and row["label"] in {"0", "1"}


def _origins(rows) -> dict[str, bool]:
    """An origin permits g2 holdout only if all its training rows are g1 positives."""
    origins = {}
    for row in rows:
        if origin := row["origin_id"]:
            origins[origin] = origins.get(origin, True) and row["label"] == "1" and row.get("generation") == "g1"
    return origins


def _check_origins(train_origins: dict[str, bool], holdout_rows) -> bool:
    shared_generations = False
    for row in holdout_rows:
        origin = row["origin_id"]
        if origin not in train_origins:
            continue
        if train_origins[origin] and row["label"] == "1" and row.get("generation") == "g2":
            shared_generations = True
            continue
        raise ValueError(f"Sample {row['sample_id']!r}: origin {origin!r} overlaps training and holdout")
    return shared_generations


def _index_split(rows: list[dict]) -> tuple[dict[str, dict], bool]:
    indexed = {}
    seen_hashes = {}
    for row in rows:
        sample_id = _sample_id(row)
        context = f"Sample {sample_id!r}"
        if sample_id in indexed:
            raise ValueError(f"{context}: duplicate split sample_id")
        label, digest = _label_and_hash(row, context, seen_hashes)
        role = row.get("split_role")
        if role not in {"dev", "test", "excluded"}:
            raise ValueError(f"{context}: split_role must be dev, test, or excluded")
        origin = str(row.get("origin_id") or "").strip()
        if _approved(row) and role != "excluded":
            if label == "0" and not origin:
                raise ValueError(f"{context}: approved benign sample requires origin_id")
            if label == "1" and role == "dev" and row.get("generation") == "g2":
                raise ValueError(f"{context}: g2 positive cannot be in dev")
        indexed[sample_id] = {**row, "sample_id": sample_id, "label": label, "sha256": digest, "origin_id": origin}
    dev = [row for row in indexed.values() if row["split_role"] == "dev" and _eligible(row)]
    holdout = [row for row in indexed.values() if row["split_role"] == "test" and _eligible(row)]
    return indexed, _check_origins(_origins(dev), holdout)


def _index_features(rows: list[dict], split: dict[str, dict]) -> dict[str, dict]:
    indexed = {}
    for row in rows:
        sample_id = _sample_id(row)
        if sample_id in indexed:
            raise ValueError(f"Duplicate feature sample_id {sample_id!r}")
        if sample_id not in split:
            raise ValueError(f"Feature sample_id {sample_id!r} is absent from the split")
        if "sha256" in row and str(row["sha256"]).lower() != split[sample_id]["sha256"]:
            raise ValueError(f"Sample {sample_id!r}: feature SHA-256 does not match the split")
        if "split_role" in row and row["split_role"] != split[sample_id]["split_role"]:
            raise ValueError(f"Sample {sample_id!r}: feature split_role does not match the split")
        if "domain" in row and row["domain"] != split[sample_id].get("domain"):
            raise ValueError(f"Sample {sample_id!r}: feature domain does not match the split")
        indexed[sample_id] = row
    return indexed


def _split_fingerprint(indexed: dict[str, dict]) -> str:
    normalized = json.dumps([indexed[key] for key in sorted(indexed)], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def split_fingerprint(rows: list[dict]) -> str:
    """Return the canonical split fingerprint recorded by train_model."""
    indexed, _ = _index_split(rows)
    return _split_fingerprint(indexed)


def _development_domain(rows: list[dict], declared: str | None) -> str:
    if declared is not None and (not isinstance(declared, str) or not declared.strip()):
        raise ValueError("Model domain must be nonempty")
    domains = {row.get("domain") for row in rows}
    if _SYNTHETIC_FIXTURE in domains:
        if domains != {_SYNTHETIC_FIXTURE}:
            raise ValueError("Development data cannot mix synthetic_fixture and other domains")
        if declared not in {None, _SYNTHETIC_FIXTURE}:
            raise ValueError("Declared domain conflicts with synthetic_fixture development data")
        return _SYNTHETIC_FIXTURE
    if declared == _SYNTHETIC_FIXTURE:
        raise ValueError("Declared synthetic_fixture domain requires synthetic_fixture development data")
    return declared or "course_lab"


def _dev_vectors(features: dict[str, dict], split: dict[str, dict]) -> tuple[list[dict], list[list[float]], list[str]]:
    rows, vectors, missing = [], [], []
    for sample_id, row in split.items():
        if row["split_role"] != "dev" or not _eligible(row):
            continue
        if sample_id not in features:
            missing.append(sample_id)
            continue
        try:
            vectors.append(_feature_vector(features[sample_id]))
        except ValueError as error:
            raise ValueError(f"Sample {sample_id!r}: {error}") from error
        rows.append(row)
    if {row["label"] for row in rows} != {"0", "1"}:
        raise ValueError("Approved dev rows with features must contain both classes")
    return rows, vectors, missing


def _write_artifact(bundle: dict, path: Path) -> None:
    sidecar = path.with_suffix(".json")
    if path.suffix.lower() == ".json":
        raise ValueError("Model output path must differ from the JSON sidecar path")
    path.parent.mkdir(parents=True, exist_ok=True)
    reservation = sidecar.with_name(f".{sidecar.name}.lock")
    try:
        reservation.mkdir()
    except FileExistsError as error:
        raise FileExistsError(f"Model output is reserved for {sidecar}. Use a new path.") from error
    try:
        for target in (path, sidecar):
            if target.exists() or target.is_symlink():
                raise FileExistsError(f"Model output already exists at {target}. Use a new path.")
        with TemporaryDirectory(dir=path.parent) as directory:
            staged_model = Path(directory) / path.name
            staged_metadata = Path(directory) / sidecar.name
            joblib.dump(bundle, staged_model)
            staged_metadata.write_text(json.dumps(bundle["metadata"], indent=2, sort_keys=True) + "\n", encoding="utf-8")
            staged_metadata.replace(sidecar)
            try:
                staged_model.replace(path)
            except OSError:
                sidecar.unlink()
                raise
    finally:
        reservation.rmdir()


def train_model(
    feature_rows: list[dict], split_rows: list[dict], output_path: Path, *,
    n_estimators=200, random_state=198, domain: str | None = None,
) -> dict:
    """Fit approved development vectors and write the artifact pair to an unused path."""
    split, shared_generations = _index_split(split_rows)
    features = _index_features(feature_rows, split)
    rows, vectors, missing = _dev_vectors(features, split)
    domain = _development_domain(rows, domain)
    settings = {"n_estimators": n_estimators, "random_state": random_state, "n_jobs": 2}
    estimator = RandomForestClassifier(**settings).fit(vectors, [int(row["label"]) for row in rows])
    metadata = {
        "model_id": f"rf-{uuid4().hex}",
        "schema_version": SCHEMA_VERSION,
        "feature_names": list(FEATURE_NAMES),
        "domain": domain,
        "train_sample_ids": [row["sample_id"] for row in rows],
        "train_sha256": [row["sha256"] for row in rows],
        "train_origins": _origins(rows),
        "excluded_dev_missing_features": missing,
        "split_hash": _split_fingerprint(split),
        "settings": settings,
        "sklearn_version": sklearn.__version__,
        "warnings": [_E2_WARNING] if shared_generations else [],
    }
    _write_artifact({"metadata": metadata, "estimator": estimator}, output_path)
    return metadata


def _validate_bundle(bundle: dict) -> tuple[RandomForestClassifier, dict]:
    if not isinstance(bundle, dict) or not isinstance(bundle.get("metadata"), dict):
        raise ValueError("Invalid Random Forest artifact metadata")
    metadata = bundle["metadata"]
    if metadata.get("schema_version") != SCHEMA_VERSION or metadata.get("feature_names") != list(FEATURE_NAMES):
        raise ValueError("Random Forest artifact feature schema is incompatible")
    if metadata.get("sklearn_version") != sklearn.__version__:
        raise ValueError("Random Forest artifact scikit-learn version is incompatible")
    if any(not isinstance(metadata.get(key), str) or not metadata[key] for key in ("model_id", "domain")):
        raise ValueError("Random Forest artifact is missing model_id or domain")
    estimator = bundle.get("estimator")
    if not isinstance(estimator, RandomForestClassifier) or getattr(estimator, "n_features_in_", None) != len(FEATURE_NAMES):
        raise ValueError("Random Forest artifact estimator has an incompatible feature count or type")
    classes = getattr(estimator, "classes_", None)
    if not isinstance(classes, np.ndarray) or classes.shape != (2,) or set(classes) != {0, 1}:
        raise ValueError("Random Forest artifact must have estimator classes 0 and 1")
    return estimator, metadata


def load_model(path: Path) -> dict:
    """Load a locally trusted model. Joblib can execute pickle code while loading."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", InconsistentVersionWarning)
            bundle = joblib.load(path)
    except InconsistentVersionWarning as error:
        raise ValueError("Random Forest artifact scikit-learn version is incompatible") from error
    except Exception as error:
        # Joblib/pickle and compression decoders raise several unrelated error
        # types for truncated bytes. Normalize only this trusted load boundary;
        # validation and application failures remain outside the handler.
        raise ValueError("Cannot deserialize the local Random Forest artifact; select an intact model") from error
    _validate_bundle(bundle)
    return bundle


def _score_rows(estimator: RandomForestClassifier, vectors: list[list[float]] | np.ndarray) -> list[dict]:
    positive_index = list(estimator.classes_).index(1)
    scores = estimator.predict_proba(vectors)[:, positive_index]
    return [{"rf_score": float(score), "binary_prediction": int(score >= 0.5)} for score in scores]


def predict(bundle: dict, features: dict) -> dict:
    """Return the RF class-1 score and the binary decision at threshold 0.5."""
    estimator, metadata = _validate_bundle(bundle)
    return {
        **_score_rows(estimator, [_feature_vector(features)])[0],
        **{key: metadata[key] for key in ("model_id", "schema_version", "domain")},
    }


def _metrics(predictions: list[dict]) -> dict:
    counts = {(0, 0): 0, (0, 1): 0, (1, 0): 0, (1, 1): 0}
    for row in predictions:
        counts[row["label"], row["binary_prediction"]] += 1
    tn, fp, fn, tp = counts.values()
    measures = {
        "precision": (tp, tp + fp, "No predicted positives"),
        "recall": (tp, tp + fn, "No scored positive labels"),
        "f1": (2 * tp, 2 * tp + fp + fn, "No scored or predicted positives"),
        "fpr": (fp, fp + tn, "No scored negative labels"),
        "accuracy": (tp + tn, len(predictions), "No scored rows"),
    }
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "support_positive": tp + fn, "support_negative": tn + fp,
        **{name: numerator / denominator if denominator else None for name, (numerator, denominator, _) in measures.items()},
        "na_reasons": {name: reason for name, (_, denominator, reason) in measures.items() if not denominator},
    }


def _breakdown(predictions: list[dict], key: str) -> dict:
    groups = defaultdict(list)
    for row in predictions:
        groups[row[key]].append(row)
    return {group: _metrics(rows) for group, rows in groups.items()}


def _eval_provenance(metadata: dict) -> tuple[set[str], set[str], dict[str, bool]]:
    ids, hashes, origins = (metadata.get(key) for key in ("train_sample_ids", "train_sha256", "train_origins"))
    if not (
        isinstance(ids, list) and ids and all(isinstance(value, str) and value for value in ids)
        and isinstance(hashes, list) and len(hashes) == len(ids)
        and all(isinstance(digest, str) and _SHA256.fullmatch(digest) for digest in hashes)
        and isinstance(origins, dict) and all(isinstance(value, bool) for value in origins.values())
    ):
        raise ValueError("Random Forest artifact has invalid training provenance")
    return set(ids), {digest.lower() for digest in hashes}, origins


def evaluate_model(bundle: dict, feature_rows: list[dict], split_rows: list[dict], *, role="test") -> dict:
    """Score approved holdout rows and account for every missing or invalid observation."""
    estimator, metadata = _validate_bundle(bundle)
    if role not in {"dev", "test"}:
        raise ValueError("Evaluation role must be dev or test")
    split, shared_generations = _index_split(split_rows)
    features = _index_features(feature_rows, split)
    train_ids, train_hashes, train_origins = _eval_provenance(metadata)
    selected = [row for row in split.values() if row["split_role"] == role]
    eligible = []
    for row in selected:
        if row["sample_id"] in train_ids:
            raise ValueError(f"Evaluation sample_id {row['sample_id']!r} overlaps training")
        if row["sha256"] in train_hashes:
            raise ValueError(f"Evaluation SHA-256 {row['sha256']} overlaps training")
        if _eligible(row):
            eligible.append(row)
    shared_generations = _check_origins(train_origins, eligible) or shared_generations

    predictions, errors = [], []
    for row in eligible:
        sample_id = row["sample_id"]
        record = {"sample_id": sample_id, "sha256": row["sha256"], "label": int(row["label"]),
                  "source": row["source"], "domain": row.get("domain") or "unknown"}
        if sample_id not in features:
            errors.append({**record, "error": "Missing feature row"})
            continue
        try:
            result = _score_rows(estimator, [_feature_vector(features[sample_id])])[0]
        except ValueError as error:
            errors.append({**record, "error": str(error)})
        else:
            predictions.append({**record, **result})
    return {
        "role": role,
        "model_id": metadata["model_id"],
        "schema_version": metadata["schema_version"],
        "domain": metadata["domain"],
        "counts": {"selected": len(selected), "unlabelled_or_unapproved": len(selected) - len(eligible),
                   "scored": len(predictions), "errors": len(errors)},
        "metrics": _metrics(predictions),
        "predictions": predictions,
        "errors": errors,
        "by_source": _breakdown(predictions, "source"),
        "by_domain": _breakdown(predictions, "domain"),
        "warnings": [_E2_WARNING] if shared_generations else [],
    }


def cross_validate_dev(
    feature_rows: list[dict], split_rows: list[dict], *,
    folds=3, random_state=198, domain: str | None = None,
) -> dict:
    """Run stratified cross-validation on development rows with sufficient class support."""
    if not isinstance(folds, int) or folds < 2:
        raise ValueError("Cross-validation requires at least two requested folds")
    split, _ = _index_split(split_rows)
    rows, vectors, missing = _dev_vectors(_index_features(feature_rows, split), split)
    domain = _development_domain(rows, domain)
    matrix = np.asarray(vectors)
    labels = np.array([int(row["label"]) for row in rows])
    fold_count = min(folds, int(np.bincount(labels).min()))
    if fold_count < 2:
        raise ValueError("Cross-validation requires at least two approved dev vectors in each class")
    splitter = StratifiedKFold(n_splits=fold_count, shuffle=True, random_state=random_state)
    predictions = []
    for number, (train, validation) in enumerate(splitter.split(matrix, labels), start=1):
        estimator = RandomForestClassifier(n_estimators=200, random_state=random_state, n_jobs=2)
        estimator.fit(matrix[train], labels[train])
        for index, prediction in zip(validation, _score_rows(estimator, matrix[validation])):
            predictions.append({
                "sample_id": rows[index]["sample_id"], "label": int(labels[index]), "fold": number,
                **prediction,
            })
    return {
        "folds": fold_count,
        "domain": domain,
        "schema_version": SCHEMA_VERSION,
        "metrics": _metrics(predictions),
        "predictions": predictions,
        "excluded_dev_missing_features": missing,
        "warning": "Development cross-validation may share same-source lab samples across folds.",
    }
