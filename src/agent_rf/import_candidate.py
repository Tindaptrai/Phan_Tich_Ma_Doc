"""Consume the separate, locally trusted RF import-presence candidate artifact.

This schema does not change the core 21-feature extractor or baseline models.
Training-source paths are validated lexically and are never followed by the loader.
"""

import json
import math
import re
import stat
import struct
from collections import Counter
from hashlib import sha256
from pathlib import Path, PurePosixPath, PureWindowsPath

import joblib
import numpy as np
import pefile
import sklearn
from sklearn.ensemble import RandomForestClassifier

from .features import FEATURE_NAMES, MAX_FILE_BYTES, SCHEMA_VERSION as BASE_SCHEMA_VERSION


CANDIDATE_SCHEMA = "features_v2_import_presence_v1"
ENCODER_VERSION = "ordinary_named_import_presence_v1"
_SETTINGS = {"n_estimators": 200, "random_state": 198, "n_jobs": 2, "max_features": "sqrt"}
_POLICY = {"min_df": 2, "drop_training_constants": True, "max_tokens": 64}


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _lexical_hashes(mapping):
    """Normalize only path syntax; do not resolve, stat, or open saved sources."""
    _require(isinstance(mapping, dict), "Invalid candidate source hashes")
    normalized = {}
    for name, value in mapping.items():
        _require(isinstance(name, str) and bool(name) and isinstance(value, str)
                 and re.fullmatch(r"[0-9a-f]{64}", value), "Invalid recorded source hash")
        path = PureWindowsPath(name) if PureWindowsPath(name).drive or "\\" in name else PurePosixPath(name)
        _require(path.is_absolute() and ".." not in path.parts, "Invalid absolute training-source path")
        normalized[path] = value
    _require(len(normalized) == len(mapping), "Duplicate lexical training-source paths")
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
    """Preserve the producer's versioned artifact contract without script imports."""
    _require(isinstance(bundle, dict) and isinstance(bundle.get("metadata"), dict), "Invalid candidate bundle")
    metadata, estimator = bundle["metadata"], bundle.get("estimator")
    _require(metadata.get("schema_version") == CANDIDATE_SCHEMA
             and metadata.get("base_schema_version") == BASE_SCHEMA_VERSION
             and metadata.get("base_feature_names") == list(FEATURE_NAMES), "Candidate feature schema differs")
    _require(metadata.get("status") == "candidate_not_frozen" and metadata.get("threshold") == 0.5
             and metadata.get("settings") == _SETTINGS and metadata.get("encoding_policy") == _POLICY,
             "Candidate status or fixed policy differs")
    _require(metadata.get("sklearn_version") == sklearn.__version__, "Candidate scikit-learn version differs")
    _require(metadata.get("encoder_version") == ENCODER_VERSION
             and metadata.get("pefile_version") == pefile.__version__
             and metadata.get("numpy_version") == np.__version__, "Candidate encoder/parser/NumPy version differs")
    vocabulary = metadata.get("import_vocabulary")
    _require(isinstance(vocabulary, list) and 1 <= len(vocabulary) <= 64
             and all(isinstance(item, dict) and set(item) == {"token", "df"}
                     and _valid_token(item["token"]) and type(item["df"]) is int and 2 <= item["df"] < 45
                     for item in vocabulary), "Invalid candidate vocabulary/DF")
    _require(len({item["token"] for item in vocabulary}) == len(vocabulary)
             and vocabulary == sorted(vocabulary, key=lambda item: (-item["df"], item["token"])),
             "Candidate vocabulary order or uniqueness differs")
    names = [*FEATURE_NAMES, *[f"import_presence:{item['token']}" for item in vocabulary]]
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
    sources = _lexical_hashes(metadata.get("source_hashes"))
    _require(len(sources) == 45 and sorted(sources.values()) == sorted(hashes), "Candidate source hashes differ")
    _require(isinstance(estimator, RandomForestClassifier)
             and getattr(estimator, "n_features_in_", None) == len(names)
             and getattr(estimator, "n_outputs_", None) == 1, "Candidate estimator type/feature count differs")
    classes = getattr(estimator, "classes_", None)
    _require(isinstance(classes, np.ndarray) and classes.shape == (2,) and set(classes) == {0, 1},
             "Candidate estimator classes must be 0 and 1")
    _require(estimator.get_params() == RandomForestClassifier(**_SETTINGS).get_params()
             and len(getattr(estimator, "estimators_", [])) == 200, "Candidate RF settings/tree count differ")
    return estimator, metadata


def load_import_candidate(path: Path) -> dict:
    """Load a locally trusted artifact and matching JSON; joblib can execute pickle code."""
    path = Path(path)
    try:
        bundle = joblib.load(path)
        sidecar = json.loads(path.with_suffix(".json").read_text(encoding="utf-8-sig"))
    except Exception as error:
        raise ValueError("Cannot read the locally trusted import candidate artifact/sidecar") from error
    _, metadata = _validate_bundle(bundle)
    _require(metadata == sidecar, "Candidate metadata differs from its JSON sidecar")
    return bundle


def _measured_vector(measured):
    _require(isinstance(measured, dict) and measured.get("status") == "ok"
             and measured.get("schema_version") == BASE_SCHEMA_VERSION, "Expected successful core PE measurements")
    digest, features = measured.get("sha256"), measured.get("features")
    _require(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest), "Invalid measured SHA-256")
    _require(isinstance(features, dict) and set(features) == set(FEATURE_NAMES), "Expected exactly the 21 core features")
    try:
        vector = [float(features[name]) for name in FEATURE_NAMES]
    except (TypeError, ValueError, OverflowError) as error:
        raise ValueError("Core features must be numeric") from error
    _require(all(math.isfinite(value) for value in vector), "Core features must be finite")
    counts = [vector[FEATURE_NAMES.index(name)] for name in ("so_dll", "so_import")]
    _require(all(value >= 0 and value.is_integer() for value in counts), "Invalid measured DLL/import counts")
    return vector, digest, [int(value) for value in counts]


def _read_verified_sample(sample, digest):
    try:
        info = sample.stat()
        _require(stat.S_ISREG(info.st_mode), "Sample must be a regular file")
        _require(info.st_size <= MAX_FILE_BYTES, "Sample exceeds the 20 MiB limit")
        with sample.open("rb") as stream:
            raw = stream.read(MAX_FILE_BYTES + 1)
    except OSError as error:
        raise ValueError("Cannot read the selected PE sample") from error
    _require(len(raw) <= MAX_FILE_BYTES, "Sample exceeds the 20 MiB limit")
    _require(sha256(raw).hexdigest() == digest, "Sample SHA-256 differs from the measured PE")
    return raw


def _extract_import_tokens(raw, expected_dlls, expected_imports):
    """Same ordinary named-import identities as encoder v1, from verified bytes only."""
    tokens = set()
    try:
        with pefile.PE(data=raw, fast_load=True) as pe:
            index = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]
            entries = pe.OPTIONAL_HEADER.DATA_DIRECTORY
            header = b""
            if index < len(entries) and entries[index].VirtualAddress:
                header = pe.get_data(entries[index].VirtualAddress, 20)
                _require(len(header) == 20, "Truncated import directory header")
            pe.parse_data_directories(directories=[index])
            dlls = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
            failures = ('Corrupt header "', "Error parsing the import directory", "Too many errors parsing the import directory",
                        "Damaged Import Table information", "Excessive number of imports")
            _require(not ((any(header) and not dlls) or any(warning.startswith(failures) for warning in pe.get_warnings())),
                     "Incomplete import directory parse")
            _require(len(dlls) == expected_dlls and sum(len(dll.imports) for dll in dlls) == expected_imports,
                     "Parsed DLL/import counts differ from the core measurements")
            for dll in dlls:
                name = dll.dll.decode("ascii", errors="strict").lower()
                _require(name and all(33 <= ord(char) <= 126 for char in name), "Invalid ASCII import DLL identity")
                tokens.add(f"dll:{name}")
                for entry in dll.imports:
                    if entry.name is None:
                        _require(isinstance(entry.ordinal, int), "Import entry has neither a named API nor a valid ordinal")
                        continue
                    api = entry.name.decode("ascii", errors="strict")
                    _require(api and all(33 <= ord(char) <= 126 for char in api), "Invalid ASCII named API identity")
                    tokens.add(f"api:{name}!{api}")
    except (pefile.PEFormatError, UnicodeError, AttributeError, TypeError, IndexError, struct.error) as error:
        raise ValueError("Cannot completely parse ASCII import identities") from error
    return tokens


def predict_import_candidate(bundle: dict, sample: Path, measured: dict) -> dict:
    """Score one verified sample with the stored vocabulary; never fit or expose training data."""
    estimator, metadata = _validate_bundle(bundle)
    vector, digest, (dll_count, import_count) = _measured_vector(measured)
    raw = _read_verified_sample(Path(sample), digest)  # Must precede every pefile parse.
    _require(vector[FEATURE_NAMES.index("kich_thuoc")] == len(raw), "Measured PE size differs from the verified buffer")
    tokens = _extract_import_tokens(raw, dll_count, import_count)
    vocabulary = metadata["import_vocabulary"]
    vector.extend(int(item["token"] in tokens) for item in vocabulary)
    score = float(estimator.predict_proba([vector])[0, list(estimator.classes_).index(1)])
    _require(math.isfinite(score) and 0 <= score <= 1, "Candidate returned an invalid probability")
    return {"rf_score": score, "binary_prediction": int(score >= 0.5), "model_id": metadata["model_id"],
            "schema_version": CANDIDATE_SCHEMA, "domain": metadata["domain"], "status": metadata["status"],
            "feature_count": len(metadata["feature_names"]), "import_feature_count": len(vocabulary)}
