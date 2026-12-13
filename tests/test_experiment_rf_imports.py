"""Parser-only PE fixtures; no course samples, system files, or tools are used."""

import csv
import hashlib
import importlib.util
import json
from pathlib import Path
from struct import pack_into

import numpy as np
import pytest

from agent_rf import model
from agent_rf.features import FEATURE_NAMES, SCHEMA_VERSION, extract_features
from helpers import make_pe


def _experiment():
    path = Path(__file__).parents[1] / "scripts" / "experiment_rf_imports.py"
    assert path.is_file(), "The bounded import experiment has not been implemented"
    spec = importlib.util.spec_from_file_location("experiment_rf_imports", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _csv(path, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def test_import_identity_ignores_ordinals_overlay_labels_and_sample_names():
    module = _experiment()
    raw = make_pe().replace(b"fixture.dll", b"FiXtUrE.DlL")
    tokens = module.extract_import_tokens(raw, expected_dlls=1, expected_imports=19)
    assert "dll:fixture.dll" in tokens
    assert "api:fixture.dll!CreateFileW" in tokens
    assert "api:fixture.dll!CreateFileA" not in tokens
    assert len(tokens) == 19  # DLL + 18 named APIs; ordinal #7 contributes no API identity.
    assert tokens == module.extract_import_tokens(
        raw + b"\0sample_id=p1 label=1 reviewer=teacher benign_lab.exe\0",
        expected_dlls=1, expected_imports=19,
    )
    with pytest.raises(ValueError, match="count"):
        module.extract_import_tokens(raw, expected_dlls=1, expected_imports=18)


def test_vocabulary_uses_only_training_df_removes_constants_and_caps_deterministically():
    module = _experiment()
    training = [{"common", "api:a!A"}, {"common", "api:a!A", "api:a!B"},
                {"common", "api:a!B"}, {"common", "singleton"}]
    vocabulary = module.fit_vocabulary(training)
    assert vocabulary == [{"token": "api:a!A", "df": 2}, {"token": "api:a!B", "df": 2}]
    matrix, coverage = module.encode_imports([{"api:a!A", "validation_only"}, set()], vocabulary)
    np.testing.assert_array_equal(matrix, [[1, 0], [0, 0]])
    assert coverage["token_occurrences"] == 2
    assert coverage["known_token_occurrences"] == 1
    assert coverage["oov_token_occurrences"] == 1
    assert coverage["known_fraction"] == 0.5
    assert vocabulary == module.fit_vocabulary(training)
    many = {f"api:a!Token{number:03}" for number in range(70)}
    capped = module.fit_vocabulary([many | {"frequent"}, many | {"frequent"}, {"frequent"}, set()])
    assert capped == [{"token": "frequent", "df": 3}] + [
        {"token": f"api:a!Token{number:03}", "df": 2} for number in range(63)
    ]


def test_import_parse_failure_cannot_be_encoded_as_a_valid_empty_table():
    raw = bytearray(make_pe())
    pack_into("<II", raw, 0x100, 0x5000, 40)
    with pytest.raises(ValueError, match="import"):
        _experiment().extract_import_tokens(raw, expected_dlls=0, expected_imports=0)


@pytest.fixture
def pe_baseline(tmp_path):
    root = tmp_path / "sources"
    root.mkdir()
    rows, features = [], []
    for index in range(140):
        label, role = int(index % 3 == 0), "dev" if index < 45 else "test"
        relative = f"{'dev' if role == 'dev' else 'never-created-heldout'}/numeric-{index:03}.pe"
        digest = f"{index + 1:064x}"
        if role == "dev":
            path = root / relative
            path.parent.mkdir(exist_ok=True)
            raw = make_pe().replace(b"NotSleep0", b"FamilyApi" if label else b"SafeApi00")
            path.write_bytes(raw + hashlib.sha256(str(index).encode()).digest())
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            measured = extract_features(path, expected_sha256=digest)
            assert measured["status"] == "ok", measured["error"]
            features.append({"sample_id": f"numeric-{index:03}", "sha256": digest,
                             "domain": "synthetic_lab" if label else "benign_lab", "split_role": "dev",
                             "schema_version": SCHEMA_VERSION, **measured["features"]})
        rows.append({"sample_id": f"numeric-{index:03}", "sha256": digest, "relative_path": relative,
                     "source": "synthetic_fixture", "domain": "synthetic_lab" if label else "benign_lab",
                     "label": str(label), "label_evidence": "parser-only generated PE fixture",
                     "label_status": "approved", "reviewer": "unit test", "origin_id": f"origin-{index}",
                     "generation": "g1" if label else "benign_lab", "split_role": role})
    feature_path, split_path, baseline = tmp_path / "dev.csv", tmp_path / "split.csv", tmp_path / "baseline"
    baseline.mkdir()
    _csv(feature_path, list(reversed(features)))
    _csv(split_path, rows)
    cv = model.cross_validate_dev(features, rows, folds=3, domain="course_lab")
    fingerprint = model.split_fingerprint(rows)
    metadata = {"model_id": "parser-fixture-baseline", "domain": "course_lab",
                "schema_version": SCHEMA_VERSION, "feature_names": list(FEATURE_NAMES),
                "train_sample_ids": [row["sample_id"] for row in rows[:45]],
                "train_sha256": [row["sha256"] for row in rows[:45]], "split_hash": fingerprint,
                "settings": {"n_estimators": 200, "random_state": 198, "n_jobs": 2},
                "excluded_dev_missing_features": []}
    audit = {"input_hashes": {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                              for path in (feature_path, split_path)},
             "dev_ids": sorted(row["sample_id"] for row in rows[:45]), "split_fingerprint": fingerprint}
    for name, value in (("input_audit.json", audit), ("rf.json", metadata), ("dev_cv.json", cv),
                        ("baseline_summary.json", {"domain": "course_lab", "cv_metrics": cv["metrics"]})):
        _json(baseline / name, value)
    return feature_path, split_path, baseline, root, tmp_path / "report", rows, cv


def test_report_reproduces_mixed_domain_baseline_and_audits_every_fold_without_opening_heldout(pe_baseline):
    features, split, baseline, root, output, rows, cv = pe_baseline
    originals = {path: path.read_bytes() for path in (features, split, *baseline.iterdir(), *root.glob("dev/*"))}
    result = _experiment().run_import_experiment(features, split, baseline, root, output)
    assert result["domain"] == "course_lab"
    assert result["baseline_reproduced"] is True
    assert result["baseline_metrics"] == cv["metrics"]
    assert result["representations"] == ["baseline21", "baseline21_import_presence"]
    assert len(result["source_audit"]) == 45
    assert result["report_counts"] == {"candidate_scores": 8, "outer_selections": 3, "paired_oof": 45}
    assert "optimistic" in result["full_dev_selection"]["interpretation"]
    assert any("adaptive" in warning for warning in result["warnings"])
    assert result["promising_gate"]["passed"] == (
        result["nested_metrics"]["f1"] > cv["metrics"]["f1"]
        and result["nested_metrics"]["tp"] >= cv["metrics"]["tp"]
        and result["nested_metrics"]["fp"] <= cv["metrics"]["fp"])
    seen = []
    by_id = {row["sample_id"]: row for row in rows[:45]}
    for outer in result["outer_selections"]:
        train, validation = set(outer["train_ids"]), set(outer["validation_ids"])
        assert len(train) == 30 and len(validation) == 15 and train.isdisjoint(validation)
        seen.extend(validation)
        for fit in outer["inner_folds"] + [outer["outer_encoding"]]:
            fitting, scored = set(fit["train_ids"]), set(fit["validation_ids"])
            assert fitting.isdisjoint(scored)
            assert fit["vocabulary_size"] <= 64
            assert all(2 <= item["df"] < len(fitting) for item in fit["vocabulary"])
            assert all(item["token"].startswith(("api:", "dll:")) for item in fit["vocabulary"])
            # The class-specific imported name independently establishes the training-only DF.
            for item in fit["vocabulary"]:
                if item["token"] == "api:fixture.dll!FamilyApi":
                    assert item["df"] == sum(by_id[sample_id]["label"] == "1" for sample_id in fitting)
            if fit is not outer["outer_encoding"]:
                assert fitting | scored == train
                assert (fitting | scored).isdisjoint(validation)
    assert len(seen) == len(set(seen)) == 45
    with (output / "paired_oof.csv").open(encoding="utf-8-sig", newline="") as stream:
        paired = list(csv.DictReader(stream))
    assert len(paired) == 45
    saved = {row["sample_id"]: row for row in cv["predictions"]}
    for row in paired:
        assert float(row["baseline_score"]) == pytest.approx(saved[row["sample_id"]]["rf_score"], abs=1e-12)
    assert all(path.read_bytes() == content for path, content in originals.items())
    assert not (root / "never-created-heldout").exists()
    assert {path.suffix for path in output.iterdir()} <= {".json", ".csv"}
    assert json.loads((output / "import_experiment_summary.json").read_text()) == result


@pytest.mark.parametrize("problem", ["heldout_features", "heldout_candidate", "changed_source", "bad_imports", "late_change"])
def test_experiment_rejects_unapproved_or_changed_observations_before_publication(pe_baseline, problem, monkeypatch):
    features, split, baseline, root, output, rows, _ = pe_baseline
    module = _experiment()
    first = root / rows[0]["relative_path"]
    if problem == "heldout_candidate":
        with pytest.raises(ValueError, match="DEV"):
            module._source_path(root, rows[45])
        assert not output.exists()
        return
    if problem == "heldout_features":
        with features.open(newline="") as stream:
            vectors = list(csv.DictReader(stream))
        vectors[0]["sample_id"], vectors[0]["split_role"] = rows[45]["sample_id"], "test"
        _csv(features, vectors)
        audit = json.loads((baseline / "input_audit.json").read_text())
        audit["input_hashes"][str(features)] = hashlib.sha256(features.read_bytes()).hexdigest()
        _json(baseline / "input_audit.json", audit)
    elif problem == "changed_source":
        first.write_bytes(first.read_bytes() + b"changed")
    elif problem == "bad_imports":
        raw = bytearray(first.read_bytes())
        pack_into("<II", raw, 0x100, 0x5000, 40)
        first.write_bytes(raw)
        rows[0]["sha256"] = hashlib.sha256(raw).hexdigest()
        _csv(split, rows)
        with features.open(newline="") as stream:
            vectors = list(csv.DictReader(stream))
        next(row for row in vectors if row["sample_id"] == rows[0]["sample_id"])["sha256"] = rows[0]["sha256"]
        _csv(features, vectors)
        fingerprint = model.split_fingerprint(rows)
        audit = json.loads((baseline / "input_audit.json").read_text())
        audit["split_fingerprint"] = fingerprint
        audit["input_hashes"] = {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in (features, split)}
        _json(baseline / "input_audit.json", audit)
        metadata = json.loads((baseline / "rf.json").read_text())
        metadata["split_hash"], metadata["train_sha256"][0] = fingerprint, rows[0]["sha256"]
        _json(baseline / "rf.json", metadata)
    else:
        write = module._write_csv
        def change_after_staging(*args):
            write(*args)
            first.write_bytes(first.read_bytes() + b"late mutation")
        monkeypatch.setattr(module, "_write_csv", change_after_staging)
    with pytest.raises(ValueError):
        module.run_import_experiment(features, split, baseline, root, output)
    assert not output.exists()
