import csv
import json
import subprocess
import sys
from hashlib import sha256

import pytest

from helpers import make_pe


def cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "agent_rf", *map(str, args)],
        capture_output=True, text=True, encoding="utf-8", timeout=60, shell=False,
    )


def test_help_lists_lab_commands():
    result = cli("--help")
    assert result.returncode == 0, result.stderr
    for command in ("inventory-archive", "split", "extract", "train", "evaluate", "analyze", "demo"):
        assert command in result.stdout


def test_demo_offline_builds_reports_with_real_fixture_prediction(tmp_path):
    result = cli("demo", "--output", tmp_path)
    assert result.returncode == 0, result.stderr
    assert "functional smoke test only" in result.stdout
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert report["domain"] == "synthetic_fixture"
    assert report["backend"] == "fixture_backend"
    assert report["prediction"]["domain"] == "synthetic_fixture"
    assert 0 <= report["prediction"]["rf_score"] <= 1
    assert report["status"] == "completed"
    assert report["claims"][0]["evidence_ids"]
    fixture = tmp_path / "synthetic_fixture.exe"
    assert fixture.is_file()
    result = cli("demo", "--output", tmp_path)
    assert result.returncode != 0
    assert "empty" in result.stderr.lower()
    assert json.loads((tmp_path / "report.json").read_text(encoding="utf-8")) == report


def test_split_extract_dev_and_guard_holdout(tmp_path):
    sample_dir = tmp_path / "samples"
    sample_dir.mkdir()
    manifest = tmp_path / "manifest.csv"
    split, output, evidence = (tmp_path / name for name in ("split.csv", "features.csv", "evidence.jsonl"))
    rows = []
    for index, (label, generation) in enumerate((("1", "g1"), ("1", "g2"), ("0", "lab"), ("0", "lab"))):
        sample = sample_dir / f"sample_{index}.exe"
        content = make_pe() + bytes([index])
        # No g2 file exists: dev extraction must not try to open the holdout.
        if generation != "g2":
            sample.write_bytes(content)
        rows.append({
            "sample_id": f"record_{index}", "relative_path": sample.name,
            "sha256": sha256(content).hexdigest(), "label": label, "generation": generation,
            "origin_id": f"origin_{index}", "reviewer": "fixture", "source": "fixture",
            "label_status": "approved", "label_evidence": "synthetic", "domain": "synthetic_fixture",
        })
    with manifest.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    result = cli("split", "--manifest", manifest, "--output", split)
    assert result.returncode == 0, result.stderr
    args = ("extract", "--manifest", manifest, "--split", split, "--data-root", sample_dir,
            "--output", output, "--evidence", evidence)
    result = cli(*args)
    assert result.returncode == 0, result.stderr
    evidence_rows = [json.loads(line) for line in evidence.read_text(encoding="utf-8").splitlines()]
    assert len(evidence_rows) == 2
    assert all(entry["status"] == "ok" for entry in evidence_rows)
    assert all(entry["sample_id"] != "record_1" for entry in evidence_rows)
    assert "record_1" not in output.read_text(encoding="utf-8")
    result = cli(*args, "--role", "test", "--include-test")
    assert result.returncode != 0
    assert "frozen" in result.stderr.lower()

    model, frozen = (tmp_path / name for name in ("model.joblib", "frozen.json"))
    result = cli("train", "--features", output, "--split", split, "--output", model,
                 "--domain", "synthetic_fixture")
    assert result.returncode == 0, result.stderr
    result = cli("freeze", "--model", model, "--split", split, "--output", frozen)
    assert result.returncode == 0, result.stderr
    test_csv, test_evidence = (tmp_path / name for name in ("test.csv", "test.jsonl"))
    (sample_dir / "sample_1.exe").write_bytes(make_pe() + bytes([1]))
    holdout = (
        "extract", "--manifest", manifest, "--split", split, "--data-root", sample_dir,
        "--output", test_csv, "--evidence", test_evidence, "--role", "test",
        "--include-test", "--frozen", frozen, "--model", model,
    )
    result = cli(*holdout)
    assert result.returncode == 0, result.stderr
    metrics = tmp_path / "evaluation.json"
    result = cli("evaluate", "--features", test_csv, "--split", split, "--model", model,
                 "--frozen", frozen, "--output", metrics)
    assert result.returncode == 0, result.stderr
    saved = json.loads(metrics.read_text(encoding="utf-8"))
    assert saved["role"] == "test"
    assert saved["counts"]["scored"] == 2
    assert "record_1" in {row["sample_id"] for row in saved["predictions"]}
    with split.open("ab") as stream:
        stream.write(b"\n")
    result = cli(*holdout)
    assert result.returncode != 0
    assert "changed" in result.stderr.lower()


def test_analyze_rejects_sample_outside_lab_root(tmp_path):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(make_pe())
    root = tmp_path / "lab"
    root.mkdir()
    result = cli("analyze", "--sample", sample, "--data-root", root,
                 "--model", tmp_path / "missing.joblib", "--output", tmp_path / "reports")
    assert result.returncode != 0
    assert "outside" in result.stderr.lower()


def write_manifest(path, rows):
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


@pytest.fixture
def e2_workspace(tmp_path):
    from agent_rf.cli import main

    samples = tmp_path / "samples"
    samples.mkdir()
    rows = []
    groups = [("1", "g1", "g1-a"), ("1", "g1", "g1-b"), ("1", "g2", "g2")]
    groups += [("0", "lab", "benign-a")] * 2 + [("0", "lab", "benign-b")] * 2
    groups.append(("unknown", "lab", "excluded"))
    for index, (label, generation, origin) in enumerate(groups):
        sample = samples / f"sample_{index}.exe"
        content = make_pe() + bytes([index])
        sample.write_bytes(content)
        rows.append({
            "sample_id": f"record_{index}", "relative_path": sample.name,
            "sha256": sha256(content).hexdigest(), "label": label, "generation": generation,
            "origin_id": origin, "reviewer": "fixture", "source": "fixture",
            "label_status": "approved", "label_evidence": "synthetic", "domain": "synthetic_fixture",
        })
    manifest, split = (tmp_path / name for name in ("manifest.csv", "split.csv"))
    write_manifest(manifest, rows)
    assert main(["split", "--manifest", str(manifest), "--output", str(split)]) == 0
    return rows, manifest, split, samples


def extract_args(manifest, split, samples, output, evidence):
    return list(map(str, ["extract", "--manifest", manifest, "--split", split, "--data-root", samples,
                         "--output", output, "--evidence", evidence]))


def test_freeze_rejects_changed_canonical_split(tmp_path, e2_workspace, capsys):
    from agent_rf.cli import main
    from agent_rf.dataset import load_manifest, plan_e2

    rows, manifest, split, samples = e2_workspace
    features, evidence, artifact = (tmp_path / name for name in ("features.csv", "evidence.jsonl", "rf.joblib"))
    assert main(extract_args(manifest, split, samples, features, evidence)) == 0
    assert main(list(map(str, ["train", "--features", features, "--split", split, "--output", artifact]))) == 0
    indexed = load_manifest(split)
    dev_negative = next(row["sample_id"] for row in indexed if row["split_role"] == "dev" and row["label"] == "0")
    test_negative = next(row["sample_id"] for row in indexed if row["split_role"] == "test" and row["label"] == "0")
    holdout = next(row["sample_id"] for row in indexed if row["generation"] == "g2")
    modified, frozen = (tmp_path / name for name in ("modified.csv", "frozen.json"))
    args = list(map(str, ["freeze", "--model", artifact, "--split", modified, "--output", frozen]))
    variants = [
        [dict(row, label="1", generation="g1") if row["sample_id"] == dev_negative else row for row in rows],
        [dict(row, label="1", generation="g2") if row["sample_id"] == test_negative else row for row in rows],
        [dict(row, sample_id="replacement_g2") if row["sample_id"] == holdout else row for row in rows],
        [dict(row, sha256="af" * 32) if row["sample_id"] == holdout else row for row in rows],
    ]
    for variant in variants:
        write_manifest(modified, plan_e2(variant))
        assert main(args) != 0
        assert "training split" in capsys.readouterr().err
        assert not frozen.exists()
    write_manifest(modified, list(reversed(indexed)))
    assert main(args) == 0


@pytest.mark.parametrize("role", ["test", "excluded"])
@pytest.mark.parametrize("destination", ["features", "evidence"])
def test_dev_outputs_cannot_overwrite_other_registered_samples(tmp_path, e2_workspace, role, destination, capsys):
    from agent_rf.cli import main
    from agent_rf.dataset import load_manifest

    _, manifest, split, samples = e2_workspace
    row = next(row for row in load_manifest(split) if row["split_role"] == role)
    protected = samples / row["relative_path"]
    original = protected.read_bytes()
    output = protected if destination == "features" else tmp_path / "features.csv"
    evidence = protected if destination == "evidence" else tmp_path / "evidence.jsonl"
    assert main(extract_args(manifest, split, samples, output, evidence)) != 0
    assert "distinct" in capsys.readouterr().err
    assert protected.read_bytes() == original


def test_extract_verifies_digest_before_pe_parser(tmp_path, e2_workspace, monkeypatch):
    from agent_rf.cli import main
    from agent_rf.features import pefile

    _, manifest, split, samples = e2_workspace
    tampered = samples / "sample_0.exe"
    changed = make_pe() + b"Changed since approval"
    tampered.write_bytes(changed)
    original_parser = pefile.PE.__init__

    def reject_unapproved_buffer(*args, **kwargs):
        assert kwargs["data"] != changed, "unapproved bytes reached pefile"
        return original_parser(*args, **kwargs)

    monkeypatch.setattr(pefile.PE, "__init__", reject_unapproved_buffer)
    output, evidence = (tmp_path / name for name in ("features.csv", "evidence.jsonl"))
    assert main(extract_args(manifest, split, samples, output, evidence)) == 1
    records = [json.loads(line) for line in evidence.read_text(encoding="utf-8").splitlines()]
    record = next(row for row in records if row["sample_id"] == "record_0")
    assert record["status"] == "hash_mismatch"
    assert record["sha256"] == sha256(changed).hexdigest()
    assert "features" not in record
    assert "record_0" not in output.read_text(encoding="utf-8")


@pytest.mark.parametrize("command,filename", [("train", "rf.joblib"), ("cross-validate", "cv.json")])
def test_cli_preserves_synthetic_provenance_by_default(tmp_path, e2_workspace, command, filename):
    from agent_rf.cli import main

    _, manifest, split, samples = e2_workspace
    features, evidence, output = (tmp_path / name for name in ("features.csv", "evidence.jsonl", filename))
    assert main(extract_args(manifest, split, samples, features, evidence)) == 0
    args = list(map(str, [command, "--features", features, "--split", split, "--output"]))
    assert main([*args, str(output)]) == 0
    assert json.loads(output.with_suffix(".json").read_text(encoding="utf-8"))["domain"] == "synthetic_fixture"
    conflict = tmp_path / f"conflicting_{filename}"
    assert main([*args, str(conflict), "--domain", "course_lab"]) != 0
    assert not conflict.exists()
