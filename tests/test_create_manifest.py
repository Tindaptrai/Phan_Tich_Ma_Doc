import csv
import hashlib
import json
import runpy
from pathlib import Path

import pytest

from agent_rf.dataset import load_manifest


def creator():
    script = Path(__file__).resolve().parents[1] / "scripts" / "create_manifest.py"
    return runpy.run_path(str(script))["create_manifest"]


def inventory(tmp_path):
    reference = tmp_path / "reference.csv"
    reference.write_text(
        "archive_member,size,generation,suggested_label\n"
        "bienthe_g1_01.exe,4,g1,1\n"
        "bienthe_g2_01.exe,4,g2,1\n"
        "lanhtinh_01.exe,4,benign_lab,0\n",
        encoding="utf-8",
    )
    return reference


def test_nested_inventory_hashes_without_approving_labels(tmp_path):
    source = tmp_path / "samples"
    nested = source / "extracted"
    nested.mkdir(parents=True)
    for name, raw in (
        ("bienthe_g1_01.exe", b"g1!!"),
        ("bienthe_g2_01.exe", b"g2!!"),
        ("lanhtinh_01.exe", b"ok!!"),
    ):
        (nested / name).write_bytes(raw)
    (nested / "notes.txt").write_text("not an input")
    output = tmp_path / "intake"
    result = creator()(source, output, inventory(tmp_path))
    rows = load_manifest(output / "manifest.draft.csv")
    assert len(rows) == 3
    assert {row["label"] for row in rows} == {"unknown"}
    assert {row["label_status"] for row in rows} == {"pending_review"}
    assert {row["generation"] for row in rows} == {"unknown"}
    assert len({row["origin_id"] for row in rows}) == 1
    assert all(row["reviewer"] == row["label_evidence"] == "" for row in rows)
    assert {row["suggested_generation"] for row in rows} == {"g1", "g2", "benign_lab"}
    for row in rows:
        assert row["relative_path"].startswith("extracted/")
        assert row["sha256"] == hashlib.sha256((source / row["relative_path"]).read_bytes()).hexdigest()
    assert result["files_found"] == result["unique_hashes"] == 3
    assert json.loads((output / "summary.json").read_text())["missing_reference_names"] == []


def test_duplicate_bytes_are_reported_without_deleting_samples(tmp_path):
    source = tmp_path / "samples"
    source.mkdir()
    (source / "a.exe").write_bytes(b"same bytes")
    (source / "b.exe").write_bytes(b"same bytes")
    output = tmp_path / "intake"
    result = creator()(source, output, inventory(tmp_path))
    assert len(load_manifest(output / "manifest.draft.csv")) == 1
    with (output / "duplicates.csv").open(encoding="utf-8-sig", newline="") as stream:
        aliases = list(csv.DictReader(stream))
    assert len(aliases) == 1
    assert aliases[0]["relative_path"] == "b.exe"
    assert aliases[0]["duplicate_of"] == "a.exe"
    assert result["duplicate_copies"] == 1
    assert (source / "a.exe").read_bytes() == (source / "b.exe").read_bytes() == b"same bytes"


def test_outputs_cannot_be_written_inside_the_samples_tree(tmp_path):
    source = tmp_path / "samples"
    source.mkdir()
    (source / "a.exe").write_bytes(b"unexecuted fixture")
    with pytest.raises(ValueError, match="outside"):
        creator()(source, source / "metadata", inventory(tmp_path))
    assert not (source / "metadata").exists()
