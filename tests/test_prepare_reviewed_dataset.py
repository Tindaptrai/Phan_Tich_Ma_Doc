"""Harmless byte fixtures test preparation; fake audits prove no signatures."""

import csv
import hashlib
import json
import runpy
from collections import Counter
from pathlib import Path

import pytest

from agent_rf.dataset import load_manifest
from agent_rf.model import split_fingerprint


def write_csv(path, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


@pytest.fixture
def intake(tmp_path):
    course = tmp_path / "course"
    windows = tmp_path / "Windows"
    system32 = windows / "System32"
    (course / "extracted").mkdir(parents=True)
    system32.mkdir(parents=True)
    drafts, references, controls = [], [], []
    for generation, count, label in (("g1", 15, "1"), ("g2", 15, "1"), ("benign_lab", 30, "0")):
        prefix = {"g1": "bienthe_g1", "g2": "bienthe_g2", "benign_lab": "lanhtinh"}[generation]
        for number in range(count):
            name = f"{prefix}_{number:02}.exe"
            raw = f"harmless course fixture {name}".encode()
            (course / "extracted" / name).write_bytes(raw)
            digest = hashlib.sha256(raw).hexdigest()
            references.append({"archive_member": f"teacher/{name}", "size": len(raw),
                               "generation": generation, "suggested_label": label})
            drafts.append({
                "sample_id": "s-" + digest, "sha256": digest,
                "relative_path": f"extracted/{name}", "size": len(raw),
                "source": "user_extracted_buoi02_unverified", "domain": "course_lab",
                "label": "unknown", "label_evidence": "", "label_status": "pending_review",
                "reviewer": "", "origin_id": "course_buoi02_unreviewed", "generation": "unknown",
                # Deliberately false hints must never determine approved labels.
                "suggested_label": "0" if label == "1" else "1", "suggested_generation": "wrong",
            })
    for number in range(80):
        path = system32 / f"control_{number:02}.exe"
        raw = f"harmless Windows fixture {number}".encode()
        path.write_bytes(raw)
        controls.append({
            "source_path": str(path), "sha256": hashlib.sha256(raw).hexdigest(),
            "file_size": len(raw), "signature_status": "Valid",
            "signer_subject": "CN=Windows Fixture, O=Microsoft Corporation, C=US",
            "signer_thumbprint": "A" * 40,
        })
    draft = tmp_path / "manifest.draft.csv"
    reference = tmp_path / "reference.csv"
    audit_path = tmp_path / "controls.json"
    audit = {"collection": {
        "windows_root": str(windows), "system32_root": str(system32),
        "os_caption": "Windows fixture", "os_version": "10.0.fixture", "os_build": "19045",
        "collected_at_utc": "2026-11-22T12:00:00Z",
        "teacher_zip_original_user_confirmed": True,
        "vm_no_suspected_exe_executed_user_confirmed": True,
    }, "files": controls}
    write_csv(draft, drafts)
    write_csv(reference, references)
    audit_path.write_text(json.dumps(audit), encoding="utf-8-sig")
    return {"draft": draft, "reference": reference, "course": course,
            "audit_path": audit_path, "audit": audit, "drafts": drafts,
            "references": references, "output": tmp_path / "prepared"}


def prepare(case, **changes):
    function = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                                  "scripts" / "prepare_reviewed_dataset.py"))["prepare_dataset"]
    arguments = {"draft_path": case["draft"], "reference_path": case["reference"],
                 "course_root": case["course"], "controls_json_path": case["audit_path"],
                 "output_root": case["output"], "reviewer": r"FLARE\Admin"}
    arguments.update(changes)
    return function(**arguments)


def save_audit(case):
    case["audit_path"].write_text(json.dumps(case["audit"]), encoding="utf-8-sig")


def assert_not_reviewed(case):
    assert not (case["output"] / "manifest.reviewed.csv").exists()
    assert not (case["output"] / "e2_split.csv").exists()
    assert not (case["output"] / "summary.json").exists()


def test_prepares_verified_copies_and_disjoint_benign_origins(intake):
    originals = {path: path.read_bytes() for root in (intake["course"], intake["audit_path"].parent / "Windows")
                 for path in root.rglob("*.exe")}
    draft_bytes = intake["draft"].read_bytes()

    result = prepare(intake)

    output = intake["output"]
    rows = load_manifest(output / "manifest.reviewed.csv")
    split = load_manifest(output / "e2_split.csv")
    assert len(rows) == 140
    assert Counter(row["label"] for row in rows) == {"1": 30, "0": 110}
    assert Counter(row["domain"] for row in rows) == {"synthetic_lab": 30, "benign_lab": 30, "windows_baseline": 80}
    assert {row["label_status"] for row in rows} == {"approved"}
    assert {row["reviewer"] for row in rows} == {r"FLARE\Admin"}
    assert all(row["reviewed_at_utc"].endswith("Z") and row["label_evidence"] for row in rows)
    assert {row["independent_review_status"] for row in rows} == {"pending"}
    assert Counter(row["origin_id"] for row in rows) == {
        "course_buoi02_positive_family": 30, "course_buoi02_mingw_benign": 30, "windows_vm_build_19045": 80}
    assert {row["split_role"] for row in split if row["generation"] == "g1"} == {"dev"}
    assert {row["split_role"] for row in split if row["generation"] == "g2"} == {"test"}
    benign_origins = {role: {row["origin_id"] for row in split if row["label"] == "0" and row["split_role"] == role}
                      for role in ("dev", "test")}
    assert benign_origins["dev"] and benign_origins["test"]
    assert benign_origins["dev"].isdisjoint(benign_origins["test"])
    assert result["split_fingerprint"] == split_fingerprint(split)
    assert result["total_samples"] == 140
    assert result["labels"] == {"1": 30, "0": 110}
    assert result["split_labels"] == {"dev": {"1": 15, "0": 30}, "test": {"1": 15, "0": 80}}
    assert result["split_domains"] == {
        "dev": {"synthetic_lab": 15, "benign_lab": 30},
        "test": {"synthetic_lab": 15, "windows_baseline": 80},
    }
    assert result["data_root"] == str(output.resolve())
    assert json.loads((output / "summary.json").read_text()) == result
    with (output / "source_mapping.csv").open(encoding="utf-8-sig", newline="") as stream:
        mapping = list(csv.DictReader(stream))
    assert len(mapping) == 140
    for record in mapping:
        copied = output / record["copied_relative_path"]
        assert copied.read_bytes() == originals[Path(record["original_path"])]
        assert hashlib.sha256(copied.read_bytes()).hexdigest() == record["sha256"]
    assert all((output / row["relative_path"]).is_file() for row in rows)
    provenance = json.loads((output / "provenance.json").read_text())
    assert provenance["draft_sha256"] == hashlib.sha256(draft_bytes).hexdigest()
    assert provenance["reference_sha256"] == hashlib.sha256(intake["reference"].read_bytes()).hexdigest()
    assert provenance["collection"] == intake["audit"]["collection"]
    assert intake["draft"].read_bytes() == draft_bytes
    assert all(path.read_bytes() == raw for path, raw in originals.items())


@pytest.mark.parametrize("mutation", ["course_hash", "course_size", "control_hash", "reference_size",
                                    "reference_group", "reference_count", "draft_count", "draft_label",
                                    "duplicate_control", "cross_course_duplicate", "control_count",
                                    "signature_status", "signer_organization", "signer_thumbprint",
                                    "attestation_zip", "attestation_vm", "timestamp", "unsafe_relative",
                                    "nested_control", "wrong_system32", "oversized_control", "relative_control"])
def test_rejects_unverified_or_changed_inputs_before_reviewed_artifacts(intake, mutation):
    files = intake["audit"]["files"]
    if mutation == "course_hash":
        (intake["course"] / intake["drafts"][0]["relative_path"]).write_bytes(b"changed")
    elif mutation == "course_size":
        intake["drafts"][0]["size"] += 1
    elif mutation == "control_hash":
        Path(files[-1]["source_path"]).write_bytes(b"changed")
    elif mutation == "reference_size":
        intake["references"][0]["size"] += 1
    elif mutation == "reference_group":
        intake["references"][0]["generation"] = "g2"
    elif mutation == "reference_count":
        intake["references"].pop()
    elif mutation == "draft_count":
        intake["drafts"].pop()
    elif mutation == "draft_label":
        intake["drafts"][0]["label"] = "1"
    elif mutation in {"duplicate_control", "cross_course_duplicate"}:
        source = Path(files[0]["source_path"]) if mutation == "duplicate_control" else intake["course"] / intake["drafts"][0]["relative_path"]
        raw = source.read_bytes()
        Path(files[-1]["source_path"]).write_bytes(raw)
        files[-1].update(sha256=hashlib.sha256(raw).hexdigest(), file_size=len(raw))
    elif mutation == "control_count":
        files.pop()
    elif mutation == "signature_status":
        files[0]["signature_status"] = "NotSigned"
    elif mutation == "signer_organization":
        files[0]["signer_subject"] = "CN=Microsoft Corporation, O=Untrusted Corporation"
    elif mutation == "signer_thumbprint":
        files[0]["signer_thumbprint"] = ""
    elif mutation.startswith("attestation_"):
        field = "teacher_zip_original_user_confirmed" if mutation == "attestation_zip" else "vm_no_suspected_exe_executed_user_confirmed"
        intake["audit"]["collection"][field] = "true"
    elif mutation == "timestamp":
        intake["audit"]["collection"]["collected_at_utc"] = "not a timestamp"
    elif mutation == "unsafe_relative":
        intake["drafts"][0]["relative_path"] = "../escaped.exe"
    elif mutation == "nested_control":
        nested = Path(files[0]["source_path"]).parent / "nested"
        nested.mkdir()
        moved = nested / "control.exe"
        moved.write_bytes(Path(files[0]["source_path"]).read_bytes())
        files[0]["source_path"] = str(moved)
    elif mutation == "wrong_system32":
        intake["audit"]["collection"]["system32_root"] = str(intake["course"])
    elif mutation == "oversized_control":
        files[0]["file_size"] = 20 * 1024 * 1024 + 1
    elif mutation == "relative_control":
        files[0]["source_path"] = "Windows/System32/control_00.exe"
    write_csv(intake["draft"], intake["drafts"])
    write_csv(intake["reference"], intake["references"])
    save_audit(intake)

    with pytest.raises((ValueError, OSError)):
        prepare(intake)
    assert_not_reviewed(intake)
    assert not intake["output"].exists()


@pytest.mark.parametrize("location", ["course_child", "windows_child", "existing", "source_ancestor"])
def test_rejects_unsafe_output_locations(intake, location):
    output = {"course_child": intake["course"] / "new", "windows_child": Path(intake["audit"]["collection"]["windows_root"]) / "new",
              "existing": intake["draft"].parent / "existing", "source_ancestor": intake["course"].parent}[location]
    if location == "existing":
        output.mkdir()
        (output / "keep.txt").write_text("preserved")
    with pytest.raises((ValueError, FileExistsError)):
        prepare(intake, output_root=output)
    if location == "existing":
        assert (output / "keep.txt").read_text() == "preserved"


def test_rejects_blank_reviewer(intake):
    with pytest.raises(ValueError):
        prepare(intake, reviewer=" ")
    assert_not_reviewed(intake)


def test_rejects_earlier_source_changed_while_later_files_copy(intake, monkeypatch):
    original_open = Path.open
    first_source = intake["course"] / intake["drafts"][0]["relative_path"]

    def open_with_late_change(path, mode="r", *args, **kwargs):
        if mode == "xb" and path.name == "control_79.exe":
            first_source.write_bytes(b"externally changed while other files copied")
        return original_open(path, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", open_with_late_change)
    with pytest.raises(ValueError, match="changed"):
        prepare(intake)
    assert_not_reviewed(intake)


def test_rejects_source_directory_symlink(intake):
    nested = intake["course"] / "extracted"
    real = intake["course"] / "real"
    nested.rename(real)
    try:
        nested.symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("Creating symlinks requires Windows developer mode or permission")
    with pytest.raises(ValueError):
        prepare(intake)
    assert_not_reviewed(intake)
