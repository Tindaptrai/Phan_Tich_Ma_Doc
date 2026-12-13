"""Copy an attested course lab and audited Windows baseline without executing PEs.

Authenticode verification belongs to the Windows collector. This helper validates
its records and rehashes the bytes; it does not independently verify signatures.
"""

import csv
import hashlib
import io
import json
import os
import re
import stat
import sys
from collections import Counter
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path

from agent_rf.dataset import _relative_parts, load_manifest, plan_e2
from agent_rf.model import split_fingerprint


_SHA256 = re.compile(r"[0-9a-f]{64}")
_MICROSOFT = re.compile(r'(?:^|,)\s*O\s*=\s*(?:"Microsoft Corporation"|Microsoft Corporation)\s*(?=,|$)', re.I)
_COURSE_NAME = re.compile(r"(bienthe_g[12]|lanhtinh)_[0-9]+\.exe", re.I)
_GROUP = {"bienthe_g1": ("g1", "1"), "bienthe_g2": ("g2", "1"), "lanhtinh": ("benign_lab", "0")}
_LIMIT = 20 * 1024 * 1024


def _safe_path(value, *, directory=False, missing=False):
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError(f"Expected an absolute path without parent traversal: {path}")
    for part in (*reversed(path.parents), path):
        try:
            info = part.lstat()
        except FileNotFoundError:
            if missing:
                continue
            raise
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError(f"Links and reparse points are forbidden: {part}")
        if part != path and not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"Expected a regular directory: {part}")
    if not missing and not (path.is_dir() if directory else path.is_file()):
        raise ValueError(f"Expected a regular {'directory' if directory else 'file'}: {path}")
    return path.resolve(strict=not missing)


def _identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def _stable_stream(path, stack):
    path = _safe_path(path)
    before = path.stat()
    stream = stack.enter_context(path.open("rb"))
    opened = os.fstat(stream.fileno())
    if not stat.S_ISREG(opened.st_mode) or _identity(before) != _identity(opened):
        raise ValueError(f"Source changed while opening: {path}")
    return stream, _identity(opened)


def _unchanged(path, stream, identity):
    _safe_path(path)
    if _identity(os.fstat(stream.fileno())) != identity or _identity(path.stat()) != identity:
        raise ValueError(f"Input changed during preparation: {path}")


def _input_bytes(path):
    with ExitStack() as stack:
        stream, identity = _stable_stream(path, stack)
        raw = stream.read()
        _unchanged(path, stream, identity)
    return raw


def _number(value, description):
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValueError(f"{description} must be a nonnegative integer")
    if isinstance(value, str) and not re.fullmatch(r"0|[1-9][0-9]*", value):
        raise ValueError(f"{description} must be a nonnegative integer")
    number = int(value)
    if number < 0:
        raise ValueError(f"{description} must be a nonnegative integer")
    return number


def _reference(raw):
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")), strict=True)
    required = {"archive_member", "size", "generation", "suggested_label"}
    if not required.issubset(reader.fieldnames or []) or len(set(reader.fieldnames)) != len(reader.fieldnames):
        raise ValueError("Reference requires unique archive_member, size, generation, suggested_label columns")
    expected = {}
    for row in reader:
        if None in row or any(value is None for value in row.values()):
            raise ValueError("Invalid reference CSV row")
        name = _relative_parts(row["archive_member"])[-1]
        key = name.casefold()
        match = _COURSE_NAME.fullmatch(name)
        if key in expected or not match:
            raise ValueError("Reference must contain unique recognized course EXE names")
        group = _GROUP[match[1].casefold()]
        if (row["generation"], row["suggested_label"]) != group:
            raise ValueError("Reference course name and teacher group disagree")
        expected[key] = {**row, "size": _number(row["size"], "Reference size")}
    if len(expected) != 60 or Counter(row["generation"] for row in expected.values()) != {"g1": 15, "g2": 15, "benign_lab": 30}:
        raise ValueError("Reference must contain exactly 15 g1, 15 g2 and 30 benign lab files")
    return expected


def _collection(audit):
    collection = audit.get("collection")
    if not isinstance(collection, dict):
        raise ValueError("Controls require collection metadata")
    for field in ("teacher_zip_original_user_confirmed", "vm_no_suspected_exe_executed_user_confirmed"):
        if collection.get(field) is not True:
            raise ValueError(f"Explicit user attestation required: {field}")
    for field in ("os_caption", "os_version", "os_build", "collected_at_utc"):
        if not isinstance(collection.get(field), str) or not collection[field].strip():
            raise ValueError(f"Missing collection field: {field}")
    if not re.fullmatch(r"[0-9]+", collection["os_build"]):
        raise ValueError("Windows build must be numeric")
    try:
        collected = datetime.fromisoformat(collection["collected_at_utc"].replace("Z", "+00:00"))
        if collected.utcoffset() != timezone.utc.utcoffset(collected):
            raise ValueError("Collection timestamp must be UTC")
    except (TypeError, ValueError) as error:
        raise ValueError("collected_at_utc must be an ISO UTC timestamp") from error
    windows = _safe_path(collection["windows_root"], directory=True)
    system32 = _safe_path(collection["system32_root"], directory=True)
    if system32.parent != windows or system32.name.casefold() != "system32":
        raise ValueError("system32_root must be the direct Windows/System32 directory")
    files = audit.get("files")
    if not isinstance(files, list) or len(files) != 80:
        raise ValueError("Exactly 80 Windows controls are required")
    return collection, windows, system32, files


def _write_csv(path, rows):
    with path.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")


def prepare_dataset(draft_path, reference_path, course_root, controls_json_path, output_root, reviewer):
    """Validate all evidence first, copy checked bytes, then publish reviewed CSVs."""
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ValueError("The actual guest account reviewer must be nonempty")
    reviewer = reviewer.strip()
    course = _safe_path(course_root, directory=True)
    inputs = [_safe_path(path) for path in (draft_path, reference_path, controls_json_path)]
    raw_inputs = [_input_bytes(path) for path in inputs]
    input_hashes = [hashlib.sha256(raw).hexdigest() for raw in raw_inputs]
    expected = _reference(raw_inputs[1])
    audit = json.loads(raw_inputs[2].decode("utf-8-sig"))
    if not isinstance(audit, dict):
        raise ValueError("Controls JSON must be an object")
    collection, windows, system32, controls = _collection(audit)
    output = _safe_path(output_root, missing=True)
    for source_root in (course, windows):
        if output.is_relative_to(source_root) or source_root.is_relative_to(output):
            raise ValueError("Output must be outside source trees and cannot be a source ancestor")
    if output.exists():
        raise FileExistsError(f"Use a fresh output directory: {output}")
    draft = load_manifest(inputs[0])
    if len(draft) != 60:
        raise ValueError("Draft must contain exactly 60 unique course samples")
    reviewed_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    rows, sources, seen_names, seen_hashes = [], [], set(), set()
    for row in draft:
        if row["label"] != "unknown" or row["label_status"] != "pending_review":
            raise ValueError("Draft labels must all be unknown/pending_review")
        path = _safe_path(course / row["relative_path"])
        key = path.name.casefold()
        ref = expected.get(key)
        if not path.is_relative_to(course) or key in seen_names or ref is None:
            raise ValueError("Course paths must match the unique teacher reference names")
        size = _number(row.get("size"), "Draft size")
        if size != ref["size"]:
            raise ValueError("Draft and reference sizes disagree")
        seen_names.add(key)
        positive = ref["suggested_label"] == "1"
        relative = "samples/course/" + row["relative_path"]
        rows.append({
            **{key: row[key] for key in ("sample_id", "sha256")}, "relative_path": relative,
            "source": "teacher_original_zip_user_attested",
            "domain": "synthetic_lab" if positive else "benign_lab", "label": ref["suggested_label"],
            "label_evidence": f"User confirmed these 60 EXEs came directly from the teacher's original ZIP; teacher reference {inputs[1].name} member {ref['archive_member']} matches name and size. "
                              + ("Course g1/g2 lab simulation; this is not real-malware ground truth." if positive else "Teacher reference identifies course benign MinGW lab sample."),
            "label_status": "approved", "reviewer": reviewer,
            "origin_id": "course_buoi02_positive_family" if positive else "course_buoi02_mingw_benign",
            "generation": ref["generation"], "size": str(size), "reviewed_at_utc": reviewed_at,
            "independent_review_status": "pending",
        })
        sources.append((path, relative, row["sha256"], size))
        seen_hashes.add(row["sha256"])
    if seen_names != set(expected):
        raise ValueError("Course inputs do not cover the complete teacher reference")
    seen_control_names = set()
    for control in controls:
        if not isinstance(control, dict):
            raise ValueError("Each Windows control must be an object")
        path = _safe_path(control["source_path"])
        digest = control.get("sha256")
        size = _number(control.get("file_size"), "Control file_size")
        if path.parent != system32 or path.suffix.casefold() != ".exe" or path.name.casefold() in seen_control_names:
            raise ValueError("Windows controls must be unique direct System32 EXE files")
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest) or digest in seen_hashes:
            raise ValueError("Invalid or duplicate SHA-256 across course and Windows controls")
        if size > _LIMIT or control.get("signature_status") != "Valid":
            raise ValueError("Windows controls must be Valid signed files no larger than 20 MiB")
        if not isinstance(control.get("signer_subject"), str) or not _MICROSOFT.search(control["signer_subject"]):
            raise ValueError("Windows signer organization must be Microsoft Corporation")
        if not isinstance(control.get("signer_thumbprint"), str) or not control["signer_thumbprint"].strip():
            raise ValueError("Windows signer thumbprint is required")
        relative = "samples/windows/" + path.name
        rows.append({
            "sample_id": "s-" + digest, "sha256": digest, "relative_path": relative,
            "source": "windows_vm_system32_authenticode_collector", "domain": "windows_baseline", "label": "0",
            "label_evidence": f"User confirmed no suspected EXE has run in this VM. Collector recorded Valid Authenticode, signer {control['signer_subject']}, thumbprint {control['signer_thumbprint']}; source {path}; bytes rehashed during preparation. Operational Windows baseline, not universal proof of benignness.",
            "label_status": "approved", "reviewer": reviewer, "origin_id": "windows_vm_build_" + collection["os_build"],
            "generation": "windows_baseline", "size": str(size), "reviewed_at_utc": reviewed_at,
            "independent_review_status": "pending",
        })
        sources.append((path, relative, digest, size))
        seen_hashes.add(digest)
        seen_control_names.add(path.name.casefold())
    split = plan_e2(rows)
    fingerprint = split_fingerprint(split)
    mapping = [{"original_path": str(path), "copied_relative_path": relative, "sha256": digest}
               for path, relative, digest, _ in sources]
    # Keep each verified source handle open: copy from the same opened object.
    with ExitStack() as stack:
        opened = []
        for path, relative, digest, size in sources:
            stream, identity = _stable_stream(path, stack)
            if identity[2] != size or hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"Source hash or size changed: {path}")
            _unchanged(path, stream, identity)
            opened.append((path, relative, digest, stream, identity))
        for path, digest in zip(inputs, input_hashes):
            if hashlib.sha256(_input_bytes(path)).hexdigest() != digest:
                raise ValueError(f"Metadata changed: {path}")
        output.mkdir(parents=True, exist_ok=False)
        for path, relative, digest, stream, identity in opened:
            target = output / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            _safe_path(target.parent, directory=True)
            _unchanged(path, stream, identity)
            stream.seek(0)
            copied_hash = hashlib.sha256()
            with target.open("xb") as destination:
                while chunk := stream.read(1024 * 1024):
                    copied_hash.update(chunk)
                    destination.write(chunk)
            _unchanged(path, stream, identity)
            if copied_hash.hexdigest() != digest or hashlib.sha256(_input_bytes(target)).hexdigest() != digest:
                raise ValueError(f"Copied hash mismatch: {target}")
        for path, _, _, stream, identity in opened:
            _unchanged(path, stream, identity)
        for path, digest in zip(inputs, input_hashes):
            if hashlib.sha256(_input_bytes(path)).hexdigest() != digest:
                raise ValueError(f"Metadata changed: {path}")
    summary = {
        "data_root": str(output), "manifest": str(output / "manifest.reviewed.csv"),
        "split": str(output / "e2_split.csv"), "source_mapping": str(output / "source_mapping.csv"),
        "provenance": str(output / "provenance.json"), "total_samples": len(rows),
        "labels": dict(Counter(row["label"] for row in rows)),
        "domains": dict(Counter(row["domain"] for row in rows)),
        "origins": dict(Counter(row["origin_id"] for row in rows)),
        "split_labels": {role: dict(Counter(row["label"] for row in split if row["split_role"] == role)) for role in ("dev", "test")},
        "split_domains": {role: dict(Counter(row["domain"] for row in split if row["split_role"] == role)) for role in ("dev", "test")},
        "split_fingerprint": fingerprint, "reviewer": reviewer, "reviewed_at_utc": reviewed_at,
        "independent_review_status": "pending",
    }
    provenance = {
        "collection": collection, "reviewer": reviewer, "reviewed_at_utc": reviewed_at,
        "draft_path": str(inputs[0]), "draft_sha256": input_hashes[0],
        "reference_path": str(inputs[1]), "reference_sha256": input_hashes[1],
        "controls_json_path": str(inputs[2]), "controls_json_sha256": input_hashes[2],
        "course_root": str(course), "independent_review_status": "pending",
        "signature_verification": "Collector evidence; Python revalidated records and bytes, not Authenticode trust.",
    }
    # Reviewed artifacts only appear after every source and copied hash passed.
    _write_csv(output / "source_mapping.csv", mapping)
    _write_json(output / "provenance.json", provenance)
    _write_csv(output / "manifest.reviewed.csv", rows)
    _write_csv(output / "e2_split.csv", split)
    _write_json(output / "summary.json", summary)
    return summary


if __name__ == "__main__":
    if len(sys.argv) != 7:
        raise SystemExit("Usage: prepare_reviewed_dataset.py DRAFT REFERENCE COURSE_ROOT CONTROLS_JSON NEW_OUTPUT REVIEWER")
    print(json.dumps(prepare_dataset(*sys.argv[1:]), indent=2))
