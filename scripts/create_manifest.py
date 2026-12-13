"""Create an unapproved metadata/hash inventory; never execute or parse an EXE."""

import csv
import hashlib
import json
import os
import stat
import sys
from collections import Counter
from pathlib import Path

from agent_rf.dataset import load_manifest


FIELDS = (
    "sample_id", "sha256", "relative_path", "source", "domain", "label",
    "label_evidence", "label_status", "reviewer", "origin_id", "generation",
    "size", "suggested_label", "suggested_generation", "inventory_match", "duplicate_of",
)


def _reject_link(path):
    info = path.lstat()
    if path.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError(f"Use regular folders/files, not links or reparse points: {path}")


def _walk_error(error):
    raise error


def _write_csv(path, rows):
    with path.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def create_manifest(samples, output, reference):
    root = Path(samples).absolute()
    for ancestor in (root, *root.parents):
        _reject_link(ancestor)
    root = root.resolve(strict=True)
    output = Path(output).resolve()
    if not root.is_dir():
        raise ValueError("Samples must be a directory")
    if output.is_relative_to(root):
        raise ValueError("Output must be outside the samples tree")
    if output.exists():
        raise ValueError("Use a new output directory")
    with Path(reference).open(encoding="utf-8-sig", newline="") as stream:
        expected = {
            Path(row["archive_member"].replace("\\", "/")).name.casefold(): row
            for row in csv.DictReader(stream)
        }
    paths = []
    for current, directories, files in os.walk(root, followlinks=False, onerror=_walk_error):
        for name in directories:
            _reject_link(Path(current) / name)
        for name in files:
            if name.casefold().endswith(".exe"):
                path = Path(current) / name
                _reject_link(path)
                if not path.resolve(strict=True).is_relative_to(root):
                    raise ValueError(f"Sample escapes data root: {path}")
                if not stat.S_ISREG(path.stat().st_mode):
                    raise ValueError(f"Sample is not a regular file: {path}")
                paths.append(path)
    if not paths:
        raise ValueError("No EXE files found; check the extracted samples directory")
    records, unique, seen = [], [], {}
    for path in sorted(paths, key=lambda item: item.relative_to(root).as_posix().casefold()):
        with path.open("rb") as stream:
            before = os.fstat(stream.fileno())
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
            after = os.fstat(stream.fileno())
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise ValueError(f"File changed while hashing; repeat intake: {path}")
        relative = path.relative_to(root).as_posix()
        hint = expected.get(path.name.casefold())
        matched = hint is not None and int(hint["size"]) == after.st_size
        row = {
            "sample_id": "s-" + digest, "sha256": digest, "relative_path": relative,
            "source": "user_extracted_buoi02_unverified", "domain": "course_lab",
            "label": "unknown", "label_evidence": "", "label_status": "pending_review",
            "reviewer": "", "origin_id": "course_buoi02_unreviewed", "generation": "unknown",
            "size": after.st_size,
            "suggested_label": hint["suggested_label"] if matched else "unknown",
            "suggested_generation": hint["generation"] if matched else "unknown",
            "inventory_match": "name_and_size" if matched else "unmatched",
            "duplicate_of": seen.get(digest, ""),
        }
        records.append(row)
        if digest not in seen:
            unique.append(row)
            seen[digest] = relative
    duplicates = [row for row in records if row["duplicate_of"]]
    summary = {
        "data_root": str(root), "output": str(output),
        "files_found": len(records), "unique_hashes": len(unique),
        "duplicate_copies": len(duplicates), "reference_files": len(expected),
        "name_size_matches": sum(row["inventory_match"] == "name_and_size" for row in records),
        "suggested_groups": dict(Counter(row["suggested_generation"] for row in records)),
        "missing_reference_names": sorted(set(expected) - {path.name.casefold() for path in paths}),
        "labels": "All unknown/pending_review. Hints do not establish ground truth.",
    }
    output.mkdir(parents=True, exist_ok=False)
    _write_csv(output / "manifest.draft.csv", unique)
    _write_csv(output / "inventory.csv", records)
    _write_csv(output / "duplicates.csv", duplicates)
    load_manifest(output / "manifest.draft.csv")
    with (output / "summary.json").open("x", encoding="utf-8") as stream:
        json.dump(summary, stream, indent=2)
        stream.write("\n")
    return summary


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("Usage: create_manifest.py SAMPLES NEW_OUTPUT COURSE_INVENTORY_CSV")
    print(json.dumps(create_manifest(*sys.argv[1:]), indent=2))
