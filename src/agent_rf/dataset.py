"""Validate dataset provenance and reserve the E2 holdout without opening samples."""

import csv
import random
import re
import stat
from pathlib import Path
from zipfile import BadZipFile, ZipFile


_REQUIRED_COLUMNS = (
    "sample_id", "sha256", "relative_path", "source", "domain", "label",
    "label_evidence", "label_status", "reviewer", "origin_id", "generation",
)
_SHA256 = re.compile(r"[0-9a-fA-F]{64}")
_RESERVED_WINDOWS_NAME = re.compile(r"CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³]", re.IGNORECASE)
_COURSE_GROUPS = {
    "bienthe_g1": ("g1", "1"),
    "bienthe_g2": ("g2", "1"),
    "lanhtinh": ("benign_lab", "0"),
}
_COURSE_FILENAME = re.compile(r"(bienthe_g[12]|lanhtinh)_[0-9]+\.exe")


def _relative_parts(value: str) -> list[str]:
    parts = value.replace("\\", "/").split("/")
    for part in parts:
        if (
            not part or part.endswith((".", " "))
            or any(character in ':<>"|?*' or ord(character) < 32 for character in part)
            or _RESERVED_WINDOWS_NAME.fullmatch(part.split(".", 1)[0].rstrip(" "))
        ):
            raise ValueError(f"Expected a safe relative path, got {value!r}")
    return parts


def _approved(row: dict) -> bool:
    return row.get("label_status") == "approved"


def _label_and_hash(row: dict, context: str, seen_hashes: dict[str, str]) -> tuple[str, str]:
    value = row.get("label")
    label = str(value)
    if label not in {"0", "1", "unknown"}:
        raise ValueError(f"{context}: label must be 0, 1, or unknown")
    digest = row.get("sha256")
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        raise ValueError(f"{context}: sha256 must contain 64 hexadecimal characters")
    digest = digest.lower()
    if digest in seen_hashes:
        description = "Conflicting labels for SHA-256" if seen_hashes[digest] != label else "Duplicate SHA-256"
        raise ValueError(f"{context}: {description} {digest}")
    seen_hashes[digest] = label
    if _approved(row) and label != "unknown":
        missing = [field for field in ("source", "label_evidence", "reviewer") if not str(row.get(field) or "").strip()]
        if missing:
            raise ValueError(f"{context}: approved labels require {', '.join(missing)}")
    return label, digest


def load_manifest(path: Path) -> list[dict]:
    """Read CSV data and validate paths lexically relative to the supplied lab data root.

    Labels remain CSV strings. Additional named columns are preserved. The caller
    opening a sample must check its resolved path against the actual data root.
    """
    rows = []
    sample_ids = set()
    seen_hashes: dict[str, str] = {}
    try:
        with path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream, strict=True)
            headers = reader.fieldnames or []
            missing = [column for column in _REQUIRED_COLUMNS if column not in headers]
            if missing:
                raise ValueError(f"Manifest is missing columns: {', '.join(missing)}")
            if "" in headers or len(set(headers)) != len(headers):
                raise ValueError("Manifest has blank or duplicate column names")
            for row in reader:
                context = f"Manifest row {reader.line_num}"
                if None in row or any(value is None for value in row.values()):
                    raise ValueError(f"{context}: wrong number of CSV fields")
                for column in _REQUIRED_COLUMNS:
                    if column != "relative_path":
                        row[column] = row[column].strip()
                sample_id = row["sample_id"]
                if not sample_id or sample_id in sample_ids:
                    raise ValueError(f"{context}: sample_id must be unique and nonempty ({sample_id!r})")
                sample_ids.add(sample_id)
                row["label"], row["sha256"] = _label_and_hash(row, context, seen_hashes)
                try:
                    row["relative_path"] = "/".join(_relative_parts(row["relative_path"]))
                except ValueError as error:
                    raise ValueError(f"{context}: invalid relative_path. {error}") from error
                rows.append(row)
    except csv.Error as error:
        raise ValueError(f"Invalid manifest CSV: {error}") from error
    return rows


def plan_e2(rows: list[dict], *, seed=198, benign_test_fraction=.2) -> list[dict]:
    """Hold out g2 positives and whole benign origins without touching sample paths.

    Positive origins may be shared across g1 and g2, so E2 measures generation
    transfer within the lab and cannot establish independent-family performance.
    Approved positives outside g1/g2 are excluded from this protocol.
    """
    if not 0 < benign_test_fraction < 1:
        raise ValueError("benign_test_fraction must be between 0 and 1, exclusive")
    split = []
    benign = []
    positive_roles = set()
    seen_hashes: dict[str, str] = {}
    for row in rows:
        context = f"Sample {row.get('sample_id', '(no sample_id)')!r}"
        label, _ = _label_and_hash(row, context, seen_hashes)
        planned = {**row, "split_role": "excluded"}
        split.append(planned)
        if not _approved(row) or label == "unknown":
            continue
        if label == "1":
            role = {"g1": "dev", "g2": "test"}.get(row.get("generation"))
            if role:
                planned["split_role"] = role
                positive_roles.add(role)
        else:
            origin = str(row.get("origin_id") or "").strip()
            if not origin:
                raise ValueError(f"{context}: approved benign samples require origin_id for E2")
            benign.append((origin, planned))

    for generation, role in (("g1", "dev"), ("g2", "test")):
        if role not in positive_roles:
            raise ValueError(f"E2 requires an approved {generation} positive in {role}")
    origins = sorted({origin for origin, _ in benign})
    if len(origins) < 2:
        raise ValueError("E2 requires at least two approved benign origin groups for disjoint dev and test sets")
    random.Random(seed).shuffle(origins)
    test_count = max(1, min(len(origins) - 1, round(len(origins) * benign_test_fraction)))
    test_origins = set(origins[:test_count])
    for origin, planned in benign:
        planned["split_role"] = "test" if origin in test_origins else "dev"
    return split


def _course_hint(parts: list[str]) -> tuple[str, str]:
    stem = parts[-1].casefold()
    if not stem.endswith(".exe"):
        return "unknown", "unknown"
    groups = set(part.casefold() for part in parts[:-1]) & _COURSE_GROUPS.keys()
    if match := _COURSE_FILENAME.fullmatch(stem):
        groups.add(match[1])
    return _COURSE_GROUPS[groups.pop()] if len(groups) == 1 else ("unknown", "unknown")


def inventory_archive(path: Path) -> list[dict]:
    """Read ZIP central-directory metadata without opening or extracting members.

    Suggested labels describe course naming conventions and require review before
    the files can be used as training data.
    """
    inventory = []
    try:
        with ZipFile(path) as archive:
            for member in archive.infolist():
                name = member.orig_filename
                try:
                    parts = _relative_parts(name[:-1] if member.is_dir() else name)
                    if member.create_system == 3 and stat.S_ISLNK(member.external_attr >> 16):
                        raise ValueError("Symbolic link entry")
                except ValueError as error:
                    raise ValueError(f"Unsafe ZIP member {name!r}: {error}") from error
                if member.is_dir():
                    continue
                generation, label = _course_hint(parts)
                inventory.append({"archive_member": name, "size": member.file_size,
                                  "encrypted": bool(member.flag_bits & 1),
                                  "generation": generation, "suggested_label": label})
    except BadZipFile as error:
        raise ValueError(f"Invalid ZIP archive: {error}") from error
    return inventory
