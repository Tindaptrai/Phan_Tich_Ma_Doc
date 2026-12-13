import csv
import struct
from zipfile import ZipFile

import pytest

from agent_rf.dataset import inventory_archive, load_manifest, plan_e2


def sample(number, **fields):
    return {
        "sample_id": f"sample-{number}",
        "sha256": f"{number:064x}",
        "relative_path": f"samples/{number}.exe",
        "source": "synthetic fixture",
        "domain": "synthetic",
        "label": "0",
        "label_evidence": "fixture metadata",
        "label_status": "approved",
        "reviewer": "fixture reviewer",
        "origin_id": f"origin-{number}",
        "generation": "",
        **fields,
    }


def write_manifest(path, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return path


def test_load_manifest_keeps_unknown_and_extra_metadata(tmp_path):
    path = write_manifest(tmp_path / "manifest.csv", [
        sample(1, label="unknown", label_status="pending", reviewer="", notes="check source"),
        sample(10, sha256="A" * 64, relative_path=r"samples\folder\test.exe", notes="approved"),
    ])

    unknown, approved = load_manifest(path)

    assert unknown["label"] == "unknown"
    assert unknown["notes"] == "check source"
    assert approved["label"] == "0"
    assert approved["sha256"] == "a" * 64
    assert approved["relative_path"] == "samples/folder/test.exe"


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"sample_id": "sample-1"}, "sample_id"),
        ({"sha256": "not-hex"}, "sha256"),
        ({"sha256": "A" * 64}, "Duplicate SHA-256"),
        ({"sha256": "a" * 64, "label": "1"}, "Conflicting labels"),
        ({"label": "yes"}, "label"),
        ({"reviewer": " "}, "reviewer"),
        ({"source": ""}, "source"),
        ({"label_evidence": ""}, "label_evidence"),
    ],
)
def test_load_manifest_rejects_invalid_or_duplicate_records(tmp_path, fields, message):
    path = write_manifest(tmp_path / "invalid.csv", [sample(1, sha256="a" * 64), sample(2, **fields)])

    with pytest.raises(ValueError, match=message):
        load_manifest(path)


@pytest.mark.parametrize("path", [
    "../file.exe", r"folder\..\file.exe", "/absolute.exe", r"\absolute.exe", r"C:relative.exe",
    r"C:\absolute.exe", r"\\server\share\file.exe", "folder/.. /file.exe", "file.exe:alternate",
    "folder/NUL.exe",
])
def test_load_manifest_rejects_unsafe_paths_on_all_platforms(tmp_path, path):
    manifest = write_manifest(tmp_path / "unsafe.csv", [sample(1, relative_path=path)])

    with pytest.raises(ValueError, match="relative_path"):
        load_manifest(manifest)


def e2_rows():
    return [
        sample(1, label="1", generation="g1", origin_id="shared-positive"),
        sample(2, label="1", generation="g2", origin_id="shared-positive"),
        sample(3, origin_id="group-a"),
        sample(4, origin_id="group-a"),
        sample(5, origin_id="group-b"),
        sample(6, origin_id="group-c"),
        sample(7, origin_id="group-d"),
        sample(8, origin_id="group-e"),
        sample(9, label="unknown", origin_id=""),
        sample(10, label="1", label_status="pending", generation="g2"),
        sample(11, label="0", label_status="pending"),
        sample(12, label="1", generation="g3"),
    ]


def test_e2_splits_generations_and_whole_benign_origins_reproducibly():
    rows = e2_rows()

    split = plan_e2(rows)

    assert "split_role" not in rows[0]
    assert [row["split_role"] for row in split[:2]] == ["dev", "test"]
    assert all(row["split_role"] == "excluded" for row in split[-4:])
    benign_dev = {row["origin_id"] for row in split if row["label"] == "0" and row["split_role"] == "dev"}
    benign_test = {row["origin_id"] for row in split if row["label"] == "0" and row["split_role"] == "test"}
    assert len(benign_dev) == 4
    assert len(benign_test) == 1
    assert benign_dev.isdisjoint(benign_test)
    assert {row["sample_id"]: row["split_role"] for row in split} == {
        row["sample_id"]: row["split_role"] for row in plan_e2(list(reversed(rows)))
    }


def test_e2_rejects_duplicate_hash_even_if_one_row_is_excluded():
    rows = e2_rows()
    rows[-3]["sha256"] = rows[0]["sha256"].upper()

    with pytest.raises(ValueError, match="SHA-256"):
        plan_e2(rows)


@pytest.mark.parametrize(("rows", "message"), [
    (e2_rows()[1:], "g1"),
    ([row for row in e2_rows() if row["generation"] != "g2"], "g2"),
    (e2_rows()[:4], "benign origin"),
    ([*e2_rows()[:2], sample(30, origin_id="")], "origin_id"),
])
def test_e2_rejects_incomplete_class_or_origin_information(rows, message):
    with pytest.raises(ValueError, match=message):
        plan_e2(rows)


@pytest.mark.parametrize("fraction", [0, 1, -0.1, float("nan")])
def test_e2_requires_a_valid_benign_test_fraction(fraction):
    with pytest.raises(ValueError, match="benign_test_fraction"):
        plan_e2(e2_rows(), benign_test_fraction=fraction)


def test_inventory_uses_only_zip_metadata_and_course_group_hints(tmp_path):
    path = tmp_path / "fixture.zip"
    with ZipFile(path, "w") as archive:
        archive.writestr("bienthe_g1_01.exe", b"one")
        archive.writestr("samples/bienthe_g2/fixture.exe", b"two")
        archive.writestr("samples/lanhtinh/fixture.exe", b"three")
        archive.writestr("samples/fixture.exe", b"four")
        archive.writestr("samples/empty/", b"")
    raw = bytearray(path.read_bytes())
    central_directory = raw.index(b"PK\x01\x02")
    # Mark the first entry encrypted in its central-directory metadata only.
    struct.pack_into("<H", raw, central_directory + 8, 1)
    path.write_bytes(raw)

    rows = inventory_archive(path)

    assert rows == [
        {"archive_member": "bienthe_g1_01.exe", "size": 3, "encrypted": True, "generation": "g1", "suggested_label": "1"},
        {"archive_member": "samples/bienthe_g2/fixture.exe", "size": 3, "encrypted": False, "generation": "g2", "suggested_label": "1"},
        {"archive_member": "samples/lanhtinh/fixture.exe", "size": 5, "encrypted": False, "generation": "benign_lab", "suggested_label": "0"},
        {"archive_member": "samples/fixture.exe", "size": 4, "encrypted": False, "generation": "unknown", "suggested_label": "unknown"},
    ]
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("member", ["../escape.exe", r"inner\..\escape.exe", "/absolute.exe", "C:/absolute.exe"])
def test_inventory_rejects_unsafe_zip_members(tmp_path, member):
    path = tmp_path / "unsafe.zip"
    with ZipFile(path, "w") as archive:
        archive.writestr(member, b"fixture")

    with pytest.raises(ValueError, match="Unsafe ZIP member"):
        inventory_archive(path)
