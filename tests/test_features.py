from hashlib import sha256
from struct import pack_into

import pytest

from agent_rf.features import FEATURE_NAMES, SCHEMA_VERSION, entropy, extract_features
from helpers import make_pe


@pytest.mark.parametrize(
    ("data", "expected"),
    [(b"", 0.0), (b"AAAAAAAA", 0.0), (b"ABAB", 1.0), (bytes(range(256)), 8.0)],
)
def test_shannon_entropy(data, expected):
    assert entropy(data) == expected


@pytest.mark.parametrize("pe32_plus", [False, True])
def test_course_vector_and_local_evidence(tmp_path, pe32_plus):
    raw = make_pe(pe32_plus=pe32_plus)
    path = tmp_path / "fixture.pe"
    path.write_bytes(raw)

    result = extract_features(path)

    expected = {
        "kich_thuoc": 2157,
        "so_section": 3,
        "entropy_max": 8.0,
        "entropy_tb": 3.436,
        "so_dll": 1,
        "so_import": 19,
        "so_export": 0,
        "co_overlay": 1,
        "kich_thuoc_overlay": 109,
        "co_tai_nguyen": 0,
        "so_chuoi": 27,
        "so_url": 2,
        "so_duong_dan_reg": 3,
        "section_la": 1,
        "api_reg": 1,
        "api_net": 1,
        "api_proc": 1,
        "api_file": 2,
        "api_dyn": 1,
        "api_crypt": 1,
        "api_anti": 11,
    }
    assert result["status"] == "ok", result["error"]
    assert result["error"] is None
    assert SCHEMA_VERSION == result["schema_version"] == "features_v1_course"
    assert result["sha256"] == sha256(raw).hexdigest()
    assert FEATURE_NAMES == tuple(result["features"]) == tuple(expected)
    assert result["features"] == expected
    evidence = result["evidence"]
    assert set(evidence) == set(expected)
    for name, value in expected.items():
        assert evidence[name]["value"] == value
        assert evidence[name]["location"]
    assert evidence["section_la"]["matches"] == [".odd"]
    assert evidence["api_reg"]["matches"] == ["PrefixRegOpenKeyExW"]
    assert 0 < len(evidence["api_anti"]["matches"]) <= 8
    assert "SleepEx" in evidence["api_anti"]["matches"]


@pytest.mark.parametrize(
    ("raw", "status"),
    [(b"ordinary text", "unsupported"), (b"MZ", "parse_error"), (make_pe()[:0x700], "parse_error")],
)
def test_unparseable_inputs_have_no_vector(tmp_path, raw, status):
    path = tmp_path / "invalid.pe"
    path.write_bytes(raw)

    result = extract_features(path)

    assert result["status"] == status
    assert result["sha256"] == sha256(raw).hexdigest()
    assert "features" not in result
    assert result["error"]


@pytest.mark.parametrize(
    ("directory_index", "rva", "size", "directory"),
    [(0, 0x5000, 40, "export"), (1, 0x5000, 20, "import"),
     (2, 0x5000, 16, "resource"), (1, 0x23F5, 20, "import")],
)
def test_unreadable_measured_directory_has_no_vector(tmp_path, directory_index, rva, size, directory):
    raw = bytearray(make_pe())
    pack_into("<II", raw, 0xF8 + 8 * directory_index, rva, size)
    path = tmp_path / "invalid-directory.pe"
    path.write_bytes(raw)

    result = extract_features(path)

    assert result["status"] == "parse_error"
    assert directory in result["error"].lower()
    assert result["sha256"] == sha256(raw).hexdigest()
    assert "features" not in result
    assert result["evidence"] == {}


def test_truncated_later_import_descriptor_has_no_vector(tmp_path):
    raw = bytearray(make_pe())
    # Only five bytes remain after the first descriptor, before the section ends.
    raw[0x7E7:0x7FB] = raw[0x400:0x414]
    pack_into("<II", raw, 0x100, 0x23E7, 40)
    path = tmp_path / "truncated-import-descriptor.pe"
    path.write_bytes(raw)

    result = extract_features(path)

    assert result["status"] == "parse_error"
    assert "IMAGE_IMPORT_DESCRIPTOR" in result["error"]
    assert "features" not in result
    assert result["evidence"] == {}


def test_valid_empty_and_absent_directories_are_measured_as_zero(tmp_path):
    raw = bytearray(make_pe())
    pack_into("<II", raw, 0x100, 0x2028, 20)
    path = tmp_path / "empty-import.pe"
    path.write_bytes(raw)

    result = extract_features(path)

    assert result["status"] == "ok", result["error"]
    for feature in ("so_dll", "so_import", "so_export", "co_tai_nguyen"):
        assert result["features"][feature] == 0


def test_informational_import_warning_does_not_suppress_vector(tmp_path):
    raw = bytearray(make_pe())
    raw[0x5B2:0x5BD] = b"LoadLibrary"
    path = tmp_path / "import-warning.pe"
    path.write_bytes(raw)

    result = extract_features(path)

    assert result["status"] == "ok", result["error"]
    assert result["features"]["api_dyn"] == 2
    assert any("entries typical of packed executables" in warning for warning in result["warnings"])


def test_file_larger_than_default_budget_has_no_vector(tmp_path):
    path = tmp_path / "oversized.pe"
    with path.open("wb") as handle:
        handle.truncate(20 * 1024 * 1024 + 1)

    result = extract_features(path)

    assert result["status"] == "unsupported"
    assert result["sha256"] is None
    assert "features" not in result
    assert "20 MiB" in result["error"]


def test_missing_file_has_visible_io_error(tmp_path):
    result = extract_features(tmp_path / "missing.pe")

    assert result["status"] == "parse_error"
    assert result["sha256"] is None
    assert "features" not in result
    assert result["error"]
