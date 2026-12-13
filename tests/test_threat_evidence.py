"""Static evidence tests use parser-only PE bytes with no executable sections."""

import importlib
import struct
import sys
from hashlib import sha256
from pathlib import Path

import pytest

from agent_rf.features import MAX_FILE_BYTES
from helpers import make_pe


ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "desktop_app"))


def analyze(path, digest):
    assert (ROOT / "desktop_app/agent_rf_desktop/threat_evidence.py").is_file(), "Static evidence is missing"
    module = importlib.import_module("agent_rf_desktop.threat_evidence")
    return module.analyze_static_evidence(path, expected_sha256=digest)


def harmless_pe(*, registry_dll=b"ADVAPI32.dll", command_api=b"CreateProcessW", markers=b""):
    raw = bytearray(make_pe()[:0x800])
    raw[0x400:0x800] = bytes(0x400)
    struct.pack_into("<I", raw, 0x98 + 96 + 12, 60)
    for index, (dll, api) in enumerate(((registry_dll, b"RegSetValueExW"), (b"KERNEL32.dll", command_api))):
        name_rva = 0x2060 + index * 0x20
        thunk_rva = 0x20A0 + index * 0x20
        api_rva = 0x2100 + index * 0x40
        struct.pack_into("<IIIII", raw, 0x400 + 20 * index, thunk_rva, 0, 0, name_rva, thunk_rva + 8)
        name_offset = name_rva - 0x2000 + 0x400
        raw[name_offset:name_offset + len(dll)] = dll
        thunk_offset = thunk_rva - 0x2000 + 0x400
        struct.pack_into("<I", raw, thunk_offset, api_rva)
        struct.pack_into("<I", raw, thunk_offset + 8, api_rva)
        api_offset = api_rva - 0x2000 + 0x402
        raw[api_offset:api_offset + len(api)] = api
    return bytes(raw) + markers


def write_sample(tmp_path, raw):
    path = tmp_path / "parser-only.exe"
    path.write_bytes(raw)
    return path, sha256(raw).hexdigest()


def test_iocs_use_verified_offsets_and_redact_url_secrets(tmp_path):
    raw = harmless_pe(markers=(
        b'\0https://user:203.0.113.8@Example.TEST:443/path-token?key=198.51.100.99#fragment\0'
        b'192.0.2.37\0invalid:999.1.1.1\0'
        + '\0http://wide.example.test?token=private\0'.encode('utf-16le')
    ))
    path, digest = write_sample(tmp_path, raw)
    result = analyze(path, digest.upper())

    assert result["schema"] == "agentrf_threat_evidence_v1"
    assert result["status"] == "ok"
    assert result["sample_sha256"] == digest
    assert {
        (indicator["kind"], indicator["value"], indicator["offset"])
        for indicator in result["indicators"]
    } == {
        ("sha256", digest, 0),
        ("url", "https://example.test:443", raw.index(b"https://")),
        ("url", "http://wide.example.test", raw.index("http://".encode("utf-16le"))),
        ("ipv4", "192.0.2.37", raw.index(b"192.0.2.37")),
    }
    assert analyze(path, digest) == result


def test_attack_and_yara_candidates_link_observed_imports_and_markers(tmp_path):
    registry = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"
    raw = harmless_pe(markers=b'\0cmd.exe /c echo fixture\0' + f"\0{registry}\0".encode("utf-16le"))
    path, digest = write_sample(tmp_path, raw)
    result = analyze(path, digest)
    evidence = {item["id"]: item for item in result["evidence"]}
    hypotheses = {item["technique_id"]: item for item in result["attack_hypotheses"]}

    assert set(hypotheses) == {"T1059.003", "T1547.001"}
    command = hypotheses["T1059.003"]
    persistence = hypotheses["T1547.001"]
    assert command["status"] == persistence["status"] == "static_hypothesis"
    assert command["source_url"] == "https://attack.mitre.org/techniques/T1059/003/"
    assert persistence["source_url"] == "https://attack.mitre.org/techniques/T1547/001/"
    assert {
        (evidence[item]["kind"], evidence[item]["value"], evidence[item]["offset"])
        for item in persistence["evidence_ids"]
    } == {
        ("pe_import", "advapi32.dll!RegSetValueExW", 0x502),
        ("registry_key", registry, raw.index(registry.encode("utf-16le"))),
    }
    assert {
        (evidence[item]["kind"], evidence[item]["value"], evidence[item]["offset"])
        for item in command["evidence_ids"]
    } == {
        ("pe_import", "kernel32.dll!CreateProcessW", 0x542),
        ("command_line", "cmd.exe /c", raw.index(b"cmd.exe")),
    }

    yara = result["yara"]
    assert yara["status"] == "draft"
    assert [item["scope"] for item in yara["candidates"]] == ["exact_sample", "static_pattern", "static_pattern"]
    assert {tuple(item["evidence_ids"]) for item in yara["candidates"][1:]} == {
        tuple(command["evidence_ids"]), tuple(persistence["evidence_ids"]),
    }
    assert [evidence[item]["value"] for item in yara["candidates"][0]["evidence_ids"]] == [digest]
    assert f'hash.sha256(0, filesize) == "{digest}"' in yara["source"]
    assert 'pe.imports("advapi32.dll", "RegSetValueExW")' in yara["source"]
    assert 'pe.imports("kernel32.dll", "CreateProcessW")' in yara["source"]
    assert "echo fixture" not in yara["source"]


@pytest.mark.parametrize(
    "markers, registry_dll, command_api",
    [
        (b"\0Software\\Microsoft\\Windows\\CurrentVersion\\RunExtra\0cmd.exe\0", b"ADVAPI32.dll", b"CreateProcessW"),
        (b"\0Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Subkey\0cmd.exe /copy\0", b"ADVAPI32.dll", b"CreateProcessW"),
        (b"\0Software\\Microsoft\\Windows\\CurrentVersion\\Run\0cmd.exe /c RunMe\0", b"fixture.dll", b"CreateFileW"),
    ],
)
def test_static_pattern_requires_both_specific_marker_and_matching_import(tmp_path, markers, registry_dll, command_api):
    result = analyze(*write_sample(tmp_path, harmless_pe(markers=markers, registry_dll=registry_dll, command_api=command_api)))

    assert result["attack_hypotheses"] == []
    assert [item["scope"] for item in result["yara"]["candidates"]] == ["exact_sample"]


@pytest.mark.parametrize("raw", [b"MZ\0\0missing headers", b"plain non-PE sample"])
def test_unparseable_verified_bytes_keep_only_exact_sample_rule(tmp_path, raw):
    path, digest = write_sample(tmp_path, raw)
    result = analyze(path, digest)

    assert result["status"] == "limited"
    assert result["attack_hypotheses"] == []
    assert [item["scope"] for item in result["yara"]["candidates"]] == ["exact_sample"]
    assert f'hash.sha256(0, filesize) == "{digest}"' in result["yara"]["source"]
    assert any("parse" in limitation.lower() for limitation in result["limitations"])


def test_malformed_import_directory_does_not_seed_hypotheses(tmp_path):
    raw = bytearray(harmless_pe(markers=b"\0cmd.exe /c echo fixture\0"))
    struct.pack_into("<I", raw, 0x98 + 96 + 8, 0xBAD000)
    result = analyze(*write_sample(tmp_path, raw))

    assert result["status"] == "limited"
    assert result["attack_hypotheses"] == []
    assert [item["scope"] for item in result["yara"]["candidates"]] == ["exact_sample"]


def test_truncated_import_directory_size_does_not_seed_hypotheses(tmp_path):
    raw = bytearray(harmless_pe(markers=b"\0cmd.exe /c echo fixture\0"))
    struct.pack_into("<I", raw, 0x98 + 96 + 12, 4)
    result = analyze(*write_sample(tmp_path, raw))

    assert result["status"] == "limited"
    assert result["attack_hypotheses"] == []


def test_static_analysis_rejects_unverified_or_oversized_inputs(tmp_path):
    path, digest = write_sample(tmp_path, harmless_pe())
    with pytest.raises(ValueError, match="SHA-256"):
        analyze(path, '"malformed"')
    with pytest.raises(ValueError, match="SHA-256"):
        analyze(path, "0" * 64)
    with pytest.raises(ValueError):
        analyze(tmp_path, digest)
    with pytest.raises(ValueError):
        analyze(tmp_path / "missing.exe", digest)
    with path.open("r+b") as stream:
        stream.truncate(MAX_FILE_BYTES + 1)
    with pytest.raises(ValueError, match="20 MiB"):
        analyze(path, digest)


def test_static_ioc_candidates_are_bounded(tmp_path):
    addresses = b"\0".join(f"192.0.2.{n}".encode() for n in range(100))
    result = analyze(*write_sample(tmp_path, harmless_pe(markers=addresses)))

    assert 0 < sum(item["kind"] == "ipv4" for item in result["indicators"]) < 100
    assert any("limit" in limitation.lower() for limitation in result["limitations"])
