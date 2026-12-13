import csv
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest


POWERSHELL = shutil.which("powershell.exe")
pytestmark = pytest.mark.skipif(POWERSHELL is None, reason="Windows PowerShell required")


def run_collector(tmp_path, count):
    script = Path(__file__).resolve().parents[1] / "scripts" / "collect_windows_controls.ps1"
    assert script.is_file(), "Windows control collector is not implemented"
    source = tmp_path / "Windows" / "System32"
    source.mkdir(parents=True)
    draft = tmp_path / "draft.csv"
    shared = b"course data never executed"
    with draft.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=["sha256"])
        writer.writeheader()
        for i in range(60):
            writer.writerow({"sha256": hashlib.sha256(shared if i == 0 else f"course-{i}".encode()).hexdigest()})
    for i in range(count):
        (source / f"control-{i:03}.exe").write_bytes(f"harmless control bytes {i}".encode())
    (source / "00-invalid.exe").write_bytes(b"invalid signature fixture")
    (source / "01-other-vendor.exe").write_bytes(b"other vendor fixture")
    (source / "02-course-copy.exe").write_bytes(shared)
    (source / "03-duplicate.exe").write_bytes(b"harmless control bytes 0")
    audit = tmp_path / "audit"
    collector = script.read_text(encoding="utf-8-sig").replace(
        "$System32 = [Environment]::SystemDirectory", "$System32 = '" + str(source).replace("'", "''") + "'"
    )
    probe = tmp_path / "probe.ps1"
    probe.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        "function Get-CimInstance { [pscustomobject]@{Caption='Fixture OS'; Version='10.0'; BuildNumber='fixture'} }\n"
        "function Get-AuthenticodeSignature { param($LiteralPath)\n"
        " $status = if ($LiteralPath -like '*invalid.exe') {'HashMismatch'} else {'Valid'}\n"
        " $subject = if ($LiteralPath -like '*other-vendor.exe') {'CN=Example, O=Other Vendor'} else {'CN=Microsoft Windows, O=Microsoft Corporation, C=US'}\n"
        " [pscustomobject]@{Status=$status; SignerCertificate=[pscustomobject]@{Subject=$subject; Thumbprint='fixture-thumbprint'}}\n}\n"
        + collector
        + "\nExport-WindowsControls -Draft '" + str(draft).replace("'", "''")
        + "' -AuditDirectory '" + str(audit).replace("'", "''") + "'\n",
        encoding="utf-8-sig",
    )
    result = subprocess.run([POWERSHELL, "-NoProfile", "-File", str(probe)], text=True, capture_output=True)
    return result, source, audit


def test_collector_filters_signatures_and_hash_duplicates_without_running_files(tmp_path):
    result, source, audit = run_collector(tmp_path, 80)
    assert result.returncode == 0, result.stdout + result.stderr
    payload = json.loads((audit / "windows_controls.json").read_text(encoding="utf-8-sig"))
    assert len(payload["files"]) == 80
    assert len({item["sha256"] for item in payload["files"]}) == 80
    assert all(item["signature_status"] == "Valid" and "O=Microsoft Corporation" in item["signer_subject"] for item in payload["files"])
    assert all(Path(item["source_path"]).parent == source for item in payload["files"])
    with (audit / "windows_candidate_audit.csv").open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    rejected = {Path(row["source_path"]).name for row in rows if row["decision"] == "skipped"}
    assert {"00-invalid.exe", "01-other-vendor.exe", "02-course-copy.exe"} <= rejected
    assert "control-000.exe" in rejected
    assert len(list(source.glob("*.exe"))) == 84
    assert (source / "control-000.exe").read_bytes() == b"harmless control bytes 0"


def test_collector_preserves_audit_but_refuses_to_publish_fewer_than_80(tmp_path):
    result, _, audit = run_collector(tmp_path, 5)
    assert result.returncode != 0
    assert "80" in result.stderr
    assert (audit / "windows_candidate_audit.csv").is_file()
    assert not (audit / "windows_controls.json").exists()
