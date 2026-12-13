"""Safe startup checks and integrity of the one-time FLARE VM installer."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import zipfile

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "desktop_app"), str(ROOT / "scripts")]
import build_vm_desktop_package as builder
from agent_rf_desktop import service


def digest(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def settings(tmp_path):
    helper = tmp_path / "session.ps1"
    helper.write_bytes(b"fixture")
    return service.AppSettings(tmp_path / "release.json", "a" * 64, tmp_path / "runs",
                               helper, digest(helper.read_bytes()), service.PORTABLE_CPU)


@pytest.mark.parametrize("action", ["archived", "preserved", "none", "deferred"])
def test_startup_only_checks_session(settings, monkeypatch, action):
    def fake(cmd, **kwargs):
        assert cmd[-2:] == [str(settings.prepare_script), "-CheckSessionOnly"]
        assert not kwargs["shell"] and 0 < kwargs["timeout"] < 30
        receipt = {"status": "session_checked", "action": action, "endpoint": service.PORTABLE_ENDPOINTS[0]}
        return subprocess.CompletedProcess(cmd, 0, json.dumps(receipt).encode())

    monkeypatch.setattr(service.subprocess, "run", fake)
    assert service.check_startup_session(settings) == action
    assert not settings.runs_root.exists()


@pytest.mark.parametrize("change", ["wrong_port", "wrong_action", "ready", "before", "during", "oversize"])
def test_startup_rejects_changed_helper_or_invalid_receipt(settings, monkeypatch, change):
    if change == "before":
        settings.prepare_script.write_bytes(b"altered")

    def fake(cmd, **kwargs):
        assert change != "before"
        if change == "during":
            settings.prepare_script.write_bytes(b"altered")
        data = {"status": "cpu_ready" if change == "ready" else "session_checked",
                "action": "started" if change == "wrong_action" else "preserved",
                "endpoint": "http://127.0.0.1:11434" if change == "wrong_port" else service.PORTABLE_ENDPOINTS[0]}
        raw = json.dumps(data).encode() + (b" " * 4096 if change == "oversize" else b"")
        return subprocess.CompletedProcess(cmd, 0, raw)

    monkeypatch.setattr(service.subprocess, "run", fake)
    with pytest.raises((ValueError, RuntimeError)):
        service.check_startup_session(settings)


def test_flare_installer_pins_inner_package_and_session_checker(tmp_path):
    made = builder.build(tmp_path)
    with zipfile.ZipFile(made["installer"]) as outer:
        assert outer.testzip() is None
        assert sorted(outer.namelist()) == ["CAI_DAT.cmd", "HUONG_DAN.txt",
                                             "goi/" + builder.PACKAGE, "goi/install.ps1"]
        setup = outer.read("goi/install.ps1")
        assert digest(setup).encode() in outer.read("CAI_DAT.cmd")
        payload = outer.read("goi/" + builder.PACKAGE)
        assert digest(payload).encode() in setup
        assert ("Join-Path $PSScriptRoot '" + builder.PACKAGE + "'").encode() in setup
    with zipfile.ZipFile(io.BytesIO(payload)) as inner:
        assert inner.testzip() is None
        manifest = inner.read("FILE_MANIFEST.json")
        assert digest(manifest).encode() in setup
        records = json.loads(manifest)["files"]
        assert {r["path"] for r in records} == set(inner.namelist()) - {"FILE_MANIFEST.json"}
        for entry in records:
            raw = inner.read(entry["path"])
            assert entry["size"] == len(raw) and digest(raw) == entry["sha256"]
        assert all(Path(name).suffix.lower() not in {".exe", ".joblib", ".docx", ".pptx"} for name in inner.namelist())
        cfg = json.loads(inner.read("app/app_config.json"))
        assert cfg["prepare_endpoint"] == service.PORTABLE_CPU
        helper = inner.read("helpers/PREPARE_OLLAMA_CPU.ps1")
        assert b"[switch]$CheckSessionOnly" in helper
        assert cfg["prepare_sha256"] == digest(helper)
        assert digest(helper).encode() in inner.read("app/launch.py")
        for module in ("agent_report", "evidence_v2", "rf_explanation"):
            assert "app/agent_rf_desktop/" + module + ".py" in inner.namelist()
        assert b"v2.0.lnk" in inner.read("CAI_DAT_AGENT_RF.ps1")
