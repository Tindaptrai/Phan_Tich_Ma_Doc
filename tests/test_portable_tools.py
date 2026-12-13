"""Check archive integrity handling and discovery on tiny inert test files."""
from hashlib import sha256
from pathlib import Path
import sys
import zipfile

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import portable_tools as tools


@pytest.mark.parametrize("case", ["valid", "traversal", "changed", "extra", "bad_zip", "missing"])
def test_tool_installation_is_checked_on_reuse(monkeypatch, tmp_path, case):
    raw = tmp_path / "test.zip"
    with zipfile.ZipFile(raw, "w") as archive:
        if case != "missing":
            archive.writestr("release/floss.exe", "inert test content")
        archive.writestr("../outside" if case == "traversal" else "release/license", "fixture")
    pin = sha256(raw.read_bytes()).hexdigest()
    monkeypatch.setitem(tools.ASSETS, "floss", ("unused", raw.stat().st_size, pin))
    archive = raw.rename(tmp_path / ("floss-" + pin[:16] + ".zip"))
    if case in ("traversal", "bad_zip", "missing"):
        if case == "bad_zip":
            archive.write_bytes(b"bad")
        with pytest.raises(ValueError):
            tools.provision_tool("floss", tmp_path)
        assert not (tmp_path / "outside").exists()
        return
    exe = tools.provision_tool("floss", tmp_path)
    if case == "valid":
        assert exe == tools.provision_tool("floss", tmp_path)
        assert exe.read_bytes() == b"inert test content"
        return
    (exe if case == "changed" else exe.parent / "unexpected").write_bytes(b"changed")
    with pytest.raises(ValueError):
        tools.provision_tool("floss", tmp_path)
