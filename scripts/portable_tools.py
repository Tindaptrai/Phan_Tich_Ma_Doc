"""Download optional static analyzers for a connected *clean* Windows VM. Never execute downloads."""
from __future__ import annotations

import hashlib
import shutil
import stat
import tempfile
import urllib.request
import zipfile
from pathlib import Path, PureWindowsPath

# Upstream release asset checksums. Never select or execute a file from PATH.
ASSETS = {
    "diec": ("horsicq/DIE-engine/releases/download/4.0.0/die_win64_4.0.0.zip", 31415455,
             "522a649e795123ab89bb7963e3b7c0b492af5a1ece8052f1dee04f3d5cd58593"),
    "capa": ("mandiant/capa/releases/download/v10.0.0/capa-v10.0.0-windows.zip", 36108928,
             "8712991044321dbb2a5b0d60f7a5327a50c9c30a295e7ddb5c1088cb17fb59df"),
    "floss": ("mandiant/flare-floss/releases/download/v3.2.0/floss-v3.2.0-windows.zip", 33134130,
              "c0c73bb99d043fedd8e913038b65d1591fd6308cd938d8a91df87b733b369af5"),
}
STORE = Path.home() / "AgentRF_Offline" / "analyzers"


def digest(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def ensure_archive(root, key):
    url, size, pin = ASSETS[key]
    root.mkdir(parents=True, exist_ok=True)
    dest = root / (key + "-" + pin[:16] + ".zip")
    if not dest.exists():
        print("Downloading verified tool package:", key, flush=True)
        with tempfile.NamedTemporaryFile(dir=root, delete=False) as tmp:
            partial = Path(tmp.name)
            with urllib.request.urlopen("https://github.com/" + url, timeout=120) as response:
                if not response.geturl().startswith("https://"):
                    raise ValueError("HTTPS required")
                while block := response.read(1024 * 1024):
                    if tmp.tell() + len(block) > size:
                        raise ValueError("Oversized tool archive")
                    tmp.write(block)
        if partial.stat().st_size != size or digest(partial) != pin:
            raise ValueError("Tool download failed checksum: " + key)
        partial.rename(dest)
    if dest.stat().st_size != size or digest(dest) != pin:
        raise ValueError("Untrusted tool archive: " + key)
    return dest


def provision_tool(key, root=STORE):
    archive = ensure_archive(root, key)
    target = archive.with_suffix("")
    with zipfile.ZipFile(archive) as z:
        members = {}
        if sum(f.file_size for f in z.infolist()) > 768 * 1024 * 1024:
            raise ValueError("Oversized extraction")
        for info in z.infolist():
            p = PureWindowsPath(info.filename)
            if (p.anchor or not p.parts or any(part in (".", "..") or ":" in part or
                    part.endswith((" ", ".")) or PureWindowsPath(part).is_reserved() for part in p.parts)
                    or stat.S_ISLNK(info.external_attr >> 16)):
                raise ValueError("Unsafe ZIP path")
            if not info.is_dir():
                if p in members:
                    raise ValueError("Duplicate tool file")
                members[p] = info
        [exe] = [m for m in members if m.name.lower() == key + ".exe"]
        if not target.exists():
            stage = Path(tempfile.mkdtemp(dir=root, prefix="install-"))
            for rel, info in members.items():
                file = stage.joinpath(*rel.parts)
                file.parent.mkdir(exist_ok=True, parents=True)
                with z.open(info) as src, file.open("xb") as dest:
                    shutil.copyfileobj(src, dest)
            stage.rename(target)
        # An existing install must match the pinned archive, including support DLLs.
        files = list(target.rglob("*"))
        if any(f.is_symlink() or f.is_junction() for f in [target, *files]):
            raise ValueError("Redirected analyzer installation")
        if {PureWindowsPath(f.relative_to(target)) for f in files if f.is_file()} != set(members):
            raise ValueError("Unexpected files in " + str(target))
        for rel, info in members.items():
            with z.open(info) as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != digest(target.joinpath(*rel.parts)):
                    raise ValueError("Tool installation differs from its archive")
    return target.joinpath(*exe.parts)


def resolve_tools(config, download=False):
    missing = []
    for key in ASSETS:
        default = Path(config[key])
        archive_dir = STORE / (key + "-" + ASSETS[key][2][:16])
        if default.is_file():
            continue
        if download or archive_dir.exists():
            config[key] = str(provision_tool(key))
        else:
            missing.append(key)
            config[key] = None
    return missing
