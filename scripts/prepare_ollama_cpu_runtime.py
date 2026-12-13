"""Download/verify the official Windows release and extract its CPU-only subset.

Does not execute any downloaded binary or change host installation/settings.
"""
import hashlib
import json
import shutil
import time
from tempfile import TemporaryDirectory
import zipfile
from pathlib import Path

import httpx


URL = "https://github.com/ollama/ollama/releases/download/v0.40.17/ollama-windows-amd64.zip"
SIZE = 1618522644
DIGEST = "3dd80f6e3a9699f2eadf4ac418f00529cee594df9557541806eda1f1f3f5588a"
LICENSE_URL = "https://raw.githubusercontent.com/ollama/ollama/v0.40.17/LICENSE"
LICENSE_SHA256 = "5934ed2ce0d15154bcdb9c85203210abac0da4314af34081e36df4599f90b226"
CACHE = Path.home() / "AgentRF_Offline" / "ollama_v0.40.17"


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1048576), b""):
            result.update(block)
    return result.hexdigest()


def download():
    CACHE.mkdir(parents=True, exist_ok=True)
    archive = CACHE / "ollama-windows-amd64.zip"
    if archive.exists():
        if archive.stat().st_size != SIZE or digest(archive) != DIGEST:
            raise ValueError("Preserve an unrecognized existing runtime archive")
        return archive
    partial = archive.with_suffix(".zip.part")
    start = partial.stat().st_size if partial.exists() else 0
    if start > SIZE:
        raise ValueError("Unexpected partial runtime length")
    if shutil.disk_usage(CACHE).free < SIZE - start + 268435456:
        raise ValueError("Insufficient cache free space")
    for attempt in range(4):
        start = partial.stat().st_size if partial.exists() else 0
        if start == SIZE:
            break
        headers = {"Accept-Encoding": "identity"}
        if start:
            headers["Range"] = f"bytes={start}-"
        try:
            with httpx.stream("GET", URL, headers=headers, follow_redirects=True,
                              timeout=httpx.Timeout(60, connect=30)) as response:
                response.raise_for_status()
                if start and (response.status_code != 206 or not response.headers.get("content-range", "").startswith(f"bytes {start}-")):
                    raise ValueError("Runtime server did not honor resume; existing partial preserved")
                if not start and response.status_code != 200:
                    raise ValueError("Unexpected runtime HTTP response")
                count, shown = start, start
                with partial.open("ab" if partial.exists() else "xb") as stream:
                    for block in response.iter_bytes(1048576):
                        count += len(block)
                        if count > SIZE:
                            raise ValueError("Runtime response exceeds the official size")
                        stream.write(block)
                        if count - shown >= 134217728:
                            print(f"Runtime download: {count // 1048576}/{SIZE // 1048576} MiB", flush=True)
                            shown = count
            if count != SIZE:
                raise ValueError("Truncated runtime response")
            break
        except httpx.HTTPError:
            if attempt == 3:
                raise
            time.sleep(1)
    if partial.stat().st_size != SIZE or digest(partial) != DIGEST:
        raise ValueError("Official runtime SHA-256/size mismatch; partial retained")
    partial.rename(archive)
    return archive


def prepare():
    archive = download()
    runtime = CACHE / "cpu_runtime"
    if runtime.exists():
        raise FileExistsError("Preserve the existing CPU runtime extraction")
    with TemporaryDirectory(dir=CACHE, prefix="extract-") as tmp:
        staging = Path(tmp) / "cpu_runtime"
        staging.mkdir()
        files = _extract(archive, staging)
        staging.rename(runtime)
    result = {"release": "v0.40.17", "upstream_url": URL, "upstream_size": SIZE, "upstream_sha256": DIGEST,
              "runtime": str(runtime), "files": files, "total_bytes": sum(item["size"] for item in files),
              "scope": "CPU-only redistribution subset; no downloaded binaries were executed on host."}
    (CACHE / "cpu_runtime_provenance.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in result.items() if key != "files"}, indent=2), flush=True)
    return result


def _extract(archive, runtime):
    files = []
    with zipfile.ZipFile(archive) as zipped:
        for info in zipped.infolist():
            path = Path(info.filename)
            selected = info.filename == "ollama.exe" or (
                info.filename.startswith("lib/ollama/") and len(path.parts) == 3 and not info.is_dir())
            if not selected:
                continue
            if path.is_absolute() or ".." in path.parts or ":" in info.filename or "\\" in info.filename:
                raise ValueError("Unsafe runtime member path")
            target = runtime / path
            target.parent.mkdir(parents=True, exist_ok=True)
            with zipped.open(info) as source, target.open("xb") as destination:
                shutil.copyfileobj(source, destination, 1048576)
            if target.stat().st_size != info.file_size:
                raise ValueError("CPU runtime member length mismatch")
            files.append({"path": info.filename, "size": info.file_size, "sha256": digest(target)})
    if not (runtime / "ollama.exe").is_file() or not (runtime / "lib/ollama/ggml-cpu-x64.dll").is_file():
        raise ValueError("Missing CPU CLI/runtime files")
    response = httpx.get(LICENSE_URL, follow_redirects=True, timeout=30)
    response.raise_for_status()
    license_bytes = response.content
    if hashlib.sha256(license_bytes).hexdigest() != LICENSE_SHA256:
        raise ValueError("Ollama release license checksum differs")
    (runtime / "LICENSE").write_bytes(license_bytes)
    files.append({"path": "LICENSE", "size": len(license_bytes), "sha256": LICENSE_SHA256, "source_url": LICENSE_URL})
    return files


if __name__ == "__main__":
    prepare()
