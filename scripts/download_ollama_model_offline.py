"""Download and verify qwen2.5:3b-instruct into a native offline Ollama store.

Uses only anonymous official-registry HTTP and its HTTPS redirects. Never runs
Ollama, installs software, or changes host/VM/network configuration.
"""

import argparse
import hashlib
import http.client
import json
import os
import re
import shutil
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


REGISTRY = "https://registry.ollama.ai"
REPOSITORY = "library/qwen2.5"
TAG = "3b-instruct"
MANIFEST_URL = f"{REGISTRY}/v2/{REPOSITORY}/manifests/{TAG}"
MANIFEST_SHA256 = "357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b"
DEFAULT_CACHE = Path.home() / "AgentRF_Offline" / "qwen25_3b_instruct"
CHUNK_BYTES = 1024 * 1024
USER_AGENT = "AgentRF-OfflineDownloader/1"


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _now():
    return datetime.now(timezone.utc).isoformat()


class _HttpsRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        _require(urllib.parse.urlsplit(new_url).scheme == "https", "Refusing a non-HTTPS registry redirect")
        return super().redirect_request(request, fp, code, message, headers, new_url)


def _open(url, *, offset=0):
    headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
    if offset:
        headers["Range"] = f"bytes={offset}-"
    request = urllib.request.Request(url, headers=headers)
    return urllib.request.build_opener(_HttpsRedirects()).open(request, timeout=30)


def validate_manifest(raw, expected_sha256=MANIFEST_SHA256):
    """Validate exact pinned bytes and safe native-store blob descriptors."""
    _require(isinstance(raw, bytes) and 0 < len(raw) <= 1024 * 1024, "Invalid manifest byte budget")
    actual = hashlib.sha256(raw).hexdigest()
    _require(actual == expected_sha256, "Official tag manifest differs from the pinned SHA-256")
    manifest = json.loads(raw)
    _require(isinstance(manifest, dict) and manifest.get("schemaVersion") == 2
             and manifest.get("mediaType") == "application/vnd.docker.distribution.manifest.v2+json",
             "Unsupported registry manifest format")
    layers = manifest.get("layers")
    _require(isinstance(layers, list) and layers, "Missing model manifest layers")
    descriptors = [manifest.get("config"), *layers]
    seen = set()
    for descriptor in descriptors:
        _require(isinstance(descriptor, dict) and isinstance(descriptor.get("mediaType"), str)
                 and descriptor["mediaType"] and isinstance(descriptor.get("digest"), str)
                 and re.fullmatch(r"sha256:[0-9a-f]{64}", descriptor["digest"])
                 and type(descriptor.get("size")) is int and descriptor["size"] > 0,
                 "Invalid blob digest/media type/size")
        _require(descriptor["digest"] not in seen, "Duplicate blob digest in manifest")
        seen.add(descriptor["digest"])
    _require(sum(layer["mediaType"] == "application/vnd.ollama.image.model" for layer in layers) == 1,
             "Expected exactly one model layer")
    return manifest, descriptors


def verify_file(path, expected_size, expected_sha256):
    """Hash the stored bytes without loading a large GGUF into memory."""
    path = Path(path)
    _require(not path.is_symlink() and path.is_file(), "Expected a regular, non-symlink cached file")
    _require(path.stat().st_size == expected_size, "Stored file size differs from the manifest")
    digest, count = hashlib.sha256(), 0
    with path.open("rb") as stream:
        while block := stream.read(CHUNK_BYTES):
            digest.update(block)
            count += len(block)
    _require(count == expected_size and digest.hexdigest() == expected_sha256,
             "Stored file SHA-256 differs from the manifest")
    return digest.hexdigest()


def _write_control(path, value):
    """Replace only this downloader's recognized control files, preserving unknown files."""
    if path.exists():
        previous = json.loads(path.read_text(encoding="utf-8"))
        _require(previous.get("schema") == value["schema"] and previous.get("manifest_sha256") == MANIFEST_SHA256,
                 "Existing control file is not owned by this pinned download")
    temporary = path.with_name(f".{path.name}.{uuid4().hex}.tmp")
    with temporary.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def _prepare_cache(root):
    root = Path(root).resolve()
    _require(root.drive.upper() != "C:", "Use the approved F: cache; do not consume C: space")
    root.mkdir(parents=True, exist_ok=True)
    owner = root / "download_owner.json"
    if owner.exists():
        recorded = json.loads(owner.read_text(encoding="utf-8"))
        _require(recorded.get("schema") == "agent_rf_ollama_offline_owner_v1"
                 and recorded.get("manifest_sha256") == MANIFEST_SHA256
                 and recorded.get("repository") == REPOSITORY and recorded.get("tag") == TAG,
                 "Existing cache ownership differs; preserving all files")
    else:
        _require(not any(root.iterdir()), "Refusing to modify a nonempty cache without this download's ownership marker")
        _write_control(owner, {"schema": "agent_rf_ollama_offline_owner_v1", "manifest_sha256": MANIFEST_SHA256,
                               "repository": REPOSITORY, "tag": TAG, "created_at_utc": _now()})
    return root


def _progress(root, descriptor, current, started, received, *, state="downloading"):
    elapsed = max(time.monotonic() - started, 0.001)
    rate = received / elapsed
    remaining = descriptor["size"] - current
    eta = remaining / rate if rate else None
    value = {"schema": "agent_rf_ollama_offline_progress_v1", "manifest_sha256": MANIFEST_SHA256,
             "state": state, "digest": descriptor["digest"], "media_type": descriptor["mediaType"],
             "downloaded_bytes": current, "expected_bytes": descriptor["size"], "bytes_per_second": round(rate),
             "eta_seconds": round(eta) if eta is not None else None, "updated_at_utc": _now()}
    _write_control(root / "download_progress.json", value)
    print(f"[{state}] {current / 1048576:.1f}/{descriptor['size'] / 1048576:.1f} MiB "
          f"({100 * current / descriptor['size']:.1f}%), {rate / 1048576:.2f} MiB/s, "
          f"ETA {round(eta) if eta is not None else '?'}s", flush=True)


def _download_blob(root, descriptor):
    digest = descriptor["digest"].split(":", 1)[1]
    target = root / "models" / "blobs" / f"sha256-{digest}"
    url = f"{REGISTRY}/v2/{REPOSITORY}/blobs/{descriptor['digest']}"
    if target.exists():
        verify_file(target, descriptor["size"], digest)
        print(f"[cached] {descriptor['mediaType'].rsplit('.', 1)[-1]} {descriptor['size']} bytes verified", flush=True)
        return {**descriptor, "path": str(target), "source_url": url, "transfer": "verified_existing"}
    part = target.with_name(target.name + ".part")
    _require(not part.is_symlink(), "Refusing a symlink partial file")
    offset = part.stat().st_size if part.exists() else 0
    _require(offset <= descriptor["size"], "Partial file exceeds the pinned size; preserving it")
    _require(shutil.disk_usage(root).free >= descriptor["size"] - offset + 256 * 1024 * 1024,
             "Insufficient free space for the pinned blob and reserve")
    hasher = hashlib.sha256()
    if offset:
        print(f"[resume] Hashing {offset} existing partial bytes", flush=True)
        with part.open("rb") as stream:
            while block := stream.read(CHUNK_BYTES):
                hasher.update(block)
    start_offset, received = offset, 0
    started, last_progress, failures = time.monotonic(), 0.0, 0
    final_host = None
    network_errors = (urllib.error.URLError, TimeoutError, ConnectionError, http.client.IncompleteRead, ssl.SSLError)
    print(f"[blob] {descriptor['mediaType'].rsplit('.', 1)[-1]} {descriptor['size']} bytes", flush=True)
    with part.open("ab") as destination:
        while offset < descriptor["size"]:
            try:
                with _open(url, offset=offset) as response:
                    status = response.status
                    _require(status in (200, 206), "Unexpected blob HTTP status")
                    if status == 206:
                        match = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)", response.headers.get("Content-Range", ""))
                        _require(match and int(match[1]) == offset and int(match[3]) == descriptor["size"]
                                 and offset <= int(match[2]) < descriptor["size"], "Invalid resumed Content-Range")
                    else:
                        _require(offset == 0, "Server ignored Range; preserving the partial rather than corrupting it")
                        length = response.headers.get("Content-Length")
                        _require(length is None or int(length) == descriptor["size"], "Blob Content-Length differs")
                    final_host = urllib.parse.urlsplit(response.geturl()).hostname
                    while block := response.read(CHUNK_BYTES):
                        _require(offset + len(block) <= descriptor["size"], "Blob response exceeds the pinned size")
                        destination.write(block)
                        hasher.update(block)
                        offset += len(block)
                        received += len(block)
                        if time.monotonic() - last_progress >= 10:
                            destination.flush()
                            _progress(root, descriptor, offset, started, received)
                            last_progress = time.monotonic()
                    if offset != descriptor["size"]:
                        raise http.client.IncompleteRead(b"", descriptor["size"] - offset)
            except network_errors as error:
                failures += 1
                destination.flush()
                if failures > 8:
                    raise RuntimeError(f"Blob transfer failed after retries ({type(error).__name__}); partial retained") from None
                # Never print exception URLs: redirect targets may carry signed credentials.
                print(f"[retry] {type(error).__name__}; retained {offset} bytes, retry {failures}/8", flush=True)
                time.sleep(min(2 ** failures, 30))
        destination.flush()
        os.fsync(destination.fileno())
    _require(part.stat().st_size == descriptor["size"] and hasher.hexdigest() == digest,
             "Downloaded bytes fail pinned size/SHA-256; partial preserved")
    _require(not target.exists(), "Verified blob target appeared concurrently; preserving both files")
    part.rename(target)
    _progress(root, descriptor, offset, started, received, state="downloaded")
    return {**descriptor, "path": str(target), "source_url": url, "final_https_hostname": final_host,
            "transfer": "resumed" if start_offset else "downloaded", "resumed_from_bytes": start_offset}


def download_model(cache_root=DEFAULT_CACHE):
    root = _prepare_cache(cache_root)
    print(f"[manifest] Fetching official {REPOSITORY}:{TAG}; pinned SHA256 {MANIFEST_SHA256}", flush=True)
    with _open(MANIFEST_URL) as response:
        raw = response.read(1024 * 1024 + 1)
    manifest, descriptors = validate_manifest(raw)
    models_root = root / "models"
    (models_root / "blobs").mkdir(parents=True, exist_ok=True)
    # Retain config, license, template, and system blobs before the large GGUF transfer.
    files = [_download_blob(root, descriptor) for descriptor in sorted(descriptors, key=lambda item: item["size"])]
    print("[verify] Independently hashing all five stored blobs", flush=True)
    for item in files:
        verify_file(item["path"], item["size"], item["digest"].split(":", 1)[1])
    native_manifest = models_root / "manifests" / "registry.ollama.ai" / "library" / "qwen2.5" / TAG
    native_manifest.parent.mkdir(parents=True, exist_ok=True)
    if native_manifest.exists():
        verify_file(native_manifest, len(raw), MANIFEST_SHA256)
    else:
        with native_manifest.open("xb") as stream:
            stream.write(raw)  # Exact official bytes, without reserialization or an added newline.
    verify_file(native_manifest, len(raw), MANIFEST_SHA256)
    config_path = models_root / "blobs" / manifest["config"]["digest"].replace(":", "-")
    config = json.loads(config_path.read_bytes())
    result = {"schema": "agent_rf_ollama_offline_provenance_v1", "manifest_sha256": MANIFEST_SHA256,
              "status": "verified_offline_ollama_model_store", "verified_at_utc": _now(), "registry": REGISTRY,
              "repository": REPOSITORY, "tag": TAG, "manifest_source_url": MANIFEST_URL,
              "manifest_path": str(native_manifest), "manifest_bytes": len(raw), "models_root": str(models_root),
              "blob_count": len(files), "blob_bytes": sum(item["size"] for item in files),
              "native_store_bytes": len(raw) + sum(item["size"] for item in files),
              "files": files, "model_metadata": config, "ollama_executed": False, "software_installed": False,
              "verification": "Exact manifest pin plus independent stored-byte size/SHA-256 verification for every blob."}
    _write_control(root / "download_provenance.json", result)
    _write_control(root / "download_progress.json", {"schema": "agent_rf_ollama_offline_progress_v1",
                   "manifest_sha256": MANIFEST_SHA256, "state": "verified_complete", "updated_at_utc": _now(),
                   "native_store_bytes": result["native_store_bytes"], "models_root": str(models_root)})
    print(json.dumps({key: result[key] for key in ("status", "models_root", "manifest_sha256", "blob_count",
                                                   "blob_bytes", "native_store_bytes", "model_metadata")}, indent=2), flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache_root", nargs="?", type=Path, default=DEFAULT_CACHE)
    args = parser.parse_args()
    try:
        download_model(args.cache_root)
    except Exception as error:
        # Exception messages from HTTP libraries can contain signed redirect URLs.
        print(f"[failed] {type(error).__name__}; partial files retained; no Ollama process was started", flush=True)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
