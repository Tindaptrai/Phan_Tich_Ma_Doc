"""Relocate the trusted E2 classifier into a separately labelled local Desktop installation."""
from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / name) for name in ("src", "desktop_app", "scripts")]

import joblib
import numpy as np
from agent_rf import candidate_evaluation as api
from agent_rf.cli import _synthetic_pe
from agent_rf.dataset import load_manifest
from agent_rf.model import split_fingerprint
from agent_rf_desktop.service import AppSettings, PORTABLE_CPU, PORTABLE_ENDPOINTS, analyze_file
from portable_tools import resolve_tools

ORIGINAL = ROOT / "Thuc_nghiem_AgentRF/02_Random_Forest/04_E2_goc/release.json"
PACKAGE = ROOT / "course_model"
MODEL = "rf_import_candidate.joblib"
SIDECAR = "rf_import_candidate.json"
SPLIT = PACKAGE / "e2_split.public.csv"
REVIEW = ROOT / "docs/DANH_GIA_HAI_VONG_AGENT.md"
HELPER = ROOT / "scripts/prepare_portable_ollama.ps1"
CONFIG = ROOT / "config/agent.ollama.schema.cpu.example.json"
RELEASE_PIN = "166315595bb3b035677c3f7a1e310ed90542de4948e3fb9e5027cd7154ce7159"
SPLIT_PIN = "592d115247fa85b10227e95507b242e69850ca8439238a0f019b6d5703fa8ce8"
REVIEW_PIN = "5783c07bbbb78e103ed7165e90d1f4d0eb512dc918390ea2a8161b303ce30dd5"
HELPER_PIN = "99e2eea922825350e1b4378f5cde1dc2af4cbfe9172cb283861a8bc892fdb355"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def pinned(path, checksum):
    require(not path.is_symlink() and path.is_file(), f"Missing file: {path}")
    raw = path.read_bytes()
    require(digest(raw) == checksum, f"Unexpected SHA-256 for {path.name}")
    return raw


def original_record():
    record = json.loads(pinned(ORIGINAL, RELEASE_PIN))
    require(api._package_code() == record["package_code"], "Core files differ from the course version")
    live = api._runtime_versions()
    require(live["python"].startswith("3.12.") and sys.maxsize > 2**32, "Use Python 3.12 x64")
    for key, expected in record["runtime_versions"].items():
        if key != "python":
            require(live.get(key) == expected, f"Install the pinned version of {key}: {expected}")
    pinned(SPLIT, SPLIT_PIN)
    pinned(REVIEW, REVIEW_PIN)
    pinned(HELPER, HELPER_PIN)
    pinned(CONFIG, record["files"]["config"]["sha256"])
    return record


def read_export(archive, record):
    """Allow only the exact six flat files. No extractall, no untrusted pickle load."""
    pins = {Path(item["path"].replace("\\", "/")).name: item["sha256"] for item in record["files"].values()}
    pins["release.json"] = RELEASE_PIN
    with zipfile.ZipFile(archive) as z:
        items = z.infolist()
        require(len(items) == 6 and set(z.namelist()) == pins.keys(), "Wrong ZIP, need the six E2 files")
        require(all(not f.flag_bits & 1 and 0 < f.file_size < 16 * 1024**2 for f in items), "Invalid ZIP member")
        content = {}
        for name, pin in pins.items():
            b = z.read(name)
            require(digest(b) == pin, f"Unexpected SHA-256 in ZIP: {name}")
            if name in (MODEL, SIDECAR):
                content[name] = b
            if name == "e2_split.csv":
                rows = list(csv.DictReader(io.StringIO(b.decode("utf-8-sig"))))
                for row in rows:
                    row["reviewer"] = "LAB_REVIEWER"
                require(rows == load_manifest(SPLIT), "Public split differs beyond reviewer redaction")
    return content


def import_export(archive, record):
    content = read_export(archive, record)
    for name, b in content.items():
        target = PACKAGE / name
        if target.exists():
            require(target.read_bytes() == b, "Preserve the different local file: " + name)
        else:
            with target.open("xb") as stream:
                stream.write(b)
    print("Six original hashes verified. Only the RF and its sidecar were imported.")


def get_bundle(record):
    if not all((PACKAGE / name).is_file() for name in (MODEL, SIDECAR)):
        raise FileNotFoundError(
            "Missing E2 files in course_model. Restore the original tracked model and JSON from Git "
            "or use setup.ps1 -Demo for the separate synthetic test.")
    files = record["files"]
    # This core routine checks BOTH immutable buffers before calling joblib.load on the same bytes.
    bundle = api._load_verified_candidate(PACKAGE / MODEL, files["model"]["sha256"], files["metadata"]["sha256"])
    require(api._candidate_contract(bundle["metadata"]) == record["candidate"], "Wrong E2 classifier")
    return bundle


def local_pair(bundle, split):
    # The original split fingerprint includes the reviewer identity. Preserve the entire
    # fitted estimator while binding its local metadata copy to the pseudonymized CSV.
    metadata = copy.deepcopy(bundle["metadata"])
    fingerprint = split_fingerprint(load_manifest(split))
    metadata["split_hash"] = metadata["split_fingerprint"] = fingerprint
    api._validate_split(split, metadata)
    buffer = io.BytesIO()
    joblib.dump({"estimator": bundle["estimator"], "metadata": metadata}, buffer)
    return buffer.getvalue(), json.dumps(metadata, ensure_ascii=False, sort_keys=True).encode("utf-8")


def verify_same_forest(first, second):
    """Compare all fitted trees, including decisions, distributions and node statistics."""
    require(len(first.estimators_) == len(second.estimators_) == 200, "Incorrect tree count")
    require(np.array_equal(first.classes_, second.classes_), "Class order changed")
    for old, new in zip(first.estimators_, second.estimators_):
        a, b = old.tree_.__getstate__(), new.tree_.__getstate__()
        require(a.keys() == b.keys() and all(np.array_equal(a[k], b[k]) for k in a), "Tree changed")
    x = np.random.default_rng(198).integers(0, 10, (32, first.n_features_in_))
    require(np.array_equal(first.predict(x), second.predict(x))
            and np.allclose(first.predict_proba(x), second.predict_proba(x), atol=1e-12, rtol=0),
            "Serialization altered classifier outputs")


def write_immutable(file, data):
    if file.exists():
        require(file.is_file() and not file.is_symlink() and file.read_bytes() == data, "Different local file: " + str(file))
    else:
        with file.open("xb") as stream:
            stream.write(data)


def encoded(obj):
    return (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode("utf-8")


def build_installation(bundle, record, config, split, review, helper, home, *, check=False):
    model_bytes, metadata_bytes = local_pair(bundle, split)
    # Separate install ID for each path, helper, Python patch and version of the inputs.
    inputs = {"model": model_bytes, "metadata": metadata_bytes, "config": encoded(config)}
    hashes = {key: digest(value) for key, value in inputs.items()}
    details = {"kind": "local_desktop_inference", "original_source": record["files"]["model"]["sha256"],
               "runtime": api._runtime_versions(), "checkout": str(ROOT), "content": hashes,
               "split": api._digest(split), "review": api._digest(review), "helper": api._digest(helper)}
    instance = home / "installs" / digest(encoded(details))[:24]
    files = instance / "inputs"
    files.mkdir(parents=True, exist_ok=True)
    paths = {"model": files / MODEL, "metadata": files / SIDECAR, "config": files / "tools.json",
             "split": split, "manual_review": review}
    for key, content in inputs.items():
        write_immutable(paths[key], content)
    release = instance / "release"
    locked = release / "release.json"
    if not locked.exists():
        api.prepare_release(paths["model"], split, paths["config"], review, release,
                            expected_artifact_sha256=hashes["model"], expected_metadata_sha256=hashes["metadata"])
    # Never trust a stale or hand-edited app_config.json or a digest copied from it.
    data = locked.read_bytes()
    info = json.loads(data)
    require(info["files"] == api._snapshot_files(paths), "Local release references other files")
    require(info["package_code"] == record["package_code"] and info["runtime_versions"] == details["runtime"],
            "Local release environment differs")
    settings = {"release_record": str(locked), "release_sha256": digest(data),
                "runs_root": str(home / "runs"), "prepare_script": str(helper),
                "prepare_sha256": details["helper"], "prepare_endpoint": PORTABLE_CPU}
    write_immutable(instance / "app_config.json", encoded(settings))
    write_immutable(instance / "deployment.json", encoded(details))
    if check:
        _, local, copy_bundle, _ = api._load_release(locked, digest(data))
        verify_same_forest(bundle["estimator"], copy_bundle["estimator"])
        require(local["candidate"]["model_id"] == record["candidate"]["model_id"], "Wrong model ID")
    return AppSettings.from_file(instance / "app_config.json")


def smoke(settings):
    with tempfile.TemporaryDirectory(prefix="rf-check-") as tmp:
        sample = Path(tmp) / "no-code.exe"
        sample.write_bytes(_synthetic_pe())
        # The fixture is data only and is never run. Keep its snapshot and report temporary.
        from dataclasses import replace
        result = analyze_file(sample, replace(settings, runs_root=Path(tmp) / "runs"), mode="rf")
        require(result["status"] == "completed" and result["prediction"]["feature_count"] == 56,
                "Desktop RF smoke check failed: " + str(result["errors"]))
        print("Desktop RF OK | 200 trees | 56 features | synthetic PE, no accuracy claim")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--model-zip", type=Path)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--check-agent", action="store_true", help="Verify the Qwen CPU session and tools")
    parser.add_argument("--agent", action="store_true", help="Install missing analysis tools")
    args = parser.parse_args()
    record = original_record()
    if args.model_zip:
        import_export(args.model_zip, record)
    bundle = get_bundle(record)
    conf = json.loads(pinned(CONFIG, record["files"]["config"]["sha256"]))
    missing = resolve_tools(conf["tools"], download=args.agent)
    if missing:
        print("RF available. Missing optional analyzers:", ", ".join(missing), "| setup.ps1 -Agent")
    home = Path(os.environ["LOCALAPPDATA"]) / "AgentRF" / "CourseDesktop"
    settings = build_installation(bundle, record, conf, SPLIT, REVIEW, HELPER, home, check=args.check)
    if args.check_agent:
        require(not missing, "Missing tools: " + ", ".join(missing))
        from agent_rf_desktop.service import _prepare_runtime
        # Windows can keep an inherited log handle until Ollama exits.
        # Keep the preflight logs, including failed attempts, for diagnostics.
        check_dir = Path(tempfile.mkdtemp(prefix="cpu-check-", dir=home))
        print("CPU preparation logs:", check_dir / "logs", flush=True)
        endpoint = _prepare_runtime(settings, check_dir)
        require(endpoint in PORTABLE_ENDPOINTS, "Unexpected local server")
        print("CPU ready at", endpoint)
        return
    if args.check:
        smoke(settings)
        print("Reports:", settings.runs_root)
        return
    import tkinter as tk
    from agent_rf_desktop.gui import DesktopApp
    window = tk.Tk()
    from agent_rf_desktop.service import check_startup_session
    DesktopApp(window, settings, session_check=check_startup_session)
    window.mainloop()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"AgentRF | {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
