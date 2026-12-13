"""Check the shipped RF and portable deployment using only generated input files."""
import copy
from pathlib import Path
import sys
import zipfile

import joblib
import pytest

from test_candidate_evaluation import release_inputs, source_candidate, _write_csv

sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
import course_desktop as cd


@pytest.mark.skipif(sys.version_info[:2] != (3, 12), reason="The course bundle requires Python 3.12")
def test_checkout_alone_loads_the_frozen_estimator(tmp_path):
    record = cd.original_record()
    bundle = cd.get_bundle(record)
    assert len(bundle["estimator"].estimators_) == 200
    assert bundle["estimator"].n_features_in_ == 56
    assert bundle["metadata"]["model_id"] == "rf-import-candidate-33538d8ba82b4f48961d18b6d2f111d2"
    config = cd.api._read_json(cd.CONFIG)
    settings = cd.build_installation(bundle, record, config, cd.SPLIT, cd.REVIEW, cd.HELPER,
                                     tmp_path / "Teacher Desktop", check=True)
    cd.smoke(settings)
    assert cd.get_bundle(record)["metadata"] == bundle["metadata"]


def test_portable_helper_receipt_is_limited_to_three_loopback_ports(tmp_path, monkeypatch):
    import json
    from agent_rf_desktop import service
    settings = service.AppSettings(tmp_path / "record", "a" * 64, tmp_path, cd.HELPER,
                                   cd.HELPER_PIN, service.PORTABLE_CPU)
    receipt = {"status": "cpu_ready", "pid": 111, "size_vram": 0}

    def prepare(argv, **kwargs):
        kwargs["stdout"].write(json.dumps(receipt).encode())
        return service.subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(service.subprocess, "run", prepare)
    for n, endpoint in enumerate((*service.PORTABLE_ENDPOINTS, "http://127.0.0.1:11434",
                                  "http://127.0.0.1:1234", "http://192.168.1.2:21435")):
        run = tmp_path / str(n)
        run.mkdir()
        receipt["endpoint"] = endpoint
        if n < 3:
            assert service._prepare_runtime(settings, run) == endpoint
        else:
            with pytest.raises(RuntimeError, match="readiness"):
                service._prepare_runtime(settings, run)


def test_runtime_retry_never_selects_a_partial_extraction(tmp_path, monkeypatch):
    import prepare_ollama_cpu_runtime as runtime
    monkeypatch.setattr(runtime, "CACHE", tmp_path)
    monkeypatch.setattr(runtime, "download", lambda: tmp_path / "archive.zip")

    def interrupted(archive, target):
        (target / "ollama.exe").write_bytes(b"fixture only")
        raise TimeoutError("download interrupted")

    monkeypatch.setattr(runtime, "_extract", interrupted)
    with pytest.raises(TimeoutError):
        runtime.prepare()
    assert not (tmp_path / "cpu_runtime").exists()

    def success(archive, target):
        (target / "LICENSE").write_text("fixture")
        return []

    monkeypatch.setattr(runtime, "_extract", success)
    runtime.prepare()
    assert (tmp_path / "cpu_runtime" / "LICENSE").is_file()


def test_public_record_and_split_keep_original_protocol():
    meta = cd.api._read_json(cd.ORIGINAL)
    assert cd.digest(cd.ORIGINAL.read_bytes()) == cd.RELEASE_PIN
    rows = cd.load_manifest(cd.SPLIT)
    assert {row["reviewer"] for row in rows} == {"LAB_REVIEWER"}
    assert len(rows) == 140 and sum(row["split_role"] == "dev" for row in rows) == 45
    assert cd.split_fingerprint(rows) != meta["candidate"]["split_fingerprint"]
    assert cd.api._package_code() == meta["package_code"]
    for file, pin in [(cd.SPLIT, cd.SPLIT_PIN), (cd.REVIEW, cd.REVIEW_PIN), (cd.HELPER, cd.HELPER_PIN),
                      (cd.CONFIG, meta["files"]["config"]["sha256"])]:
        cd.pinned(file, pin)


@pytest.mark.parametrize("failure", ["wrong_bytes", "extra", "bad_path", "omitted"])
def test_import_does_not_deserialize_untrusted_files(failure, tmp_path, monkeypatch):
    model = cd.api._read_json(cd.ORIGINAL)
    files = {Path(f["path"].replace("\\", "/")).name: b"test" for f in model["files"].values()}
    files["release.json"] = cd.ORIGINAL.read_bytes()
    if failure == "extra":
        files["extra.txt"] = b"extra"
    if failure == "bad_path":
        files["../model.joblib"] = files.pop(cd.MODEL)
    if failure == "omitted":
        files.pop(cd.MODEL)
    path = tmp_path / "input.zip"
    with zipfile.ZipFile(path, "w") as output:
        for name, b in files.items():
            output.writestr(name, b)
    monkeypatch.setattr(joblib, "load", lambda *a, **k: pytest.fail("unexpected deserialization"))
    with pytest.raises(ValueError, match="Wrong ZIP|Unexpected SHA-256"):
        cd.read_export(path, model)


def test_local_install_moves_paths_and_keeps_all_trees(release_inputs, tmp_path):
    inputs = release_inputs
    original = joblib.load(inputs["model"])
    training = copy.deepcopy(original["metadata"])
    rows = [dict(row, reviewer="LAB_REVIEWER") for row in inputs["rows"]]
    _write_csv(inputs["split"], rows)
    home = tmp_path / "new location" / "desktop"
    def install():
        return cd.build_installation(original, {
            "package_code": cd.api._package_code(),
            "candidate": cd.api._candidate_contract(original["metadata"]),
            "files": {"model": {"sha256": cd.api._digest(inputs["model"])}}},
            {"backend": "ollama"}, inputs["split"], inputs["review"], cd.HELPER, home, check=True)
    settings = install()
    assert settings == install()
    assert original["metadata"] == training
    assert settings.release_record.is_relative_to(home)
    record = cd.api._read_json(settings.release_record)
    assert record["candidate"]["split_fingerprint"] == cd.split_fingerprint(rows)
    assert record["candidate"]["split_fingerprint"] != training["split_fingerprint"]
    assert record["candidate"]["model_id"] == training["model_id"]
    result = cd.analyze_file(inputs["source_fixture"]["sample"], settings, mode="rf")
    assert result["status"] == "completed" and result["prediction"]["model_id"] == training["model_id"]
    Path(record["files"]["model"]["path"]).write_bytes(b"changed")
    with pytest.raises(ValueError, match="Different local file"):
        install()
