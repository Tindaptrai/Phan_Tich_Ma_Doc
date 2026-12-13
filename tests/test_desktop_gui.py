"""Native Tk integration checks using harmless files and injected analysis only."""

import copy
import importlib
import importlib.util
import json
import sys
import threading
import time
import tkinter as tk
from tkinter import font as tkfont, ttk
from pathlib import Path
from types import SimpleNamespace

import pytest


APP_ROOT = Path(__file__).resolve().parents[1] / "desktop_app"
sys.path.insert(0, str(APP_ROOT))


class Dialogs:
    def __init__(self):
        self.messages = []
        self.file = ""
        self.directory = ""

    def askopenfilename(self, **kwargs):
        return self.file

    def askdirectory(self, **kwargs):
        return self.directory

    def showerror(self, title, message, **kwargs):
        self.messages.append(("error", title, message))

    def showinfo(self, title, message, **kwargs):
        self.messages.append(("info", title, message))


@pytest.fixture
def gui():
    try:
        return importlib.import_module("agent_rf_desktop.gui")
    except ModuleNotFoundError as exc:
        pytest.fail(f"The native desktop interface is not implemented: {exc}")


@pytest.fixture(scope="module")
def tk_session():
    window = tk.Tk()
    window.withdraw()
    yield window
    window.destroy()


@pytest.fixture
def root(tk_session):
    window = tk.Toplevel(tk_session)
    window.withdraw()
    yield window
    try:
        window.destroy()
    except tk.TclError:
        pass


@pytest.fixture
def result(tmp_path):
    reports = tmp_path / "run" / "reports"
    reports.mkdir(parents=True)
    return {
        "schema": "agent_rf_desktop_result_v1", "run_id": "harmless-ui-fixture",
        "status": "needs_review", "mode": "agent", "run_dir": str(reports.parent),
        "report_dir": str(reports), "elapsed_seconds": 1.25,
        "input": {"original_path": str(tmp_path / "harmless.exe"),
                  "original_name": "harmless.exe", "sha256": "a" * 64, "size": 1024,
                  "snapshot_path": str(reports.parent / "input" / "sample.exe"),
                  "known_role": "unregistered"},
        "prediction": {"binary_prediction": 0, "rf_score": 0.125,
                       "model_id": "synthetic-ui", "schema_version": "features_v1_course",
                       "domain": "synthetic_test", "status": "candidate_not_frozen"},
        "features": {"so_section": 2, "entropy_max": 6.25, "so_import": 0},
        "observations": [{"id": "o3", "tool": "inspect_packing", "source": "tool",
                          "status": "ok", "evidence_ids": ["o3"],
                          "result": {"status": "ok", "summary": {"packer_hits": 0,
                                     "protector_hits": 0, "unknown_hits": 1,
                                     "scan_inconclusive": True}}}],
        "claims": [{"text": "An unverified synthetic claim", "evidence_ids": ["o3"]}],
        "errors": [{"stage": "agent", "status": "needs_review", "message": "Synthetic review needed"}],
        "events": [{"phase": "snapshot", "message": "Verified harmless snapshot"}],
        "release": {"record": "C:/Lab/fixture/release.json", "record_sha256": "b" * 64,
                    "model_id": "synthetic-ui", "release_status": "frozen",
                    "artifact_status": "candidate_not_frozen"},
        "report_files": {"app_json": str(reports / "report.json"),
                         "app_md": str(reports / "report.md")},
    }


def pump(root, predicate, timeout=3):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        root.update()
        if predicate():
            return
        time.sleep(0.01)
    pytest.fail("Tk did not deliver the worker result within the test deadline")


def make_app(gui, root, **kwargs):
    return gui.DesktopApp(root, object(), dialogs=kwargs.pop("dialogs", Dialogs()), **kwargs)


def test_check_once_at_open_without_input(gui, root):
    caller = threading.get_ident()
    calls = []

    def check(settings):
        calls.append(threading.get_ident())
        return "archived"

    app = make_app(gui, root, session_check=check)
    pump(root, lambda: "Đã lưu phiên cũ" in app.session_var.get())
    assert len(calls) == 1 and calls[0] != caller
    assert app.selected_path is None and not app.busy and app.result is None
    assert not app.dialogs.messages


def test_failed_startup_check_does_not_disable_rf(gui, root, tmp_path, result):
    def check(settings):
        raise TimeoutError

    sample = tmp_path / "empty.exe"
    sample.write_bytes(b"data only")
    app = make_app(gui, root, session_check=check, analyze=lambda *a, **kw: result)
    pump(root, lambda: "Kiểm tra lại" in app.session_var.get())
    assert not app.dialogs.messages and app.set_input(sample)
    assert app.mode_var.get() == "rf" and app.start_analysis()
    pump(root, lambda: not app.busy)
    assert app.result is result


def test_late_session_message_cannot_replace_agent_result(gui, root, tmp_path, result):
    release = threading.Event()

    def check(settings):
        release.wait(3)
        return "archived"

    sample = tmp_path / "empty.exe"
    sample.write_bytes(b"data only")
    app = make_app(gui, root, session_check=check, analyze=lambda *a, **kw: result)
    try:
        assert app.set_input(sample)
        app.mode_var.set("agent")
        assert app.start_analysis()
        pump(root, lambda: not app.busy)
        old = app.session_var.get(), app.progress_var.get()
        release.set()
        finished = threading.Event()
        root.after(180, finished.set)
        pump(root, finished.is_set)
        assert (app.session_var.get(), app.progress_var.get()) == old
        assert app.result is result
    finally:
        release.set()


def test_worker_keeps_tk_responsive_and_disables_duplicate_jobs(gui, root, tmp_path, result):
    sample = tmp_path / "harmless.exe"
    sample.write_bytes(b"Harmless UI fixture; never an executable.")
    entered, release = threading.Event(), threading.Event()
    calls, render_threads = [], []
    main_thread = threading.get_ident()

    def analyze(path, settings, *, mode, progress):
        calls.append((path, mode, threading.get_ident()))
        entered.set()
        progress("Snapshot verified")
        assert release.wait(3)
        return copy.deepcopy(result)

    app = make_app(gui, root, analyze=analyze)
    original_render = app.render_result

    def render(value):
        render_threads.append(threading.get_ident())
        original_render(value)

    app.render_result = render
    assert app.mode_var.get() == "rf"
    assert app.set_input(sample)
    try:
        assert app.start_analysis()
        assert entered.wait(1)
        root.update()
        assert app.busy
        assert app.choose_button.instate(["disabled"])
        assert app.analyze_button.instate(["disabled"])
        assert all(button.instate(["disabled"]) for button in app.mode_buttons)
        assert not app.start_analysis()
        assert not app.set_input(tmp_path / "another.exe")
        assert root.winfo_exists()
    finally:
        release.set()
    pump(root, lambda: not app.busy)
    assert len(calls) == 1
    assert calls[0][:2] == (sample, "rf")
    assert calls[0][2] != main_thread
    assert render_threads == [main_thread]
    assert not app.choose_button.instate(["disabled"])
    assert not app.analyze_button.instate(["disabled"])
    assert not app.export_button.instate(["disabled"])
    assert float(app.progress.cget("value")) == 0
    assert str(app.progress.cget("mode")) == "determinate"


def test_render_preserves_class_zero_unknown_and_raw_claims(gui, root, result):
    app = make_app(gui, root)
    app.render_result(result)
    assert app.rf_class_var.get() == "Class 0"
    assert app.rf_score_var.get() == "0.125000"
    assert app.status_var.get() == "Cần xem xét · needs_review"
    assert "a" * 64 in app.sha_var.get()
    assert app.role_var.get() == "unregistered"
    tools = app.tools_text.get("1.0", "end")
    assert '"packer_hits": 0' in tools
    assert '"unknown_hits": 1' in tools
    assert '"scan_inconclusive": true' in tools
    assert "inconclusive" in tools.lower()
    assert "not obfuscated" not in tools.lower()
    assert "An unverified synthetic claim" in app.claims_text.get("1.0", "end")
    assert "manual review required" in app.claims_notice.cget("text").lower()
    assert "Verified harmless snapshot" in app.events_text.get("1.0", "end")
    assert "candidate_not_frozen" in app.release_var.get()


def test_v2_renders_evidence_findings_and_review_separate_from_completed_workflow(gui, root, result):
    result.update(schema="agent_rf_desktop_result_v2",
                  agent_policy={"policy_id": "desktop_grounded_ollama_v1", "claims_mode": "fact_catalog_selection",
                                "core_workflow_status": "completed", "audit_file": "grounded_actions.jsonl"},
                  assessment={"schema": "desktop_assessment_v1", "status": "review_required",
                              "malware_verdict": "not_established", "grounding_valid": True,
                              "protection": {"status": "measured", "packer_hits": 0, "protector_hits": 1,
                                             "detections": [{"name": ".NET Reactor", "type": "Protector", "version": "6.X",
                                                             "info": "Control Flow, Anti-ILDASM"}]},
                              "review_reasons": ["Protection was observed; manual review required"],
                              "limitations": ["Static evidence does not establish an actual malware label"]})
    result["observations"][0]["result"]["summary"].update(protector_hits=1, unknown_hits=0, scan_inconclusive=False)
    result["claims"] = [{"text": "DiE measured packer_hits=0 and protector_hits=1.", "evidence_ids": ["o3"]}]
    result["errors"] = []
    app = make_app(gui, root)
    app.render_result(result)
    assert app.rf_class_var.get() == "Class 0" and app.rf_score_var.get() == "0.125000"
    assert app.status_var.get() == "Cần xem xét"
    assert app.workflow_var.get() == "Hoàn tất"
    notice = app.claims_notice.cget("text").lower()
    assert "mô hình chọn phát hiện từ bằng chứng" in notice and "raw slm" not in notice
    assert "fact id" not in notice
    findings = app.claims_text.get("1.0", "end")
    assert "protector_hits=1" in findings and "An unverified" not in findings
    assessment = app.assessment_text.get("1.0", "end")
    assert "not_established" in assessment and "review_required" in assessment
    assert "manual review" in assessment and "grounded_actions.jsonl" in assessment
    primary = assessment.split("CHI TIẾT PHÉP ĐO")[0]
    assert "Vòng chạy Agent: Hoàn tất" in primary and "Đánh giá: Cần xem xét" in primary
    assert "Nhãn độc hại thực tế: Chưa xác định" in primary
    assert "DiE báo" in primary and ".NET Reactor" in primary and "6.X" in primary
    assert "Control Flow, Anti-ILDASM" in primary
    assert "not_established" not in primary and "review_required" not in primary and "Core workflow" not in primary
    assert "IOC TIỀM NĂNG" not in primary
    overview = app.facts_text.get("1.0", "end")
    assert "Protection was observed" in overview and "Chưa xác định" in overview
    assert "not_established" not in overview and "review_required" not in overview
    assert "protector_hits=1" in app.tools_text.get("1.0", "end")
    assert "Báo cáo này chưa có" in app.threat_notice.cget("text")
    app.render_result({**result, "schema": "agent_rf_desktop_result_v1"})
    assert "manual review required" in app.claims_notice.cget("text").lower()
    assert "legacy" in app.assessment_text.get("1.0", "end").lower()


def test_v2_narrative_keeps_claims_available_for_audit_and_resets_between_runs(gui, root, result):
    result.update(schema="agent_rf_desktop_result_v2", errors=[],
                  agent_policy={"core_workflow_status": "completed"},
                  assessment={"status": "review_required", "grounding_valid": True},
                  agent_report={
                      "schema": "agentrf_agent_report_v2", "status": "complete",
                      "headline": "Chưa xác định được mức độ độc hại",
                      "summary": "Mô hình dự đoán Class 0. Cần kiểm tra thêm.",
                      "provenance": "Qwen chọn bằng chứng. AgentRF tổng hợp kết quả.",
                      "sections": [{"title": "Cấu trúc tệp", "lines": [
                          {"text": "Tệp có hai vùng dữ liệu.", "refs": ["o1:so_section"]},
                          {"text": "Kết quả cần đối chiếu.", "refs": ["o2", "o3:packing"]}]},
                                   {"title": "Giới hạn", "lines": [
                                       {"text": "Chỉ phân tích tĩnh.", "refs": []}]}]})
    original = copy.deepcopy(result)
    app = make_app(gui, root)
    app.render_result(result)
    header = app.claims_notice.cget("text")
    assert "Vòng Agent · Hoàn tất" in header and "Đánh giá · Cần xem xét" in header
    pane = app.claims_text
    body = pane.get("1.0", "end")
    assert body.startswith("Chưa xác định được mức độ độc hại\nMô hình dự đoán Class 0.")
    assert "Qwen chọn bằng chứng." in body and "An unverified synthetic claim" not in body
    assert "Tệp có hai vùng dữ liệu.  [o1:so_section]" in body
    assert "[o2 · o3:packing]" in body and "Giới hạn" in body and "[]" not in body
    assert all(pane.tag_ranges(tag) for tag in ("headline", "summary", "source", "section", "finding", "reference"))
    assert pane.cget("state") == "disabled" and app.claims_toggle.winfo_manager() == "grid"
    app.claims_toggle.invoke()
    assert json.loads(pane.get("1.0", "end")) == original["claims"]
    assert pane.cget("state") == "disabled" and not pane.tag_ranges("headline")
    app.claims_toggle.invoke()
    assert body == pane.get("1.0", "end") and original == result
    app.claims_toggle.invoke()
    app.render_result(result)
    assert body == pane.get("1.0", "end")
    app.render_result({**result, "mode": "rf", "claims": []})
    assert not app.claims_toggle.winfo_manager() and "RF nhanh" in pane.get("1.0", "end")
    app.render_result(result)
    app._clear_result()
    assert not app.claims_toggle.winfo_manager() and "Chưa có nhận định" in pane.get("1.0", "end")


@pytest.mark.parametrize("status, workflow, label", [
    ("partial", "needs_review", "Cần xem xét"), ("unavailable", "not_run", "Chưa chạy")])
def test_incomplete_agent_shows_automatic_report_separately_from_empty_claims(gui, root, result, status, workflow, label):
    result.update(schema="agent_rf_desktop_result_v2", claims=[],
                  agent_policy={"core_workflow_status": workflow},
                  assessment={"status": "review_required", "grounding_valid": False},
                  agent_report={"schema": "agentrf_agent_report_v2", "status": status,
                                "headline": "Chưa đủ dữ liệu để kết luận",
                                "summary": "Chỉ có điểm RF.",
                                "provenance": "Tổng hợp tự động từ dữ liệu đã lưu.", "sections": []})
    app = make_app(gui, root)
    app.render_result(result)
    assert f"Vòng Agent · {label}" in app.claims_notice.cget("text")
    assert "Tổng hợp tự động" in app.claims_text.get("1.0", "end")
    assert "Sự kiện / Trace" in app.claims_text.get("1.0", "end")
    assert "Qwen" not in app.claims_text.get("1.0", "end")
    app.claims_toggle.invoke()
    assert json.loads(app.claims_text.get("1.0", "end")) == []
    result["agent_report"]["schema"] = "unknown_version"
    app.render_result(result)
    assert not app.claims_toggle.winfo_manager()
    assert "Synthetic review needed" in app.claims_text.get("1.0", "end")


@pytest.mark.parametrize("write_draft", [True, False], ids=["saved-draft", "missing-draft"])
def test_renders_dedicated_static_threat_tab_and_yara_preview(gui, root, result, write_draft):
    indicator = {"id": "ioc1", "kind": "domain", "value": "fixture.example", "source": "ascii", "offset": 128}
    fingerprint = {"id": "hash1", "kind": "sha256", "value": "a" * 64, "source": "snapshot", "offset": 0}
    result.update(schema="agent_rf_desktop_result_v2", threat_evidence={
        "schema": "agentrf_threat_evidence_v1", "status": "ok", "sample_sha256": "a" * 64,
        "indicators": [fingerprint, indicator],
        "evidence": [fingerprint, indicator,
                     {"id": "sig1", "kind": "import", "value": "FixtureStaticSignal",
                      "source": "pe_import", "offset": None}],
        "attack_hypotheses": [{"id": "attack1", "technique_id": "T0000", "name": "Synthetic Technique",
                               "status": "static_hypothesis", "reason": "Synthetic static context.",
                               "evidence_ids": ["sig1"]}],
        "capa": {"status": "limited", "observation_id": "o4", "version": "9.0.0",
                 "matched_rule_count": 15, "limitations": ["Synthetic capa parsing warning."],
                 "attack_hypotheses": [{"technique_id": "T1027", "name": "Obfuscated Files or Information",
                                        "status": "static_hypothesis", "evidence_ids": ["o4"],
                                        "rules": [{"name": "Synthetic fixture capa rule", "match_count": 2}]}]},
        "yara": {"status": "draft", "source": "rule hidden_fixture_source { condition: false }",
                 "candidates": [{"id": "yara1", "scope": "exact_sample", "evidence_ids": ["hash1"],
                                 "reason": "Static fingerprint."},
                                {"id": "yara2", "scope": "static_pattern", "evidence_ids": ["sig1", "ioc1"],
                                 "reason": "Static signature."}]},
        "agent_review": "selected", "limitations": ["Synthetic static scope."],
    })
    saved_rule = Path(result["report_dir"]) / "yara_draft.yar"
    if write_draft:
        saved_rule.write_text(result["threat_evidence"]["yara"]["source"], encoding="utf-8")
    result["report_files"]["yara_draft"] = str(saved_rule)
    app = make_app(gui, root)
    app.render_result(result)

    assert app.notebook.tab(app.threat_tab, "text") == "IOC / ATT&CK / YARA"
    ioc = app.ioc_text.get("1.0", "end")
    attack = app.attack_text.get("1.0", "end")
    yara = app.yara_text.get("1.0", "end")
    primary = app.assessment_text.get("1.0", "end").split("CHI TIẾT PHÉP ĐO")[0]
    fingerprint_section, remainder = ioc.split("\n", 1)
    assert "SHA-256" in fingerprint_section and "a" * 64 in fingerprint_section and "[hash1]" in fingerprint_section
    assert "a" * 64 not in remainder
    assert remainder.count("fixture.example") == 1 and "ascii" in remainder and "0x80" in remainder
    assert "T0000" in attack and "Synthetic Technique" in attack and "[sig1]" in attack
    assert "FixtureStaticSignal" in attack and "Synthetic static context." in attack
    assert "Synthetic static scope." in attack
    assert "15 luật khớp" in attack.splitlines()[0]
    capa_section, pe_section = attack.split("Từ import và chuỗi PE", 1)
    assert "T1027" in capa_section and "Obfuscated Files or Information" in capa_section
    assert "[o4]" in capa_section and "9.0.0" in capa_section and "luật capa" in capa_section
    assert "Synthetic fixture capa rule" in capa_section and "2 kết quả khớp" in capa_section
    assert "Synthetic capa parsing warning." in capa_section
    assert "bằng chứng động" in capa_section and "T0000" in pe_section
    assert "Cần kiểm định" in yara and "Xem trước bản nháp" in yara
    assert "Định danh đúng mẫu" in yara and "Mẫu hình tĩnh" in yara
    assert (str(saved_rule) in yara) == write_draft and "hidden_fixture_source" in yara
    assert all(widget.cget("state") == "disabled" for widget in (app.ioc_text, app.attack_text, app.yara_text))
    assert "Agent đã chọn" in app.threat_notice.cget("text")
    assert "IOC / ATT&CK / YARA" in primary and "fixture.example" not in primary and "hidden_fixture_source" not in primary
    assert "Nhãn độc hại thực tế: Chưa xác định" in primary
    assert root.title().startswith("AgentRF v2.0")


def test_unavailable_threat_evidence_explains_limited_coverage(gui, root, result):
    result.update(schema="agent_rf_desktop_result_v2", threat_evidence={
        "schema": "agentrf_threat_evidence_v1", "status": "unavailable",
        "indicators": [], "attack_hypotheses": [], "evidence": [], "yara": {"candidates": []},
        "agent_review": "not_selected", "limitations": ["Missing synthetic snapshot."],
        "capa": {"status": "unavailable", "matched_rule_count": None, "attack_hypotheses": [],
                 "limitations": ["Synthetic capa unavailable."]},
    })
    app = make_app(gui, root)
    app.render_result(result)

    notice = app.threat_notice.cget("text")
    assert "Bằng chứng tĩnh chưa khả dụng" in notice and "Agent chưa chọn" in notice
    assert "Chưa có IOC tiềm năng" in app.ioc_text.get("1.0", "end")
    attack = app.attack_text.get("1.0", "end")
    assert "Chưa đủ dữ kiện để gợi ý kỹ thuật ATT&CK" in attack and "Missing synthetic snapshot." in attack
    assert "capa chưa khả dụng" in attack.splitlines()[0] and "Synthetic capa unavailable." in attack
    assert "Chưa có đề xuất YARA" in app.yara_text.get("1.0", "end")


def test_static_draft_remains_visible_when_agent_preparation_fails(gui, root, result):
    result.update(schema="agent_rf_desktop_result_v2", threat_evidence={
        "schema": "agentrf_threat_evidence_v1", "status": "ok", "sample_sha256": "a" * 64,
        "indicators": [], "attack_hypotheses": [], "evidence": [], "agent_review": "not_selected",
        "yara": {"status": "draft", "source": "rule fixture { condition: false }",
                 "candidates": [{"id": "exact", "scope": "exact_sample", "evidence_ids": ["hash1"]}]},
    }, claims=[], errors=[{"stage": "prepare_agent", "status": "error", "message": "Synthetic CPU failure"}])
    app = make_app(gui, root)
    assert "Agent + công cụ" in app.threat_notice.cget("text")
    app.render_result(result)

    notice = app.threat_notice.cget("text")
    assert "Agent chưa chọn" in notice and "Ollama CPU" in notice
    assert "Chỉ nhận dạng đúng mẫu" in app.yara_text.get("1.0", "end")
    assert "Synthetic CPU failure" in app.claims_text.get("1.0", "end")
    app.render_result({**result, "mode": "rf", "threat_evidence": None})
    assert "RF nhanh" in app.threat_notice.cget("text")
    assert "rule fixture" not in app.yara_text.get("1.0", "end")
    assert "Synthetic CPU failure" not in app.claims_text.get("1.0", "end")


def test_worker_exception_restores_controls_without_fabricated_prediction(gui, root, tmp_path):
    sample = tmp_path / "harmless.exe"
    sample.write_bytes(b"not PE")

    def fail(*args, **kwargs):
        raise ValueError("Synthetic unsupported PE")

    app = make_app(gui, root, analyze=fail)
    app.set_input(sample)
    app.start_analysis()
    pump(root, lambda: not app.busy)
    assert app.result is None
    assert app.rf_class_var.get() == "Chưa có kết quả"
    assert "Synthetic unsupported PE" in app.events_text.get("1.0", "end")
    assert not app.analyze_button.instate(["disabled"])
    assert app.export_button.instate(["disabled"])
    assert float(app.progress.cget("value")) == 0
    assert str(app.progress.cget("mode")) == "determinate"


def test_busy_close_waits_for_worker_and_does_not_abandon_report(gui, root, tmp_path, result):
    sample = tmp_path / "harmless.exe"
    sample.write_bytes(b"harmless")
    release = threading.Event()
    dialogs = Dialogs()

    def analyze(*args, **kwargs):
        assert release.wait(3)
        return result

    app = make_app(gui, root, analyze=analyze, dialogs=dialogs)
    app.set_input(sample)
    app.start_analysis()
    try:
        app.on_close()
        assert root.winfo_exists()
        assert app.busy
        assert dialogs.messages[-1][0] == "info"
    finally:
        release.set()
    pump(root, lambda: not app.busy)
    assert app.result["run_id"] == "harmless-ui-fixture"


@pytest.mark.parametrize("kind", ["missing", "extension", "oversize"])
def test_invalid_selection_stays_out_of_worker(gui, root, tmp_path, kind):
    sample = tmp_path / ("fixture.txt" if kind == "extension" else "fixture.exe")
    if kind != "missing":
        with sample.open("wb") as stream:
            stream.write(b"harmless")
            if kind == "oversize":
                stream.truncate(20 * 1024 * 1024 + 1)
    calls = []
    app = make_app(gui, root, analyze=lambda *args, **kwargs: calls.append(args))
    assert not app.set_input(sample)
    assert not app.start_analysis()
    assert not calls
    assert app.result is None


def test_open_and_export_use_report_folders_only(gui, root, tmp_path, result):
    dialogs = Dialogs()
    dialogs.directory = str(tmp_path / "destination")
    exported = tmp_path / "destination" / "report-export"
    opened, export_calls = [], []

    def exporter(value, destination):
        export_calls.append((value, destination))
        exported.mkdir(parents=True)
        return exported

    app = make_app(gui, root, dialogs=dialogs, exporter=exporter, open_folder=opened.append)
    app.render_result(result)
    app.open_report_folder()
    assert opened == [Path(result["report_dir"])]
    app.export_reports()
    assert export_calls == [(result, tmp_path / "destination")]
    assert dialogs.messages[-1][0] == "info"
    assert all(path.suffix.lower() != ".exe" for path in opened)


def test_error_result_with_no_prediction_remains_unknown(gui, root, result):
    result.update(status="error", prediction=None)
    app = make_app(gui, root)
    app.render_result(result)
    assert app.rf_class_var.get() == "Chưa có kết quả"
    assert app.rf_score_var.get() == "—"
    assert "error" in app.status_var.get()


def test_new_file_selection_clears_previous_facts_and_report_actions(gui, root, tmp_path, result):
    app = make_app(gui, root)
    app.render_result(result)
    selected = tmp_path / "next-harmless.exe"
    selected.write_bytes(b"harmless")
    assert app.set_input(selected)
    assert app.result is None
    assert app.rf_class_var.get() == "Chưa có kết quả"
    assert app.features_tree.get_children() == ()
    assert app.open_button.instate(["disabled"])
    assert app.export_button.instate(["disabled"])
    assert not app.analyze_button.instate(["disabled"])


def test_agent_mode_progress_is_visible_before_completion(gui, root, tmp_path, result):
    selected = tmp_path / "agent-harmless.exe"
    selected.write_bytes(b"harmless")
    release = threading.Event()
    modes = []

    def analyze(path, settings, *, mode, progress):
        modes.append(mode)
        progress("Synthetic CPU preparation")
        assert release.wait(3)
        return result

    app = make_app(gui, root, analyze=analyze)
    app.set_input(selected)
    app.mode_var.set("agent")
    try:
        app.start_analysis()
        pump(root, lambda: "CPU preparation" in app.progress_var.get())
        assert app.busy
        assert "Synthetic CPU preparation" in app.events_text.get("1.0", "end")
        assert app.open_button.instate(["disabled"])
        assert app.export_button.instate(["disabled"])
    finally:
        release.set()
    pump(root, lambda: not app.busy)
    assert modes == ["agent"]


def test_export_failure_is_visible_and_does_not_disable_future_exports(gui, root, tmp_path, result):
    dialogs = Dialogs()
    dialogs.directory = str(tmp_path)

    def exporter(*args):
        raise PermissionError("Synthetic export permission denied")

    app = make_app(gui, root, dialogs=dialogs, exporter=exporter)
    app.render_result(result)
    app.export_reports()
    assert dialogs.messages[-1][0] == "error"
    assert "permission denied" in dialogs.messages[-1][2]
    assert not app.export_button.instate(["disabled"])
    assert app.result is result


def test_title_and_result_cards_keep_a_larger_effective_font_than_body(gui, root):
    app = make_app(gui, root)

    def descendants(widget):
        for child in widget.winfo_children():
            yield child
            yield from descendants(child)

    def font_size(widget):
        style_name = widget.cget("style") or widget.winfo_class()
        font = widget.cget("font") or ttk.Style(root).lookup(style_name, "font")
        return tkfont.Font(root=root, font=font).actual("size")

    labels = [widget for widget in descendants(root) if isinstance(widget, ttk.Label)]
    title = next(widget for widget in labels if widget.cget("text") == "AgentRF")
    cards = [widget for widget in labels if widget.cget("style") == "CardValue.TLabel"]
    body = next(widget for widget in labels if widget.cget("style") == "Muted.TLabel")
    assert font_size(title) > font_size(body)
    assert all(font_size(widget) > font_size(body) for widget in cards)


def test_completed_result_clears_animation_from_progress_track(gui, root, result):
    app = make_app(gui, root)
    app.progress.configure(value=37)
    app.render_result(result)
    assert float(app.progress.cget("value")) == 0
    assert str(app.progress.cget("mode")) == "determinate"


@pytest.mark.parametrize("summary", [
    {"packer_hits": 0, "protector_hits": 0, "unknown_hits": 1, "scan_inconclusive": True},
    {"packer_hits": 0, "protector_hits": 0, "unknown_hits": 2},
    {"packer_hits": 0, "protector_hits": 0, "scan_inconclusive": True},
])
def test_inconclusive_packing_summary_precedes_raw_observations(gui, root, result, summary):
    result["observations"][0]["result"]["summary"] = summary
    # Real Agent reports normally have PE/RF observations before the DiE result.
    result["observations"].insert(0, {"id": "o1", "tool": "inspect_pe", "source": "tool",
                                      "status": "ok", "result": {"features": {"so_section": 2}},
                                      "evidence_ids": ["o1"]})
    app = make_app(gui, root)
    app.render_result(result)
    text = app.tools_text.get("1.0", "end")
    visible_summary = text.split('"id": "o1"')[0]
    assert "Chưa xác định" in visible_summary
    assert "packer_hits=0" in visible_summary
    assert "protector_hits=0" in visible_summary
    assert "Unknown" in visible_summary
    assert '"tool": "inspect_packing"' in text
    assert '"packer_hits": 0' in text


def test_zero_packing_hits_summary_is_only_a_tool_measurement(gui, root, result):
    result["observations"][0]["result"]["summary"] = {"packer_hits": 0, "protector_hits": 0}
    app = make_app(gui, root)
    app.render_result(result)
    text = app.tools_text.get("1.0", "end")
    assert "packer_hits=0" in text
    assert "protector_hits=0" in text
    assert "không chứng minh" in text
    assert '"packer_hits": 0' in text


def test_new_selection_clears_a_previous_worker_error(gui, root, tmp_path):
    selected = tmp_path / "harmless-next.exe"
    selected.write_bytes(b"harmless")

    def analyze(*args, **kwargs):
        raise ValueError("Synthetic old failure")

    app = make_app(gui, root, analyze=analyze)
    app.set_input(selected)
    app.start_analysis()
    pump(root, lambda: not app.busy)
    assert "Synthetic old failure" in app.events_text.get("1.0", "end")
    assert app.set_input(selected)
    assert app.status_var.get() == "Chưa phân tích"
    assert "Synthetic old failure" not in app.events_text.get("1.0", "end")
    assert app.rf_class_var.get() == "Chưa có kết quả"


def test_small_overview_scrolls_to_release_binding(gui, root, result):
    app = make_app(gui, root)
    # Map transparently so Tk performs real minimum-window geometry without
    # displaying a test window or touching the real analysis infrastructure.
    root.attributes("-alpha", 0.0)
    root.geometry("900x620")
    root.deiconify()
    root.update()
    app.render_result(result)
    root.update()
    canvas = app.overview_canvas
    region = tuple(float(value) for value in str(canvas.cget("scrollregion")).split())
    assert region[3] - region[1] > canvas.winfo_height()
    canvas.yview_moveto(1.0)
    root.update_idletasks()
    viewport_top = canvas.canvasy(0)
    release_top = app.release_label.winfo_y()
    release_bottom = release_top + app.release_label.winfo_height()
    assert viewport_top <= release_top
    assert release_bottom <= viewport_top + canvas.winfo_height()
    assert "candidate_not_frozen" in app.release_var.get()


def test_narrative_and_audit_control_fit_at_minimum_window_size(gui, root, result):
    app = make_app(gui, root)
    root.attributes("-alpha", 0.0)
    root.geometry("900x620")
    root.deiconify()
    app.notebook.select(app.claims_tab)
    result.update(schema="agent_rf_desktop_result_v2", claims=[], errors=[],
                  agent_policy={"core_workflow_status": "needs_review"},
                  assessment={"status": "limited_static_evidence", "grounding_valid": False},
                  agent_report={"schema": "agentrf_agent_report_v2", "status": "partial",
                                "headline": "Cần kiểm tra thêm", "summary": "Chỉ có kết quả từ RF.",
                                "provenance": "Tổng hợp tự động.", "sections": []})
    app.render_result(result)
    for _ in range(2):
        root.update()
        button = app.claims_toggle
        assert button.winfo_viewable() and button.winfo_width() >= button.winfo_reqwidth()
        assert app.claims_notice.winfo_rootx() + app.claims_notice.winfo_width() <= button.winfo_rootx()
        assert button.winfo_rootx() + button.winfo_width() <= app.claims_tab.winfo_rootx() + app.claims_tab.winfo_width()
        assert app.claims_text.dlineinfo("1.0") is not None
        button.invoke()


def test_threat_tab_panes_and_all_tab_labels_fit_at_minimum_window_size(gui, root):
    app = make_app(gui, root)
    root.attributes("-alpha", 0.0)
    root.geometry("900x620")
    root.deiconify()
    app.notebook.select(app.threat_tab)
    root.update()

    visible_tabs = set()
    for x in range(1, app.notebook.winfo_width(), 4):
        try:
            visible_tabs.add(app.notebook.index(f"@{x},10"))
        except tk.TclError:
            continue
    assert visible_tabs == set(range(len(app.notebook.tabs())))
    for widget in (app.ioc_text, app.attack_text, app.yara_text):
        font = tkfont.Font(root=root, font=widget.cget("font"))
        assert widget.winfo_height() >= font.metrics("linespace") + 2 * widget.winfo_pixels(widget.cget("pady"))
        assert widget.winfo_rooty() + widget.winfo_height() <= app.threat_tab.winfo_rooty() + app.threat_tab.winfo_height()


def test_launcher_reports_bad_config_with_log_instead_of_silent_exit(monkeypatch, tmp_path):
    launcher_path = APP_ROOT / "launch.py"
    if not launcher_path.is_file():
        pytest.fail("The desktop launcher is not implemented")
    spec = importlib.util.spec_from_file_location("desktop_launch_test", launcher_path)
    launcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launcher)
    messages = []
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(launcher, "show_startup_error", lambda message: messages.append(message))

    class BadSettings:
        @classmethod
        def from_file(cls, path):
            raise ValueError("Synthetic invalid pinned configuration")

    monkeypatch.setitem(sys.modules, "agent_rf_desktop.service", SimpleNamespace(AppSettings=BadSettings))
    assert launcher.main(["--config", str(tmp_path / "bad.json")]) == 1
    log = tmp_path / "AgentRF" / "desktop-startup.log"
    assert log.is_file()
    assert "Synthetic invalid pinned configuration" in log.read_text(encoding="utf-8")
    assert messages and str(log) in messages[0]
