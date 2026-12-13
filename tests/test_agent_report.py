"""Regression checks for Vietnamese reporting. No original sample or provider is needed."""
from copy import deepcopy
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "desktop_app"))
from agent_rf_desktop.agent_report import build_agent_report, report_markdown
from agent_rf_desktop.evidence_v2 import evidence_sections
from agent_rf_desktop.rf_explanation import _explain_paths


@pytest.fixture
def report():
    saved = ROOT / "Thuc_nghiem_AgentRF/01_Agent_v1.8/desktop_report.json"
    return json.loads(saved.read_text(encoding="utf-8"))


def test_archived_observations_cross_checked_without_reopening_pe(report):
    original = deepcopy(report)
    agent = build_agent_report(report)
    assert report == original
    assert agent["status"] == "complete"
    assert agent["rf_explanation"] is None
    md = report_markdown(agent)
    for text in ("Class 0", "0,115", "15 luật", "6 kỹ thuật", "T1620", "T1140",
                 "1 mục nhập", "4 chuỗi dạng IPv4", "số phiên bản", "YARA", "SHA-256", "chưa đủ"):
        assert text in md
    assert "chưa chứng minh một chuỗi hành vi" in md
    assert not any(row.get("refs") is None for s in agent["sections"] for row in s["lines"])


@pytest.mark.parametrize("score, label", [(0, 0), (.05, 0), (.5, 1), (1, 1)])
def test_threshold_does_not_determine_external_label(report, score, label):
    report["prediction"].update(rf_score=score, binary_prediction=label)
    agent = build_agent_report(report)
    assert f"Class {label}" in agent["summary"]
    assert ("ưu tiên" in agent["headline"]) == bool(label)
    assert "chưa được hiệu chuẩn" in report_markdown(agent)
    assert "%" not in agent["summary"]


@pytest.mark.parametrize("score", [float("inf"), float("nan"), True, None, "0", 0.9])
def test_no_valid_score_pair(report, score):
    report["prediction"].update(rf_score=score, binary_prediction=0)
    assert build_agent_report(report)["status"] == "unavailable"


@pytest.mark.parametrize("stage", ["integrity", "agent_integrity"])
def test_invalidated_run_has_no_synthesis(report, stage):
    report["errors"].append({"stage": stage})
    agent = build_agent_report(report)
    assert agent["status"] == "unavailable"
    assert not agent["sections"] and not evidence_sections(report)


def test_no_claims_and_no_preparation_do_not_masquerade_as_model(report):
    report["claims"] = []
    assert build_agent_report(report)["status"] == "partial"
    report["agent_policy"]["core_workflow_status"] = "not_run"
    report["errors"] = [{"stage": "prepare_agent"}]
    report["observations"] = report["observations"][:2]
    rendered = report_markdown(build_agent_report(report))
    assert "Agent chưa chạy" in rendered
    assert "Agent đã gọi" not in rendered
    assert "15 luật" not in rendered


@pytest.mark.parametrize("fault", ["digest", "observation", "failed"])
def test_do_not_attribute_cross_file_capa(report, fault):
    if fault == "digest":
        report["threat_evidence"]["sample_sha256"] = "b" * 64
    elif fault == "observation":
        report["threat_evidence"]["capa"]["observation_id"] = "o999"
    else:
        report["observations"][-1]["status"] = "error"
    md = report_markdown(build_agent_report(report))
    assert all(token not in md for token in ["15 luật", "T1027", "T1620", "T1140"])


def test_no_untrusted_text_in_vietnamese_view(report):
    marker = "INJECT[unsafe](file:bad)"
    report["claims"][0]["text"] = marker
    report["input"]["original_name"] = marker
    for hint in report["threat_evidence"]["capa"]["attack_hypotheses"]:
        hint["name"] = hint["source_url"] = marker
        for rule in hint["rules"]:
            rule["name"] = marker
    report["threat_evidence"]["indicators"][-1]["value"] = marker
    assert marker not in json.dumps(build_agent_report(report), ensure_ascii=False)


def test_floss_counts_only_enabled_and_valid_categories(report):
    data = {"analysis": {"enable_static_strings": True, "enable_decoded_strings": False},
            "strings": {"static_strings": [{"string": "PRIVATE"}], "decoded_strings": []}}
    tool = {"status": "ok", "exit_code": 0, "output": json.dumps(data)}
    report["observations"].append({"id": "o5", "tool": "extract_strings", "status": "ok", "result": tool})
    md = report_markdown(build_agent_report(report))
    assert "1 chuỗi tĩnh" in md and "PRIVATE" not in md and "0 chuỗi giải mã" not in md
    tool["output"] = '{"analysis": {}, "strings": {}, "strings": {}}'
    assert "thiếu dữ liệu" in report_markdown(build_agent_report(report))


def test_local_path_contributions_are_signed_and_additive():
    from sklearn.ensemble import RandomForestClassifier
    forest = RandomForestClassifier(n_estimators=7, random_state=198, bootstrap=False)
    forest.fit([[0], [0], [1], [1]], [0, 0, 1, 1])
    for value in (0, 1):
        info = _explain_paths(forest, [value], value)
        assert info["tree_count"] == 7
        assert info["base"] == 0.5
        assert info["reconstructed_score"] == value
        assert sum(info["group_changes"].values()) == value - 0.5
    with pytest.raises(ValueError, match="does not reproduce"):
        _explain_paths(forest, [1], .2)
