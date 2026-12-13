"""Use inert capa report fixtures without launching the analyzer."""

import importlib
import json
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "desktop_app"))
DIGEST = "a" * 64


def summarize(*observations, digest=DIGEST):
    assert (ROOT / "desktop_app/agent_rf_desktop/capa_evidence.py").is_file(), "capa parser is missing"
    module = importlib.import_module("agent_rf_desktop.capa_evidence")
    return module.summarize_capa(list(observations), expected_sha256=digest)


def tag(technique_id="T1560.002", technique="Archive Collected Data", subtechnique="Archive via Library"):
    return {"id": technique_id, "technique": technique, "subtechnique": subtechnique}


def matched(success=True, address=None):
    return [address or {"type": "dn token offset", "value": [100663320, 12]},
            {"success": success, "node": {"type": "feature", "feature": {"type": "api", "api": "fixture"}},
             "children": [], "locations": [], "captures": {}}]


def rule(name, matches=None, attack=None):
    return {"meta": {"name": name, "attack": [tag()] if attack is None else attack,
                     "references": ["https://example.test/reference-token"]},
            "source": "rule content requires no further parsing", "matches": [matched()] if matches is None else matches}


def observation(rules=None, *, flavor="static", version="9.4.0", digest=DIGEST, stderr=""):
    result_document = {"meta": {"version": version, "flavor": flavor,
                                "sample": {"sha256": digest, "path": "C:/fixture/private.exe"}},
                       "rules": rules if rules is not None else {}}
    return {"id": "o4", "tool": "inspect_capabilities", "source": "agent", "status": "ok",
            "result": {"status": "ok", "exit_code": 0, "output": json.dumps(result_document), "stderr": stderr}}


def test_checks_only_actual_capabilities_observation():
    assert summarize() is None
    assert summarize({**observation(), "source": "baseline"}, {**observation(), "tool": "extract_strings"}) is None


def test_groups_actual_match_counts_per_attack_code_and_omits_raw_warning():
    rules = {
        "use a compression library": rule("use a compression library", [matched(), matched()], [tag(), tag()]),
        "use GZip": rule("use GZip", [matched(address={"type": "no address"})]),
        "uncategorized": rule("uncategorized", attack=[]),
    }
    result = summarize(observation(rules, stderr="path C:/private/warning-token.exe"))

    assert result["status"] == "limited"
    assert result["version"] == "9.4.0"
    assert result["observation_id"] == "o4"
    assert result["matched_rule_count"] == 3
    assert result["attack_hypotheses"] == [{
        "technique_id": "T1560.002", "name": "Archive via Library", "status": "static_hypothesis",
        "source_url": "https://attack.mitre.org/techniques/T1560/002/", "evidence_ids": ["o4"],
        "rules": [{"name": "use a compression library", "match_count": 2}, {"name": "use GZip", "match_count": 1}],
    }]
    retained = json.dumps(result)
    assert not any(raw in retained for raw in ("private.exe", "warning-token", "reference-token", "rule content"))
    assert any("diagnostic" in line.lower() for line in result["limitations"])


def test_excludes_unmatched_and_malformed_records_with_limited_coverage():
    rules = {
        "partial": rule("partial", [matched(), [None, {"success": True}], matched(False)]),
        "empty": rule("empty", []),
        "wrong name": rule("another name"),
        "invalid tag": rule("invalid tag", attack=[tag("T1560/../../")]),
    }
    result = summarize(observation(rules))

    assert result["status"] == "limited"
    assert result["matched_rule_count"] == 2
    assert result["attack_hypotheses"][0]["rules"] == [{"name": "partial", "match_count": 1}]
    assert any("omitted" in line.lower() for line in result["limitations"])


@pytest.mark.parametrize("version", ["9.4.0", "10.0.0"])
def test_course_and_portable_parsers_require_matching_static_evidence(version):
    rules = {"example": rule("example")}
    summary = summarize(observation(rules, version=version))
    assert summary["version"] == version
    assert summary["matched_rule_count"] == 1
    assert summary["attack_hypotheses"][0]["technique_id"] == "T1560.002"
    assert summarize(observation(rules, version=version, flavor="dynamic"))["status"] == "unavailable"
    assert summarize(observation(rules, version=version, digest="f" * 64))["status"] == "unavailable"


def test_valid_empty_document_retains_no_attack_codes():
    result = summarize(observation())

    assert result["status"] == "ok" and result["matched_rule_count"] == 0
    assert result["attack_hypotheses"] == []


@pytest.mark.parametrize("case", ["dynamic", "version", "hash", "exit", "tool_status", "malformed", "oversized", "duplicate"])
def test_unavailable_documents_never_emit_hypotheses(case):
    obs = observation({"use GZip": rule("use GZip")})
    result = obs["result"]
    if case in {"dynamic", "version", "hash"}:
        arguments = {"dynamic": {"flavor": "dynamic"}, "version": {"version": "10.0.1"}, "hash": {"digest": "b" * 64}}
        obs = observation({"use GZip": rule("use GZip")}, **arguments[case])
    elif case == "exit":
        result["exit_code"] = 1
    elif case == "tool_status":
        obs["status"] = "output_limit"
    elif case == "malformed":
        result["output"] = result["output"][:-1]
    elif case == "oversized":
        result["output"] += " " * (1024 * 1024)
    else:
        result["output"] = result["output"].replace('"flavor": "static"', '"flavor": "dynamic", "flavor": "static"')

    summary = summarize(obs)
    assert summary["status"] == "unavailable"
    assert summary["observation_id"] == "o4"
    assert summary["matched_rule_count"] is None
    assert summary["attack_hypotheses"] == []


def test_conflicting_attack_names_preserve_the_first_with_disclosed_limitation():
    rules = {"use GZip": rule("use GZip"),
             "compress data": rule("compress data", attack=[tag(subtechnique="Different label")])}
    result = summarize(observation(rules))

    assert result["status"] == "limited"
    assert result["attack_hypotheses"][0]["name"] == "Archive via Library"
    assert result["attack_hypotheses"][0]["rules"] == [{"name": "use GZip", "match_count": 1}]
