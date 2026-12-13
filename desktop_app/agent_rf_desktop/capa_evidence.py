"""Summarize static ATT&CK tags from the retained capa 9.4.0 and 10.0.0 result documents."""

import json
import re
from itertools import islice


_CAPA_VERSIONS = ("9.4.0", "10.0.0")
_MAX_RETAINED_BYTES = 1024 * 1024
_MAX_LABEL = 160
_MAX_TECHNIQUES = 64
_MAX_RULES_PER_TECHNIQUE = 32
_MAX_TAGS_PER_RULE = 32
_DIGEST = re.compile(r"[0-9a-fA-F]{64}")
_OBSERVATION_ID = re.compile(r"o[1-9][0-9]{0,5}")
_TECHNIQUE_ID = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
_INTEGER_ADDRESSES = ("absolute", "relative", "file", "dn token")
_STATIC_LIMITATION = "ATT&CK tags come from matched capa rule metadata. These static hypotheses cannot establish runtime behavior or a malware verdict."


def _object_without_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Repeated capa JSON field")
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("Invalid capa JSON constant")


def _read_document(result):
    output, stderr = result.get("output"), result.get("stderr", "")
    if not isinstance(output, str) or not isinstance(stderr, str) or not output:
        raise ValueError("capa retained output is missing or malformed.")
    # The core analyzer shares a bounded byte budget between both streams.
    if len(output) + len(stderr) > _MAX_RETAINED_BYTES:
        raise ValueError("capa retained output exceeds the evidence size limit.")
    try:
        if len(output.encode("utf-8")) + len(stderr.encode("utf-8")) > _MAX_RETAINED_BYTES:
            raise ValueError("capa retained output exceeds the evidence size limit.")
    except UnicodeError as error:
        raise ValueError("capa retained output has invalid text encoding.") from error
    try:
        document = json.loads(output, object_pairs_hook=_object_without_duplicates, parse_constant=_reject_constant)
    except (ValueError, RecursionError) as error:
        raise ValueError("capa retained output is not a complete supported JSON document.") from error
    if not isinstance(document, dict) or not isinstance(document.get("meta"), dict) or not isinstance(document.get("rules"), dict):
        raise ValueError("capa retained output is missing result metadata or rule records.")
    return document, bool(stderr.strip())


def _valid_label(text):
    return (isinstance(text, str) and 0 < len(text) <= _MAX_LABEL and text == text.strip()
            and text.isprintable() and "://" not in text and "\\" not in text)


def _valid_static_address(address):
    if not isinstance(address, dict):
        return False
    kind, value = address.get("type"), address.get("value")
    if kind == "no address":
        return value is None
    if kind == "dn token offset":
        return isinstance(value, list) and len(value) == 2 and all(type(part) is int for part in value)
    return kind in _INTEGER_ADDRESSES and type(value) is int


def _count_matches(matches):
    count, omitted = 0, False
    for pair in matches:
        if not isinstance(pair, list) or len(pair) != 2 or not _valid_static_address(pair[0]):
            omitted = True
            continue
        match = pair[1]
        if not isinstance(match, dict) or not isinstance(match.get("node"), dict) or type(match.get("success")) is not bool:
            omitted = True
            continue
        if match["node"].get("type") not in ("feature", "statement"):
            omitted = True
            continue
        if match["success"]:
            count += 1
    return count, omitted


def _attack_tags(attack):
    tags, omitted = {}, False
    if not isinstance(attack, list):
        return tags, True
    for tag in islice(attack, _MAX_TAGS_PER_RULE):
        technique_id = tag.get("id") if isinstance(tag, dict) else None
        if not isinstance(technique_id, str) or not _TECHNIQUE_ID.fullmatch(technique_id):
            omitted = True
            continue
        technique = tag.get("technique")
        name = tag.get("subtechnique") if "." in technique_id else technique
        if not _valid_label(technique) or not _valid_label(name) or tags.get(technique_id, name) != name:
            omitted = True
            continue
        tags[technique_id] = name
    return tags, omitted or len(attack) > _MAX_TAGS_PER_RULE


def _collect_rules(rules, observation_id):
    matched_rule_count, omitted = 0, False
    groups = {}
    for rule_name, rule in rules.items():
        if not isinstance(rule, dict) or not _valid_label(rule_name):
            omitted = True
            continue
        metadata, matches = rule.get("meta"), rule.get("matches")
        if not isinstance(metadata, dict) or metadata.get("name") != rule_name or not isinstance(matches, list):
            omitted = True
            continue
        match_count, bad_matches = _count_matches(matches)
        omitted |= bad_matches
        if not match_count:
            continue
        matched_rule_count += 1
        tags, bad_tags = _attack_tags(metadata.get("attack"))
        omitted |= bad_tags
        for technique_id, title in tags.items():
            group = groups.get(technique_id)
            if group is None:
                if len(groups) >= _MAX_TECHNIQUES:
                    omitted = True
                    continue
                group = groups[technique_id] = {
                    "technique_id": technique_id, "name": title,
                    "source_url": f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/",
                    "status": "static_hypothesis", "evidence_ids": [observation_id], "rules": [],
                }
            if title != group["name"] or len(group["rules"]) >= _MAX_RULES_PER_TECHNIQUE:
                omitted = True
                continue
            group["rules"].append({"name": rule_name, "match_count": match_count})
    return matched_rule_count, [groups[key] for key in sorted(groups)], omitted


def summarize_capa(observations: list[dict], *, expected_sha256: str) -> dict | None:
    """Summarize one Agent capa observation and retain only linked static rule evidence."""
    candidates = (row for row in observations if isinstance(row, dict)
                  and row.get("tool") == "inspect_capabilities" and row.get("source") == "agent")
    observation = next(candidates, None)
    if observation is None:
        return None

    identifier = observation.get("id")
    observation_id = identifier if isinstance(identifier, str) and _OBSERVATION_ID.fullmatch(identifier) else None
    summary = {"status": "unavailable", "observation_id": observation_id, "version": None,
               "matched_rule_count": None, "attack_hypotheses": [], "limitations": [_STATIC_LIMITATION]}
    limitations = summary["limitations"]
    if next(candidates, None) is not None or observation_id is None:
        limitations.append("capa observation identity is missing or ambiguous.")
        return summary
    result = observation.get("result")
    if (observation.get("status") != "ok" or not isinstance(result, dict) or result.get("status") != "ok"
            or type(result.get("exit_code")) is not int or result["exit_code"] != 0):
        limitations.append("The Agent capa tool did not complete successfully with exit code zero.")
        return summary
    try:
        document, diagnostics = _read_document(result)
    except ValueError as error:
        limitations.append(str(error))
        return summary

    metadata = document["meta"]
    if metadata.get("version") not in _CAPA_VERSIONS:
        limitations.append("The capa result version is unsupported. Expected capa 9.4.0 or 10.0.0.")
        return summary
    summary["version"] = metadata["version"]
    if metadata.get("flavor") != "static":
        limitations.append("The capa result does not identify static analysis.")
        return summary
    sample = metadata.get("sample")
    reported_sha256 = sample.get("sha256") if isinstance(sample, dict) else None
    if (not isinstance(expected_sha256, str) or not _DIGEST.fullmatch(expected_sha256)
            or not isinstance(reported_sha256, str) or not _DIGEST.fullmatch(reported_sha256)
            or reported_sha256.lower() != expected_sha256.lower()):
        limitations.append("The capa sample SHA-256 could not be bound to the verified snapshot.")
        return summary

    matched_count, hypotheses, omitted = _collect_rules(document["rules"], observation_id)
    if diagnostics:
        limitations.append("capa emitted diagnostics. See the retained observation stderr for details about analysis coverage.")
    if omitted:
        limitations.append("Some capa records or tags were omitted because their schema, labels, or counts exceeded summary requirements.")
    summary.update(status="limited" if diagnostics or omitted else "ok", matched_rule_count=matched_count,
                   attack_hypotheses=hypotheses)
    return summary
