"""Deterministic assessment of saved structured observations; never executes a sample."""

from __future__ import annotations

import json
import math
from copy import deepcopy


_WARNING = "[!] Heuristic scan is disabled. Use '--heuristicscan' to enable\r\n"
_LIMITATIONS = [
    "Chỉ phân tích tĩnh; không thực thi mẫu.",
    "RF score là đầu ra mô hình, không phải xác suất hay xác nhận nhãn mã độc.",
    "Không có chữ ký khớp, api_anti=0 hay số đo entropy/import không chứng minh không có kỹ thuật che giấu.",
    "Công cụ thiếu, lỗi hoặc kết quả Unknown không chứng minh sự vắng mặt.",
    "Tên và thông tin DIE là dữ liệu do công cụ báo, không phải chỉ dẫn hay xác nhận nhãn mã độc.",
]


def _count(value):
    return type(value) is int and 0 <= value <= 10**10


def _text(value, limit):
    return " ".join("".join(char if char.isprintable() else " " for char in value).split())[:limit] if isinstance(value, str) else ""


def _rf_score(value):
    # Check the range before finite conversion, so malicious huge ints are total.
    return type(value) in (int, float) and 0 <= value <= 1 and math.isfinite(value)


def _unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate DIE JSON field")
        result[key] = value
    return result


def _finite_float(value):
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("Nonfinite DIE JSON number")
    return parsed


def _invalid_constant(value):
    raise ValueError("Nonfinite DIE JSON constant")


def _result(entry):
    value = entry.get("result")
    return value if isinstance(value, dict) else entry


def _parse_die(output):
    if not isinstance(output, str) or len(output.encode("utf-8", errors="replace")) > 1_048_576:
        raise ValueError("Missing or excessive retained DIE output")
    disabled = output.startswith(_WARNING)
    if disabled:
        output = output[len(_WARNING):]
    document = json.loads(output, object_pairs_hook=_unique_object,
                          parse_float=_finite_float, parse_constant=_invalid_constant)
    if not isinstance(document, dict):
        raise ValueError("Expected DIE JSON object")
    if document == {"type": "", "name": "", "version": "", "info": "", "string": "Result"}:
        return [], {"packer_hits": 0, "protector_hits": 0, "unknown_hits": 0}, disabled
    if not isinstance(document.get("detects"), list):
        raise ValueError("Expected DIE detects array")
    records = []
    counts = {"packer_hits": 0, "protector_hits": 0, "unknown_hits": 0}
    pending = list(reversed(document["detects"]))
    visited = 0
    while pending:
        item = pending.pop()
        visited += 1
        if visited > 4096 or not isinstance(item, dict):
            raise ValueError("Invalid or excessive DIE records")
        if isinstance(item.get("filetype"), str) and isinstance(item.get("values"), list):
            pending.extend(reversed(item["values"]))
        elif isinstance(item.get("detects"), list):
            pending.extend(reversed(item["detects"]))
        elif isinstance(item.get("type"), str) and item["type"] and isinstance(item.get("name"), str):
            if any(key in item and not isinstance(item[key], str) for key in ("version", "info")):
                raise ValueError("Invalid DIE record field")
            category = item["type"]
            field = {"Packer": "packer_hits", "Protector": "protector_hits", "Unknown": "unknown_hits"}.get(category)
            if field:
                counts[field] += 1
            if len(records) < 32:
                records.append({"name": _text(item["name"], 160), "type": _text(category, 80),
                                "version": _text(item.get("version", ""), 80), "info": _text(item.get("info", ""), 240)})
        else:
            raise ValueError("Unrecognized DIE record")
    return records, counts, disabled


def _protection(observations, reasons):
    protection = {"status": "unavailable", "packer_hits": None, "protector_hits": None, "unknown_hits": None,
                  "scan_inconclusive": True, "detections": [], "heuristics_disabled": None}
    entries = [entry for entry in observations if entry.get("tool") == "inspect_packing"]
    if not entries:
        reasons.append("Chưa có kết quả DIE để kiểm tra đóng gói/bảo vệ.")
        return protection
    entry = entries[-1]
    result = _result(entry)
    status = entry.get("status", result.get("status"))
    summary = result.get("summary")
    output = result.get("output")
    if isinstance(output, str) and output.startswith(_WARNING):
        protection["heuristics_disabled"] = True
    if isinstance(summary, dict):
        for key in ("packer_hits", "protector_hits", "unknown_hits"):
            if _count(summary.get(key)):
                protection[key] = summary[key]
    if status != "ok":
        protection["status"] = "unavailable" if status == "missing_tool" else "unknown" if status == "tool_parse_error" else "failed"
        reasons.append("DIE không có kết quả hợp lệ; không suy ra sự vắng mặt của đóng gói/bảo vệ.")
        return protection
    summary_valid = (isinstance(summary, dict) and _count(summary.get("packer_hits"))
                     and _count(summary.get("protector_hits")) and _count(summary.get("unknown_hits", 0))
                     and type(summary.get("scan_inconclusive", False)) is bool)
    if summary_valid:
        protection["unknown_hits"] = summary.get("unknown_hits", 0)
    try:
        records, raw_counts, disabled = _parse_die(output)
        protection["detections"] = records
        protection["heuristics_disabled"] = disabled
        # Existing positive structured findings survive parser failure or conflicts.
        # A conflict never overwrites a count with a reassuring zero.
        disagreement = summary_valid and any(protection[key] != value for key, value in raw_counts.items())
        if disagreement or not summary_valid:
            for key, value in raw_counts.items():
                old = protection[key]
                protection[key] = max(old, value) if old is not None else value
            raise ValueError("DIE summary is invalid or disagrees with retained records")
        protection["scan_inconclusive"] = bool(summary.get("scan_inconclusive", False) or protection["unknown_hits"])
        protection["status"] = "unknown" if protection["scan_inconclusive"] else "measured"
    except (ValueError, TypeError, RecursionError):
        protection["status"] = "unknown"
        protection["scan_inconclusive"] = True
        reasons.append("Không đọc/xác nhận được JSON DIE đã lưu; số đếm dương đã có vẫn được giữ.")
    if protection["scan_inconclusive"]:
        reasons.append("Kết quả DIE chưa đầy đủ hoặc có nhận diện Unknown.")
    if protection["heuristics_disabled"] is True:
        reasons.append("DIE báo đã tắt quét heuristic; phạm vi kiểm tra còn hạn chế.")
    if any(_count(protection[key]) and protection[key] > 0 for key in ("packer_hits", "protector_hits")):
        reasons.append("DIE ghi nhận đóng gói/bảo vệ; cần xem xét thêm, dấu hiệu này không xác lập mã độc.")
    return protection


def build_assessment(prediction: dict | None, observations: list[dict], *, known_role: str, agent_completed: bool) -> dict:
    """Describe measurements and review needs without changing the immutable RF output."""
    reasons = []
    observations = [entry for entry in observations if isinstance(entry, dict) and isinstance(entry.get("tool"), str)] if isinstance(observations, list) else []
    rf_output = None
    if (isinstance(prediction, dict) and type(prediction.get("binary_prediction")) is int
            and prediction["binary_prediction"] in (0, 1)
            and _rf_score(prediction.get("rf_score"))):
        rf_output = {key: deepcopy(prediction[key]) for key in ("binary_prediction", "rf_score")}
    else:
        reasons.append("Chưa có đầu ra RF hợp lệ.")
    grounding_valid = bool(agent_completed and rf_output is not None)
    if not agent_completed:
        reasons.append("Chưa có kết thúc Agent với lựa chọn bằng chứng hợp lệ; chưa có đánh giá mô hình được ràng buộc bằng chứng.")
    protection = _protection(observations, reasons)
    externals = {"inspect_packing", "extract_strings", "inspect_capabilities", "test_yara"}
    for entry in observations:
        if entry.get("tool") in externals and entry.get("status") != "ok":
            reasons.append(f"Công cụ {entry['tool']} không thành công; độ bao phủ bằng chứng bị hạn chế.")
    others = [entry for entry in observations if entry.get("tool") in externals - {"inspect_packing"}]
    if any(_count(protection[key]) and protection[key] > 0 for key in ("packer_hits", "protector_hits")) and not others:
        reasons.append("Chưa có công cụ phân tích bên ngoài khác để bổ sung sau dấu hiệu đóng gói/bảo vệ; độ bao phủ chưa đủ.")
    findings = []
    if rf_output is not None:
        findings.append(f"RF trả về Class {rf_output['binary_prediction']}, rf_score={rf_output['rf_score']}; nhãn mã độc thực tế chưa xác lập.")
    if any(protection[key] is not None for key in ("packer_hits", "protector_hits", "unknown_hits")):
        findings.append("DIE báo " + ", ".join(f"{label}={protection[key] if protection[key] is not None else 'chưa rõ'}"
                                               for label, key in (("packer", "packer_hits"), ("protector", "protector_hits"), ("unknown", "unknown_hits"))) + ".")
    for entry in observations:
        if entry.get("status") != "ok":
            continue
        tool, result = entry.get("tool"), _result(entry)
        if tool == "test_yara" and isinstance(result.get("summary"), dict) and _count(result["summary"].get("matched_rules")):
            findings.append(f"YARA báo {result['summary']['matched_rules']} luật khớp trong bộ luật đã cấu hình.")
        elif tool in ("extract_strings", "inspect_capabilities"):
            name = "FLOSS" if tool == "extract_strings" else "capa"
            findings.append(f"{name} đã chạy. Xem phần Nhận định Agent để đối chiếu dữ liệu đọc được và giới hạn phân tích.")
    limitations = list(_LIMITATIONS)
    if known_role == "unregistered":
        limitations.append("Mẫu nằm ngoài nhóm dữ liệu đã đăng ký; nhãn thực tế và độ chính xác RF trên mẫu này chưa được kiểm chứng. Đây không phải phép phát hiện OOD thống kê.")
    else:
        limitations.append("Vai trò dữ liệu đã ghi nhận: " + _text(known_role, 80) + "; vai trò này không xác minh nhãn của mẫu.")
    return {"schema": "desktop_assessment_v1", "status": "review_required" if reasons else "limited_static_evidence",
            "malware_verdict": "not_established", "rf_output": rf_output, "protection": protection,
            "review_reasons": list(dict.fromkeys(reasons)), "limitations": limitations,
            "measured_findings": findings, "grounding_valid": grounding_valid}
