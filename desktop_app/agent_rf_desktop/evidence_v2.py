"""Vietnamese explanations of saved measurements. Never render free-form sample or tool text."""

from __future__ import annotations

import json
import re


def _obj(value):
    return value if isinstance(value, dict) else {}


def _rows(value):
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def _count(value):
    if type(value) in (int, float) and 0 <= value <= 10**10 and int(value) == value:
        return int(value)
    return None


def _line(text, *refs):
    return {"text": text, "refs": list(dict.fromkeys(ref for ref in refs if ref))}


def _id(obs):
    key = obs.get("id")
    return key if isinstance(key, str) and re.fullmatch(r"o[1-9][0-9]{0,7}", key) else None


def _refs(obs, *names):
    key, available = _id(obs), obs.get("evidence_ids")
    if key and isinstance(available, list):
        found = [f"{key}:{name}" for name in names if f"{key}:{name}" in available]
        if len(found) == len(names):
            return found
    return [key] if key else []


def _pe(features, obs):
    if obs and obs.get("status") != "ok":
        return [_line("Chưa đo được cấu trúc PE một cách đầy đủ.", _id(obs))]
    values = {key: _count(value) for key, value in features.items()}
    lines = []
    sections, imports, dlls = (values.get(key) for key in ("so_section", "so_import", "so_dll"))
    summary, names = [], []
    if sections is not None:
        summary.append(f"{sections} phân vùng (section)")
        names.append("so_section")
    if imports is not None:
        summary.append(f"{imports} mục nhập (import)")
        names.append("so_import")
    if dlls is not None:
        summary.append(f"{dlls} mục DLL")
        names.append("so_dll")
    if summary:
        text = "Tệp PE có " + ", ".join(summary) + "."
        if imports is not None and imports <= 3:
            text += (" Bảng nhập cho biết rất ít về chức năng của tệp. "
                     "Chỉ dựa vào bảng này có thể bỏ sót các hàm được liên kết khi chạy.")
        elif imports is not None:
            text += " Các mục nhập cho biết chương trình có thể gọi hàm nào. Tần suất gọi thực tế chưa xác định."
        lines.append(_line(text, *_refs(obs, *names)))

    entropy = []
    for key, label in (("entropy_tb", "trung bình"), ("entropy_max", "cao nhất")):
        value = features.get(key)
        if type(value) in (float, int) and 0 <= value <= 8:
            entropy.append((key, f"{label} {value:.3f}".replace(".", ",")))
    if entropy and sections != 0:
        text = "Entropy của các section " + " và ".join(item[1] for item in entropy) + " bit/byte."
        text += " Entropy đo mức phân tán của các giá trị byte. Dữ liệu nén hợp lệ cũng có thể cho giá trị cao."
        lines.append(_line(text, *_refs(obs, *(item[0] for item in entropy))))

    groups = (("api_net", "mạng"), ("api_proc", "tiến trình"), ("api_file", "tệp"),
              ("api_reg", "Registry"), ("api_crypt", "mật mã"), ("api_dyn", "nạp hàm động"),
              ("api_anti", "kiểm tra gỡ lỗi hoặc thời gian"))
    hits = [(key, f"{label} ({values[key]})") for key, label in groups if values.get(key)]
    if hits:
        lines.append(_line("Tên hàm nhập khớp các nhóm API về " + ", ".join(label for _, label in hits)
                           + ". Từng nhóm cũng xuất hiện trong phần mềm lành tính.",
                           *_refs(obs, *(key for key, _ in hits))))
    if values.get("kich_thuoc_overlay") and values.get("co_overlay") == 1:
        lines.append(_line(f"Có {values['kich_thuoc_overlay']} byte sau các section (overlay). "
                           "Cần kiểm tra nội dung trước khi xác định mục đích của vùng này.",
                           *_refs(obs, "co_overlay", "kich_thuoc_overlay")))
    if values.get("so_chuoi") is not None:
        lines.append(_line(f"Bộ đọc PE đếm được {values['so_chuoi']} chuỗi ASCII in được dài từ 6 byte. "
                           "Phép đếm này có thể bao gồm cả văn bản thông thường và tên thư viện.", *_refs(obs, "so_chuoi")))
    return lines


def _die(protection, obs):
    pack, protect, unknown = (_count(protection.get(key)) for key in ("packer_hits", "protector_hits", "unknown_hits"))
    status = protection.get("status")
    if (status == "measured" and None not in (pack, protect, unknown) and not unknown
            and protection.get("scan_inconclusive") is False and obs.get("status") == "ok"):
        if pack or protect:
            text = (f"DiE ghi nhận {pack} dấu hiệu đóng gói và {protect} dấu hiệu bảo vệ. "
                    "Phần mềm hợp pháp cũng có thể dùng các cơ chế này.")
        else:
            text = ("DiE chưa nhận diện chữ ký đóng gói hay bảo vệ trong lượt quét. "
                    "Các dạng nằm ngoài bộ chữ ký vẫn có thể bị bỏ sót.")
    elif status in ("unknown", "measured"):
        text = "DiE chưa đủ dữ kiện để kết luận về đóng gói."
        if unknown:
            text += f" Có {unknown} mục chưa nhận diện."
        if pack or protect:
            text += " Cần kiểm tra lại các dấu hiệu đóng gói hoặc bảo vệ đã ghi nhận."
    elif obs:
        text = "DiE chưa cho kết quả hợp lệ để đánh giá đóng gói."
    else:
        return _line("Chưa có kết quả DiE cho lượt phân tích này.")
    if protection.get("heuristics_disabled") is True:
        text += " DiE báo chế độ quét heuristic đang tắt."
    return _line(text, *_refs(obs, "packing"))


def _unique_keys(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Ambiguous FLOSS data")
    return result


def _floss(obs):
    result = _obj(obs.get("result"))
    output = result.get("output")
    if (obs.get("status") != "ok" or result.get("status") != "ok"
            or type(result.get("exit_code")) is not int or result["exit_code"] != 0):
        return _line("FLOSS chưa hoàn tất thành công. Chưa đánh giá được các chuỗi ngoài phép đo PE.", _id(obs))
    counts = []
    if isinstance(output, str) and len(output) <= 1_048_576:
        try:
            document = _obj(json.loads(output, object_pairs_hook=_unique_keys))
        except (ValueError, RecursionError):
            document = {}
        strings, analysis = _obj(document.get("strings")), _obj(document.get("analysis"))
        for key, label in (("static_strings", "tĩnh"), ("decoded_strings", "giải mã"),
                           ("stack_strings", "trên ngăn xếp"), ("tight_strings", "tạo trong vòng lặp")):
            items = strings.get(key)
            if (isinstance(items, list) and analysis.get("enable_" + key) is True
                    and all(isinstance(_obj(row).get("string"), str) for row in items)):
                counts.append(f"{len(items)} chuỗi {label}")
    if not counts:
        return _line("FLOSS đã chạy nhưng thiếu dữ liệu có thể kiểm chứng để đếm từng nhóm chuỗi.", _id(obs))
    return _line("FLOSS ghi nhận " + ", ".join(counts) + ". Chuỗi thu được cần được xem trong ngữ cảnh sử dụng.",
                 _id(obs))


# Render known meanings only. Untrusted rule names, ATT&CK labels and links stay out of the narrative.
_TECHNIQUES = {
    "T1027": "che giấu nội dung", "T1083": "tìm tệp và thư mục", "T1129": "nạp mô-đun dùng chung",
    "T1140": "giải mã hoặc khôi phục dữ liệu", "T1560.002": "nén dữ liệu bằng thư viện",
    "T1620": "nạp mã trực tiếp vào bộ nhớ", "T1059.003": "sử dụng trình lệnh Windows",
    "T1547.001": "tự khởi động qua Registry hoặc thư mục khởi động",
}
_RULES = {
    "encode data using Base64": "chuyển dữ liệu sang Base64",
    "encrypt data using AES via .NET": "mã hóa AES qua .NET",
    "check if file exists": "kiểm tra sự tồn tại của tệp",
    "link function at runtime on Windows": "liên kết hàm khi chạy",
    "decode data using Base64 in .NET": "đọc dữ liệu Base64 trong .NET",
    "compress data using GZip in .NET": "nén GZip trong .NET",
    "invoke .NET assembly method": "gọi phương thức của assembly .NET",
}


def capa_facts(capa, obs):
    count, ref = _count(capa.get("matched_rule_count")), _id(obs)
    if (capa.get("status") not in ("ok", "limited") or not ref or ref != capa.get("observation_id")
            or obs.get("status") != "ok" or count is None):
        return None, {}, ref
    hints = {}
    for hypothesis in _rows(capa.get("attack_hypotheses")):
        code = hypothesis.get("technique_id")
        if (not count or not isinstance(code, str) or not re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", code)
                or hypothesis.get("status") != "static_hypothesis" or hypothesis.get("evidence_ids") != [ref]):
            continue
        examples = []
        matched = 0
        for rule in _rows(hypothesis.get("rules")):
            name, hits = rule.get("name"), _count(rule.get("match_count"))
            if isinstance(name, str) and name and hits:
                matched += 1
                if name in _RULES:
                    examples.append(f"{_RULES[name]} ({hits} lần khớp)")
        if matched and matched <= count:
            title = _TECHNIQUES.get(code, "kỹ thuật được capa gợi ý")
            details = ", ".join(examples[:2]) if examples else f"{matched} luật liên quan"
            hints[code] = _line(f"{code} · {title[0].upper() + title[1:]}. Dấu hiệu gồm {details}.", ref)
    return count, hints, ref


def _capa(capa, obs):
    count, hints, ref = capa_facts(capa, obs)
    if count is None:
        return [_line("Chưa có kết quả capa hợp lệ gắn với tệp để đánh giá khả năng của chương trình.", ref)]
    text = f"capa ghi nhận {count} luật khớp và {len(hints)} giả thuyết MITRE ATT&CK trong phần dữ liệu đọc được."
    if hints:
        text += " Kết quả mô tả khả năng từ mã tĩnh. Chưa quan sát được hành vi khi chạy."
    else:
        text += " Phạm vi luật hiện có chưa đủ để loại trừ các hành vi khác."
    if capa["status"] == "limited":
        text += " Bản tóm tắt có giới hạn do cảnh báo hoặc dữ liệu bị lược bỏ."
    if len(hints) > 6:
        text += " Dưới đây là 6 gợi ý đầu tiên."
    return [_line(text, ref), *list(hints.values())[:6]]


def _evidence_id(item):
    kind, source, offset = item.get("kind"), item.get("source"), _count(item.get("offset"))
    if (kind not in ("sha256", "pe_import", "ipv4", "url", "registry_key", "command_line") or offset is None
            or not isinstance(item.get("value"), str) or not item["value"]):
        return None
    if kind == "sha256":
        valid = source == "verified_sample" and offset == 0
    elif kind == "pe_import":
        valid = source == "pe_import_table"
    else:
        valid = source in ("ascii_string", "utf16le_string")
    if valid and item.get("id") == f"{kind}_{source}_{offset}":
        return item["id"]
    return None


def _indicators(threat):
    if not threat:
        return [_line("Chưa có bộ bằng chứng tĩnh gắn với SHA-256 của mẫu để đối chiếu IOC, ATT&CK và YARA.")]
    indicators = {ref: item for item in _rows(threat.get("indicators")) if (ref := _evidence_id(item))}
    lines = []
    counts = []
    for kind, label in (("ipv4", "chuỗi dạng IPv4"), ("url", "địa chỉ gốc HTTP(S)"), ("registry_key", "khóa Registry")):
        hits = [ref for ref, item in indicators.items() if item["kind"] == kind]
        if hits:
            counts.append(f"{len(hits)} {label}")
    if counts:
        text = "Có " + ", ".join(counts) + " trong danh sách IOC tiềm năng."
        if any(item["kind"] == "ipv4" for item in indicators.values()):
            text += " Chuỗi dạng IPv4 có thể là số phiên bản."
        text += " Cần đối chiếu với nhật ký hoạt động trước khi dùng để cảnh báo."
        lines.append(_line(text, "threat_evidence.indicators"))
    elif (indicators.get("sha256_verified_sample_0", {}).get("value") == threat["sample_sha256"]
          and len(threat["indicators"]) == 1):
        lines.append(_line("Danh sách IOC hiện chỉ có dấu vân tay SHA-256 của tệp.", "threat_evidence.indicators"))

    records = {ref: item["kind"] for item in _rows(threat.get("evidence")) if (ref := _evidence_id(item))}
    pairs = []
    for item in _rows(threat.get("attack_hypotheses")):
        refs, code = item.get("evidence_ids"), item.get("technique_id")
        if (threat["status"] != "ok" or item.get("status") != "static_hypothesis" or not isinstance(refs, list)
                or len(refs) != 2 or not all(isinstance(key, str) for key in refs) or records.get(refs[0]) != "pe_import"):
            continue
        if code == "T1547.001" and records.get(refs[1]) == "registry_key":
            text = "T1547.001 · Hàm ghi Registry đi cùng chuỗi Run/RunOnce, gợi ý khả năng tự khởi động."
        elif code == "T1059.003" and records.get(refs[1]) == "command_line":
            text = "T1059.003 · Hàm tạo tiến trình đi cùng chuỗi lệnh Windows, gợi ý khả năng gọi trình lệnh."
        else:
            continue
        lines.append(_line(text + " Cần xác minh hành vi thực tế.", *refs))
        pairs.append(refs)
    if threat["status"] == "limited":
        lines.append(_line("Bảng nhập chưa đọc được đầy đủ nên chưa thể ghép API với chuỗi để suy ra kỹ thuật.",
                           "threat_evidence.status"))
    elif threat.get("attack_hypotheses") == []:
        lines.append(_line("Phép đối chiếu riêng giữa API và chuỗi chưa đủ căn cứ cho T1547.001 hoặc T1059.003.",
                           "threat_evidence.attack_hypotheses"))

    yara = _obj(threat.get("yara"))
    exact, patterns = False, 0
    fingerprint = "sha256_verified_sample_0"
    if yara.get("status") == "draft":
        for item in _rows(yara.get("candidates")):
            refs = item.get("evidence_ids")
            if (item.get("scope") == "exact_sample" and refs == [fingerprint]
                    and indicators.get(fingerprint, {}).get("value") == threat["sample_sha256"]):
                exact = True
            elif item.get("scope") == "static_pattern" and refs in pairs:
                patterns += 1
    if exact or patterns:
        scopes = ["1 luật nhận diện đúng tệp qua SHA-256"] if exact else []
        if patterns:
            scopes.append(f"{patterns} luật tìm cặp API và chuỗi tương tự")
        text = "Bản nháp YARA gồm " + " và ".join(scopes) + "."
        if exact and not patterns:
            text += " Khi nội dung tệp thay đổi, luật theo hàm băm có thể bỏ sót biến thể."
        lines.append(_line(text + " Cần thử trên mẫu gốc và tệp lành để kiểm tra báo nhầm.", "threat_evidence.yara"))
    else:
        lines.append(_line("Chưa có dự thảo YARA đủ căn cứ để trình bày."))
    return lines


def checked_threat(result):
    digest = _obj(result.get("input")).get("sha256")
    threat = _obj(result.get("threat_evidence"))
    if (threat.get("status") not in ("ok", "limited") or not isinstance(digest, str)
            or not re.fullmatch("[a-fA-F0-9]{64}", digest) or threat.get("sample_sha256") != digest.lower()):
        return {}
    return threat


def evidence_sections(result) -> list[dict]:
    """Return display-ready evidence and references without changing the saved Agent decision."""
    result = _obj(result)
    if any(row.get("stage") in ("integrity", "agent_integrity") for row in _rows(result.get("errors"))):
        return []
    observations = {row["tool"]: row for row in _rows(result.get("observations")) if isinstance(row.get("tool"), str)}
    pe = _pe(_obj(result.get("features")), observations.get("inspect_pe", {}))
    sections = [{"title": "Cấu trúc PE và các hàm nhập", "lines": pe}] if pe else []
    if result.get("mode") != "agent":
        return sections
    threat = checked_threat(result)
    protection = _obj(_obj(result.get("assessment")).get("protection"))
    checks = [_die(protection, observations.get("inspect_packing", {}))]
    if "extract_strings" in observations:
        checks.append(_floss(observations["extract_strings"]))
    sections.append({"title": "Đóng gói và chuỗi ký tự" if len(checks) > 1 else "Kiểm tra đóng gói", "lines": checks})
    sections.append({"title": "Khả năng theo capa và MITRE ATT&CK",
                     "lines": _capa(_obj(threat.get("capa")), observations.get("inspect_capabilities", {}))})
    sections.append({"title": "IOC, đối chiếu API và luật YARA", "lines": _indicators(threat)})
    return sections
