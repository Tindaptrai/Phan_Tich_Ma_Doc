"""Grounded Vietnamese synthesis. Never pass free-form model or analyzer text to this view."""
from __future__ import annotations

from html import escape
from math import isclose

from .evidence_v2 import (_count, _id, _line, _obj, _refs, _rows, capa_facts,
                          checked_threat, evidence_sections)
from .rf_explanation import GROUPS
from .ember_features import GROUPS as EMBER_GROUPS


def _decimal(number):
    return f"{number:.3f}".replace(".", ",")


def _report(status, headline, summary, provenance, sections=(), explanation=None):
    return {"schema": "agentrf_agent_report_v2", "status": status, "headline": headline,
            "summary": summary, "provenance": provenance, "sections": list(sections),
            "rf_explanation": explanation}


def unavailable_report(reason):
    return _report("unavailable", "Chưa thể lập nhận định cho tệp này", reason,
                   "Hãy xem tab Sự kiện / Trace để xác định bước gặp lỗi.")


def _rf_section(result, prediction, explanation, ref):
    score, cls = prediction["rf_score"], prediction["binary_prediction"]
    boundary = "đạt hoặc vượt" if cls else "thấp hơn"
    lines = [_line(f"Điểm lớp 1 là {_decimal(score)}, {boundary} ngưỡng 0,500 nên RF chọn Class {cls}. "
                   "Điểm này chưa được hiệu chuẩn thành xác suất tệp chứa mã độc.", ref)]
    if explanation:
        changes = explanation["group_changes"]
        titles = EMBER_GROUPS if prediction.get("domain") == "ember2024_pe_executable" else GROUPS
        ranked = sorted(changes, key=lambda key: -abs(changes[key]))
        base = explanation["base"]
        lines.append(_line(f"Trên {explanation['tree_count']} cây, điểm trung bình tại nút gốc là {_decimal(base)}. "
                           "Các nhóm sau làm thay đổi điểm nhiều nhất trên đường đi của chính tệp này.", ref))
        for key in [k for k in ranked if abs(changes[k]) >= 0.0005][:3]:
            delta = changes[key]
            direction = "tăng" if delta > 0 else "giảm"
            lines.append(_line(f"{titles[key]} làm {direction} {_decimal(abs(delta))} điểm lớp 1.", ref))
        lines.append(_line("Cộng đủ các nhóm vào điểm gốc cho kết quả khớp với RF. "
                           "Các mức thay đổi mô tả cách mô hình tính điểm, chưa chứng minh hành vi của tệp.",
                           "agent_report.rf_explanation"))
    else:
        lines.append(_line("Chưa có phân rã điểm đã kiểm chứng cho lượt này. Không thể quy kết dự đoán cho một đặc trưng cụ thể.", ref))
    role = _obj(result.get("input")).get("known_role")
    scope = {
        "validation": "Tệp thuộc tập xác thực dùng để chọn cấu hình RF.",
        "dev": "Tệp từng tham gia huấn luyện. Không dùng điểm trên tệp này để ước lượng độ chính xác.",
        "test": "Tệp thuộc nhóm kiểm thử đã lưu. Lượt này là lần phân tích lại cùng dữ liệu.",
    }.get(role, "SHA-256 của tệp nằm ngoài danh sách mẫu đã đăng ký. Kết quả trên tập kiểm thử chưa cho biết độ chính xác trên tệp này.")
    lines.append(_line(scope, "input.known_role"))
    return {"title": "Vì sao Random Forest chọn lớp này?", "lines": lines}


def _priority(hints, few_imports, packed, limited, inconclusive):
    if {"T1140", "T1620"} <= hints.keys():
        return ("Ưu tiên đối chiếu phần giải mã dữ liệu (T1140) với phần nạp mã vào bộ nhớ (T1620). "
                "Cần kiểm tra xem chúng có xử lý cùng dữ liệu. Việc hai dấu hiệu cùng xuất hiện chưa chứng minh một chuỗi hành vi.")
    if hints and few_imports:
        return ("Đối chiếu vị trí các luật capa khớp với mã gọi hàm. Bảng nhập quá ngắn để diễn giải đầy đủ "
                "các khả năng mà capa gợi ý.")
    if hints:
        return "Kiểm tra từng vị trí khớp trong báo cáo capa và đối chiếu với chức năng dự kiến của phần mềm."
    if packed:
        return "Đối chiếu dấu hiệu đóng gói với bản phát hành chính thức và thông tin nhà phát hành."
    if inconclusive:
        return "DiE chưa nhận diện đầy đủ. Kiểm tra thông tin định dạng và nhà phát hành trong tab Công cụ trước khi đánh giá lại."
    if limited:
        return "Kiểm tra công cụ còn thiếu hoặc gặp lỗi trong tab Công cụ trước khi đánh giá lại."
    return "Đối chiếu SHA-256 và chữ ký số với bản phát hành tin cậy trước khi quyết định sử dụng tệp."


def build_agent_report(result, explanation=None):
    """Describe only measurements available in this run. A partial report never speaks for Qwen."""
    errors = {row.get("stage") for row in _rows(result.get("errors"))}
    if errors & {"integrity", "agent_integrity"}:
        return unavailable_report("Kiểm tra tính toàn vẹn thất bại. Không dùng số đo của lượt này để kết luận.")
    prediction = _obj(result.get("prediction"))
    cls, score = prediction.get("binary_prediction"), prediction.get("rf_score")
    if (type(cls) is not int or cls not in (0, 1) or type(score) not in (int, float)
            or not 0 <= score <= 1 or cls != int(score >= 0.5)):
        return unavailable_report("Chưa có cặp điểm và lớp RF hợp lệ. Tệp chưa được phân loại.")
    if explanation and not isclose(explanation["reconstructed_score"], score, rel_tol=0, abs_tol=1e-12):
        explanation = None

    observations = {o["tool"]: o for o in _rows(result.get("observations")) if isinstance(o.get("tool"), str)}
    rf = observations.get("predict_rf", {})
    pe = observations.get("inspect_pe", {})
    die = observations.get("inspect_packing", {})
    rf_ref = _id(rf) or "prediction"
    features = _obj(result.get("features"))
    assessment = _obj(result.get("assessment"))
    protection = _obj(assessment.get("protection"))
    workflow = _obj(result.get("agent_policy")).get("core_workflow_status")
    selected = _rows(result.get("claims"))
    complete = workflow == "completed" and assessment.get("grounding_valid") is True and bool(selected)
    threat = checked_threat(result)
    count, hints, capa_id = capa_facts(_obj(threat.get("capa")), observations.get("inspect_capabilities", {}))
    imports = _count(features.get("so_import"))
    few = imports is not None and imports <= 3 and pe.get("status") == "ok"
    packed = die.get("status") == "ok" and any(_count(protection.get(k)) for k in ("packer_hits", "protector_hits"))
    limited = count is None or protection.get("status") != "measured"
    group = "nhóm mô phỏng mã độc" if cls else "nhóm đối chứng"
    if prediction.get("domain") == "ember2024_pe_executable":
        group = "nhóm nghi mã độc theo EMBER2024" if cls else "nhóm đối chứng theo EMBER2024"
    summary = f"RF xếp tệp vào {group} (Class {cls}, điểm {_decimal(score)}). "
    findings = []
    if hints:
        summary += f"capa ghi nhận {count} luật khớp, gợi ý {len(hints)} kỹ thuật ATT&CK cần xác minh."
        findings.append(_line(
            ("Cả RF và capa đều cung cấp lý do để kiểm tra sâu hơn. " if cls else
             "Dù điểm RF dưới ngưỡng, các dấu hiệu từ capa vẫn cần được kiểm tra. ")
            + "RF so sánh đặc trưng với dữ liệu huấn luyện. capa tìm mẫu mã theo luật, kể cả chức năng có trong phần mềm hợp lệ.",
            rf_ref, capa_id))
    elif packed:
        summary += "DiE ghi nhận dấu hiệu đóng gói hoặc bảo vệ. Khả năng đọc được chức năng từ tệp tĩnh có thể bị hạn chế."
    elif few:
        summary += (f"Bảng nhập có {imports} mục, nên chỉ cho thấy một phần chức năng của chương trình."
                    if imports else "Bảng nhập không có mục nào. Chưa thể suy ra chức năng của tệp từ bảng này.")
    elif limited:
        summary += "Chưa có đủ kết quả DiE và capa để đối chiếu đầy đủ với RF."
    else:
        summary += "Các luật capa đọc được chưa cung cấp ánh xạ ATT&CK có thể xác minh."
    if few and hints:
        findings.append(_line(f"PE có {imports} mục nhập nhưng capa vẫn tìm thấy dấu hiệu trong mã. "
                              "Hai kết quả bổ sung cho nhau vì bảng nhập chỉ liệt kê một phần giao diện mà tệp sử dụng.",
                              *_refs(pe, "so_import"), capa_id))
    if (protection.get("status") == "measured" and not packed and not protection.get("scan_inconclusive")
            and die.get("status") == "ok" and "T1027" in hints):
        findings.append(_line("DiE chưa thấy chữ ký đóng gói. Gợi ý T1027 của capa có thể liên quan đến cách biểu diễn dữ liệu. "
                              "Hai công cụ kiểm tra hai dấu hiệu khác nhau.", *_refs(die, "packing"), capa_id))
    if not complete:
        headline = "Tổng hợp tự động · Chưa có kết luận của Agent"
        if "prepare_agent" in errors:
            why = "Bước chuẩn bị Ollama gặp lỗi nên Agent chưa chạy. Xem nhật ký prepare_agent.stderr.log."
        elif workflow == "not_run":
            why = "Vòng phân tích của Agent chưa bắt đầu."
        else:
            why = "Lượt phân tích chưa có lựa chọn bằng chứng hợp lệ để kết luận."
        provenance = why + " Phần dưới chỉ tổng hợp số đo đã có."
    else:
        if cls:
            headline = "Cần ưu tiên kiểm tra tệp nghi vấn"
        elif hints or packed:
            headline = "RF chọn Class 0, vẫn có dấu hiệu cần đối chiếu"
        else:
            headline = "RF chọn Class 0, chưa đủ căn cứ xác nhận an toàn"
        picked = [name for tool, name in (("inspect_packing", "DiE"), ("inspect_capabilities", "capa"),
                                           ("extract_strings", "FLOSS"), ("test_yara", "YARA"))
                  if observations.get(tool, {}).get("source") == "agent"]
        source = "Agent đã gọi " + ", ".join(picked) + ". " if picked else ""
        provenance = (source + f"Mô hình chọn {len(selected)} nhận định có tham chiếu. "
                      "AgentRF tổng hợp phần giải thích từ các phép đo và kết quả công cụ đã lưu.")
    if not complete:
        verdict = "Cần hoàn tất lượt Agent trước khi dùng báo cáo để đánh giá. Điểm RF riêng lẻ chưa xác định nhãn thực tế."
    elif cls:
        verdict = "Nên giữ tệp trong môi trường cách ly để kiểm tra thêm. Chưa đủ căn cứ xác nhận mã độc hay họ mã độc."
    elif hints or packed:
        verdict = "Chưa thể coi tệp là an toàn chỉ vì RF chọn Class 0. Các dấu hiệu tĩnh cũng chưa đủ để kết luận tệp độc hại."
    else:
        verdict = "Tệp được RF xếp cùng nhóm đối chứng. Phân tích tĩnh chưa loại trừ hành vi độc hại khi chạy."
    checks = [_line(verdict, rf_ref)]
    if complete:
        inconclusive = protection.get("status") == "unknown"
        checks.append(_line(_priority(hints, few, packed, limited, inconclusive),
                            capa_id if hints else _id(die) if packed or inconclusive else None))
    else:
        checks.append(_line("Xem bước gặp lỗi ở tab Sự kiện / Trace trước khi chạy lại chế độ Agent + công cụ."))
    sections = [{"title": "Kết luận và bước kiểm tra tiếp theo", "lines": checks}]
    if findings:
        sections.append({"title": "Đối chiếu các nguồn bằng chứng", "lines": findings})
    sections.append(_rf_section(result, prediction, explanation, rf_ref))
    sections.extend(evidence_sections(result))
    return _report("complete" if complete else "partial", headline, summary, provenance, sections, explanation)


def report_markdown(report):
    """The same Vietnamese report as in the app, before the untouched technical audit sections."""
    def clean(value):
        return " ".join(escape(value).split()).replace("[", r"\[").replace("]", r"\]")

    lines = ["## Nhận định Agent", "", "**" + clean(report["headline"]) + "**", "",
             clean(report["summary"]), "", clean(report["provenance"]), ""]
    for section in report["sections"]:
        lines.extend(["### " + clean(section["title"]), ""])
        for item in section["lines"]:
            refs = " ".join(f"&#91;{clean(ref)}&#93;" for ref in item["refs"])
            lines.append(("- " + clean(item["text"]) + " " + refs).rstrip())
        lines.append("")
    return "\n".join(lines)
