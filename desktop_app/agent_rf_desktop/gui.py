"""Native, single-file desktop UI. All Tk operations stay on the main thread."""

from __future__ import annotations

import json
import math
import os
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk


MAX_FILE_BYTES = 20 * 1024 * 1024
BACKGROUND = "#f3f6fa"
SURFACE = "#ffffff"
INK = "#172b42"
MUTED = "#52677d"
ACCENT = "#145f9e"


class _Dialogs:
    askopenfilename = staticmethod(filedialog.askopenfilename)
    askdirectory = staticmethod(filedialog.askdirectory)
    showerror = staticmethod(messagebox.showerror)
    showinfo = staticmethod(messagebox.showinfo)


def _analyze(path, settings, **kwargs):
    from .service import analyze_file

    return analyze_file(path, settings, **kwargs)


def _export(result, destination):
    from .service import export_result

    return export_result(result, destination)


def _open_folder(path: Path):
    # The only shell-open action receives a checked report directory, never input.
    os.startfile(str(path))


def _json(value):
    return json.dumps(value, ensure_ascii=False, indent=2, default=str)


def _value(value):
    if value is None:
        return "Unknown"
    if isinstance(value, (dict, list)):
        return _json(value)
    return str(value)


def _status(value, *, include_code=True):
    label = {
        "completed": "Hoàn tất", "needs_review": "Cần xem xét", "review_required": "Cần xem xét",
        "limited_static_evidence": "Bằng chứng tĩnh còn hạn chế", "error": "Lỗi",
        "not_run": "Chưa chạy", "started": "Đang chạy", "failed": "Chưa hoàn tất",
    }.get(value)
    if label is None:
        return _value(value) if include_code else "Chưa xác định"
    return label + " · " + value if include_code else label


def _packing_summary(observation):
    """Describe typed tool measurements without converting absence into a verdict."""
    if observation.get("tool") != "inspect_packing":
        return None
    result = observation.get("result") or {}
    summary = result.get("summary") or {}
    status = observation.get("status") or result.get("status") or "Unknown"

    def count(name):
        value = summary.get(name)
        return str(value) if type(value) is int and value >= 0 else "Unknown"

    unknown = summary.get("unknown_hits")
    inconclusive = (summary.get("scan_inconclusive") is True
                    or (type(unknown) is int and unknown > 0)
                    or status != "ok" or not summary)
    outcome = "Chưa xác định / Unknown · inconclusive" if inconclusive else "Phép đo công cụ"
    return (f"DiE [{observation.get('id', '?')}] · {outcome}\n"
            f"packer_hits={count('packer_hits')} · protector_hits={count('protector_hits')}"
            f" · unknown_hits={count('unknown_hits')} · status={status}")


def _saved_yara_path(result):
    filename = (result.get("report_files") or {}).get("yara_draft")
    report_dir = result.get("report_dir")
    if not filename or not report_dir:
        return None
    path = Path(filename)
    if path.parent != Path(report_dir) or path.suffix.casefold() != ".yar":
        return None
    try:
        return path if path.is_file() else None
    except OSError:
        return None


def _evidence_line(item):
    offset = item.get("offset")
    location = f" · offset {offset:#x}" if type(offset) is int else ""
    return f"• [{item['id']}] {item['kind']} · {item['value']} · {item['source']}{location}"


def _capa_attack_section(capa, pe_count):
    status = capa.get("status")
    hypotheses = capa.get("attack_hypotheses") or []
    count = capa.get("matched_rule_count")
    if status == "unavailable":
        overview = "capa chưa khả dụng"
    elif type(count) is int:
        overview = f"capa {count} luật khớp · {len(hypotheses)} mã ATT&CK"
    else:
        overview = f"capa {len(hypotheses)} mã ATT&CK"
    coverage = {"ok": "Đã phân tích", "limited": "Phạm vi còn hạn chế", "unavailable": "Chưa khả dụng"}
    provenance = ["Từ luật capa", coverage.get(status, "Chưa xác định phạm vi")]
    if capa.get("observation_id"):
        provenance.append(f"Quan sát [{capa['observation_id']}]")
    if capa.get("version"):
        provenance.append(f"Phiên bản {capa['version']}")
    lines = [f"{overview} · PE {pe_count} mã ATT&CK", "", " · ".join(provenance),
             "Mã ATT&CK được trích tự động từ luật capa. Xác minh hành vi lúc chạy cần bằng chứng động."]
    for item in hypotheses:
        lines.append(f"• {item['technique_id']} · {item['name']}")
        lines.extend(f"  {rule['name']} · {rule['match_count']} kết quả khớp" for rule in item.get("rules") or [])
    if not hypotheses and status != "unavailable":
        lines.append("Chưa có mã ATT&CK từ các luật khớp.")
    lines.extend("• " + item for item in capa.get("limitations") or [])
    return "\n".join(lines)


def _threat_sections(threat, yara_path):
    coverage = {
        "ok": "Đã thu thập bằng chứng tĩnh",
        "limited": "Bằng chứng tĩnh còn hạn chế",
        "unavailable": "Bằng chứng tĩnh chưa khả dụng",
    }.get(threat.get("status"), "Chưa xác định phạm vi bằng chứng tĩnh")
    selection = ("Agent đã chọn bản tóm tắt."
                 if threat.get("agent_review") == "selected"
                 else "Agent chưa chọn bản tóm tắt.")
    sample_sha256 = threat.get("sample_sha256") or "Chưa xác định"
    indicators = [item for item in threat.get("indicators") or [] if item["kind"] != "sha256"]
    hypotheses = threat.get("attack_hypotheses") or []
    yara = threat.get("yara") or {}
    candidates = yara.get("candidates") or []
    evidence = threat.get("evidence") or []
    fingerprint_id = next((item["id"] for item in evidence
                           if item.get("kind") == "sha256" and item.get("value") == sample_sha256), None)
    fingerprint_ref = f" [{fingerprint_id}]" if fingerprint_id else ""
    indicator_details = "\n".join(_evidence_line(item) for item in indicators)
    ioc_summary = f"SHA-256 {sample_sha256}{fingerprint_ref}\n" + (
        indicator_details or "Chưa có IOC tiềm năng trong phạm vi đã kiểm tra.")

    def reasoning(item):
        refs = ", ".join(item.get("evidence_ids") or [])
        return f" [{refs}]\n  {item.get('reason', '')}"

    attack_lines = [f"• {item['technique_id']} · {item['name']}" + reasoning(item) for item in hypotheses]
    attack_summary = "Từ import và chuỗi PE\n" + (
        "\n".join(attack_lines) or "Chưa đủ dữ kiện để gợi ý kỹ thuật ATT&CK.")
    attack_ids = {ref for item in hypotheses for ref in item.get("evidence_ids") or []}
    supporting_evidence = [_evidence_line(item) for item in evidence if item["id"] in attack_ids]
    if supporting_evidence:
        attack_summary += "\n\nDữ kiện tĩnh được tham chiếu\n" + "\n".join(supporting_evidence)
    limitations = threat.get("limitations") or []
    if limitations:
        attack_summary += "\n\nPhạm vi bằng chứng tĩnh\n" + "\n".join("• " + item for item in limitations)
    capa = threat.get("capa")
    if isinstance(capa, dict):
        attack_summary = _capa_attack_section(capa, len(hypotheses)) + "\n\n" + attack_summary

    scopes = {"exact_sample": "Định danh đúng mẫu", "static_pattern": "Mẫu hình tĩnh"}
    yara_summary = "Chưa có đề xuất YARA."
    if candidates:
        exact_only = all(item.get("scope") == "exact_sample" for item in candidates)
        yara_summary = "Chỉ nhận dạng đúng mẫu bằng SHA-256. " if exact_only else ""
        yara_summary += "Cần kiểm định trước khi sử dụng."
        if yara_path:
            yara_summary += f"\nTệp bản nháp đã lưu tại {yara_path}"
        elif yara.get("source"):
            yara_summary += "\nTệp bản nháp chưa được lưu."
        yara_lines = [f"• {item['id']} · " + scopes.get(item.get("scope"), "Phạm vi chưa xác định") + reasoning(item)
                      for item in candidates]
        yara_summary += "\n\n" + "\n".join(yara_lines)
        if yara.get("source"):
            yara_summary += "\n\nXem trước bản nháp (chỉ đọc)\n" + yara["source"].rstrip()
    return coverage + " · " + selection, ioc_summary, attack_summary, yara_summary


class DesktopApp:
    """App controller with injectable service boundaries for harmless UI checks.

    ``render_result`` accepts the service's result dictionary on the Tk thread.
    ``set_input`` validates a selection without executing it. ``start_analysis``
    launches at most one worker; its progress and final result use a queue.
    """

    def __init__(self, root, settings, *, analyze=None, exporter=None,
                 open_folder=None, dialogs=None, session_check=None):
        self.root = root
        self.settings = settings
        self._analyze = analyze or _analyze
        self._exporter = exporter or _export
        self._open_folder = open_folder or _open_folder
        self.dialogs = dialogs or _Dialogs()
        self._main_thread = threading.get_ident()
        self._messages = queue.Queue()
        self._worker = None
        self._after_id = None
        self._overview_after_id = None
        self._closed = False
        self.busy = False
        self.result = None
        self.selected_path = None
        self._live_events = []

        self.ember21 = getattr(getattr(settings, "release_record", None), "name", "") == "release_ember21.json"
        root.title("AgentRF v2.1 · EMBER2024 · Phân tích EXE" if self.ember21 else "AgentRF v2.0 · Phân tích EXE")
        root.geometry("1040x700")
        root.minsize(900, 620)
        root.configure(background=BACKGROUND)
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        self._style()

        self.path_var = tk.StringVar(root, "Chưa chọn tệp EXE")
        self.mode_var = tk.StringVar(root, "rf")
        self.session_var = tk.StringVar(root, "Ollama CPU · Có thể mất vài phút")
        self._agent_started = False
        self.progress_var = tk.StringVar(root, "Sẵn sàng · Chọn một tệp EXE để bắt đầu")
        self.rf_class_var = tk.StringVar(root, "Chưa có kết quả")
        self.rf_score_var = tk.StringVar(root, "—")
        self.status_var = tk.StringVar(root, "Chưa phân tích")
        self.sha_var = tk.StringVar(root, "—")
        self.size_var = tk.StringVar(root, "—")
        self.role_var = tk.StringVar(root, "—")
        self.run_var = tk.StringVar(root, "—")
        self.mode_result_var = tk.StringVar(root, "—")
        self.release_var = tk.StringVar(root, "Chưa xác minh release")
        self.workflow_var = tk.StringVar(root, "Chưa chạy / not_run")
        self._build()
        root.bind("<Control-o>", lambda event: self.select_file())
        root.bind("<Control-Return>", lambda event: self.start_analysis())
        root.bind("<Destroy>", self._on_destroy, add="+")
        self._after_id = root.after(60, self._poll_queue)
        if session_check is not None:
            self.session_var.set("Đang kiểm tra phiên Ollama…")
            try:
                threading.Thread(target=self._check_session, args=(session_check,),
                                 name="AgentRF-session", daemon=True).start()
            except RuntimeError:
                self._messages.put(("session", "deferred"))

    def _check_session(self, check):
        # Do not touch Tk, the selected input or an analysis report from this thread.
        try:
            action = check(self.settings)
        except Exception:
            # Normal Agent preparation verifies again, with a per-run log.
            action = "deferred"
        self._messages.put(("session", action))

    def _style(self):
        style = ttk.Style(self.root)
        # Vista follows Windows scaling and native focus/disabled conventions.
        if "vista" in style.theme_names():
            style.theme_use("vista")
        style.configure(".", font=("Segoe UI", 10))
        style.configure("TFrame", background=BACKGROUND)
        style.configure("TLabel", background=BACKGROUND, foreground=INK)
        style.configure("Muted.TLabel", foreground=MUTED)
        style.configure("Title.TLabel", font=("Segoe UI Semibold", 22), foreground=INK)
        style.configure("Subtitle.TLabel", foreground=MUTED, font=("Segoe UI", 10))
        style.configure("Section.TLabel", font=("Segoe UI Semibold", 10))
        style.configure("TButton", padding=(12, 6))
        style.configure("Accent.TButton", padding=(18, 8), font=("Segoe UI Semibold", 11))
        style.configure("TRadiobutton", background=BACKGROUND, foreground=INK)
        style.configure("TNotebook", background=BACKGROUND, tabmargins=(0, 0, 0, 0))
        style.configure("TNotebook.Tab", padding=(10, 8), font=("Segoe UI", 10))
        style.configure("Treeview", rowheight=27, font=("Segoe UI", 10))
        style.configure("Treeview.Heading", font=("Segoe UI Semibold", 10))
        style.configure("Card.TFrame", background=SURFACE)
        style.configure("Card.TLabel", background=SURFACE, foreground=MUTED)
        style.configure("CardValue.TLabel", background=SURFACE, foreground=INK,
                        font=("Segoe UI Semibold", 18))
        style.configure("CardStatus.TLabel", background=SURFACE, foreground=INK,
                        font=("Segoe UI Semibold", 12))

    def _build(self):
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        page = ttk.Frame(self.root, padding=(24, 18, 24, 16))
        page.grid(sticky="nsew")
        page.columnconfigure(0, weight=1)
        page.rowconfigure(4, weight=1)

        header = ttk.Frame(page)
        header.grid(row=0, sticky="ew", pady=(0, 16))
        header.columnconfigure(0, weight=1)
        ttk.Label(header, text="AgentRF", style="Title.TLabel").grid(sticky="w")
        ttk.Label(header, text="Phân tích tĩnh EXE  /  RF · EMBER2024  /  355 đặc trưng" if self.ember21 else "Phân tích tĩnh một tệp EXE  /  FLARE VM",
                  style="Subtitle.TLabel").grid(row=1, sticky="w", pady=(2, 0))
        ttk.Label(header, text="LOCAL ANALYSIS\nTối đa 20 MiB", justify="right",
                  style="Muted.TLabel").grid(row=0, column=1, rowspan=2, sticky="e")

        selection = ttk.Frame(page)
        selection.grid(row=1, sticky="ew")
        selection.columnconfigure(0, weight=1)
        ttk.Label(selection, text="1   TỆP CẦN PHÂN TÍCH", style="Section.TLabel").grid(sticky="w")
        self.path_entry = ttk.Entry(selection, textvariable=self.path_var, state="readonly")
        self.path_entry.grid(row=1, column=0, sticky="ew", pady=(6, 0), ipady=4)
        self.choose_button = ttk.Button(selection, text="Chọn EXE…", command=self.select_file)
        self.choose_button.grid(row=1, column=1, padx=(10, 0), pady=(6, 0))

        controls = ttk.Frame(page)
        controls.grid(row=2, sticky="ew", pady=(16, 12))
        controls.columnconfigure(0, weight=1)
        ttk.Label(controls, text="2   CHẾ ĐỘ PHÂN TÍCH", style="Section.TLabel").grid(sticky="w")
        modes = ttk.Frame(controls)
        modes.grid(row=1, column=0, sticky="w", pady=(7, 0))
        self.mode_buttons = []
        for index, (value, title, hint) in enumerate((
            ("rf", "RF nhanh", "Đặc trưng PE + mô hình RF cố định"),
            ("agent", "Agent + công cụ", "Ollama CPU · Có thể mất vài phút"),
        )):
            button = ttk.Radiobutton(modes, text=title, variable=self.mode_var, value=value)
            button.grid(row=0, column=index, sticky="w", padx=(0, 32))
            opts = {"textvariable": self.session_var} if value == "agent" else {"text": hint}
            ttk.Label(modes, **opts, style="Muted.TLabel").grid(
                row=1, column=index, sticky="w", padx=(22, 32), pady=(3, 0))
            self.mode_buttons.append(button)
        self.analyze_button = ttk.Button(controls, text="Phân tích", style="Accent.TButton",
                                         command=self.start_analysis, state="disabled")
        self.analyze_button.grid(row=0, column=1, rowspan=2, sticky="se")

        progress = ttk.Frame(page)
        progress.grid(row=3, sticky="ew", pady=(0, 14))
        progress.columnconfigure(0, weight=1)
        ttk.Label(progress, textvariable=self.progress_var, style="Muted.TLabel").grid(sticky="w")
        self.progress = ttk.Progressbar(progress, mode="determinate", maximum=100)
        self.progress.grid(row=1, sticky="ew", pady=(7, 0))

        self.notebook = ttk.Notebook(page)
        self.notebook.grid(row=4, sticky="nsew")
        overview = ttk.Frame(self.notebook)
        overview.columnconfigure(0, weight=1)
        overview.rowconfigure(0, weight=1)
        self.notebook.add(overview, text="Tổng quan")
        self.overview_canvas = tk.Canvas(overview, background=BACKGROUND,
                                         highlightthickness=0, borderwidth=0)
        self.overview_canvas.grid(row=0, column=0, sticky="nsew")
        overview_scroll = ttk.Scrollbar(overview, orient="vertical", command=self.overview_canvas.yview)
        overview_scroll.grid(row=0, column=1, sticky="ns")
        self.overview_canvas.configure(yscrollcommand=overview_scroll.set)
        self.overview_content = ttk.Frame(self.overview_canvas, padding=16)
        self.overview_content.columnconfigure(0, weight=1)
        self._overview_window = self.overview_canvas.create_window(
            (0, 0), window=self.overview_content, anchor="nw")
        self._build_overview(self.overview_content)
        self.overview_content.bind("<Configure>", self._layout_overview)
        self.overview_canvas.bind("<Configure>", self._layout_overview)
        self.root.bind("<MouseWheel>", self._scroll_overview, add="+")
        self._build_features()
        self.tools_text = self._text_tab("Công cụ", "Chưa có quan sát công cụ.")
        self._build_claims_tab()
        self.assessment_text = self._text_tab("Đánh giá bằng chứng", "Chưa có đánh giá bằng chứng. Nhãn độc hại thực tế chưa được xác lập.")
        self._build_threat_tab()
        self.events_text = self._text_tab("Sự kiện / Trace", "Chưa có sự kiện.")

        footer = ttk.Frame(page)
        footer.grid(row=5, sticky="ew", pady=(14, 0))
        footer.columnconfigure(0, weight=1)
        ttk.Label(footer, text="RF score là điểm class 1 của mô hình; không phải xác suất đã hiệu chuẩn.",
                  style="Muted.TLabel", wraplength=590).grid(row=0, column=0, sticky="w")
        self.open_button = ttk.Button(footer, text="Mở thư mục báo cáo",
                                      command=self.open_report_folder, state="disabled")
        self.open_button.grid(row=0, column=1, padx=(12, 8))
        self.export_button = ttk.Button(footer, text="Xuất báo cáo…",
                                        command=self.export_reports, state="disabled")
        self.export_button.grid(row=0, column=2)

    def _build_overview(self, parent):
        cards = ttk.Frame(parent)
        cards.grid(row=0, sticky="ew", pady=(0, 12))
        for index in range(3):
            cards.columnconfigure(index, weight=1, uniform="cards")
        for index, (title, variable, style) in enumerate((
            ("DỰ ĐOÁN RF", self.rf_class_var, "CardValue.TLabel"),
            ("RF SCORE · CLASS 1", self.rf_score_var, "CardValue.TLabel"),
            ("TRẠNG THÁI", self.status_var, "CardStatus.TLabel"),
        )):
            card = ttk.Frame(cards, style="Card.TFrame", padding=(14, 12))
            card.grid(row=0, column=index, sticky="nsew", padx=(0 if index == 0 else 8, 0))
            ttk.Label(card, text=title, style="Card.TLabel").grid(sticky="w")
            ttk.Label(card, textvariable=variable, style=style).grid(sticky="w", pady=(8, 0))
        ttk.Label(parent, text="Class 0/1 là quyết định của mô hình, không xác nhận tệp an toàn hay độc hại.",
                  foreground=MUTED, wraplength=880).grid(row=1, sticky="w", pady=(0, 12))
        facts = ttk.Frame(parent)
        facts.grid(row=2, sticky="ew")
        facts.columnconfigure(1, weight=1)
        for row, (label, variable) in enumerate((
            ("SHA-256", self.sha_var), ("Kích thước / Chế độ", self.size_var),
            ("Vai trò dataset cục bộ", self.role_var), ("Lần chạy / Thời gian", self.run_var),
            ("Vòng chạy Agent", self.workflow_var),
        )):
            ttk.Label(facts, text=label, style="Muted.TLabel").grid(row=row, sticky="w", padx=(0, 18), pady=3)
            entry = ttk.Entry(facts, textvariable=variable, state="readonly")
            entry.grid(row=row, column=1, sticky="ew", pady=3)
        self.release_label = ttk.Label(parent, textvariable=self.release_var, style="Muted.TLabel",
                                       wraplength=880, justify="left")
        self.release_label.grid(row=3, sticky="w", pady=(10, 4))
        self.facts_text = self._text_area(parent, row=4, height=3)
        parent.rowconfigure(4, weight=1)
        self._set_text(self.facts_text, "Các phép đo và lỗi sẽ xuất hiện ở đây. Unknown/inconclusive được giữ nguyên.")

    def _layout_overview(self, event=None):
        width = max(1, self.overview_canvas.winfo_width())
        self.release_label.configure(wraplength=max(1, width - 32))
        self.overview_canvas.itemconfigure(self._overview_window, width=width)
        if self._overview_after_id is None:
            self._overview_after_id = self.root.after_idle(self._fit_overview)

    def _fit_overview(self):
        self._overview_after_id = None
        # Let wrapping/child geometry settle before measuring the natural height.
        self.overview_canvas.itemconfigure(
            self._overview_window,
            height=max(self.overview_canvas.winfo_height(), self.overview_content.winfo_reqheight()))
        self.overview_canvas.configure(scrollregion=self.overview_canvas.bbox("all"))

    def _scroll_overview(self, event):
        if isinstance(event.widget, tk.Text):
            return
        widget = event.widget
        while widget is not None:
            if widget in (self.overview_canvas, self.overview_content):
                if event.delta:
                    self.overview_canvas.yview_scroll(-1 if event.delta > 0 else 1, "units")
                return "break"
            widget = getattr(widget, "master", None)

    def _build_features(self):
        tab = ttk.Frame(self.notebook, padding=(12, 10))
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(1, weight=1)
        self.notebook.add(tab, text="Đặc trưng PE")
        ttk.Label(tab, text="21 phép đo cho Agent và 355 đặc trưng RF bên dưới" if self.ember21 else "Giá trị đo trực tiếp từ snapshot EXE đã xác minh.",
                  style="Muted.TLabel").grid(row=0, sticky="w", pady=(0, 8))
        self.features_tree = ttk.Treeview(tab, columns=("name", "value"), show="headings")
        self.features_tree.heading("name", text="Đặc trưng")
        self.features_tree.heading("value", text="Giá trị đo")
        self.features_tree.column("name", width=320, anchor="w")
        self.features_tree.column("value", width=400, anchor="w")
        self.features_tree.grid(row=1, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(tab, orient="vertical", command=self.features_tree.yview)
        scroll.grid(row=1, column=1, sticky="ns")
        self.features_tree.configure(yscrollcommand=scroll.set)

    def _text_area(self, parent, *, row=0, height=8):
        frame = ttk.Frame(parent)
        frame.grid(row=row, sticky="nsew")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)
        text = tk.Text(frame, wrap="word", height=height, padx=10, pady=8,
                       background=SURFACE, foreground=INK, relief="flat",
                       font=("Consolas", 10), selectbackground="#cce1f5",
                       state="disabled", borderwidth=0)
        text.grid(sticky="nsew")
        scroll = ttk.Scrollbar(frame, orient="vertical", command=text.yview)
        scroll.grid(row=0, column=1, sticky="ns")
        text.configure(yscrollcommand=scroll.set)
        return text

    def _text_tab(self, title, initial):
        tab = ttk.Frame(self.notebook, padding=12)
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(0, weight=1)
        self.notebook.add(tab, text=title)
        text = self._text_area(tab)
        self._set_text(text, initial)
        return text

    def _build_claims_tab(self):
        tab = self.claims_tab = ttk.Frame(self.notebook, padding=(14, 6, 14, 10))
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(1, weight=1)
        self.notebook.add(tab, text="Nhận định Agent")
        header = ttk.Frame(tab)
        header.grid(row=0, sticky="ew", pady=(0, 6))
        header.columnconfigure(0, weight=1)
        self.claims_notice = ttk.Label(header, wraplength=820, justify="left")
        self.claims_notice.grid(row=0, column=0, sticky="ew")
        self.claims_toggle = ttk.Button(header, command=self._toggle_claims)
        self.claims_toggle.grid(row=0, column=1, sticky="e", padx=(8, 0))
        text = self.claims_text = self._text_area(tab, row=1)
        text.configure(padx=14)
        text.tag_configure("headline", font=("Segoe UI Semibold", 14), spacing3=4)
        text.tag_configure("summary", font=("Segoe UI", 11), spacing2=2, spacing3=6)
        text.tag_configure("source", font=("Segoe UI", 10), foreground=MUTED)
        text.tag_configure("attention", font=("Segoe UI Semibold", 10), foreground="#805012", spacing1=5)
        text.tag_configure("section", font=("Segoe UI Semibold", 11), foreground=ACCENT,
                           spacing1=12, spacing3=4)
        text.tag_configure("finding", font=("Segoe UI", 10), lmargin2=16, spacing2=2, spacing3=5)
        text.tag_configure("reference", font=("Consolas", 9), foreground="#41678a")
        self._clear_claims()

    def _clear_claims(self):
        self._raw_claims = False
        self.claims_toggle.grid_remove()
        self.claims_notice.configure(text="Chọn chế độ Agent + công cụ để xem nhận định.", foreground=MUTED)
        self._set_text(self.claims_text, "Chưa có nhận định Agent.")

    def _toggle_claims(self):
        if self.result is not None:
            self._raw_claims = not self._raw_claims
            self._render_claims()

    def _render_claims(self):
        result = self.result
        grounded = result["schema"] == "agent_rf_desktop_result_v2"
        agent = result.get("mode") == "agent"
        claims = result.get("claims") or []
        report = result.get("agent_report")
        if (agent and grounded and isinstance(report, dict)
                and report.get("schema") == "agentrf_agent_report_v2"
                and report.get("status") in ("complete", "partial", "unavailable")
                and isinstance(report.get("headline"), str) and report["headline"].strip()):
            self.claims_toggle.grid()
            if self._raw_claims:
                self.claims_toggle.configure(text="Xem nhận định")
                self.claims_notice.configure(text="JSON gốc · Các nhận định và mã bằng chứng đã lưu.",
                                             foreground=MUTED)
                self._set_text(self.claims_text, _json(claims))
            else:
                self.claims_toggle.configure(text="Xem JSON gốc")
                self._render_narrative(report)
            self.claims_text.yview_moveto(0)
            return

        # Legacy results only contain the claims array. Never infer a new conclusion from it.
        self.claims_toggle.grid_remove()
        if grounded:
            notice = ("MÔ HÌNH CHỌN PHÁT HIỆN TỪ BẰNG CHỨNG\n"
                      "Nội dung được dựng từ phép đo đã lưu. Nhãn độc hại thực tế chưa được xác lập.")
        else:
            notice = ("RAW SLM CLAIMS · Manual review required\n"
                      "Legacy v1 lưu nhận định nguyên bản. Mã bằng chứng không xác minh ý nghĩa.")
        self.claims_notice.configure(text=notice, foreground="#805012")
        no_claims = ("Agent không trả về phát hiện grounded hợp lệ." if grounded
                     else "Agent không trả về nhận định.")
        if not agent:
            no_claims = "RF nhanh không gọi SLM. Không có nhận định Agent."
        elif not claims and result.get("errors"):
            error = result["errors"][-1]
            no_claims += (f"\n\nBước {_value(error.get('stage'))} · {_value(error.get('status'))}\n"
                          + _value(error.get("message")))
        self._set_text(self.claims_text, _json(claims) if claims else no_claims)

    def _render_narrative(self, report):
        workflow = (self.result.get("agent_policy") or {}).get("core_workflow_status")
        assessment = (self.result.get("assessment") or {}).get("status")
        complete = report["status"] == "complete" and workflow == "completed"
        notice = (f"Vòng Agent · {_status(workflow, include_code=False)}"
                  f"      |      Đánh giá · {_status(assessment, include_code=False)}")
        self.claims_notice.configure(text=notice, foreground=INK if complete else "#805012")
        text = self.claims_text
        text.tag_configure("headline", foreground=INK if complete else "#805012")
        text.configure(state="normal")
        try:
            text.delete("1.0", "end")
            text.insert("end", report["headline"] + "\n", "headline")
            for field, tag in (("summary", "summary"), ("provenance", "source")):
                if isinstance(report.get(field), str) and report[field]:
                    text.insert("end", report[field] + "\n", tag)
            if not complete and self.result.get("errors"):
                text.insert("end", "Xem lỗi của lượt phân tích trong tab Sự kiện / Trace.\n", "attention")
            sections = report.get("sections")
            if not isinstance(sections, list):
                return
            for section in sections:
                if (not isinstance(section, dict) or not isinstance(section.get("title"), str)
                        or not isinstance(section.get("lines"), list)):
                    continue
                text.insert("end", section["title"] + "\n", "section")
                for line in section["lines"]:
                    if not isinstance(line, dict) or not isinstance(line.get("text"), str):
                        continue
                    text.insert("end", "•  " + line["text"], "finding")
                    refs = line.get("refs")
                    if isinstance(refs, list) and refs and all(isinstance(ref, str) for ref in refs):
                        text.insert("end", "  [" + " · ".join(refs) + "]", ("finding", "reference"))
                    text.insert("end", "\n", "finding")
        finally:
            text.configure(state="disabled")

    def _build_threat_tab(self):
        self.threat_tab = ttk.Frame(self.notebook, padding=(12, 6))
        self.threat_tab.columnconfigure(0, weight=1)
        self.notebook.add(self.threat_tab, text="IOC / ATT&CK / YARA")
        self.threat_notice = ttk.Label(self.threat_tab, style="Muted.TLabel")
        self.threat_notice.grid(row=0, sticky="ew", pady=(0, 4))
        labels = ("Dấu vân tay và IOC tiềm năng", "ATT&CK · Giả thuyết tĩnh", "YARA · Bản nháp")
        panes = []
        for row, label in enumerate(labels, start=1):
            self.threat_tab.rowconfigure(row, weight=1)
            section = ttk.Frame(self.threat_tab)
            section.grid(row=row, sticky="nsew", pady=(0, 2))
            section.columnconfigure(0, weight=1)
            section.rowconfigure(1, weight=1)
            ttk.Label(section, text=label, style="Section.TLabel").grid(sticky="w")
            text = self._text_area(section, row=1, height=2)
            text.configure(pady=2)
            panes.append(text)
        self.ioc_text, self.attack_text, self.yara_text = panes
        self._render_threat_tab()

    def _render_threat_tab(self, result=None, *, empty_notice="Chọn Agent + công cụ để thu thập bằng chứng tĩnh."):
        notice = empty_notice
        ioc, attack, yara = "Chưa có IOC tiềm năng.", "Chưa có giả thuyết ATT&CK.", "Chưa có đề xuất YARA."
        if result is not None:
            threat = result.get("threat_evidence")
            if result.get("mode") == "rf":
                notice = "RF nhanh không thu thập IOC, ATT&CK và YARA."
            elif result.get("schema") == "agent_rf_desktop_result_v2" and isinstance(threat, dict):
                notice, ioc, attack, yara = _threat_sections(threat, _saved_yara_path(result))
                if any(error.get("stage") == "prepare_agent" for error in result.get("errors") or []):
                    notice += " Chuẩn bị Ollama CPU chưa hoàn tất."
            else:
                notice = "Báo cáo này chưa có dữ liệu IOC, ATT&CK và YARA."
        self.threat_notice.configure(text=notice)
        self._set_text(self.ioc_text, ioc)
        self._set_text(self.attack_text, attack)
        self._set_text(self.yara_text, yara)

    @staticmethod
    def _set_text(widget, content):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", content)
        widget.configure(state="disabled")

    def select_file(self):
        if self.busy:
            return False
        selected = self.dialogs.askopenfilename(
            parent=self.root, title="Chọn một tệp EXE (tối đa 20 MiB)",
            filetypes=[("Windows EXE", "*.exe")])
        return self.set_input(Path(selected)) if selected else False

    def _validate_input(self, path):
        if path.suffix.casefold() != ".exe":
            raise ValueError("Hãy chọn một tệp có phần mở rộng .exe.")
        if not path.is_file():
            raise ValueError("Không tìm thấy tệp EXE hoặc tệp không thể đọc.")
        if path.stat().st_size > MAX_FILE_BYTES:
            raise ValueError("Tệp vượt quá giới hạn 20 MiB.")

    def set_input(self, path):
        if self.busy:
            return False
        path = Path(path)
        try:
            self._validate_input(path)
        except (OSError, ValueError) as error:
            self.dialogs.showerror("Không thể chọn EXE", str(error), parent=self.root)
            return False
        self.selected_path = path
        self.path_var.set(str(path))
        self.path_entry.xview_moveto(1)
        self._clear_result(running=False)
        self.open_button.state(["disabled"])
        self.export_button.state(["disabled"])
        self.analyze_button.state(["!disabled"])
        self.progress_var.set("Sẵn sàng · " + path.name)
        return True

    def _set_busy(self, busy):
        self.busy = busy
        for button in [self.choose_button, *self.mode_buttons, self.analyze_button]:
            button.state(["disabled"] if busy else ["!disabled"])
        if self.selected_path is None:
            self.analyze_button.state(["disabled"])
        for button in (self.open_button, self.export_button):
            button.state(["!disabled"] if self.result is not None and not busy else ["disabled"])
        if busy:
            self.progress.configure(mode="indeterminate", value=0)
            self.progress.start(14)
        else:
            self.progress.stop()
            self.progress.configure(mode="determinate", value=0)

    def _clear_result(self, *, running=True):
        self.result = None
        self.rf_class_var.set("Chưa có kết quả")
        self.rf_score_var.set("—")
        self.status_var.set("Đang phân tích" if running else "Chưa phân tích")
        for variable in (self.sha_var, self.size_var, self.role_var, self.run_var):
            variable.set("—")
        self.release_var.set("Đang xác minh release cố định…" if running else "Chưa xác minh release")
        self.workflow_var.set("Chưa chạy / not_run")
        self.features_tree.delete(*self.features_tree.get_children())
        self._set_text(self.facts_text, "Đang thu thập phép đo…" if running else "Chưa có phép đo PE.")
        self._set_text(self.tools_text, "Đang chờ quan sát công cụ…" if running else "Chưa có quan sát công cụ.")
        self._clear_claims()
        self._set_text(self.assessment_text, "Chưa có đánh giá bằng chứng. Nhãn độc hại thực tế chưa được xác lập.")
        if running:
            self._render_threat_tab(empty_notice="Đang phân tích… Kết quả tĩnh sẽ hiển thị sau lượt chạy.")
        else:
            self._render_threat_tab()
        self._set_text(self.events_text, "")
        self._live_events = []
        self._layout_overview()

    def start_analysis(self):
        if self.busy or self.selected_path is None:
            return False
        try:
            self._validate_input(self.selected_path)
            mode = self.mode_var.get()
            if mode not in {"rf", "agent"}:
                raise ValueError("Chế độ phân tích không hợp lệ.")
        except (OSError, ValueError) as error:
            self.dialogs.showerror("Không thể phân tích", str(error), parent=self.root)
            return False
        self._clear_result()
        self._set_busy(True)
        if mode == "agent":
            self._agent_started = True
            self.session_var.set("Ollama CPU · Đang chuẩn bị phiên…")
        self.progress_var.set("Đang phân tích · " + ("RF nhanh" if mode == "rf" else "Agent + công cụ · CPU"))
        self.notebook.select(0)
        self._worker = threading.Thread(target=self._run_worker,
                                        args=(self.selected_path, mode),
                                        name="AgentRF-analysis", daemon=False)
        try:
            self._worker.start()
        except Exception as error:
            self._show_worker_error(error)
        return self.busy

    def _run_worker(self, path, mode):
        try:
            result = self._analyze(path, self.settings, mode=mode,
                                   progress=lambda message: self._messages.put(("progress", str(message))))
            self._messages.put(("result", result))
        except Exception as error:
            self._messages.put(("error", error))

    def _poll_queue(self):
        self._after_id = None
        if self._closed:
            return
        try:
            while True:
                kind, payload = self._messages.get_nowait()
                if kind == "session":
                    if not self._agent_started:
                        label = {"none": "Khởi động khi phân tích", "archived": "Đã lưu phiên cũ",
                                 "preserved": "Đã tìm thấy phiên", "deferred": "Kiểm tra lại khi phân tích"}
                        self.session_var.set("Ollama CPU · " + label[payload])
                elif kind == "progress":
                    self.progress_var.set(payload)
                    self._live_events.append({"phase": "progress", "message": payload})
                    self._set_text(self.events_text, "\n\n".join(_json(item) for item in self._live_events))
                    self.events_text.see("end")
                elif kind == "result":
                    try:
                        self.render_result(payload)
                    except Exception as error:
                        self._show_worker_error(error)
                    finally:
                        self._set_busy(False)
                else:
                    self._show_worker_error(payload)
        except queue.Empty:
            pass
        if not self._closed:
            self._after_id = self.root.after(60, self._poll_queue)

    def _show_worker_error(self, error):
        if self.mode_var.get() == "agent":
            self.session_var.set("Ollama CPU · Kiểm tra lại khi phân tích")
        self.result = None
        self.status_var.set(_status("error"))
        self.progress_var.set("Phân tích lỗi · Xem Sự kiện / Trace")
        self.rf_class_var.set("Chưa có kết quả")
        self.rf_score_var.set("—")
        self._render_threat_tab(empty_notice="Lượt phân tích chưa tạo kết quả. Xem tab Sự kiện / Trace.")
        self._live_events.append({"phase": "desktop_error", "message": str(error)})
        self._set_text(self.events_text, "\n\n".join(_json(item) for item in self._live_events))
        self._set_busy(False)
        self.dialogs.showerror("Phân tích chưa hoàn tất", str(error), parent=self.root)

    def render_result(self, result):
        if threading.get_ident() != self._main_thread:
            raise RuntimeError("Results must be rendered on the Tk thread")
        if not isinstance(result, dict) or result.get("schema") not in {"agent_rf_desktop_result_v1", "agent_rf_desktop_result_v2"}:
            raise ValueError("Kết quả không đúng định dạng ứng dụng.")
        self.result = result
        prediction = result.get("prediction") or {}
        binary = prediction.get("binary_prediction")
        self.rf_class_var.set(f"Class {binary}" if type(binary) is int and binary in (0, 1) else "Chưa có kết quả")
        score = prediction.get("rf_score")
        self.rf_score_var.set(f"{score:.6f}" if type(score) in (int, float) and math.isfinite(score) else "—")
        grounded = result["schema"] == "agent_rf_desktop_result_v2"
        self.status_var.set(_status(result.get("status"), include_code=not grounded))
        policy = result.get("agent_policy") or {}
        if result.get("mode") == "agent":
            if policy.get("core_workflow_status") == "completed":
                self.session_var.set("Ollama CPU · Đã chạy Agent")
            else:
                self.session_var.set("Ollama CPU · Xem Sự kiện / Trace")
        self.workflow_var.set(_status(policy.get("core_workflow_status"), include_code=False) if grounded else "Legacy v1 · không ghi trạng thái core riêng")
        self.progress_var.set(_status(result.get("status"), include_code=not grounded) + " · Báo cáo được lưu cục bộ")
        input_data = result.get("input") or {}
        if input_data.get("original_path"):
            self.path_var.set(input_data["original_path"])
        self.sha_var.set(_value(input_data.get("sha256")))
        size = input_data.get("size")
        size_text = f"{size:,} bytes ({size / 1048576:.3f} MiB)" if type(size) is int else "Unknown"
        mode = result.get("mode", "Unknown")
        self.mode_result_var.set(mode)
        self.size_var.set(f"{size_text}  /  {mode}")
        self.role_var.set(_value(input_data.get("known_role")))
        elapsed = result.get("elapsed_seconds")
        time_text = f"{elapsed:.2f} s" if type(elapsed) in (int, float) else "Unknown"
        self.run_var.set(f"{result.get('run_id', 'Unknown')}  /  {time_text}")
        release = result.get("release") or {}
        self.release_var.set("Release record: " + _value(release.get("release_status"))
                             + "  ·  Artifact metadata: " + _value(release.get("artifact_status"))
                             + "  ·  Model: " + _value(release.get("model_id")))
        features = result.get("features") or {}
        self.features_tree.delete(*self.features_tree.get_children())
        for name, value in features.items():
            self.features_tree.insert("", "end", values=(name, _value(value)))
        for name, value in (result.get("ember_features") or {}).items():
            self.features_tree.insert("", "end", values=("RF · " + name, _value(value)))
        facts = {key: features[key] for key in ("so_section", "entropy_max", "entropy_tb", "so_import", "co_overlay") if key in features}
        self._set_text(self.facts_text, "PHÉP ĐO\n" + (_json(facts) if facts else "Chưa có phép đo PE.")
                       + "\n\nLỖI / CẦN XEM XÉT\n" + (_json(result.get("errors")) if result.get("errors") else "Không có lỗi được báo cáo."))
        if grounded:
            assessment = result.get("assessment") or {}
            reasons = assessment.get("review_reasons") or []
            review_text = "\n".join("• " + _value(reason) for reason in reasons) or "Không có lý do bổ sung; phạm vi vẫn là bằng chứng tĩnh."
            self._set_text(self.facts_text, self.facts_text.get("1.0", "end").rstrip()
                           + "\n\nĐÁNH GIÁ BẰNG CHỨNG · " + _status(assessment.get("status"), include_code=False)
                           + "\nNhãn độc hại thực tế: Chưa xác định"
                           + "\n" + review_text)
            protection = assessment.get("protection") or {}
            die_findings = []
            for detection in protection.get("detections") or []:
                if not isinstance(detection, dict):
                    continue
                die_findings.append("• DiE báo: " + _value(detection.get("name"))
                                    + " · Loại: " + _value(detection.get("type"))
                                    + " · Phiên bản: " + (_value(detection.get("version")) or "Chưa xác định")
                                    + "\n  Thông tin DiE: " + (_value(detection.get("info")) or "Không có thông tin bổ sung"))
            threat_pointer = ("\n\nXem kết quả bằng chứng tĩnh trong tab IOC / ATT&CK / YARA."
                              if mode == "agent" and isinstance(result.get("threat_evidence"), dict) else "")
            assessment_text = ("ĐÁNH GIÁ BẰNG CHỨNG · Nhãn độc hại thực tế chưa được xác lập\n"
                               + "Vòng chạy Agent: " + _status(policy.get("core_workflow_status"), include_code=False)
                               + "\nĐánh giá: " + _status(assessment.get("status"), include_code=False)
                               + "\nNhãn độc hại thực tế: Chưa xác định"
                               + "\n\nLÝ DO CẦN XEM XÉT\n" + review_text
                               + "\n\nNHẬN DIỆN DO DiE BÁO · Dữ liệu công cụ\n"
                               + ("\n".join(die_findings) if die_findings else "Chưa có tên/phiên bản/thông tin DiE hợp lệ được lưu.")
                               + threat_pointer
                               + "\n\nGIỚI HẠN\n" + "\n".join("• " + _value(item) for item in assessment.get("limitations", []))
                               + "\n\nCHI TIẾT PHÉP ĐO\n" + _json(assessment)
                               + "\n\nNGUỒN / PROVENANCE\n" + _json(policy))
            self._set_text(self.assessment_text, assessment_text)
        else:
            self._set_text(self.assessment_text, "LEGACY V1 · Manual review required\n"
                           "Báo cáo này lưu nhận định SLM nguyên bản; không có đánh giá grounded v2.\n"
                           "Class/score không xác lập nhãn độc hại thực tế.")
        self._render_threat_tab(result)
        observations = result.get("observations") or []
        summaries = [summary for observation in observations
                     if (summary := _packing_summary(observation)) is not None]
        tool_text = ["TÓM TẮT PHÉP ĐO CÔNG CỤ\n"
                     + ("\n\n".join(summaries) if summaries else "Chưa có phép đo packing từ DiE.")
                     + "\nZero hits không chứng minh không obfuscated; Unknown/inconclusive được giữ nguyên.",
                     "QUAN SÁT NGUYÊN BẢN · Raw JSON"]
        for observation in observations:
            tool_text.append(_json(observation))
        if not observations:
            tool_text.append("Chưa có quan sát công cụ.")
        self._set_text(self.tools_text, "\n\n".join(tool_text))
        self._raw_claims = False
        self._render_claims()
        events = result.get("events") or []
        event_heading = "SỰ KIỆN ỨNG DỤNG · RF mode; không phải ReAct trace" if mode == "rf" else "SỰ KIỆN / TRACE NGUYÊN BẢN"
        self._set_text(self.events_text, event_heading + "\n\n" + ("\n\n".join(_json(event) for event in events) if events else "Không có sự kiện được báo cáo."))
        if not self.busy:
            self.progress.stop()
            self.progress.configure(mode="determinate", value=0)
            self.open_button.state(["!disabled"])
            self.export_button.state(["!disabled"])
        self._layout_overview()

    def open_report_folder(self):
        if self.busy or self.result is None:
            return
        try:
            folder = Path(self.result["report_dir"])
            if not folder.is_dir():
                raise ValueError("Không tìm thấy thư mục báo cáo.")
            self._open_folder(folder)
        except (OSError, ValueError, KeyError) as error:
            self.dialogs.showerror("Không thể mở báo cáo", str(error), parent=self.root)

    def export_reports(self):
        if self.busy or self.result is None:
            return
        destination = self.dialogs.askdirectory(parent=self.root, title="Chọn nơi lưu bản xuất báo cáo")
        if not destination:
            return
        try:
            exported = self._exporter(self.result, Path(destination))
            self.dialogs.showinfo("Đã xuất báo cáo", f"Báo cáo đã lưu tại:\n{exported}", parent=self.root)
        except Exception as error:
            self.dialogs.showerror("Không thể xuất báo cáo", str(error), parent=self.root)

    def on_close(self):
        if self.busy:
            self.dialogs.showinfo("Đang thu thập báo cáo",
                                  "Phân tích vẫn đang chạy. Vui lòng chờ báo cáo hoàn tất rồi đóng ứng dụng.",
                                  parent=self.root)
            return
        self.root.destroy()

    def _on_destroy(self, event):
        if event.widget is self.root:
            self._closed = True
            if self._after_id is not None:
                self.root.after_cancel(self._after_id)
                self._after_id = None
            if self._overview_after_id is not None:
                self.root.after_cancel(self._overview_after_id)
                self._overview_after_id = None
