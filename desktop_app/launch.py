"""One-click Tk launcher with visible, logged configuration/startup failures."""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import traceback
from datetime import datetime
from pathlib import Path


APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))


def show_startup_error(message):
    try:
        import tkinter as tk
        from tkinter import messagebox

        error_root = tk.Tk()
        error_root.withdraw()
        try:
            messagebox.showerror("AgentRF không thể khởi động", message, parent=error_root)
        finally:
            error_root.destroy()
    except Exception:
        if os.name == "nt":
            import ctypes

            ctypes.windll.user32.MessageBoxW(None, message, "AgentRF không thể khởi động", 0x10)
        elif sys.stderr is not None:
            print(message, file=sys.stderr)


def _startup_log(details):
    preferred = Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / "AgentRF" / "desktop-startup.log"
    for path in (preferred, Path(tempfile.gettempdir()) / "AgentRF-desktop-startup.log"):
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as stream:
                stream.write(f"\n[{datetime.now().isoformat(timespec='seconds')}]\n{details}\n")
            return path
        except OSError:
            continue
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(description="AgentRF native EXE analysis")
    parser.add_argument("--config", type=Path, default=APP_DIR / "app_config.json",
                        help="Pinned application settings (default: beside launch.py)")
    args = parser.parse_args(argv)
    root = None
    try:
        from agent_rf_desktop.service import AppSettings

        settings = AppSettings.from_file(args.config.resolve())
        import tkinter as tk
        from agent_rf_desktop.gui import DesktopApp

        root = tk.Tk()
        DesktopApp(root, settings)
        root.mainloop()
        return 0
    except Exception as error:
        details = traceback.format_exc()
        if root is not None:
            try:
                root.destroy()
            except Exception:
                pass
        log = _startup_log(details)
        log_note = f"Nhật ký: {log}" if log else "Không ghi được nhật ký; kiểm tra quyền ghi thư mục tạm."
        show_startup_error(f"Không thể khởi động AgentRF.\n\n{type(error).__name__}: {error}\n\n"
                           f"Cấu hình: {args.config.resolve()}\n{log_note}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
