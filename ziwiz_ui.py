import os
import sys
import threading
import subprocess
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"
PYTHON = sys.executable or "python"


def ensure_reports_dir():
    REPORT_DIR.mkdir(exist_ok=True)


def open_file_picker(entry_widget):
    path = filedialog.askopenfilename(title="Select file to scan")
    if path:
        entry_widget.delete(0, tk.END)
        entry_widget.insert(0, path)


def open_folder_picker(entry_widget):
    path = filedialog.askdirectory(title="Select directory to scan")
    if path:
        entry_widget.delete(0, tk.END)
        entry_widget.insert(0, path)


def append_text(widget, text):
    widget.configure(state=tk.NORMAL)
    widget.insert(tk.END, text)
    widget.see(tk.END)
    widget.configure(state=tk.DISABLED)


def launch_process(command, log_widget, button=None, env=None):
    def worker():
        try:
            process = subprocess.Popen(
                command,
                cwd=str(BASE_DIR),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                universal_newlines=True,
                env=env or os.environ.copy(),
            )
        except FileNotFoundError as exc:
            log_widget.after(0, append_text, log_widget, f"Command not found: {exc}\n")
            if button:
                log_widget.after(0, button.config, {"state": tk.NORMAL})
            return

        for line in process.stdout:
            log_widget.after(0, append_text, log_widget, line)

        process.wait()
        status_line = f"\n[Process exited with code {process.returncode}]\n"
        log_widget.after(0, append_text, log_widget, status_line)
        if button:
            log_widget.after(0, button.config, {"state": tk.NORMAL})

    if button:
        button.config(state=tk.DISABLED)
    append_text(log_widget, f"\n$ {' '.join(str(c) for c in command)}\n")
    threading.Thread(target=worker, daemon=True).start()


def open_latest_pdf():
    ensure_reports_dir()
    pdf_files = sorted(REPORT_DIR.rglob("*.pdf"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not pdf_files:
        messagebox.showinfo("Reports", "No PDF reports found in the reports folder yet.")
        return
    pdf_path = pdf_files[0]
    try:
        if sys.platform.startswith("win"):
            os.startfile(pdf_path)  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.run(["open", str(pdf_path)], check=False)
        else:
            subprocess.run(["xdg-open", str(pdf_path)], check=False)
    except Exception as exc:
        messagebox.showerror("Reports", f"Unable to open PDF: {exc}")


def build_live_tab(notebook):
    frame = ttk.Frame(notebook)
    controls = ttk.Frame(frame)
    controls.pack(fill=tk.X, pady=(10, 5))

    log = tk.Text(frame, wrap=tk.WORD, height=20)
    log.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))
    log.configure(state=tk.DISABLED)

    def start_scan():
        command = [PYTHON, str(BASE_DIR / "ziwiz_live_monitor.py"), "--scan-once"]
        launch_process(command, log, button=start_button)

    start_button = ttk.Button(controls, text="Run Live Scan", command=start_scan)
    start_button.pack(side=tk.LEFT)

    ttk.Button(controls, text="Open Latest PDF", command=open_latest_pdf).pack(side=tk.RIGHT)
    return frame


def build_single_tab(notebook):
    frame = ttk.Frame(notebook)
    path_frame = ttk.Frame(frame)
    path_frame.pack(fill=tk.X, pady=(10, 5), padx=10)

    path_var = tk.StringVar()
    entry = ttk.Entry(path_frame, textvariable=path_var)
    entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
    ttk.Button(path_frame, text="Browse", command=lambda: open_file_picker(entry)).pack(side=tk.LEFT, padx=(5, 0))

    log = tk.Text(frame, wrap=tk.WORD, height=16)
    log.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))
    log.configure(state=tk.DISABLED)

    def run_scan():
        file_path = path_var.get().strip()
        if not file_path:
            messagebox.showwarning("Single Scan", "Please choose a file to scan.")
            return
        command = [PYTHON, str(BASE_DIR / "ziwiz_scan.py"), file_path]
        launch_process(command, log, button=scan_button)

    btn_frame = ttk.Frame(frame)
    btn_frame.pack(fill=tk.X, padx=10, pady=(0, 10))
    scan_button = ttk.Button(btn_frame, text="Run Full Scan", command=run_scan)
    scan_button.pack(side=tk.LEFT)
    ttk.Button(btn_frame, text="Open Latest PDF", command=open_latest_pdf).pack(side=tk.RIGHT)
    return frame


def build_batch_tab(notebook):
    frame = ttk.Frame(notebook)
    path_frame = ttk.Frame(frame)
    path_frame.pack(fill=tk.X, pady=(10, 5), padx=10)

    dir_var = tk.StringVar()
    entry = ttk.Entry(path_frame, textvariable=dir_var)
    entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
    ttk.Button(path_frame, text="Browse", command=lambda: open_folder_picker(entry)).pack(side=tk.LEFT, padx=(5, 0))

    log = tk.Text(frame, wrap=tk.WORD, height=16)
    log.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))
    log.configure(state=tk.DISABLED)

    def run_batch():
        directory = dir_var.get().strip()
        if not directory:
            messagebox.showwarning("Batch Scan", "Please select a directory.")
            return
        command = [PYTHON, str(BASE_DIR / "ziwiz_batch_scan.py"), directory]
        launch_process(command, log, button=batch_button)

    btn_frame = ttk.Frame(frame)
    btn_frame.pack(fill=tk.X, padx=10, pady=(0, 10))
    batch_button = ttk.Button(btn_frame, text="Start Batch Sweep", command=run_batch)
    batch_button.pack(side=tk.LEFT)
    ttk.Button(btn_frame, text="Open Latest PDF", command=open_latest_pdf).pack(side=tk.RIGHT)
    return frame


def build_reports_tab(notebook):
    frame = ttk.Frame(notebook)
    info = ttk.Label(
        frame,
        text="Reports are stored under the 'reports' folder. Use the button below to open the most recent PDF report.",
        wraplength=520,
        justify=tk.LEFT,
    )
    info.pack(fill=tk.X, padx=10, pady=(15, 5))

    ttk.Button(frame, text="Open Latest PDF Report", command=open_latest_pdf).pack(pady=10)
    def open_reports_folder():
        ensure_reports_dir()
        try:
            if sys.platform.startswith("win"):
                os.startfile(str(REPORT_DIR))  # type: ignore[attr-defined]
            elif sys.platform == "darwin":
                subprocess.run(["open", str(REPORT_DIR)], check=False)
            else:
                subprocess.run(["xdg-open", str(REPORT_DIR)], check=False)
        except Exception as exc:
            messagebox.showerror("Reports", f"Unable to open reports folder: {exc}")

    ttk.Button(frame, text="Open Reports Folder", command=open_reports_folder).pack(pady=5)

    return frame


def main():
    ensure_reports_dir()
    root = tk.Tk()
    root.title("ZIWIZ Forensic Scanner")
    root.geometry("800x600")

    notebook = ttk.Notebook(root)
    notebook.pack(fill=tk.BOTH, expand=True)

    notebook.add(build_live_tab(notebook), text="Live Monitoring")
    notebook.add(build_single_tab(notebook), text="Single Scan")
    notebook.add(build_batch_tab(notebook), text="Batch Scan")
    notebook.add(build_reports_tab(notebook), text="Reports")

    root.mainloop()


if __name__ == "__main__":
    main()
