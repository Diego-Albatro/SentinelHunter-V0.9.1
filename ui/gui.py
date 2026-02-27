import sys
import os

sys.path.append(
    os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..")
    )
)

import tkinter as tk
from tkinter import ttk
from datetime import datetime

from engines.scan_controller import ScanController
from core.database import get_all_scans
from core.diff_engine import compare_scans


class SentinelGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("SentinelHunter Enterprise")
        self.root.geometry("1200x750")
        self.root.configure(bg="#1e1e1e")

        # Controller
        self.controller = ScanController()
        self.current_scan_id = None

        # UI label "Profile" but we map internally to engine "mode"
        self.profile = tk.StringVar(value="Quick")

        self.build_layout()
        self.refresh_scan_list()

    # =============================
    # Layout
    # =============================
    def build_layout(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TButton", background="#333", foreground="white")
        style.configure("TLabel", background="#1e1e1e", foreground="white")
        style.configure("TFrame", background="#1e1e1e")

        # ---------- Top Frame ----------
        top_frame = ttk.Frame(self.root)
        top_frame.pack(fill="x", pady=10)

        ttk.Label(top_frame, text="Target URL:").pack(side="left", padx=5)

        self.target_entry = ttk.Entry(top_frame, width=50)
        self.target_entry.pack(side="left", padx=5)

        ttk.Label(top_frame, text="Profile:").pack(side="left", padx=5)

        ttk.OptionMenu(
            top_frame,
            self.profile,
            "Quick",
            "Quick",
            "Full",
            "Aggressive"
        ).pack(side="left")

        ttk.Button(top_frame, text="Start Scan", command=self.start_scan).pack(side="left", padx=5)
        ttk.Button(top_frame, text="Compare Selected", command=self.run_diff).pack(side="left", padx=5)

        # ---------- Progress Bar ----------
        self.progress = ttk.Progressbar(self.root, mode="determinate", maximum=100)
        self.progress.pack(fill="x", padx=10, pady=5)

        # ---------- Main Frame ----------
        main_frame = ttk.Frame(self.root)
        main_frame.pack(fill="both", expand=True)

        # ---------- Sidebar (Scan History) ----------
        sidebar = ttk.Frame(main_frame, width=300)
        sidebar.pack(side="left", fill="y")

        ttk.Label(sidebar, text="Scan History").pack(pady=5)

        self.scan_list = tk.Listbox(sidebar, bg="#2b2b2b", fg="white")
        self.scan_list.pack(fill="both", expand=True, padx=5)

        # ---------- Right Panel ----------
        right_panel = ttk.Frame(main_frame)
        right_panel.pack(side="left", fill="both", expand=True)

        # ---------- Metrics ----------
        self.metrics_label = tk.Label(
            right_panel,
            text="Total: 0 | Critical: 0 | High: 0 | Medium: 0 | Low: 0",
            bg="#1e1e1e",
            fg="white",
            font=("Arial", 11, "bold")
        )
        self.metrics_label.pack(pady=5)

        # ---------- Results Text ----------
        self.result_box = tk.Text(
            right_panel,
            bg="#121212",
            fg="white",
            insertbackground="white"
        )
        self.result_box.pack(fill="both", expand=True, padx=10, pady=5)

        self.configure_tags()

    # =============================
    # Severity Colors
    # =============================
    def configure_tags(self):
        self.result_box.tag_config("Critical", foreground="red")
        self.result_box.tag_config("High", foreground="orange")
        self.result_box.tag_config("Medium", foreground="yellow")
        self.result_box.tag_config("Low", foreground="lightgreen")

    # =============================
    # Helpers
    # =============================
    def append_log(self, text):
        self.result_box.insert(tk.END, text)
        self.result_box.see(tk.END)

    def set_progress(self, value):
        self.progress.configure(value=value)

    def map_profile_to_mode(self, profile_label: str) -> str:
        label = (profile_label or "").strip().lower()
        if label == "quick":
            return "quick"
        if label == "full":
            return "deep"
        if label == "aggressive":
            return "deep"
        return "balanced"

    # =============================
    # Scan Logic (Controller-Based)
    # =============================
    def start_scan(self):
        target = self.target_entry.get().strip()
        profile_label = self.profile.get().strip()

        if not target:
            return

        mode = self.map_profile_to_mode(profile_label)

        # Reset UI
        self.set_progress(5)
        self.result_box.delete("1.0", tk.END)
        self.append_log(f"[{datetime.utcnow().isoformat()}] Starting scan ({mode})...\n")

        # Start through controller
        self.current_scan_id = self.controller.start_scan(
            target,
            mode=mode,
            profile={"ui_profile": profile_label}
        )

        # Begin polling
        self.poll_scan_status()

    def poll_scan_status(self):
        if not self.current_scan_id:
            return

        status = self.controller.get_status(self.current_scan_id)

        if not status:
            return

        progress = status.get("progress", 0)
        self.set_progress(progress)

        if status["status"] == "completed":
            results = status.get("results", [])
            self.display_results(self.current_scan_id, results)
            self.refresh_scan_list()
            self.current_scan_id = None
            return

        if status["status"] == "failed":
            self.append_log(f"[!] Scan failed: {status.get('error')}\n")
            self.current_scan_id = None
            self.set_progress(0)
            return

        # Poll again after 500ms
        self.root.after(500, self.poll_scan_status)

    # =============================
    # Results Display
    # =============================
    def display_results(self, scan_id, results):
        self.result_box.delete("1.0", tk.END)

        total = len(results)
        critical = sum(1 for r in results if r.get("severity") == "Critical")
        high = sum(1 for r in results if r.get("severity") == "High")
        medium = sum(1 for r in results if r.get("severity") == "Medium")
        low = sum(1 for r in results if r.get("severity") == "Low")

        self.metrics_label.config(
            text=f"Total: {total} | Critical: {critical} | High: {high} | Medium: {medium} | Low: {low}"
        )

        for r in results:
            sev = r.get("severity", "Low")
            line = (
                f"{r.get('type')} | {sev} | {r.get('parameter')} "
                f"| Risk: {r.get('risk_score')}\n"
            )
            self.result_box.insert(tk.END, line, sev)

        self.result_box.insert(tk.END, f"\nScan ID: {scan_id}\n")

    # =============================
    # Diff Logic
    # =============================
    def run_diff(self):
        selected = self.scan_list.curselection()

        if len(selected) != 2:
            self.result_box.delete("1.0", tk.END)
            self.result_box.insert(tk.END, "⚠ Select exactly 2 scans.\n")
            return

        old_id = self.scan_list.get(selected[0]).split(" | ")[0]
        new_id = self.scan_list.get(selected[1]).split(" | ")[0]

        diff = compare_scans(old_id, new_id)

        self.result_box.delete("1.0", tk.END)

        self.result_box.insert(tk.END, "===== NEW =====\n\n", "Critical")
        for r in diff.get("new", []):
            self.result_box.insert(
                tk.END,
                f"{r.get('type')} | {r.get('severity')} | {r.get('parameter')}\n",
                r.get("severity", "High")
            )

        self.result_box.insert(tk.END, "\n===== RESOLVED =====\n\n", "Low")
        for r in diff.get("resolved", []):
            self.result_box.insert(
                tk.END,
                f"{r.get('type')} | {r.get('severity')} | {r.get('parameter')}\n"
            )

        self.result_box.insert(tk.END, "\n===== UNCHANGED =====\n\n", "Medium")
        for r in diff.get("unchanged", []):
            self.result_box.insert(
                tk.END,
                f"{r.get('type')} | {r.get('severity')} | {r.get('parameter')}\n",
                r.get("severity", "Medium")
            )

    # =============================
    # History Refresh
    # =============================
    def refresh_scan_list(self):
        self.scan_list.delete(0, tk.END)

        scans = get_all_scans()
        for s in scans:
            display = " | ".join(str(x) for x in s[:3])
            self.scan_list.insert(tk.END, display)


if __name__ == "__main__":
    root = tk.Tk()
    app = SentinelGUI(root)
    root.mainloop()