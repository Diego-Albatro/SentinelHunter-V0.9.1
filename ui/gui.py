import tkinter as tk
from tkinter import ttk
import threading

from core.scanner import run_scan
from core.database import get_all_scans, get_scan_vulnerabilities
from core.diff_engine import compare_scans


class SentinelGUI:

    def __init__(self, root):
        self.root = root
        self.root.title("SentinelHunter Enterprise")
        self.root.geometry("1200x750")
        self.root.configure(bg="#1e1e1e")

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
        self.progress = ttk.Progressbar(self.root, mode="determinate")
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
    # Scan Logic
    # =============================
    def start_scan(self):

        target = self.target_entry.get().strip()
        profile = self.profile.get()

        if not target:
            return

        self.progress["value"] = 10
        self.result_box.delete("1.0", tk.END)
        self.result_box.insert(tk.END, "Starting scan...\n")

        def run():
            scan_id, results = run_scan(target, profile)

            self.progress["value"] = 100

            self.display_results(scan_id, results)
            self.refresh_scan_list()

        threading.Thread(target=run).start()

    def display_results(self, scan_id, results):

        self.result_box.delete("1.0", tk.END)

        total = len(results)
        critical = sum(1 for r in results if r["severity"] == "Critical")
        high = sum(1 for r in results if r["severity"] == "High")
        medium = sum(1 for r in results if r["severity"] == "Medium")
        low = sum(1 for r in results if r["severity"] == "Low")

        self.metrics_label.config(
            text=f"Total: {total} | Critical: {critical} | High: {high} | Medium: {medium} | Low: {low}"
        )

        for r in results:
            line = (
                f"{r['type']} | {r['severity']} | {r['parameter']} "
                f"| Risk: {r['risk_score']}\n"
            )
            self.result_box.insert(tk.END, line, r["severity"])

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

        # NEW
        self.result_box.insert(tk.END, "===== NEW =====\n\n", "Critical")
        for r in diff["new"]:
            self.result_box.insert(
                tk.END,
                f"{r['type']} | {r['severity']} | {r['parameter']}\n",
                r["severity"]
            )

        # RESOLVED
        self.result_box.insert(tk.END, "\n===== RESOLVED =====\n\n", "Low")
        for r in diff["resolved"]:
            self.result_box.insert(
                tk.END,
                f"{r['type']} | {r['severity']} | {r['parameter']}\n"
            )

        # UNCHANGED
        self.result_box.insert(tk.END, "\n===== UNCHANGED =====\n\n", "Medium")
        for r in diff["unchanged"]:
            self.result_box.insert(
                tk.END,
                f"{r['type']} | {r['severity']} | {r['parameter']}\n",
                r["severity"]
            )

    # =============================
    # History Refresh
    # =============================
    def refresh_scan_list(self):

        self.scan_list.delete(0, tk.END)

        scans = get_all_scans()

        for s in scans:
            display = f"{s[0]} | {s[1]} | {s[2]}"
            self.scan_list.insert(tk.END, display)


# =============================
# Launch
# =============================
if __name__ == "__main__":
    root = tk.Tk()
    app = SentinelGUI(root)
    root.mainloop()
