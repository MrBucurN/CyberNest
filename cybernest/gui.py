import threading
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from cybernest.integrations.bandit import BanditScanner
from cybernest.integrations.pip_audit import PipAuditScanner
from cybernest.language import message, source_recommendation
from cybernest.scan_result import ScanResult, ScanStatus


class CyberNestApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("CyberNest")
        self.root.geometry("1050x650")
        self.root.minsize(760, 480)

        self.language = tk.StringVar(value="en")
        self.theme = tk.StringVar(value="light")
        self.folder = tk.StringVar()
        self.is_scanning = False
        self.last_count: int | None = None
        self.last_incomplete = False
        self._last_findings = []
        self._last_scan_details = []
        self.style = ttk.Style(self.root)

        self._apply_theme()
        self._build_window()
        self._update_text()

    def _build_window(self) -> None:
        main = ttk.Frame(self.root, padding=20)
        main.pack(fill="both", expand=True)

        header = ttk.Frame(main)
        header.pack(fill="x", pady=(0, 18))

        title = ttk.Label(header, text="CyberNest", style="Title.TLabel")
        title.pack(side="left")

        self.theme_label = ttk.Label(header)
        self.theme_label.pack(side="right", padx=(8, 0))
        self.theme_box = ttk.Combobox(
            header,
            textvariable=self.theme,
            values=("light", "dark"),
            width=8,
            state="readonly",
        )
        self.theme_box.pack(side="right", padx=(0, 14))
        self.theme_box.bind("<<ComboboxSelected>>", self._theme_changed)

        self.language_label = ttk.Label(header)
        self.language_label.pack(side="right", padx=(8, 0))
        self.language_box = ttk.Combobox(
            header,
            textvariable=self.language,
            values=("en", "tr", "es", "de"),
            width=7,
            state="readonly",
        )
        self.language_box.pack(side="right")
        self.language_box.bind("<<ComboboxSelected>>", self._language_changed)

        self.subtitle = ttk.Label(main)
        self.subtitle.pack(anchor="w", pady=(0, 16))

        folder_row = ttk.Frame(main)
        folder_row.pack(fill="x")
        self.folder_label = ttk.Label(folder_row, width=18)
        self.folder_label.pack(side="left")

        self.folder_entry = ttk.Entry(folder_row, textvariable=self.folder)
        self.folder_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

        self.browse_button = ttk.Button(folder_row, command=self._browse)
        self.browse_button.pack(side="left", padx=(0, 8))

        self.scan_button = ttk.Button(folder_row, command=self._start_scan)
        self.scan_button.pack(side="left")

        self.progress = ttk.Progressbar(
            main,
            mode="determinate",
            maximum=100,
            value=0,
        )
        self.progress.pack(fill="x", pady=(14, 6))

        self.status = ttk.Label(main, wraplength=980, justify="left")
        self.status.pack(anchor="w", pady=(0, 10))

        table_frame = ttk.Frame(main)
        table_frame.pack(fill="both", expand=True)

        columns = ("severity", "issue", "location", "recommendation")
        self.results = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings",
            selectmode="browse",
        )
        self.results.column("severity", width=100, anchor="center", stretch=False)
        self.results.column("issue", width=300, anchor="w")
        self.results.column("location", width=180, anchor="w")
        self.results.column("recommendation", width=420, anchor="w")
        self.results.pack(side="left", fill="both", expand=True)

        scrollbar = ttk.Scrollbar(
            table_frame,
            orient="vertical",
            command=self.results.yview,
        )
        scrollbar.pack(side="right", fill="y")
        self.results.configure(yscrollcommand=scrollbar.set)
        self.results.bind("<Double-1>", self._show_finding_details)

        self.results.tag_configure("CRITICAL", foreground="#9b1c1c")
        self.results.tag_configure("HIGH", foreground="#c2410c")
        self.results.tag_configure("MEDIUM", foreground="#a16207")
        self._apply_theme()

    def _text(self, key: str, **values: str) -> str:
        return message(self.language.get(), key, **values)

    def _update_text(self) -> None:
        self.root.title("CyberNest")
        self.subtitle.configure(text=self._text("app_subtitle"))
        self.theme_label.configure(text=self._text("theme"))
        self.language_label.configure(text=self._text("language"))
        self.folder_label.configure(text=self._text("project_folder"))
        self.browse_button.configure(text=self._text("browse"))
        self.scan_button.configure(text=self._text("scan"))
        self.results.heading("severity", text=self._text("severity"))
        self.results.heading("issue", text=self._text("issue"))
        self.results.heading("location", text=self._text("location"))
        self.results.heading("recommendation", text=self._text("recommendation"))

        if self.is_scanning:
            self.status.configure(text=self._text("scanning"))
        elif self.last_incomplete:
            self.status.configure(text=self._text("scan_incomplete"))
        elif self.last_count is None:
            self.status.configure(text=self._text("ready"))
        elif self.last_count == 0:
            self.status.configure(text=self._text("no_findings"))
        else:
            self.status.configure(
                text=self._text("result_count", count=str(self.last_count))
            )
        if self._last_scan_details and not self.is_scanning:
            details = "\n".join(self._last_scan_details)
            self.status.configure(text=f"{self.status.cget('text')}\n{details}")

    def _language_changed(self, _event=None) -> None:
        self._update_text()
        if self.last_count is not None:
            self._render_results(self._last_findings)

    def _theme_changed(self, _event=None) -> None:
        self._apply_theme()

    def _browse(self) -> None:
        selected = filedialog.askdirectory(title=self._text("project_folder"))
        if selected:
            self.folder.set(selected)

    def _start_scan(self) -> None:
        target = Path(self.folder.get()).expanduser()
        if not self.folder.get().strip() or not target.is_dir():
            messagebox.showerror("CyberNest", self._text("ready"))
            return

        self.is_scanning = True
        self.last_count = None
        self.last_incomplete = False
        self._last_scan_details = []
        self._update_text()
        self.scan_button.configure(state="disabled")
        self.progress.configure(mode="indeterminate", value=0)
        self.progress.start(10)
        for row in self.results.get_children():
            self.results.delete(row)

        worker = threading.Thread(
            target=self._scan_folder,
            args=(target.resolve(),),
            daemon=True,
        )
        worker.start()

    def _scan_folder(self, target: Path) -> None:
        scanners = (BanditScanner(), PipAuditScanner())
        try:
            with ThreadPoolExecutor(max_workers=len(scanners)) as executor:
                futures = [
                    executor.submit(self._run_scanner, scanner, target)
                    for scanner in scanners
                ]
                results = [future.result() for future in futures]
        except Exception as error:
            self.root.after(0, self._scan_failed, str(error))
            return

        findings = [
            finding
            for result in results
            if result.status == ScanStatus.SUCCESS
            for finding in result.findings
        ]
        incomplete = not results or any(
            result.status != ScanStatus.SUCCESS
            or not result.scope
            or result.scope.get("coverage_status", "unknown") != "complete"
            for result in results
        )
        self.root.after(0, self._scan_finished, findings, results, incomplete)

    @staticmethod
    def _run_scanner(scanner, target: Path) -> ScanResult:
        try:
            return scanner.scan_with_status(target)
        except Exception as error:
            return ScanResult(
                scanner=scanner.name,
                status=ScanStatus.FAILED,
                message=str(error),
                scope={"coverage_status": "incomplete"},
            )

    def _scan_finished(self, findings, results, incomplete: bool) -> None:
        self.is_scanning = False
        self.last_count = len(findings)
        self.last_incomplete = incomplete
        self._last_findings = findings
        self._last_scan_details = [
            f"{result.scanner}: {result.status.value.upper()} — {result.message}"
            for result in results
        ]
        self.progress.stop()
        self.progress.configure(mode="determinate", value=100)
        self.scan_button.configure(state="normal")
        self._update_text()
        self._render_results(findings)

    def _scan_failed(self, detail: str) -> None:
        self.is_scanning = False
        self.last_count = None
        self.progress.stop()
        self.progress.configure(mode="determinate", value=0)
        self.scan_button.configure(state="normal")
        self._update_text()
        messagebox.showerror(
            "CyberNest",
            f"{self._text('scan_failed')}\n\n{detail}",
        )

    def _render_results(self, findings) -> None:
        for row in self.results.get_children():
            self.results.delete(row)

        for finding in findings:
            severity = finding.severity.upper()
            if finding.category == "source_code":
                location = finding.file_path
                if finding.line_number is not None:
                    location = f"{location}:{finding.line_number}"
                recommendation = source_recommendation(finding, self.language.get())
            else:
                version = finding.resolved_version or finding.installed_version
                location = f"{finding.affected_component} {version}".strip()
                if finding.fixed_version:
                    recommendation = self._text(
                        "update_package",
                        package=finding.affected_component,
                        versions=finding.fixed_version,
                    )
                else:
                    recommendation = self._text("no_fixed_version")

            self.results.insert(
                "",
                "end",
                values=(severity, finding.title, location, recommendation),
                tags=(severity,),
            )

    def _show_finding_details(self, event) -> None:
        row = self.results.identify_row(event.y)
        if not row:
            return

        index = self.results.index(row)
        if index >= len(self._last_findings):
            return

        finding = self._last_findings[index]
        values = self.results.item(row, "values")
        details = (
            f"{self._text('severity')}: {values[0]}\n"
            f"{self._text('location')}: {values[2]}\n\n"
            f"{self._text('recommendation')}: {values[3]}"
        )
        if finding.description:
            details += f"\n\n{self._text('description')}: {finding.description}"

        messagebox.showinfo(self._text("finding_details"), details)

    def _apply_theme(self) -> None:
        dark = self.theme.get() == "dark"
        colors = {
            "background": "#151a21" if dark else "#f4f6fa",
            "surface": "#202833" if dark else "#ffffff",
            "foreground": "#e8edf4" if dark else "#202938",
            "muted": "#b4bfce" if dark else "#536174",
            "accent": "#74a7ff" if dark else "#3569d4",
            "accent_active": "#5b91ec" if dark else "#2858bb",
            "border": "#394554" if dark else "#d7deea",
            "selected": "#315b91" if dark else "#cfe0ff",
            "trough": "#2b3542" if dark else "#e1e7f0",
        }
        try:
            self.style.theme_use("clam")
        except tk.TclError:
            pass

        self.root.configure(background=colors["background"])
        self.style.configure("TFrame", background=colors["background"])
        self.style.configure(
            "TLabel",
            background=colors["background"],
            foreground=colors["foreground"],
            font=("Segoe UI", 10),
        )
        self.style.configure(
            "Title.TLabel",
            background=colors["background"],
            foreground=colors["foreground"],
            font=("Segoe UI", 20, "bold"),
        )
        self.style.configure(
            "TEntry",
            fieldbackground=colors["surface"],
            foreground=colors["foreground"],
            insertcolor=colors["foreground"],
            bordercolor=colors["border"],
        )
        self.style.configure(
            "TCombobox",
            fieldbackground=colors["surface"],
            background=colors["surface"],
            foreground=colors["foreground"],
            arrowcolor=colors["foreground"],
        )
        self.style.map(
            "TCombobox",
            fieldbackground=[("readonly", colors["surface"])],
            foreground=[("readonly", colors["foreground"])],
        )
        self.style.configure(
            "TButton",
            background=colors["accent"],
            foreground="#ffffff",
            padding=(10, 6),
            borderwidth=0,
        )
        self.style.map(
            "TButton",
            background=[
                ("active", colors["accent_active"]),
                ("disabled", colors["border"]),
            ],
            foreground=[("disabled", colors["muted"])],
        )
        self.style.configure(
            "Treeview",
            background=colors["surface"],
            fieldbackground=colors["surface"],
            foreground=colors["foreground"],
            rowheight=30,
            bordercolor=colors["border"],
        )
        self.style.map(
            "Treeview",
            background=[("selected", colors["selected"])],
            foreground=[("selected", colors["foreground"])],
        )
        self.style.configure(
            "Treeview.Heading",
            background=colors["background"],
            foreground=colors["foreground"],
            font=("Segoe UI", 10, "bold"),
            padding=(6, 8),
        )
        self.style.map(
            "Treeview.Heading",
            background=[("active", colors["border"])],
        )
        self.style.configure(
            "Horizontal.TProgressbar",
            background=colors["accent"],
            troughcolor=colors["trough"],
            bordercolor=colors["background"],
        )

        if hasattr(self, "results"):
            self.results.tag_configure(
                "CRITICAL", foreground="#ff7070" if dark else "#9b1c1c"
            )
            self.results.tag_configure(
                "HIGH", foreground="#ff9c70" if dark else "#c2410c"
            )
            self.results.tag_configure(
                "MEDIUM", foreground="#ffd166" if dark else "#a16207"
            )


def main() -> None:
    root = tk.Tk()
    CyberNestApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
