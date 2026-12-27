import threading
import sys
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from cybernest.integrations.bandit import BanditScanner
from cybernest.integrations.pip_audit import PipAuditScanner
from cybernest.language import message, source_recommendation
from cybernest.scan_result import ScanResult, ScanStatus


REFERENCE_WIDTH = 1024
REFERENCE_HEIGHT = 720


def _reference_image_path() -> Path:
    application_dir = Path(__file__).resolve().parent
    candidates = (
        application_dir / "assets" / "dashboard_reference.png",
        Path(getattr(sys, "_MEIPASS", application_dir)) / "cybernest" / "assets" / "dashboard_reference.png",
        Path(getattr(sys, "_MEIPASS", application_dir)) / "assets" / "dashboard_reference.png",
    )
    return next((path for path in candidates if path.is_file()), candidates[0])


REFERENCE_IMAGE = _reference_image_path()


class CyberNestApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("CyberNest")
        self.root.geometry(f"{REFERENCE_WIDTH}x{REFERENCE_HEIGHT}")
        self.root.minsize(390, 560)
        self.root.configure(background="#080912")

        self.language = tk.StringVar(value="en")
        self.theme = tk.StringVar(value="dark")
        self._severity_variable = tk.StringVar(value="ALL")
        self.folder = tk.StringVar()
        self.is_scanning = False
        self.last_count: int | None = None
        self.last_incomplete = False
        self._last_findings = []
        self._visible_findings = []
        self._last_scan_details = []
        self.severity_filter = "ALL"
        self._sort_column = None
        self._sort_reverse = False
        self._hovered_button = None
        self._button_commands = {}
        self._button_bounds = {}
        self._canvas_items = {}
        self._layout_after_id = None
        self.style = ttk.Style(self.root)

        self.canvas = tk.Canvas(
            self.root,
            background="#080912",
            borderwidth=0,
            highlightthickness=0,
            takefocus=True,
        )
        self.canvas.pack(fill="both", expand=True)
        self._load_reference()
        self._build_widgets()
        self._draw_interface()
        self._update_text()
        self.root.bind("<Configure>", self._schedule_layout)
        self.root.bind_all("<Control-comma>", self._show_preferences)
        self.root.bind_all("<Return>", self._activate_focused_button)

    def _load_reference(self) -> None:
        try:
            self._reference = tk.PhotoImage(file=str(REFERENCE_IMAGE))
        except tk.TclError:
            self._reference = None

    def _build_widgets(self) -> None:
        self.folder_entry = tk.Entry(
            self.canvas,
            textvariable=self.folder,
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            background="#4c4887",
            foreground="#f4f1ff",
            insertbackground="#ffffff",
            selectbackground="#6259a0",
            font=("Segoe UI", 12),
        )
        self.folder_entry.bind("<FocusIn>", self._hide_placeholder)
        self.folder_entry.bind("<FocusOut>", self._show_placeholder)
        self.placeholder = tk.Label(
            self.canvas,
            text=f"{self._text('project_folder')}...",
            background="#4c4887",
            foreground="#c1bdd2",
            anchor="w",
            font=("Segoe UI", 11),
            cursor="xterm",
        )
        self.placeholder.bind("<Button-1>", lambda _event: self.folder_entry.focus_set())
        self.folder.trace_add("write", self._update_placeholder)

        self.style.theme_use("clam")
        self.style.configure(
            "CyberNest.Treeview",
            background="#302d50",
            fieldbackground="#302d50",
            foreground="#f4f1ff",
            rowheight=31,
            borderwidth=0,
            relief="flat",
            bordercolor="#393457",
            lightcolor="#393457",
            darkcolor="#393457",
            font=("Segoe UI", 9),
        )
        self.style.map(
            "CyberNest.Treeview",
            background=[("selected", "#51469a")],
            foreground=[("selected", "#ffffff")],
        )
        self.style.configure(
            "CyberNest.Treeview.Heading",
            background="#393457",
            foreground="#ffffff",
            font=("Segoe UI", 9, "bold"),
            padding=(8, 7),
            borderwidth=0,
        )
        self.style.map("CyberNest.Treeview.Heading", background=[("active", "#48436d")])
        self.style.configure(
            "CyberNest.Horizontal.TProgressbar",
            background="#5144c7",
            troughcolor="#19172b",
            bordercolor="#393457",
        )
        self.style.configure(
            "CyberNest.Vertical.TScrollbar",
            background="#302d50",
            troughcolor="#252343",
            lightcolor="#302d50",
            darkcolor="#252343",
            arrowcolor="#c8c4dd",
            bordercolor="#393457",
            borderwidth=0,
            relief="flat",
            arrowsize=10,
        )
        self.style.configure(
            "CyberNest.Horizontal.TScrollbar",
            background="#302d50",
            troughcolor="#252343",
            lightcolor="#302d50",
            darkcolor="#252343",
            arrowcolor="#c8c4dd",
            bordercolor="#393457",
            borderwidth=0,
            relief="flat",
            arrowsize=10,
        )
        self.style.map(
            "CyberNest.Vertical.TScrollbar",
            background=[("active", "#5144bb")],
        )
        self.style.map(
            "CyberNest.Horizontal.TScrollbar",
            background=[("active", "#5144bb")],
        )
        self.progress = ttk.Progressbar(
            self.canvas,
            mode="determinate",
            maximum=100,
            value=0,
            length=650,
            style="CyberNest.Horizontal.TProgressbar",
        )

        columns = ("severity", "issue", "location", "recommendation")
        self.results = ttk.Treeview(
            self.canvas,
            columns=columns,
            show="headings",
            selectmode="browse",
            style="CyberNest.Treeview",
        )
        self.vertical_scrollbar = ttk.Scrollbar(
            self.canvas,
            orient="vertical",
            command=self.results.yview,
            style="CyberNest.Vertical.TScrollbar",
        )
        self.horizontal_scrollbar = ttk.Scrollbar(
            self.canvas,
            orient="horizontal",
            command=self.results.xview,
            style="CyberNest.Horizontal.TScrollbar",
        )
        self.results.configure(
            yscrollcommand=self.vertical_scrollbar.set,
            xscrollcommand=self.horizontal_scrollbar.set,
        )
        for key, width, anchor, stretch in (
            ("severity", 70, "center", False),
            ("issue", 190, "w", True),
            ("location", 115, "w", True),
            ("recommendation", 420, "w", True),
        ):
            self.results.column(key, width=width, anchor=anchor, stretch=stretch)
        self.results.bind("<Double-1>", self._show_finding_details)
        for severity, color in {
            "CRITICAL": "#ff7d8c",
            "HIGH": "#ffad78",
            "MEDIUM": "#f2cf6f",
            "LOW": "#86c7a4",
            "INFO": "#c8c4dd",
        }.items():
            self.results.tag_configure(severity, foreground=color)

        self.status = tk.Label(
            self.canvas,
            background="#38345b",
            foreground="#f5f3ff",
            justify="left",
            anchor="w",
            font=("Segoe UI", 9),
            wraplength=640,
        )
        self.status_window = None
        self.progress_window = None
        self.results_window = None
        self.placeholder_item = None

    def _draw_interface(self) -> None:
        self.canvas.delete("interface")
        width = max(1, self.canvas.winfo_width())
        height = max(1, self.canvas.winfo_height())
        if width < REFERENCE_WIDTH or height < REFERENCE_HEIGHT:
            self._draw_compact_interface(width, height)
            return
        x_offset = (width - REFERENCE_WIDTH) / 2
        y_offset = (height - REFERENCE_HEIGHT) / 2
        self._offset = (x_offset, y_offset)

        if self._reference is not None and self.theme.get() == "dark":
            self.canvas.coords("reference", x_offset, y_offset)
            if not self.canvas.find_withtag("reference"):
                self.canvas.create_image(
                    x_offset,
                    y_offset,
                    image=self._reference,
                    anchor="nw",
                    tags=("reference",),
                )
            self.canvas.tag_lower("reference")
        else:
            self.canvas.delete("reference")
            self.canvas.configure(background="#080912" if self.theme.get() == "dark" else "#f3f1fa")
            self._draw_fallback_background(width, height)

        self._button_commands = {
            "browse": self._browse,
            "scan": self._start_scan,
            "preferences": self._show_preferences,
            "search": self._browse,
            "severity": self._show_severity_filter,
            "issue": lambda: self._sort_findings("issue"),
            "location": lambda: self._sort_findings("location"),
            "recommendation": lambda: self._sort_findings("recommendation"),
        }
        self._button_bounds = {}
        for key, width in (("severity", 70), ("issue", 190), ("location", 115), ("recommendation", 420)):
            self.results.column(key, width=width, stretch=key != "severity")

        def pos(x: float, y: float) -> tuple[float, float]:
            return x + x_offset, y + y_offset

        self._draw_button("browse", 752, 100, 120, 44, self._text("browse"), "#5144bb", pos)
        self._draw_button("scan", 884, 100, 120, 44, self._text("scan"), "#5144bb", pos, disabled=self.is_scanning)
        self._draw_button("search", 682, 101, 54, 42, "", "", pos, transparent=True)
        entry_color = "#4c4887" if self.theme.get() == "dark" else "#ffffff"
        self._rounded_rect(*pos(287, 100), *pos(742, 144), 22, entry_color)
        self._draw_search_icon(*pos(700, 122))

        if self.theme.get() == "light":
            self._draw_light_sidebar(pos)
            self._draw_light_card(pos)

        self._place_window(self.folder_entry, 303, 106, 375, 31, pos)
        self.folder_entry.configure(
            background=entry_color,
            foreground="#f4f1ff" if self.theme.get() == "dark" else "#28243b",
        )
        if not self.folder.get() and self.folder_entry.focus_get() != self.folder_entry:
            self.placeholder.configure(
                text=f"{self._text('project_folder')}...",
                background="#4c4887" if self.theme.get() == "dark" else "#ffffff",
                foreground="#c1bdd2" if self.theme.get() == "dark" else "#777287",
            )
            self._place_window(self.placeholder, 309, 110, 360, 23, pos, tags=("interface", "placeholder"))

        self._draw_sidebar_text(pos)
        self._draw_preferences_label(pos)
        self._draw_scan_content(pos)

    def _draw_compact_interface(self, width: int, height: int) -> None:
        """Lay out the same scan workflow in a narrow or short window."""
        self.canvas.delete("reference")
        background = "#080912" if self.theme.get() == "dark" else "#f3f1fa"
        self.canvas.configure(background=background)
        self._draw_fallback_background(width, height)
        self._button_commands = {
            "browse": self._browse,
            "scan": self._start_scan,
            "preferences": self._show_preferences,
            "search": self._browse,
            "severity": self._show_severity_filter,
            "issue": lambda: self._sort_findings("issue"),
            "location": lambda: self._sort_findings("location"),
            "recommendation": lambda: self._sort_findings("recommendation"),
        }
        self._button_bounds = {}
        self._offset = (0, 0)
        margin = 12 if width < 520 else 20
        content_width = max(1, width - 2 * margin)
        foreground = "#ffffff" if self.theme.get() == "dark" else "#27243a"
        self._draw_text("CyberNest", margin, 12, ("Segoe UI", 18, "bold"), foreground)
        prefs = f"{self.language.get().upper()} · {self.theme.get().title()}"
        self._draw_text(prefs, width - margin, 20, ("Segoe UI", 8), "#aaa7bc", anchor="ne", tags=("interface", "button:preferences"))
        self.canvas.tag_bind("button:preferences", "<Button-1>", self._show_preferences)
        self.canvas.tag_bind("button:preferences", "<Enter>", lambda _event: self._set_hover("preferences"))
        self.canvas.tag_bind("button:preferences", "<Leave>", lambda _event: self._set_hover(None))
        self._button_bounds["preferences"] = ((margin, 4), (width - margin, 34))

        entry_top = 48
        entry_width = content_width
        entry_bg = "#4c4887" if self.theme.get() == "dark" else "#ffffff"
        self._rounded_rect(margin, entry_top - 2, margin + content_width, entry_top + 36, 19, entry_bg)
        self._place_window(self.folder_entry, margin, entry_top, entry_width, 34, lambda x, y: (x, y))
        self.folder_entry.configure(background=entry_bg, foreground="#f4f1ff" if self.theme.get() == "dark" else "#28243b")
        if not self.folder.get() and self.folder_entry.focus_get() != self.folder_entry:
            self.placeholder.configure(text=f"{self._text('project_folder')}...", background=entry_bg)
            self._place_window(self.placeholder, margin + 6, entry_top + 4, entry_width - 12, 26, lambda x, y: (x, y), tags=("interface", "placeholder"))

        button_top = 90
        gap = 8
        browse_width = max(92, (content_width - gap) // 2)
        scan_width = max(92, content_width - browse_width - gap)
        self._draw_button("browse", margin, button_top, browse_width, 38, self._text("browse"), "#5144bb", lambda x, y: (x, y))
        self._draw_button("scan", margin + browse_width + gap, button_top, scan_width, 38, self._text("scan"), "#5144bb", lambda x, y: (x, y), disabled=self.is_scanning)

        filter_top = 140
        filter_gap = 6
        filter_width = (content_width - filter_gap * 3) / 4
        sidebar_keys = ("severity", "issue", "location", "recommendation")
        for index, key in enumerate(sidebar_keys):
            x = margin + index * (filter_width + filter_gap)
            label = self._text(key)
            if key == "severity" and self.severity_filter != "ALL":
                label = f"{self._severity_label(self.severity_filter)}"
            self._draw_button(key, x, filter_top, filter_width, 34, label, "#33313d", lambda a, b: (a, b))

        content_top = 188
        if self.theme.get() == "light":
            self._rounded_rect(margin, content_top, width - margin, height - 12, 16, "#ffffff", outline="#ded9f3")
        if not self.is_scanning and self.last_count is None:
            self._draw_text(self._text("ready"), margin + 4, content_top + 12, ("Segoe UI", 9), "#f0eff7" if self.theme.get() == "dark" else "#4b465c")
            return

        status_bg = "#38345b" if self.theme.get() == "dark" else "#ffffff"
        status_fg = "#f5f3ff" if self.theme.get() == "dark" else "#28243b"
        status_text = self._scan_status_text()
        wraplength = content_width - 16
        status_height = self._status_height(status_text, wraplength)
        self.status.configure(text=status_text, background=status_bg, foreground=status_fg, wraplength=wraplength)
        self._place_window(self.status, margin, content_top, content_width, status_height, lambda x, y: (x, y))
        self.progress.configure(mode="indeterminate" if self.is_scanning else "determinate", value=0 if self.is_scanning else 100)
        progress_top = content_top + status_height + 4
        self._place_window(self.progress, margin, progress_top, content_width, 8, lambda x, y: (x, y))
        if self.is_scanning:
            self.progress.start(10)
        else:
            self.progress.stop()
        if self.last_count == 0:
            self._draw_text(self._text("no_findings"), width / 2, (progress_top + height - 24) / 2, ("Segoe UI", 10), status_fg, anchor="center")
            return
        if not self.is_scanning and self.last_count is not None and not self._visible_findings:
            self._draw_text(self._text("no_matching_findings"), width / 2, (progress_top + height - 24) / 2, ("Segoe UI", 10), status_fg, anchor="center")
            return

        results_top = progress_top + 14
        results_height = max(100, height - results_top - 24)
        self._configure_result_columns(content_width - 14 if width >= 500 else content_width)
        self._place_window(self.results, margin, results_top, content_width - (14 if width >= 500 else 0), results_height, lambda x, y: (x, y))
        if width >= 500:
            self._place_window(self.vertical_scrollbar, width - margin - 14, results_top, 14, results_height, lambda x, y: (x, y))

    def _draw_fallback_background(self, width: int, height: int) -> None:
        base = "#080912" if self.theme.get() == "dark" else "#f3f1fa"
        self.canvas.create_rectangle(0, 0, width, height, fill=base, outline=base, tags="interface")
        if self.theme.get() == "dark":
            self._radial_glow(520, 360, 440, (66, 35, 173), (8, 9, 18))
            self._radial_glow(800, 680, 280, (83, 34, 190), (8, 9, 18))
        else:
            self._radial_glow(580, 500, 500, (200, 190, 242), (243, 241, 250))

    def _radial_glow(
        self,
        cx: int,
        cy: int,
        radius: int,
        color: tuple[int, int, int],
        base: tuple[int, int, int],
    ) -> None:
        layers = 16
        for layer in range(layers, 0, -1):
            scale = layer / layers
            alpha = (1 - scale) ** 2 * 0.42
            rgb = tuple(round(original * (1 - alpha) + channel * alpha) for original, channel in zip(base, color))
            fill = "#%02x%02x%02x" % rgb
            r = radius * scale
            self.canvas.create_oval(
                cx - r,
                cy - r,
                cx + r,
                cy + r,
                fill=fill,
                outline=fill,
                tags=("interface",),
            )

    @staticmethod
    def _status_height(text: str, wraplength: int) -> int:
        approximate_chars_per_line = max(28, int(wraplength / 7))
        lines = sum(
            max(1, (len(line) + approximate_chars_per_line - 1) // approximate_chars_per_line)
            for line in text.splitlines()
        )
        return min(96, max(47, lines * 15 + 4))

    def _draw_sidebar_text(self, pos) -> None:
        if self.theme.get() == "light" or self._reference is None:
            self.canvas.create_rectangle(9, 3, 221, 719, fill="#10101b", outline="", tags="interface")
            self._draw_text("CyberNest", *pos(45, 39), font=("Segoe UI", 20, "bold"), fill="#ffffff")
            self._draw_sidebar_controls(pos)
        else:
            if self.language.get() != "en":
                self.canvas.create_rectangle(14, 143, 216, 371, fill="#050612", outline="", tags="interface")
                self.canvas.create_rectangle(24, 382, 215, 425, fill="#050612", outline="", tags="interface")
                self._draw_text(self._text("ready"), *pos(35, 397), font=("Segoe UI", 8), fill="#f0eff7")
            self._draw_sidebar_controls(pos)

    def _draw_sidebar_controls(self, pos) -> None:
        keys = ("severity", "issue", "location", "recommendation")
        for row, key in enumerate(keys):
            top = 152 + row * 61
            left, upper = pos(20, top)
            right, lower = pos(210, top + 32)
            selected = (key == "severity" and self.severity_filter != "ALL") or key == self._sort_column
            fill = "#5144bb" if selected else "#33313d"
            if key == self._hovered_button:
                fill = "#5144bb" if selected else "#484454"
            tag = f"button:{key}"
            self._rounded_rect(left, upper, right, lower, 5, fill, tags=("interface", tag))
            label = self._text(key)
            if key == "severity" and self.severity_filter != "ALL":
                label = f"{self._text(key)} · {self._severity_label(self.severity_filter)}"
            self._draw_text(label, (left + right) / 2, (upper + lower) / 2, font=("Segoe UI", 9 if self.canvas.winfo_width() < 500 else 10), fill="#ffffff", anchor="center", tags=("interface", tag))
            self._button_bounds[key] = ((left, upper), (right, lower))
            self.canvas.tag_bind(tag, "<Button-1>", lambda _event, name=key: self._activate_button(name))
            self.canvas.tag_bind(tag, "<Enter>", lambda _event, name=key: self._set_hover(name))
            self.canvas.tag_bind(tag, "<Leave>", lambda _event: self._set_hover(None))

    def _draw_preferences_label(self, pos) -> None:
        label = f"{self.language.get().upper()}  ·  {self.theme.get().title()}"
        self._draw_text(label, *pos(23, 693), font=("Segoe UI", 8), fill="#aaa7bc", anchor="sw", tags=("interface", "button:preferences"))
        self._button_bounds["preferences"] = (pos(16, 668), pos(142, 710))
        self.canvas.tag_bind("button:preferences", "<Button-1>", self._show_preferences)
        self.canvas.tag_bind("button:preferences", "<Enter>", lambda _event: self._set_hover("preferences"))
        self.canvas.tag_bind("button:preferences", "<Leave>", lambda _event: self._set_hover(None))

    def _draw_light_sidebar(self, pos) -> None:
        self.canvas.create_rectangle(9, 3, 221, 719, fill="#11111d", outline="", tags="interface")

    def _draw_light_card(self, pos) -> None:
        self._rounded_rect(*pos(286, 229), *pos(961, 663), 19, "#ffffff", outline="#ded9f3")

    def _draw_scan_content(self, pos) -> None:
        if not self.is_scanning and self.last_count is None:
            return

        status_text = self._scan_status_text()
        status_height = self._status_height(status_text, 620)
        self.status.configure(text=status_text, wraplength=620)
        self.progress.configure(
            mode="indeterminate" if self.is_scanning else "determinate",
            value=0 if self.is_scanning else 100,
        )
        status_top = 238
        progress_top = status_top + status_height + 3
        results_top = progress_top + 12
        horizontal_top = 634
        results_height = max(110, horizontal_top - results_top - 2)
        self._place_window(self.status, 309, status_top, 646, status_height, pos)
        self._place_window(self.progress, 294, progress_top, 650, 9, pos)
        if self.is_scanning:
            self.progress.start(10)
        else:
            self.progress.stop()

        if self.last_count == 0:
            self._draw_text(
                self._text("no_findings"),
                *pos(622, (results_top + horizontal_top) / 2),
                font=("Segoe UI", 11),
                fill="#d4d0e8",
                anchor="center",
            )
            return
        if not self.is_scanning and self.last_count is not None and not self._visible_findings:
            self._draw_text(
                self._text("no_matching_findings"),
                *pos(622, (results_top + horizontal_top) / 2),
                font=("Segoe UI", 11),
                fill="#d4d0e8",
                anchor="center",
            )
            return
        self._place_window(self.results, 294, results_top, 636, results_height, pos)
        self._place_window(self.vertical_scrollbar, 930, results_top, 14, results_height, pos)
        self._place_window(self.horizontal_scrollbar, 294, horizontal_top, 650, 12, pos)

    def _draw_button(self, name, x, y, width, height, label, color, pos, disabled=False, transparent=False) -> None:
        x1, y1 = pos(x, y)
        x2, y2 = pos(x + width, y + height)
        self._button_bounds[name] = ((x1, y1), (x2, y2))
        tag = f"button:{name}"
        if not transparent:
            hover = name == self._hovered_button
            fill = "#6556db" if hover else color
            if disabled:
                fill = "#5144bb"
            self._rounded_rect(x1, y1, x2, y2, 6, fill, tags=("interface", tag))
            font_size = 8 if width < 95 else 10 if width < 130 else 11
            self._draw_text(
                label,
                (x1 + x2) / 2,
                (y1 + y2) / 2,
                font=("Segoe UI", font_size),
                fill="#ffffff",
                anchor="center",
                tags=("interface", tag),
            )
        self.canvas.tag_bind(tag, "<Enter>", lambda event, key=name: self._set_hover(key))
        self.canvas.tag_bind(tag, "<Leave>", lambda _event: self._set_hover(None))
        self.canvas.tag_bind(tag, "<Button-1>", lambda _event, key=name: self._activate_button(key))
        self.canvas.tag_bind(tag, "<Key-Return>", lambda _event, key=name: self._activate_button(key))

    def _draw_search_icon(self, x, y) -> None:
        color = "#d2cfe0" if self.theme.get() == "dark" else "#5144bb"
        self.canvas.create_oval(x - 8, y - 8, x + 7, y + 7, outline=color, width=2, tags=("interface", "button:search"))
        self.canvas.create_line(x + 5, y + 5, x + 12, y + 12, fill=color, width=2, tags=("interface", "button:search"))

    def _update_placeholder(self, *_args) -> None:
        if self.folder.get():
            self.canvas.delete("placeholder")
        elif self.folder_entry.focus_get() != self.folder_entry:
            self._schedule_layout()

    def _hide_placeholder(self, _event=None) -> None:
        self.canvas.delete("placeholder")

    def _show_placeholder(self, _event=None) -> None:
        self._update_placeholder()

    def _place_window(self, widget, x, y, width, height, pos, tags=("interface",)) -> None:
        x1, y1 = pos(x, y)
        self.canvas.create_window(
            x1,
            y1,
            window=widget,
            anchor="nw",
            width=width,
            height=height,
            tags=tags,
        )

    def _rounded_rect(self, x1, y1, x2, y2, radius, fill, outline="", tags=("interface",)):
        r = min(radius, (x2 - x1) / 2, (y2 - y1) / 2)
        points = [
            x1 + r, y1,
            x2 - r, y1,
            x2, y1,
            x2, y1 + r,
            x2, y2 - r,
            x2, y2,
            x2 - r, y2,
            x1 + r, y2,
            x1, y2,
            x1, y2 - r,
            x1, y1 + r,
            x1, y1,
        ]
        return self.canvas.create_polygon(
            points,
            smooth=True,
            splinesteps=18,
            fill=fill,
            outline=outline,
            tags=tags,
        )

    def _draw_text(self, text, x, y, font, fill, anchor="nw", tags=("interface",)):
        return self.canvas.create_text(x, y, text=text, font=font, fill=fill, anchor=anchor, tags=tags)

    def _schedule_layout(self, _event=None) -> None:
        if self._layout_after_id is not None:
            self.root.after_cancel(self._layout_after_id)
        self._layout_after_id = self.root.after(25, self._layout)

    def _layout(self) -> None:
        self._layout_after_id = None
        self._draw_interface()

    def _set_hover(self, name) -> None:
        if name == self._hovered_button:
            return
        self._hovered_button = name
        self._schedule_layout()

    def _activate_button(self, name) -> None:
        if name == "scan" and self.is_scanning:
            return
        command = self._button_commands.get(name)
        if command is not None:
            command()

    def _activate_focused_button(self, _event=None) -> None:
        focus = self.canvas.focus()
        if focus and str(focus).startswith("button:"):
            self._activate_button(str(focus).split(":", 1)[1])

    def _show_preferences(self, _event=None) -> str:
        menu = tk.Menu(self.root, tearoff=False)
        language_menu = tk.Menu(menu, tearoff=False)
        for code in ("en", "tr", "es", "de"):
            language_menu.add_radiobutton(
                label=code.upper(),
                variable=self.language,
                value=code,
                command=self._language_changed,
            )
        theme_menu = tk.Menu(menu, tearoff=False)
        for theme in ("dark", "light"):
            theme_menu.add_radiobutton(
                label=self._text("dark_theme" if theme == "dark" else "light_theme"),
                variable=self.theme,
                value=theme,
                command=self._theme_changed,
            )
        menu.add_cascade(label=self._text("language"), menu=language_menu)
        menu.add_cascade(label=self._text("theme"), menu=theme_menu)
        try:
            x = self.root.winfo_rootx() + max(8, self.root.winfo_width() - 180)
            y = self.root.winfo_rooty() + min(640, max(32, self.root.winfo_height() - 40))
            menu.tk_popup(x, y)
        finally:
            menu.grab_release()
        return "break"

    def _text(self, key: str, **values: str) -> str:
        return message(self.language.get(), key, **values)

    def _update_text(self) -> None:
        self.root.title("CyberNest")
        for key in ("severity", "issue", "location", "recommendation"):
            heading = self._text(key)
            if key == self._sort_column:
                heading += "  " + ("▼" if self._sort_reverse else "▲")
            self.results.heading(key, text=heading)
        self._schedule_layout()

    def _language_changed(self, _event=None) -> None:
        self._update_text()
        if self.last_count is not None:
            self._render_results(self._last_findings)

    def _theme_changed(self, _event=None) -> None:
        self._update_text()

    def _severity_label(self, severity: str) -> str:
        labels = {
            "en": {"ALL": "All", "CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "INFO": "Info"},
            "tr": {"ALL": "Tümü", "CRITICAL": "Kritik", "HIGH": "Yüksek", "MEDIUM": "Orta", "LOW": "Düşük", "INFO": "Bilgi"},
            "es": {"ALL": "Todo", "CRITICAL": "Crítica", "HIGH": "Alta", "MEDIUM": "Media", "LOW": "Baja", "INFO": "Info"},
            "de": {"ALL": "Alle", "CRITICAL": "Kritisch", "HIGH": "Hoch", "MEDIUM": "Mittel", "LOW": "Niedrig", "INFO": "Info"},
        }
        return labels.get(self.language.get(), labels["en"]).get(severity, severity.title())

    def _show_severity_filter(self, _event=None) -> str:
        menu = tk.Menu(self.root, tearoff=False)
        for severity in ("ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            menu.add_radiobutton(
                label=self._severity_label(severity),
                value=severity,
                variable=self._severity_variable,
                command=self._severity_filter_changed,
            )
        try:
            bounds = self._button_bounds.get("severity")
            if bounds:
                x = self.canvas.winfo_rootx() + int(bounds[0][0])
                y = self.canvas.winfo_rooty() + int(bounds[1][1])
            else:
                x = self.root.winfo_rootx() + 24
                y = self.root.winfo_rooty() + 180
            menu.tk_popup(x, y)
        finally:
            menu.grab_release()
        return "break"

    def _severity_filter_changed(self) -> None:
        self.severity_filter = self._severity_variable.get()
        if self.last_count is not None:
            self._render_results(self._last_findings)
        self._update_text()

    def _sort_findings(self, column: str) -> None:
        if self._sort_column == column:
            self._sort_reverse = not self._sort_reverse
        else:
            self._sort_column = column
            self._sort_reverse = False
        if self.last_count is not None:
            self._render_results(self._last_findings)
        self._update_text()

    def _configure_result_columns(self, available_width: int) -> None:
        severity_width = max(52, int(available_width * 0.14))
        remaining = max(190, available_width - severity_width)
        widths = {
            "severity": severity_width,
            "issue": int(remaining * 0.34),
            "location": int(remaining * 0.29),
            "recommendation": int(remaining * 0.37),
        }
        for key, width in widths.items():
            self.results.column(key, width=width, stretch=False)

    def _browse(self) -> None:
        selected = filedialog.askdirectory(title=self._text("project_folder"), parent=self.root)
        if selected:
            self.folder.set(selected)

    def _start_scan(self) -> None:
        target = Path(self.folder.get()).expanduser()
        if not self.folder.get().strip() or not target.is_dir():
            messagebox.showerror("CyberNest", self._text("ready"), parent=self.root)
            return

        self.is_scanning = True
        self.last_count = None
        self.last_incomplete = False
        self._last_scan_details = []
        self._clear_results()
        self._update_text()
        self.progress.start(10)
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
        self._render_results(findings)
        self._update_text()

    def _scan_failed(self, detail: str) -> None:
        self.is_scanning = False
        self.last_count = None
        self.progress.stop()
        self._update_text()
        messagebox.showerror(
            "CyberNest",
            f"{self._text('scan_failed')}\n\n{detail}",
            parent=self.root,
        )

    def _clear_results(self) -> None:
        for row in self.results.get_children():
            self.results.delete(row)

    def _render_results(self, findings) -> None:
        self._clear_results()
        filtered = [finding for finding in findings if self.severity_filter == "ALL" or finding.severity.upper() == self.severity_filter]
        sort_keys = {
            "issue": lambda finding: finding.title.casefold(),
            "location": lambda finding: self._finding_location(finding).casefold(),
            "recommendation": lambda finding: self._finding_recommendation(finding).casefold(),
        }
        if self._sort_column in sort_keys:
            filtered.sort(key=sort_keys[self._sort_column], reverse=self._sort_reverse)
        self._visible_findings = filtered
        for finding in filtered:
            severity = finding.severity.upper()
            self.results.insert(
                "",
                "end",
                values=(severity, finding.title, self._finding_location(finding), self._finding_recommendation(finding)),
                tags=(severity,),
            )

    def _finding_location(self, finding) -> str:
        if finding.category == "source_code":
            location = finding.file_path
            if finding.line_number is not None:
                location = f"{location}:{finding.line_number}"
            return location
        version = finding.resolved_version or finding.installed_version
        return f"{finding.affected_component} {version}".strip()

    def _finding_recommendation(self, finding) -> str:
        if finding.category == "source_code":
            return source_recommendation(finding, self.language.get())
        if finding.fixed_version:
            return self._text(
                "update_package",
                package=finding.affected_component,
                versions=finding.fixed_version,
            )
        return self._text("no_fixed_version")

    def _scan_status_text(self) -> str:
        if self.is_scanning:
            return self._text("scanning")
        if self.last_incomplete:
            text = self._text("scan_incomplete")
        elif self.last_count == 0:
            text = self._text("no_findings")
        else:
            text = self._text("result_count", count=str(self.last_count))
        if not self.is_scanning and self.severity_filter != "ALL":
            text += f"  ·  {self._severity_label(self.severity_filter)}: {len(self._visible_findings)}"
        if self._last_scan_details:
            text += "\n" + "\n".join(self._last_scan_details)
        return text

    def _show_finding_details(self, event) -> None:
        row = self.results.identify_row(event.y)
        if not row:
            return
        index = self.results.index(row)
        if index >= len(self._visible_findings):
            return
        finding = self._visible_findings[index]
        values = self.results.item(row, "values")
        details = (
            f"{self._text('severity')}: {values[0]}\n"
            f"{self._text('location')}: {values[2]}\n\n"
            f"{self._text('recommendation')}: {values[3]}"
        )
        if finding.description:
            details += f"\n\n{self._text('description')}: {finding.description}"
        messagebox.showinfo(self._text("finding_details"), details, parent=self.root)


def main() -> None:
    root = tk.Tk()
    CyberNestApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
