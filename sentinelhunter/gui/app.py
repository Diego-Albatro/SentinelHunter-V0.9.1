"""SentinelHunter desktop application.

This module is intentionally a UI/orchestration layer over the existing CLI.
It does not move scanner logic into the GUI; long-running work is executed via
the same command paths operators already use in terminals and packaged EXEs.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

try:
    from PySide6.QtCore import QDateTime, QSettings, QSize, QThread, Qt, QUrl, Signal
    from PySide6.QtGui import QCursor, QDesktopServices, QFont
    from PySide6.QtWidgets import (
        QAbstractItemView,
        QApplication,
        QCheckBox,
        QComboBox,
        QFileDialog,
        QFormLayout,
        QFrame,
        QGridLayout,
        QGroupBox,
        QHBoxLayout,
        QHeaderView,
        QLabel,
        QLineEdit,
        QListWidget,
        QListWidgetItem,
        QMainWindow,
        QMessageBox,
        QPushButton,
        QProgressBar,
        QScrollArea,
        QSizePolicy,
        QSpinBox,
        QDoubleSpinBox,
        QSplitter,
        QStackedWidget,
        QTabWidget,
        QTableWidget,
        QTableWidgetItem,
        QTextEdit,
        QVBoxLayout,
        QWidget,
    )
except ModuleNotFoundError as exc:  # pragma: no cover - exercised manually.
    QT_IMPORT_ERROR = exc
    QMainWindow = object
    QThread = object

    def Signal(*_args, **_kwargs):
        return None
else:
    QT_IMPORT_ERROR = None

from sentinelhunter.gui.adapter import (
    LicenseIssueOptions,
    ScanOptions,
    SentinelCliAdapter,
    WORKFLOW_DEFAULTS,
    classify_license_cli_output,
    gui_command_completion_message,
    redact_command_for_display,
    redact_sensitive_text,
)


APP_TITLE = "SentinelHunter Desktop"
SETTINGS_ORG = "SentinelHunter"
SETTINGS_APP = "SentinelHunterDesktop"
THEME_SETTING_KEY = "appearance/theme"
DEFAULT_THEME = "dark"
NAV_ITEMS = [
    ("Dashboard", "Overview and quick actions"),
    ("New Scan", "Workflow launcher"),
    ("Reports", "JSON and HTML artifacts"),
    ("Delivery Bundles", "Client handoff packages"),
    ("Runs / Registry", "Run history and artifacts"),
    ("Workspace", "Export and import workspaces"),
    ("Licenses", "Access and key management"),
    ("Settings", "Paths and package notes"),
]

THEME_PALETTES = {
    "dark": {
        "app_bg": "#10151d",
        "text": "#d8e2ef",
        "surface": "#141c26",
        "surface_alt": "#111923",
        "surface_soft": "#172231",
        "surface_hover": "#172536",
        "surface_hover_strong": "#243a50",
        "surface_pressed": "#142333",
        "input_bg": "#0c1118",
        "input_hover": "#0e151e",
        "input_focus": "#0e1620",
        "input_disabled": "#0a0f15",
        "border": "#273244",
        "border_soft": "#253244",
        "border_control": "#2b3a4e",
        "border_hover": "#3d5874",
        "border_focus": "#58aec7",
        "border_accent": "#42a7bf",
        "muted": "#91a3b8",
        "muted_strong": "#aebdd0",
        "disabled": "#6f7f92",
        "title": "#f3f7fb",
        "accent": "#1f7f9a",
        "accent_hover": "#2491af",
        "accent_pressed": "#17677e",
        "accent_dark": "#1b5f73",
        "accent_selected": "#1b6f86",
        "accent_selected_hover": "#21738a",
        "button_bg": "#1a2a3a",
        "button_border": "#31506b",
        "button_hover_border": "#4a7d9d",
        "button_pressed_border": "#2f607c",
        "selection": "#1f7f9a",
        "selection_text": "#ffffff",
        "scroll_handle": "#2a3c52",
        "scroll_handle_hover": "#3d5874",
        "grid": "#223044",
        "badge_bg": "#102b36",
        "badge_border": "#2d8299",
        "hero_bg": "#121d28",
        "hero_border": "#34506a",
        "empty_bg": "#111a24",
        "empty_border": "#2b3f55",
    },
    "light": {
        "app_bg": "#edf2f7",
        "text": "#1f2a37",
        "surface": "#ffffff",
        "surface_alt": "#f6f8fb",
        "surface_soft": "#e6edf5",
        "surface_hover": "#eaf2f8",
        "surface_hover_strong": "#dcebf4",
        "surface_pressed": "#ccdce8",
        "input_bg": "#ffffff",
        "input_hover": "#f7fbff",
        "input_focus": "#ffffff",
        "input_disabled": "#eef2f6",
        "border": "#cfd9e6",
        "border_soft": "#d7e0ea",
        "border_control": "#bac8d8",
        "border_hover": "#8da4ba",
        "border_focus": "#197795",
        "border_accent": "#2590aa",
        "muted": "#637386",
        "muted_strong": "#3f5166",
        "disabled": "#93a1b2",
        "title": "#111827",
        "accent": "#117895",
        "accent_hover": "#0f8dad",
        "accent_pressed": "#0a6079",
        "accent_dark": "#d6eef5",
        "accent_selected": "#d7eef6",
        "accent_selected_hover": "#c7e6f1",
        "button_bg": "#eef5fa",
        "button_border": "#a9bfd2",
        "button_hover_border": "#6f95ad",
        "button_pressed_border": "#55798f",
        "selection": "#117895",
        "selection_text": "#ffffff",
        "scroll_handle": "#aebdca",
        "scroll_handle_hover": "#8196a8",
        "grid": "#d8e2ec",
        "badge_bg": "#dff2f7",
        "badge_border": "#79b9cb",
        "hero_bg": "#f9fbfd",
        "hero_border": "#b8cfdf",
        "empty_bg": "#f8fbfd",
        "empty_border": "#d3e0eb",
    },
}


class CommandWorker(QThread):
    output = Signal(str)
    finished = Signal(int)

    def __init__(self, command, cwd):
        super().__init__()
        self.command = list(command)
        self.cwd = cwd

    def run(self):
        try:
            process = subprocess.Popen(
                self.command,
                cwd=self.cwd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except Exception as exc:
            self.output.emit(
                "SentinelHunter CLI backend was not found. Rebuild the GUI package or place sentinelhunter.exe beside sentinelhunter-gui.exe."
            )
            self.output.emit(f"[launch failed] {exc}")
            self.finished.emit(1)
            return

        assert process.stdout is not None
        for line in process.stdout:
            self.output.emit(line.rstrip("\n"))

        process.wait()
        self.finished.emit(int(process.returncode or 0))


class SentinelHunterWindow(QMainWindow):
    def __init__(self, adapter=None):
        super().__init__()
        self.adapter = adapter or SentinelCliAdapter()
        self.settings = QSettings(SETTINGS_ORG, SETTINGS_APP)
        self.current_theme = self._load_theme()
        self.worker = None
        self.on_worker_finished = None
        self.current_license_issue = None
        self.current_command_label = ""
        self.last_license_issue_code = ""
        self.setWindowTitle(APP_TITLE)
        self.resize(1440, 900)
        self.setMinimumSize(1080, 720)

        self._build_shell()
        self._apply_theme()
        self._refresh_reports()
        self._refresh_runs_table()
        self._refresh_scan_preview()

    def _build_shell(self):
        root = QWidget()
        root_layout = QVBoxLayout(root)
        root_layout.setContentsMargins(18, 16, 18, 14)
        root_layout.setSpacing(12)

        root_layout.addWidget(self._header())

        self.main_vertical_splitter = QSplitter(Qt.Vertical)
        self.main_vertical_splitter.setObjectName("MainVerticalSplitter")
        self.main_vertical_splitter.setChildrenCollapsible(False)
        self.main_vertical_splitter.setHandleWidth(8)
        horizontal_splitter = QSplitter(Qt.Horizontal)
        horizontal_splitter.setObjectName("MainHorizontalSplitter")
        horizontal_splitter.setChildrenCollapsible(False)
        horizontal_splitter.setHandleWidth(8)

        self.nav = QListWidget()
        self.nav.setObjectName("Sidebar")
        self.nav.setMinimumWidth(274)
        self.nav.setMaximumWidth(304)
        self.nav.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Expanding)
        self.nav.setSpacing(6)
        self.nav.setWordWrap(True)
        self.nav.setTextElideMode(Qt.ElideNone)
        self.nav.setMouseTracking(True)
        self.nav.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.nav.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
        for title, subtitle in NAV_ITEMS:
            item = QListWidgetItem(f"{title}\n{subtitle}")
            item.setData(Qt.UserRole, title)
            item.setToolTip(f"{title}: {subtitle}")
            item.setSizeHint(QSize(250, 62))
            self.nav.addItem(item)
        self.nav.currentRowChanged.connect(self._set_page)

        self.stack = QStackedWidget()
        self.stack.setMinimumWidth(760)
        self.stack.addWidget(self._dashboard_page())
        self.stack.addWidget(self._new_scan_page())
        self.stack.addWidget(self._reports_page())
        self.stack.addWidget(self._bundles_page())
        self.stack.addWidget(self._runs_page())
        self.stack.addWidget(self._workspace_page())
        self.stack.addWidget(self._licenses_page())
        self.stack.addWidget(self._settings_page())

        horizontal_splitter.addWidget(self.nav)
        horizontal_splitter.addWidget(self.stack)
        horizontal_splitter.setStretchFactor(0, 0)
        horizontal_splitter.setStretchFactor(1, 1)
        horizontal_splitter.setSizes([284, 1090])

        self.log_output = QTextEdit()
        self.log_output.setObjectName("LogOutput")
        self.log_output.setReadOnly(True)
        self.log_output.setPlaceholderText("Runtime output will appear here when a scan or operation starts.")
        self.log_output.setMinimumHeight(118)
        self.log_output.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.runtime_log_panel = QGroupBox("Runtime Log")
        self.runtime_log_panel.setMinimumHeight(170)
        self.runtime_log_panel.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.MinimumExpanding)
        log_layout = QVBoxLayout(self.runtime_log_panel)
        self._space_layout(log_layout, margins=(14, 18, 14, 14), spacing=8)
        log_layout.addWidget(self.log_output)

        self.main_vertical_splitter.addWidget(horizontal_splitter)
        self.main_vertical_splitter.addWidget(self.runtime_log_panel)
        self.main_vertical_splitter.setChildrenCollapsible(False)
        self.main_vertical_splitter.setCollapsible(0, False)
        self.main_vertical_splitter.setCollapsible(1, False)
        self.main_vertical_splitter.setStretchFactor(0, 4)
        self.main_vertical_splitter.setStretchFactor(1, 1)
        self.main_vertical_splitter.setSizes([700, 190])
        self.main_vertical_splitter.splitterMoved.connect(self._ensure_runtime_log_visible)

        root_layout.addWidget(self.main_vertical_splitter, 1)

        self.status_label = QLabel("Ready")
        self.progress = QProgressBar()
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        self.progress.setMaximumWidth(220)
        footer = QHBoxLayout()
        footer.setContentsMargins(2, 0, 2, 0)
        footer.setSpacing(10)
        footer.addWidget(self.status_label, 1)
        footer.addWidget(self.progress)
        root_layout.addLayout(footer)

        self.setCentralWidget(root)
        self.nav.setCurrentRow(0)
        self._ensure_runtime_log_visible()

    def _header(self):
        frame = QFrame()
        frame.setObjectName("Header")
        frame.setMinimumHeight(82)
        layout = QHBoxLayout(frame)
        self._space_layout(layout, margins=(18, 12, 18, 12), spacing=16)

        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        title = QLabel("SentinelHunter")
        title.setObjectName("AppTitle")
        subtitle = QLabel("API broken-access-control validation, delivery packaging, and product operations")
        subtitle.setObjectName("AppSubtitle")
        subtitle.setWordWrap(True)
        title_box.addWidget(title)
        title_box.addWidget(subtitle)

        self.header_context = QLabel(f"Backend: {subprocess.list2cmdline(self.adapter.cli_command)}")
        self.header_context.setObjectName("HeaderContext")
        self.header_context.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        self.header_context.setMinimumWidth(260)
        self.header_context.setWordWrap(True)
        self.header_badge = QLabel("CLI-BACKED DESKTOP")
        self.header_badge.setObjectName("StatusBadge")
        self.header_badge.setAlignment(Qt.AlignCenter)

        context_box = QVBoxLayout()
        context_box.setSpacing(6)
        context_box.addWidget(self.header_badge, 0, Qt.AlignRight)
        context_box.addWidget(self.header_context)

        layout.addLayout(title_box, 1)
        layout.addLayout(context_box)
        return frame

    def _dashboard_page(self):
        page = self._page("Dashboard", "Command-center view for common operator actions.")
        layout = page.layout()

        body = QWidget()
        body_layout = QVBoxLayout(body)
        self._space_layout(body_layout, margins=(0, 0, 0, 0), spacing=14)

        hero = QFrame()
        hero.setObjectName("HeroPanel")
        hero_layout = QVBoxLayout(hero)
        self._space_layout(hero_layout, margins=(18, 16, 18, 16), spacing=12)
        hero_title = QLabel("Operate SentinelHunter from one controlled desktop workspace.")
        hero_title.setObjectName("HeroTitle")
        hero_title.setWordWrap(True)
        hero_body = QLabel(
            "Launch endpoint-safe scans, review reports, manage delivery artifacts, and keep product operations visible without leaving the app."
        )
        hero_body.setObjectName("CardBody")
        hero_body.setWordWrap(True)
        chips = QGridLayout()
        self._space_layout(chips, margins=(0, 0, 0, 0), spacing=8)
        for index, label in enumerate(("Validated scans", "Client delivery", "Workspace portability", "License aware")):
            chip = QLabel(label)
            chip.setObjectName("StatusBadge")
            chip.setAlignment(Qt.AlignCenter)
            chip.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
            chips.addWidget(chip, index // 2, index % 2)
        chips.setColumnStretch(0, 1)
        chips.setColumnStretch(1, 1)
        hero_layout.addWidget(hero_title)
        hero_layout.addWidget(hero_body)
        hero_layout.addLayout(chips)
        body_layout.addWidget(hero)

        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(14)
        cards = [
            ("Workflow Coverage", "Scan, bounty, client delivery, manifest, and advanced custom workflows."),
            ("Delivery Layer", "Reports, bundles, handoff metadata, registry entries, and workspace exports."),
            ("Access Context", "Tester, dev, and paid/private license actions are available from the Licenses page."),
            ("Backend Strategy", "GUI actions call the existing CLI to preserve engine behavior and compatibility."),
        ]
        for index, (title, body_text) in enumerate(cards):
            grid.addWidget(self._card(title, body_text), index // 2, index % 2)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        body_layout.addLayout(grid)

        action_box = QGroupBox("Quick Actions")
        actions = QHBoxLayout(action_box)
        self._space_layout(actions, margins=(16, 18, 16, 16), spacing=10)
        for label, page_index in (
            ("Start New Scan", 1),
            ("Check License", 6),
            ("Review Runs", 4),
            ("Workspace Tools", 5),
        ):
            button = QPushButton(label)
            button.clicked.connect(lambda _=False, idx=page_index: self.nav.setCurrentRow(idx))
            actions.addWidget(button)
        actions.addStretch()
        body_layout.addWidget(action_box)
        body_layout.addStretch()
        layout.addWidget(self._scroll_area(body), 1)
        return page

    def _page(self, title, subtitle):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(14)
        heading = QLabel(title)
        heading.setObjectName("PageTitle")
        sub = QLabel(subtitle)
        sub.setObjectName("PageSubtitle")
        sub.setWordWrap(True)
        layout.addWidget(heading)
        layout.addWidget(sub)
        return page

    def _card(self, title, body):
        frame = QFrame()
        frame.setObjectName("Card")
        frame.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        frame.setMinimumHeight(112)
        layout = QVBoxLayout(frame)
        self._space_layout(layout, margins=(16, 14, 16, 14), spacing=8)
        heading = QLabel(title)
        heading.setObjectName("CardTitle")
        heading.setWordWrap(True)
        text = QLabel(body)
        text.setWordWrap(True)
        text.setObjectName("CardBody")
        layout.addWidget(heading)
        layout.addWidget(text)
        return frame

    def _empty_state(self, title, body):
        frame = QFrame()
        frame.setObjectName("EmptyState")
        layout = QVBoxLayout(frame)
        self._space_layout(layout, margins=(14, 12, 14, 12), spacing=4)
        heading = QLabel(title)
        heading.setObjectName("EmptyStateTitle")
        text = QLabel(body)
        text.setObjectName("CardBody")
        text.setWordWrap(True)
        layout.addWidget(heading)
        layout.addWidget(text)
        return frame

    def _space_layout(self, layout, margins=None, spacing=10):
        if margins is not None:
            layout.setContentsMargins(*margins)
        layout.setSpacing(spacing)

    def _configure_form(self, form):
        form.setLabelAlignment(Qt.AlignRight | Qt.AlignVCenter)
        form.setFormAlignment(Qt.AlignTop)
        form.setFieldGrowthPolicy(QFormLayout.AllNonFixedFieldsGrow)
        form.setRowWrapPolicy(QFormLayout.WrapLongRows)
        form.setHorizontalSpacing(16)
        form.setVerticalSpacing(12)
        form.setContentsMargins(16, 18, 16, 16)

    def _field_label(self, text):
        label = QLabel(text)
        label.setObjectName("FieldLabel")
        label.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        return label

    def _path_widget(self, placeholder, file_mode=False, directory=False):
        wrapper = QWidget()
        row = QHBoxLayout(wrapper)
        self._space_layout(row, margins=(0, 0, 0, 0), spacing=8)
        edit = QLineEdit()
        edit.setPlaceholderText(placeholder)
        edit.setMinimumWidth(180)
        edit.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        if placeholder and "<" not in placeholder:
            edit.setText(placeholder)
        browse = QPushButton("Browse")
        browse.setMinimumWidth(78)
        browse.setCursor(QCursor(Qt.PointingHandCursor))
        browse.clicked.connect(lambda: self._browse_path(edit, file_mode=file_mode, directory=directory))
        row.addWidget(edit, 1)
        row.addWidget(browse)
        return edit, wrapper

    def _path_row(self, form, label, placeholder, file_mode=False, directory=False):
        edit, wrapper = self._path_widget(placeholder, file_mode=file_mode, directory=directory)
        form.addRow(label, wrapper)
        return edit

    def _action_bar(self, *buttons):
        row = QHBoxLayout()
        self._space_layout(row, margins=(0, 4, 0, 0), spacing=10)
        for button in buttons:
            button.setMinimumHeight(36)
            button.setMinimumWidth(104)
            button.setCursor(QCursor(Qt.PointingHandCursor))
            button.setSizePolicy(QSizePolicy.Minimum, QSizePolicy.Fixed)
            row.addWidget(button)
        row.addStretch()
        return row

    def _configure_table(self, table):
        table.setAlternatingRowColors(True)
        table.setWordWrap(False)
        table.setShowGrid(False)
        table.setSelectionBehavior(QAbstractItemView.SelectRows)
        table.setSelectionMode(QAbstractItemView.SingleSelection)
        table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        table.setMouseTracking(True)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(34)
        table.horizontalHeader().setMinimumSectionSize(92)
        table.horizontalHeader().setStretchLastSection(False)
        table.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
        table.setMinimumHeight(220)

    def _scroll_area(self, widget):
        scroll = QScrollArea()
        scroll.setObjectName("PageScroll")
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll.setWidget(widget)
        return scroll

    def _browse_path(self, edit, file_mode=False, directory=False):
        if directory:
            value = QFileDialog.getExistingDirectory(self, "Select Directory", edit.text() or os.getcwd())
        elif file_mode:
            value, _ = QFileDialog.getOpenFileName(self, "Select File", edit.text() or os.getcwd())
            if not value:
                value, _ = QFileDialog.getSaveFileName(self, "Select Output File", edit.text() or os.getcwd())
        else:
            value = QFileDialog.getExistingDirectory(self, "Select Directory", edit.text() or os.getcwd())
        if value:
            edit.setText(value)

    def _set_page(self, index):
        self.stack.setCurrentIndex(index)
        self._ensure_runtime_log_visible()

    def _ensure_runtime_log_visible(self, *_args):
        splitter = getattr(self, "main_vertical_splitter", None)
        panel = getattr(self, "runtime_log_panel", None)
        log_output = getattr(self, "log_output", None)
        if splitter is None or panel is None or log_output is None:
            return

        min_runtime_height = 170
        target_runtime_height = 190
        panel.setMinimumHeight(min_runtime_height)
        log_output.setMinimumHeight(100)
        panel.setVisible(True)
        log_output.setVisible(True)

        sizes = splitter.sizes()
        if len(sizes) < 2 or sizes[1] >= min_runtime_height:
            return

        total_height = sum(sizes) or splitter.height()
        if total_height <= min_runtime_height:
            total_height = min_runtime_height + 520
        runtime_height = min(target_runtime_height, max(min_runtime_height, total_height // 3))
        main_height = max(min_runtime_height, total_height - runtime_height)
        was_blocked = splitter.blockSignals(True)
        try:
            splitter.setSizes([main_height, runtime_height])
        finally:
            splitter.blockSignals(was_blocked)

    def _new_scan_page(self):
        page = self._page("New Scan", "Workflow-first launcher over the existing scan command.")
        layout = page.layout()

        container = QWidget()
        container.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Maximum)
        form = QFormLayout(container)
        self._configure_form(form)

        self.workflow_combo = QComboBox()
        for key, defaults in WORKFLOW_DEFAULTS.items():
            self.workflow_combo.addItem(defaults["label"], key)
        self.workflow_combo.currentIndexChanged.connect(self._apply_workflow_defaults)
        form.addRow("Workflow", self.workflow_combo)

        self.target_edit = QLineEdit()
        self.target_edit.setPlaceholderText("https://api.example.com/v1/users/123")
        form.addRow("Target URL", self.target_edit)

        self.config_edit = self._path_row(form, "Scan config", "config.json", file_mode=True)
        self.config_edit.clear()
        self.manifest_edit = self._path_row(form, "Engagement manifest", "engagement.json", file_mode=True)
        self.manifest_edit.clear()

        self.mode_combo = QComboBox()
        self.mode_combo.addItems(["quick", "balanced", "deep"])
        form.addRow("Mode", self.mode_combo)

        self.max_urls_spin = QSpinBox()
        self.max_urls_spin.setRange(1, 500)
        form.addRow("URL limit", self.max_urls_spin)

        self.no_crawl_check = QCheckBox("Exact target only")
        self.safe_check = QCheckBox("Real-target-safe")
        self.bounty_check = QCheckBox("Bounty Mode")
        safety_box = QWidget()
        safety_grid = QGridLayout(safety_box)
        self._space_layout(safety_grid, margins=(0, 0, 0, 0), spacing=8)
        safety_grid.addWidget(self.no_crawl_check, 0, 0)
        safety_grid.addWidget(self.safe_check, 0, 1)
        safety_grid.addWidget(self.bounty_check, 1, 0)
        safety_grid.setColumnStretch(1, 1)
        form.addRow("Safety", safety_box)

        self.preset_combo = QComboBox()
        self.preset_combo.setEditable(True)
        self.preset_combo.addItems(["", "auth-validation", "client-delivery", "local-lab", "api-endpoint-review", "bounty-safe"])
        form.addRow("Engagement preset", self.preset_combo)

        self.product_profile_edit = QLineEdit()
        self.product_profile_edit.setPlaceholderText("client-handoff")
        form.addRow("Product profile", self.product_profile_edit)

        self.profiles_file_edit = QLineEdit("configs/product_profiles.json")
        form.addRow("Profiles file", self.profiles_file_edit)

        self.features_edit = QLineEdit("default")
        form.addRow("Feature groups", self.features_edit)

        self.report_check = QCheckBox("Generate reports")
        self.report_formats_combo = QComboBox()
        self.report_formats_combo.addItems(["json,html", "json", "html"])
        report_row = QHBoxLayout()
        report_row.addWidget(self.report_check)
        report_row.addWidget(self.report_formats_combo)
        report_row.addStretch()
        form.addRow("Reports", report_row)

        self.out_dir_edit = self._path_row(form, "Report output", "reports")
        self.bundle_check = QCheckBox("Create delivery bundle")
        self.export_zip_check = QCheckBox("Export bundle ZIP")
        bundle_row = QHBoxLayout()
        bundle_row.addWidget(self.bundle_check)
        bundle_row.addWidget(self.export_zip_check)
        bundle_row.addStretch()
        form.addRow("Bundle", bundle_row)

        self.bundle_dir_edit = self._path_row(form, "Bundle output", "delivery_bundles")
        self.registry_path_edit = self._path_row(form, "Registry path", ".sentinelhunter/run_registry.json", file_mode=True)

        self.review_combo = QComboBox()
        self.review_combo.addItems(["", "internal_review", "approved_for_client", "on_hold"])
        form.addRow("Review state", self.review_combo)

        self.pricing_edit = QLineEdit()
        self.pricing_edit.setPlaceholderText("starter / pilot / custom")
        form.addRow("Pricing label", self.pricing_edit)

        self.service_tags_edit = QLineEdit()
        self.service_tags_edit.setPlaceholderText("client-handoff, bola")
        form.addRow("Service tags", self.service_tags_edit)

        self.auth_header_edit = QLineEdit()
        self.auth_header_edit.setPlaceholderText("Authorization header")
        form.addRow("Auth header", self.auth_header_edit)

        self.auth_cookie_edit = QLineEdit()
        self.auth_cookie_edit.setPlaceholderText("session cookie")
        form.addRow("Auth cookie", self.auth_cookie_edit)

        self.user_a_cookie_edit = QLineEdit()
        self.user_a_cookie_edit.setEchoMode(QLineEdit.Password)
        self.user_a_cookie_edit.setPlaceholderText("Cookie: session=USER_A; csrf=...")
        form.addRow("User A Cookie", self.user_a_cookie_edit)

        self.user_b_cookie_edit = QLineEdit()
        self.user_b_cookie_edit.setEchoMode(QLineEdit.Password)
        self.user_b_cookie_edit.setPlaceholderText("Cookie: session=USER_B; csrf=...")
        form.addRow("User B Cookie", self.user_b_cookie_edit)

        self.auth_label_edit = QLineEdit()
        self.auth_label_edit.setPlaceholderText("User A")
        form.addRow("Auth label", self.auth_label_edit)

        self.bounty_header_edit = QLineEdit()
        self.bounty_header_edit.setPlaceholderText("X-HackerOne-Research")
        form.addRow("Bounty header", self.bounty_header_edit)

        self.bounty_scope_edit = QLineEdit()
        self.bounty_scope_edit.setPlaceholderText("api.example.com")
        form.addRow("Bounty scope", self.bounty_scope_edit)

        self.bounty_rps_spin = QDoubleSpinBox()
        self.bounty_rps_spin.setRange(0.1, 3.0)
        self.bounty_rps_spin.setSingleStep(0.5)
        self.bounty_rps_spin.setValue(3.0)
        form.addRow("Bounty RPS cap", self.bounty_rps_spin)

        self.print_findings_check = QCheckBox("Print finding summaries in log")
        self.verbose_check = QCheckBox("Verbose diagnostics")
        log_row = QHBoxLayout()
        log_row.addWidget(self.print_findings_check)
        log_row.addWidget(self.verbose_check)
        log_row.addStretch()
        form.addRow("Output", log_row)

        self.scan_preview = QTextEdit()
        self.scan_preview.setReadOnly(True)
        self.scan_preview.setPlaceholderText("Run summary preview updates as scan options change.")
        self.scan_preview.setMinimumHeight(128)
        form.addRow("Run summary", self.scan_preview)

        layout.addWidget(self._scroll_area(container), 1)

        start_button = QPushButton("Start Scan")
        start_button.setObjectName("PrimaryButton")
        start_button.clicked.connect(self._start_scan)
        preview_button = QPushButton("Refresh Preview")
        preview_button.clicked.connect(self._refresh_scan_preview)
        open_json = QPushButton("Latest JSON")
        open_json.clicked.connect(lambda: self._open_latest_report("json"))
        open_html = QPushButton("Latest HTML")
        open_html.clicked.connect(lambda: self._open_latest_report("html"))
        open_folder = QPushButton("Reports Folder")
        open_folder.clicked.connect(lambda: self._open_path(self.out_dir_edit.text() or "reports"))
        layout.addLayout(self._action_bar(start_button, preview_button, open_json, open_html, open_folder))

        self._connect_scan_preview_signals()
        self._apply_workflow_defaults()
        return page

    def _reports_page(self):
        page = self._page("Reports", "Open generated JSON and HTML artifacts.")
        layout = page.layout()
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self._refresh_reports)
        open_selected = QPushButton("Open Selected")
        open_selected.clicked.connect(self._open_selected_report)
        open_folder = QPushButton("Open Reports Folder")
        open_folder.clicked.connect(lambda: self._open_path("reports"))
        layout.addLayout(self._action_bar(refresh, open_selected, open_folder))

        self.reports_empty = self._empty_state(
            "No reports found",
            "Generate a scan report, then refresh this page to open the latest JSON or HTML artifact.",
        )
        layout.addWidget(self.reports_empty)

        self.reports_table = QTableWidget(0, 4)
        self.reports_table.setHorizontalHeaderLabels(["Type", "File", "Modified", "Path"])
        self.reports_table.setToolTip("Double-click a report row to open it.")
        self._configure_table(self.reports_table)
        self.reports_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.reports_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.reports_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.reports_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.reports_table.doubleClicked.connect(self._open_selected_report)
        layout.addWidget(self.reports_table, 1)
        return page

    def _bundles_page(self):
        page = self._page("Delivery Bundles", "Inspect service delivery packages without leaving the desktop app.")
        layout = page.layout()
        form_box = QGroupBox("Bundle Inspector")
        form = QFormLayout(form_box)
        self._configure_form(form)
        self.bundle_path_edit = self._path_row(form, "Bundle path", "delivery_bundles/<scan_id>", directory=True)
        inspect = QPushButton("Inspect Bundle")
        inspect.clicked.connect(self._inspect_bundle)
        open_folder = QPushButton("Open Bundle Folder")
        open_folder.clicked.connect(lambda: self._open_path(self.bundle_path_edit.text()))
        form.addRow("", self._action_bar(inspect, open_folder))
        layout.addWidget(form_box)

        self.bundle_output = QTextEdit()
        self.bundle_output.setReadOnly(True)
        self.bundle_output.setPlaceholderText("Bundle metadata and inspection output will appear here.")
        self.bundle_output.setMinimumHeight(150)
        layout.addWidget(self.bundle_output, 1)
        return page

    def _runs_page(self):
        page = self._page("Runs / Registry", "Browse saved run records and primary artifacts.")
        layout = page.layout()

        filters = QGroupBox("Filters")
        filter_grid = QGridLayout(filters)
        self._space_layout(filter_grid, margins=(16, 20, 16, 16), spacing=12)
        self.runs_registry_edit, registry_widget = self._path_widget(".sentinelhunter/run_registry.json", file_mode=True)
        filter_grid.addWidget(self._field_label("Registry"), 0, 0)
        filter_grid.addWidget(registry_widget, 0, 1, 1, 3)
        self.runs_review_edit = QLineEdit()
        self.runs_review_edit.setPlaceholderText("internal_review")
        filter_grid.addWidget(self._field_label("Review state"), 1, 0)
        filter_grid.addWidget(self.runs_review_edit, 1, 1)
        self.runs_preset_edit = QLineEdit()
        self.runs_preset_edit.setPlaceholderText("client-delivery")
        filter_grid.addWidget(self._field_label("Preset"), 1, 2)
        filter_grid.addWidget(self.runs_preset_edit, 1, 3)
        self.runs_target_edit = QLineEdit()
        self.runs_target_edit.setPlaceholderText("api.example.com")
        filter_grid.addWidget(self._field_label("Target contains"), 2, 0)
        filter_grid.addWidget(self.runs_target_edit, 2, 1)
        self.runs_delivery_combo = QComboBox()
        self.runs_delivery_combo.addItems(["", "true", "false"])
        filter_grid.addWidget(self._field_label("Delivery ready"), 2, 2)
        filter_grid.addWidget(self.runs_delivery_combo, 2, 3)
        filter_grid.setColumnMinimumWidth(1, 190)
        filter_grid.setColumnMinimumWidth(3, 190)
        filter_grid.setColumnStretch(1, 1)
        filter_grid.setColumnStretch(3, 1)
        layout.addWidget(filters)

        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self._refresh_runs_table)
        detail = QPushButton("Detail")
        detail.clicked.connect(self._show_selected_run_detail)
        artifact = QPushButton("Open Artifact")
        artifact.clicked.connect(self._open_selected_run_artifact)
        profiles = QPushButton("Profiles")
        profiles.clicked.connect(self._list_product_profiles)
        layout.addLayout(self._action_bar(refresh, detail, artifact, profiles))

        self.runs_empty = self._empty_state(
            "No run records loaded",
            "Refresh after a delivery-capable scan, or adjust the filters to browse saved run history.",
        )
        layout.addWidget(self.runs_empty)

        self.runs_table = QTableWidget(0, 8)
        self.runs_table.setHorizontalHeaderLabels([
            "Run ID",
            "Target",
            "Preset",
            "Review",
            "Ready",
            "Validated",
            "License",
            "Primary Artifact",
        ])
        self._configure_table(self.runs_table)
        self.runs_table.setToolTip("Select a run to inspect details or open its primary artifact.")
        for column in (0, 2, 3, 4, 5, 6):
            self.runs_table.horizontalHeader().setSectionResizeMode(column, QHeaderView.ResizeToContents)
        self.runs_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.runs_table.horizontalHeader().setSectionResizeMode(7, QHeaderView.Stretch)

        self.run_detail_output = QTextEdit()
        self.run_detail_output.setReadOnly(True)
        self.run_detail_output.setPlaceholderText("Select a run and choose Detail to inspect its registry metadata.")
        self.run_detail_output.setMinimumHeight(160)

        runs_splitter = QSplitter(Qt.Vertical)
        runs_splitter.setChildrenCollapsible(False)
        runs_splitter.setHandleWidth(7)
        runs_splitter.addWidget(self.runs_table)
        runs_splitter.addWidget(self.run_detail_output)
        runs_splitter.setStretchFactor(0, 3)
        runs_splitter.setStretchFactor(1, 1)
        runs_splitter.setSizes([420, 180])
        layout.addWidget(runs_splitter, 1)
        return page

    def _workspace_page(self):
        page = self._page("Workspace", "Export, import, and inspect portable workspaces.")
        layout = page.layout()

        body = QWidget()
        body_layout = QVBoxLayout(body)
        self._space_layout(body_layout, margins=(0, 0, 0, 0), spacing=14)

        workspace_tabs = QTabWidget()
        workspace_tabs.setObjectName("SectionTabs")
        workspace_tabs.setMinimumHeight(230)

        export_box = QWidget()
        export_form = QFormLayout(export_box)
        self._configure_form(export_form)
        self.workspace_export_archive = self._path_row(export_form, "Archive", ".sentinelhunter/workspace_export.zip", file_mode=True)
        self.workspace_registry_edit = self._path_row(export_form, "Registry", ".sentinelhunter/run_registry.json", file_mode=True)
        self.workspace_filter_run_ids = QLineEdit()
        self.workspace_filter_run_ids.setPlaceholderText("run-id-1,run-id-2")
        export_form.addRow("Run IDs", self.workspace_filter_run_ids)
        self.workspace_filter_preset = QLineEdit()
        export_form.addRow("Preset", self.workspace_filter_preset)
        self.workspace_filter_review = QLineEdit()
        export_form.addRow("Review state", self.workspace_filter_review)
        export_action = QPushButton("Export Workspace")
        export_action.clicked.connect(self._workspace_export)
        export_form.addRow("", self._action_bar(export_action))

        import_box = QWidget()
        import_form = QFormLayout(import_box)
        self._configure_form(import_form)
        self.workspace_import_archive = self._path_row(import_form, "Archive", ".sentinelhunter/workspace_export.zip", file_mode=True)
        self.workspace_destination_edit = self._path_row(import_form, "Destination", "imported_workspaces", directory=True)
        self.workspace_import_registry = self._path_row(import_form, "Destination registry", ".sentinelhunter/run_registry.json", file_mode=True)
        inspect = QPushButton("Inspect Workspace")
        inspect.clicked.connect(self._workspace_inspect)
        import_button = QPushButton("Import Workspace")
        import_button.clicked.connect(self._workspace_import)
        import_form.addRow("", self._action_bar(inspect, import_button))

        workspace_tabs.addTab(export_box, "Export")
        workspace_tabs.addTab(import_box, "Import / Inspect")
        body_layout.addWidget(workspace_tabs)

        self.workspace_output = QTextEdit()
        self.workspace_output.setReadOnly(True)
        self.workspace_output.setPlaceholderText("Workspace export, import, and inspection output will appear here.")
        self.workspace_output.setMinimumHeight(140)
        body_layout.addWidget(self.workspace_output)
        layout.addWidget(self._scroll_area(body), 1)
        return page

    def _licenses_page(self):
        page = self._page("Licenses", "Check CLI-backed license status and local activation context.")
        layout = page.layout()

        status = QPushButton("Refresh License Status")
        status.clicked.connect(self._license_status)
        layout.addLayout(self._action_bar(status))

        body = QWidget()
        body_layout = QVBoxLayout(body)
        self._space_layout(body_layout, margins=(0, 0, 0, 0), spacing=14)

        help_card = self._card(
            "Portal Licensing",
            "Production keys are created in the SentinelHunter license portal. The desktop app calls the CLI backend, and scan enforcement remains in the CLI/core scan gate.",
        )
        body_layout.addWidget(help_card)

        license_tabs = QTabWidget()
        license_tabs.setObjectName("SectionTabs")
        license_tabs.setMinimumHeight(230)

        activate_box = QWidget()
        activate_form = QFormLayout(activate_box)
        self._configure_form(activate_form)
        self.license_key_edit = QLineEdit()
        self.license_key_edit.setEchoMode(QLineEdit.Password)
        self.license_key_edit.setPlaceholderText("SentinelHunter license key")
        activate_form.addRow("License key", self.license_key_edit)
        activate_button = QPushButton("Activate")
        activate_button.clicked.connect(self._license_activate)
        activate_form.addRow("", self._action_bar(activate_button))

        issue_box = QWidget()
        issue_form = QFormLayout(issue_box)
        self._configure_form(issue_form)
        self.issue_command_combo = QComboBox()
        self.issue_command_combo.addItems(["issue-tester", "issue-dev", "issue-paid"])
        issue_form.addRow("Key type", self.issue_command_combo)
        self.issue_name_edit = QLineEdit()
        self.issue_name_edit.setPlaceholderText("Tester, customer, or organization")
        issue_form.addRow("Name", self.issue_name_edit)
        self.issue_tier_combo = QComboBox()
        self.issue_tier_combo.addItems(["pro", "private", "commercial", "enterprise"])
        issue_form.addRow("Tier", self.issue_tier_combo)
        self.issue_duration_edit = QLineEdit("14d")
        issue_form.addRow("Duration", self.issue_duration_edit)
        self.issue_output_edit = self._path_row(issue_form, "Metadata output", "", file_mode=True)
        self.issue_plain_check = QCheckBox("Plain key output")
        issue_form.addRow("", self.issue_plain_check)
        issue_button = QPushButton("Issue Local Key")
        issue_button.clicked.connect(self._license_issue)
        issue_form.addRow("", self._action_bar(issue_button))

        license_tabs.addTab(activate_box, "Activate")
        license_tabs.addTab(issue_box, "Legacy Local Issue")
        body_layout.addWidget(license_tabs)

        self.license_output = QTextEdit()
        self.license_output.setReadOnly(True)
        self.license_output.setPlaceholderText("License status, activation, and issued key output will appear here.")
        self.license_output.setMinimumHeight(140)
        body_layout.addWidget(self.license_output)
        layout.addWidget(self._scroll_area(body), 1)
        return page

    def _settings_page(self):
        page = self._page("Settings", "Runtime paths and package notes.")
        layout = page.layout()

        appearance_box = QGroupBox("Appearance")
        appearance_form = QFormLayout(appearance_box)
        self._configure_form(appearance_form)
        self.theme_combo = QComboBox()
        self.theme_combo.addItem("Dark", "dark")
        self.theme_combo.addItem("Light", "light")
        self.theme_combo.setCurrentIndex(max(0, self.theme_combo.findData(self.current_theme)))
        self.theme_combo.currentIndexChanged.connect(self._theme_changed)
        theme_hint = QLabel("Applies immediately and is remembered for the next launch.")
        theme_hint.setObjectName("CardBody")
        theme_hint.setWordWrap(True)
        appearance_form.addRow("Theme", self.theme_combo)
        appearance_form.addRow("", theme_hint)
        layout.addWidget(appearance_box)

        info = QTextEdit()
        info.setReadOnly(True)
        info.setText(
            "\n".join([
                "Backend command:",
                "  " + subprocess.list2cmdline(self.adapter.cli_command),
                "",
                f"Working directory: {self.adapter.cwd}",
                "Default reports: reports/",
                "Default bundles: delivery_bundles/",
                "Default registry: .sentinelhunter/run_registry.json",
                "",
                "Packaging note:",
                "  The GUI is a thin desktop frontend over the SentinelHunter CLI.",
                "  For packaged desktop delivery, ship the CLI EXE beside the GUI EXE or set SENTINELHUNTER_CLI.",
            ])
        )
        layout.addWidget(info, 1)
        actions = QHBoxLayout()
        open_docs = QPushButton("Open Windows EXE Packaging Guide")
        open_docs.clicked.connect(lambda: self._open_path("docs/windows_exe_packaging.md"))
        layout.addLayout(self._action_bar(open_docs))
        return page

    def _connect_scan_preview_signals(self):
        widgets = [
            self.workflow_combo,
            self.target_edit,
            self.config_edit,
            self.manifest_edit,
            self.mode_combo,
            self.max_urls_spin,
            self.no_crawl_check,
            self.safe_check,
            self.bounty_check,
            self.preset_combo,
            self.product_profile_edit,
            self.profiles_file_edit,
            self.features_edit,
            self.report_check,
            self.report_formats_combo,
            self.out_dir_edit,
            self.bundle_check,
            self.bundle_dir_edit,
            self.registry_path_edit,
            self.review_combo,
            self.pricing_edit,
            self.service_tags_edit,
            self.auth_header_edit,
            self.auth_cookie_edit,
            self.user_a_cookie_edit,
            self.user_b_cookie_edit,
            self.auth_label_edit,
            self.bounty_header_edit,
            self.bounty_scope_edit,
            self.bounty_rps_spin,
            self.export_zip_check,
            self.print_findings_check,
            self.verbose_check,
        ]
        for widget in widgets:
            if isinstance(widget, QLineEdit):
                widget.textChanged.connect(self._refresh_scan_preview)
            elif isinstance(widget, QComboBox):
                widget.currentIndexChanged.connect(self._refresh_scan_preview)
                if widget.isEditable():
                    widget.currentTextChanged.connect(self._refresh_scan_preview)
            elif isinstance(widget, QCheckBox):
                widget.stateChanged.connect(self._refresh_scan_preview)
            elif isinstance(widget, (QSpinBox, QDoubleSpinBox)):
                widget.valueChanged.connect(self._refresh_scan_preview)

    def _apply_workflow_defaults(self):
        workflow = self.workflow_combo.currentData() or "quick-endpoint"
        options = ScanOptions.for_workflow(workflow)
        self.mode_combo.setCurrentText(options.mode)
        self.max_urls_spin.setValue(int(options.max_urls or 1))
        self.no_crawl_check.setChecked(options.no_crawl)
        self.safe_check.setChecked(options.real_target_safe)
        self.bounty_check.setChecked(options.bounty_mode)
        self.bounty_rps_spin.setValue(float(options.bounty_max_rps or 3.0))
        self.features_edit.setText(options.features)
        self.report_check.setChecked(options.report)
        self.report_formats_combo.setCurrentText(options.report_formats)
        self.bundle_check.setChecked(options.delivery_bundle)
        self.preset_combo.setCurrentText(options.engagement_preset or "")
        self.product_profile_edit.setText(options.product_profile or "")
        self.review_combo.setCurrentText(options.review_state or "")
        if workflow == "client-delivery":
            self.out_dir_edit.setText("reports/client_handoff")
            self.bundle_dir_edit.setText("delivery_bundles/client_handoff")
        elif workflow == "bola-idor":
            self.out_dir_edit.setText("reports/bola_idor")
            self.bundle_dir_edit.setText("delivery_bundles/bola_idor")
        elif workflow == "bounty":
            self.out_dir_edit.setText("reports/bounty_mode")
            self.bundle_dir_edit.setText("delivery_bundles/bounty_mode")
        elif workflow == "quick-endpoint":
            self.out_dir_edit.setText("reports/endpoint_validation")
            self.bundle_dir_edit.setText("delivery_bundles/endpoint_validation")
        else:
            self.out_dir_edit.setText("reports")
            self.bundle_dir_edit.setText("delivery_bundles")
        self._refresh_scan_preview()

    def _collect_scan_options(self):
        return ScanOptions(
            target=self.target_edit.text().strip(),
            workflow=self.workflow_combo.currentData() or "quick-endpoint",
            config=self.config_edit.text().strip(),
            engagement_manifest=self.manifest_edit.text().strip(),
            engagement_preset=self.preset_combo.currentText().strip(),
            product_profile=self.product_profile_edit.text().strip(),
            profiles_file=self.profiles_file_edit.text().strip(),
            mode=self.mode_combo.currentText(),
            max_urls=int(self.max_urls_spin.value()),
            no_crawl=self.no_crawl_check.isChecked(),
            real_target_safe=self.safe_check.isChecked(),
            bounty_mode=self.bounty_check.isChecked(),
            bounty_header=self.bounty_header_edit.text().strip(),
            bounty_scope=self.bounty_scope_edit.text().strip(),
            bounty_max_rps=float(self.bounty_rps_spin.value()) if self.bounty_check.isChecked() else None,
            features=self.features_edit.text().strip(),
            report=self.report_check.isChecked(),
            report_formats=self.report_formats_combo.currentText(),
            out_dir=self.out_dir_edit.text().strip() or "reports",
            delivery_bundle=self.bundle_check.isChecked(),
            bundle_dir=self.bundle_dir_edit.text().strip() or "delivery_bundles",
            registry_path=self.registry_path_edit.text().strip() or ".sentinelhunter/run_registry.json",
            review_state=self.review_combo.currentText().strip(),
            pricing_tier=self.pricing_edit.text().strip(),
            service_tags=self.service_tags_edit.text().strip(),
            export_zip=self.export_zip_check.isChecked(),
            auth_header=self.auth_header_edit.text().strip(),
            auth_cookie=self.auth_cookie_edit.text().strip(),
            user_a_cookie=self.user_a_cookie_edit.text().strip(),
            user_b_cookie=self.user_b_cookie_edit.text().strip(),
            auth_label=self.auth_label_edit.text().strip(),
            print_findings=self.print_findings_check.isChecked(),
            verbose=self.verbose_check.isChecked(),
        )

    def _refresh_scan_preview(self):
        if not hasattr(self, "scan_preview"):
            return
        options = self._collect_scan_options()
        command = self.adapter.build_scan_command(options)
        target_state = self._target_validation_message(options)
        lines = [
            f"Workflow: {WORKFLOW_DEFAULTS.get(options.workflow, {}).get('label', options.workflow)}",
            f"Target: {options.target or '(from config if supplied)'}",
            f"Mode: {options.mode} | URL limit: {options.max_urls} | Crawl: {'disabled' if options.no_crawl else 'enabled'}",
            f"Safety: real-target-safe={'yes' if options.real_target_safe else 'no'} | bounty={'yes' if options.bounty_mode else 'no'}",
            f"Reports: {'yes' if options.report else 'no'} ({options.report_formats}) | Bundle: {'yes' if options.delivery_bundle else 'no'}",
            f"Preset/Profile: {options.engagement_preset or '-'} / {options.product_profile or '-'}",
            f"Validation: {target_state}",
            "",
            "Command:",
            redact_command_for_display(command),
        ]
        self.scan_preview.setText("\n".join(lines))

    def _target_validation_message(self, options):
        if options.config and not options.target:
            return "config-driven run"
        if not options.target:
            return "target URL required"
        parsed = urlparse(options.target)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return "invalid URL"
        if options.real_target_safe or options.bounty_mode:
            if (parsed.path or "/") in ("", "/"):
                return "blocked: narrow endpoint required"
        return "ready"

    def _start_scan(self):
        options = self._collect_scan_options()
        validation = self._target_validation_message(options)
        if validation.startswith("invalid") or validation.startswith("blocked") or validation == "target URL required":
            QMessageBox.warning(self, "Scan Validation", validation)
            return
        if bool(options.user_a_cookie) ^ bool(options.user_b_cookie):
            QMessageBox.warning(self, "Scan Validation", "User A and User B cookies must be supplied together.")
            return
        if options.workflow == "bola-idor" and (not options.user_a_cookie or not options.user_b_cookie):
            QMessageBox.warning(self, "Scan Validation", "BOLA / IDOR Audit requires both User A and User B cookies.")
            return
        self._run_command(
            self.adapter.build_scan_command(options),
            "Scan",
            on_finish=lambda code: (self._refresh_reports(), self._refresh_runs_table()),
        )

    def _license_status(self):
        self._run_command(
            self.adapter.build_license_status_command(),
            "License Status",
            output_widget=self.license_output,
        )

    def _license_activate(self):
        key = self.license_key_edit.text().strip()
        if not key:
            QMessageBox.warning(self, "License Activation", "Enter a license key before activating.")
            return
        self._run_command(
            self.adapter.build_license_activate_command(key),
            "License Activate",
            output_widget=self.license_output,
        )
        self.license_key_edit.clear()

    def _license_issue(self):
        name = self.issue_name_edit.text().strip()
        if not name:
            QMessageBox.warning(self, "License Issuance", "Enter a tester/customer name.")
            return
        options = LicenseIssueOptions(
            command=self.issue_command_combo.currentText(),
            name=name,
            tier=self.issue_tier_combo.currentText(),
            duration=self.issue_duration_edit.text().strip(),
            output=self.issue_output_edit.text().strip(),
            plain=self.issue_plain_check.isChecked(),
        )
        self._run_command(
            self.adapter.build_license_issue_command(options),
            "License Issue",
            output_widget=self.license_output,
        )

    def _inspect_bundle(self):
        path = self.bundle_path_edit.text().strip()
        if not path:
            QMessageBox.warning(self, "Bundle Inspect", "Choose a bundle directory.")
            return
        self._run_command(
            self.adapter.build_bundle_inspect_command(path),
            "Bundle Inspect",
            output_widget=self.bundle_output,
        )

    def _refresh_reports(self):
        if not hasattr(self, "reports_table"):
            return
        report_root = Path(self.adapter.cwd) / "reports"
        rows = []
        if report_root.exists():
            for pattern, report_type in (("*.json", "JSON"), ("*.html", "HTML")):
                rows.extend((report_type, path) for path in report_root.rglob(pattern) if path.is_file())
        rows.sort(key=lambda item: item[1].stat().st_mtime, reverse=True)
        self.reports_table.setRowCount(len(rows))
        for row, (report_type, path) in enumerate(rows):
            modified = QDateTime.fromSecsSinceEpoch(int(path.stat().st_mtime)).toString("yyyy-MM-dd HH:mm:ss")
            for column, value in enumerate((report_type, path.name, modified, str(path))):
                self.reports_table.setItem(row, column, QTableWidgetItem(value))
        if hasattr(self, "reports_empty"):
            self.reports_empty.setVisible(len(rows) == 0)

    def _open_latest_report(self, report_type):
        reports = self.adapter.latest_reports(self.out_dir_edit.text().strip() or "reports")
        path = reports.get(report_type)
        if not path:
            QMessageBox.information(self, "Open Report", f"No latest {report_type.upper()} report found.")
            return
        self._open_path(path)

    def _open_selected_report(self):
        row = self.reports_table.currentRow()
        if row < 0:
            QMessageBox.information(self, "Open Report", "Select a report first.")
            return
        path = self.reports_table.item(row, 3).text()
        self._open_path(path)

    def _refresh_runs_table(self):
        if not hasattr(self, "runs_table"):
            return
        registry_path = self.runs_registry_edit.text().strip() if hasattr(self, "runs_registry_edit") else ".sentinelhunter/run_registry.json"
        try:
            from core.product_registry import list_runs

            runs = list_runs(
                registry_path=registry_path,
                review_state=self.runs_review_edit.text().strip() if hasattr(self, "runs_review_edit") else "",
                preset=self.runs_preset_edit.text().strip() if hasattr(self, "runs_preset_edit") else "",
                target=self.runs_target_edit.text().strip() if hasattr(self, "runs_target_edit") else "",
                delivery_ready=_bool_or_none(self.runs_delivery_combo.currentText()) if hasattr(self, "runs_delivery_combo") else None,
                include_archived=True,
            )
        except Exception as exc:
            if hasattr(self, "run_detail_output"):
                self.run_detail_output.setText(str(exc))
            runs = []
        self.runs_table.setRowCount(len(runs))
        for row, run in enumerate(runs):
            values = [
                run.get("run_id"),
                run.get("target"),
                run.get("preset"),
                run.get("review_state"),
                run.get("delivery_ready"),
                run.get("validated_findings"),
                run.get("license_mode") or run.get("license_tier"),
                run.get("primary_artifact_path") or run.get("primary_artifact"),
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem("" if value is None else str(value))
                item.setData(Qt.UserRole, run)
                self.runs_table.setItem(row, column, item)
        if hasattr(self, "runs_empty"):
            self.runs_empty.setVisible(len(runs) == 0)

    def _selected_run(self):
        row = self.runs_table.currentRow()
        if row < 0:
            return None
        item = self.runs_table.item(row, 0)
        return item.data(Qt.UserRole) if item else None

    def _show_selected_run_detail(self):
        run = self._selected_run()
        if not run:
            QMessageBox.information(self, "Run Detail", "Select a run first.")
            return
        self.run_detail_output.setText(json.dumps(run, indent=2))

    def _open_selected_run_artifact(self):
        run = self._selected_run()
        if not run:
            QMessageBox.information(self, "Open Artifact", "Select a run first.")
            return
        path = run.get("primary_artifact_path") or run.get("primary_artifact")
        if not path:
            QMessageBox.information(self, "Open Artifact", "This run does not include a primary artifact path.")
            return
        self._open_path(path)

    def _list_product_profiles(self):
        self._run_command(
            self.adapter.build_runs_profiles_command(self.profiles_file_edit.text().strip() or "configs/product_profiles.json"),
            "Product Profiles",
            output_widget=self.run_detail_output,
        )

    def _workspace_export(self):
        archive = self.workspace_export_archive.text().strip()
        if not archive:
            QMessageBox.warning(self, "Workspace Export", "Choose an archive output path.")
            return
        filters = {
            "run_ids": [item.strip() for item in self.workspace_filter_run_ids.text().split(",") if item.strip()],
            "preset": self.workspace_filter_preset.text().strip(),
            "review_state": self.workspace_filter_review.text().strip(),
        }
        self._run_command(
            self.adapter.build_workspace_export_command(
                archive,
                registry_path=self.workspace_registry_edit.text().strip() or ".sentinelhunter/run_registry.json",
                filters=filters,
            ),
            "Workspace Export",
            output_widget=self.workspace_output,
        )

    def _workspace_import(self):
        archive = self.workspace_import_archive.text().strip()
        if not archive:
            QMessageBox.warning(self, "Workspace Import", "Choose a workspace archive.")
            return
        self._run_command(
            self.adapter.build_workspace_import_command(
                archive,
                destination_dir=self.workspace_destination_edit.text().strip() or "imported_workspaces",
                registry_path=self.workspace_import_registry.text().strip() or ".sentinelhunter/run_registry.json",
            ),
            "Workspace Import",
            output_widget=self.workspace_output,
        )

    def _workspace_inspect(self):
        archive = self.workspace_import_archive.text().strip()
        if not archive:
            QMessageBox.warning(self, "Workspace Inspect", "Choose a workspace archive.")
            return
        self._run_command(
            self.adapter.build_workspace_inspect_command(archive),
            "Workspace Inspect",
            output_widget=self.workspace_output,
        )

    def _run_command(self, command, label, output_widget=None, on_finish=None):
        if self.worker and self.worker.isRunning():
            QMessageBox.information(self, "Command Running", "A SentinelHunter operation is already running.")
            return
        self.current_license_issue = None
        self.current_command_label = label
        self.last_license_issue_code = ""
        target_widget = output_widget or self.log_output
        if output_widget:
            output_widget.clear()
        rendered = redact_command_for_display(command)
        self.log_output.append(f"$ {rendered}")
        if output_widget and output_widget is not self.log_output:
            output_widget.append(f"$ {rendered}")
        self.status_label.setText(f"{label} running...")
        self.progress.setRange(0, 0)
        self.worker = CommandWorker(command, self.adapter.cwd)
        self.on_worker_finished = on_finish
        self.worker.output.connect(lambda line: self._append_command_output(line, target_widget))
        self.worker.finished.connect(lambda code: self._command_finished(code, label))
        self.worker.start()

    def _append_command_output(self, line, target_widget):
        safe_line = redact_sensitive_text(line, env=os.environ)
        self.log_output.append(safe_line)
        if target_widget is not self.log_output:
            target_widget.append(safe_line)
        issue = classify_license_cli_output(safe_line)
        if issue is not None and issue.code != self.last_license_issue_code:
            self.current_license_issue = issue
            self.last_license_issue_code = issue.code
            friendly = f"[License] {issue.title}: {issue.message}"
            self.log_output.append(friendly)
            if target_widget is not self.log_output:
                target_widget.append(friendly)
            self.status_label.setText(friendly)

    def _command_finished(self, code, label):
        self.progress.setRange(0, 1)
        self.progress.setValue(1 if code == 0 else 0)
        status_message = gui_command_completion_message(label, code, self.current_license_issue)
        self.status_label.setText(status_message)
        self.log_output.append(f"[{label}] exit code {code}")
        if self.current_license_issue is not None and code != 0:
            self.log_output.append(f"[License] {status_message}")
        callback = self.on_worker_finished
        self.on_worker_finished = None
        if callback:
            callback(code)

    def _open_path(self, path):
        if not path:
            return
        target = Path(path)
        if not target.is_absolute():
            target = Path(self.adapter.cwd) / target
        if not target.exists():
            QMessageBox.information(self, "Open Path", f"Path not found:\n{target}")
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(target)))

    def _normalize_theme(self, theme_name):
        return theme_name if theme_name in THEME_PALETTES else DEFAULT_THEME

    def _load_theme(self):
        return self._normalize_theme(str(self.settings.value(THEME_SETTING_KEY, DEFAULT_THEME)))

    def _theme_changed(self):
        if not hasattr(self, "theme_combo"):
            return
        self._set_theme(self.theme_combo.currentData() or DEFAULT_THEME)

    def _set_theme(self, theme_name, persist=True):
        self.current_theme = self._normalize_theme(theme_name)
        if persist:
            self.settings.setValue(THEME_SETTING_KEY, self.current_theme)
            self.settings.sync()
        if hasattr(self, "theme_combo"):
            previous = self.theme_combo.blockSignals(True)
            self.theme_combo.setCurrentIndex(max(0, self.theme_combo.findData(self.current_theme)))
            self.theme_combo.blockSignals(previous)
        self._apply_theme()

    def _build_stylesheet(self, palette):
        p = palette
        return f"""
            QMainWindow, QWidget {{
                background: {p["app_bg"]};
                color: {p["text"]};
            }}
            QWidget {{
                outline: 0;
            }}
            #Header {{
                background: {p["surface"]};
                border: 1px solid {p["border"]};
                border-radius: 10px;
            }}
            #AppTitle {{
                color: {p["title"]};
                font-size: 22px;
                font-weight: 700;
                letter-spacing: 0.5px;
            }}
            #AppSubtitle, #HeaderContext, #PageSubtitle, #CardBody {{
                color: {p["muted"]};
            }}
            #HeaderContext {{
                line-height: 130%;
            }}
            #PageTitle {{
                color: {p["title"]};
                font-size: 18px;
                font-weight: 700;
            }}
            #HeroPanel {{
                background: {p["hero_bg"]};
                border: 1px solid {p["hero_border"]};
                border-radius: 12px;
            }}
            #HeroTitle {{
                color: {p["title"]};
                font-size: 17px;
                font-weight: 700;
            }}
            #StatusBadge {{
                background: {p["badge_bg"]};
                border: 1px solid {p["badge_border"]};
                border-radius: 10px;
                color: {p["accent"]};
                font-size: 8pt;
                font-weight: 700;
                letter-spacing: 0.6px;
                padding: 4px 9px;
            }}
            #FieldLabel {{
                color: {p["muted_strong"]};
                font-weight: 600;
                padding-right: 4px;
            }}
            QScrollArea#PageScroll {{
                border: 0;
                background: transparent;
            }}
            QScrollArea#PageScroll > QWidget > QWidget {{
                background: transparent;
            }}
            QTabWidget#SectionTabs::pane {{
                background: {p["surface"]};
                border: 1px solid {p["border_control"]};
                border-radius: 10px;
                padding: 8px;
            }}
            QTabWidget#SectionTabs::tab-bar {{
                left: 10px;
            }}
            QTabWidget#SectionTabs QTabBar::tab {{
                background: {p["surface_alt"]};
                border: 1px solid {p["border"]};
                border-bottom: 0;
                border-top-left-radius: 8px;
                border-top-right-radius: 8px;
                color: {p["muted_strong"]};
                padding: 8px 14px;
                margin-right: 4px;
            }}
            QTabWidget#SectionTabs QTabBar::tab:hover {{
                background: {p["surface_hover"]};
                color: {p["text"]};
                border-color: {p["border_hover"]};
            }}
            QTabWidget#SectionTabs QTabBar::tab:selected {{
                background: {p["surface_hover_strong"]};
                border-color: {p["border_focus"]};
                color: {p["title"]};
            }}
            QTabWidget#SectionTabs QTabBar::tab:focus {{
                border-color: {p["border_focus"]};
            }}
            QSplitter::handle {{
                background: {p["surface_alt"]};
                margin: 2px;
                border-radius: 3px;
            }}
            QSplitter::handle:hover {{
                background: {p["scroll_handle_hover"]};
            }}
            #Sidebar {{
                background: {p["surface_alt"]};
                border: 1px solid {p["border_soft"]};
                border-radius: 10px;
                padding: 8px;
            }}
            QListWidget::item {{
                border: 1px solid transparent;
                padding: 10px 10px;
                border-radius: 8px;
                color: {p["muted_strong"]};
            }}
            QListWidget::item:hover {{
                background: {p["surface_hover"]};
                border-color: {p["border_control"]};
                color: {p["text"]};
            }}
            QListWidget::item:selected {{
                background: {p["accent_dark"]};
                border-color: {p["border_accent"]};
                color: {p["title"]};
            }}
            QListWidget::item:selected:hover {{
                background: {p["accent_selected_hover"]};
                border-color: {p["border_focus"]};
            }}
            QListWidget:focus {{
                border-color: {p["border_focus"]};
            }}
            QGroupBox, #Card {{
                background: {p["surface"]};
                border: 1px solid {p["border"]};
                border-radius: 10px;
                margin-top: 12px;
                padding: 12px;
            }}
            QGroupBox::title {{
                subcontrol-origin: margin;
                left: 12px;
                padding: 0 4px;
                color: {p["accent"]};
                font-weight: 600;
            }}
            #CardTitle {{
                color: {p["title"]};
                font-weight: 700;
            }}
            #EmptyState {{
                background: {p["empty_bg"]};
                border: 1px dashed {p["empty_border"]};
                border-radius: 10px;
            }}
            #EmptyStateTitle {{
                color: {p["title"]};
                font-weight: 700;
            }}
            QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QTextEdit, QTableWidget {{
                background: {p["input_bg"]};
                border: 1px solid {p["border_control"]};
                border-radius: 6px;
                color: {p["text"]};
                padding: 6px;
                selection-background-color: {p["selection"]};
                selection-color: {p["selection_text"]};
            }}
            QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox {{
                min-height: 24px;
            }}
            QLineEdit:hover, QComboBox:hover, QSpinBox:hover, QDoubleSpinBox:hover, QTextEdit:hover {{
                border-color: {p["border_hover"]};
                background: {p["input_hover"]};
            }}
            QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus, QTextEdit:focus, QTableWidget:focus {{
                border-color: {p["border_focus"]};
                background: {p["input_focus"]};
            }}
            QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled, QDoubleSpinBox:disabled, QTextEdit:disabled {{
                color: {p["disabled"]};
                border-color: {p["border_soft"]};
                background: {p["input_disabled"]};
            }}
            QComboBox::drop-down {{
                border: 0;
                width: 28px;
            }}
            QComboBox QAbstractItemView {{
                background: {p["surface_alt"]};
                border: 1px solid {p["border_hover"]};
                color: {p["text"]};
                selection-background-color: {p["selection"]};
                outline: 0;
            }}
            QCheckBox {{
                spacing: 8px;
                color: {p["text"]};
            }}
            QCheckBox:hover {{
                color: {p["title"]};
            }}
            QCheckBox::indicator {{
                width: 16px;
                height: 16px;
                border: 1px solid {p["border_hover"]};
                border-radius: 4px;
                background: {p["input_bg"]};
            }}
            QCheckBox::indicator:hover {{
                border-color: {p["border_focus"]};
                background: {p["input_hover"]};
            }}
            QCheckBox::indicator:checked {{
                background: {p["accent"]};
                border-color: {p["border_focus"]};
            }}
            QTableWidget {{
                alternate-background-color: {p["surface_alt"]};
                gridline-color: {p["grid"]};
            }}
            QTableWidget::item {{
                padding: 6px;
                border: 0;
            }}
            QTableWidget::item:hover {{
                background: {p["surface_hover"]};
            }}
            QTableWidget::item:selected {{
                background: {p["accent_selected"]};
                color: {p["selection_text"]};
            }}
            QHeaderView::section {{
                background: {p["surface_soft"]};
                color: {p["text"]};
                border: 1px solid {p["border_control"]};
                padding: 8px;
                font-weight: 600;
            }}
            QHeaderView::section:hover {{
                background: {p["surface_hover_strong"]};
                border-color: {p["border_hover"]};
            }}
            QPushButton {{
                background: {p["button_bg"]};
                border: 1px solid {p["button_border"]};
                border-radius: 7px;
                color: {p["text"]};
                padding: 8px 13px;
            }}
            QPushButton:hover {{
                background: {p["surface_hover_strong"]};
                border-color: {p["button_hover_border"]};
                color: {p["title"]};
            }}
            QPushButton:pressed {{
                background: {p["surface_pressed"]};
                border-color: {p["button_pressed_border"]};
                padding-top: 9px;
                padding-bottom: 7px;
            }}
            QPushButton:focus {{
                border-color: {p["border_focus"]};
            }}
            QPushButton:disabled {{
                background: {p["surface_alt"]};
                border-color: {p["border_soft"]};
                color: {p["disabled"]};
            }}
            #PrimaryButton {{
                background: {p["accent"]};
                border-color: {p["border_accent"]};
                color: {p["selection_text"]};
                font-weight: 700;
            }}
            #PrimaryButton:hover {{
                background: {p["accent_hover"]};
                border-color: {p["border_focus"]};
            }}
            #PrimaryButton:pressed {{
                background: {p["accent_pressed"]};
                border-color: {p["border_accent"]};
            }}
            QScrollBar:vertical {{
                background: {p["input_bg"]};
                border: 1px solid {p["border_soft"]};
                border-radius: 6px;
                width: 13px;
                margin: 0;
            }}
            QScrollBar::handle:vertical {{
                background: {p["scroll_handle"]};
                border-radius: 5px;
                min-height: 32px;
            }}
            QScrollBar::handle:vertical:hover {{
                background: {p["scroll_handle_hover"]};
            }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
                height: 0;
            }}
            QScrollBar:horizontal {{
                background: {p["input_bg"]};
                border: 1px solid {p["border_soft"]};
                border-radius: 6px;
                height: 13px;
                margin: 0;
            }}
            QScrollBar::handle:horizontal {{
                background: {p["scroll_handle"]};
                border-radius: 5px;
                min-width: 32px;
            }}
            QScrollBar::handle:horizontal:hover {{
                background: {p["scroll_handle_hover"]};
            }}
            QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
                width: 0;
            }}
            QProgressBar {{
                border: 1px solid {p["border_control"]};
                border-radius: 6px;
                background: {p["input_bg"]};
                text-align: center;
            }}
            QProgressBar::chunk {{
                background: {p["accent"]};
                border-radius: 6px;
            }}
            #LogOutput {{
                font-family: Consolas, monospace;
                font-size: 9pt;
            }}
            """

    def _apply_theme(self):
        QApplication.instance().setFont(QFont("Segoe UI", 9))
        self.setStyleSheet(self._build_stylesheet(THEME_PALETTES[self.current_theme]))


def _bool_or_none(value):
    if value == "true":
        return True
    if value == "false":
        return False
    return None


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--cli-backend":
        from core.scanner import main as scanner_main

        sys.argv = ["sentinelhunter", *sys.argv[2:]]
        return scanner_main()

    if QT_IMPORT_ERROR is not None:
        print("SentinelHunter Desktop requires PySide6.")
        print("Install GUI dependencies with: python -m pip install -r requirements-gui.txt")
        print(f"Import error: {QT_IMPORT_ERROR}")
        return 1

    app = QApplication(sys.argv)
    app.setApplicationName(APP_TITLE)
    window = SentinelHunterWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
