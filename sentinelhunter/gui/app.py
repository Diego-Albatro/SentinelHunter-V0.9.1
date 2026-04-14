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
    from PySide6.QtCore import QDateTime, QThread, Qt, QUrl, Signal
    from PySide6.QtGui import QDesktopServices, QFont
    from PySide6.QtWidgets import (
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
)


APP_TITLE = "SentinelHunter Desktop"
NAV_ITEMS = [
    ("Dashboard", "Operational overview and quick actions"),
    ("New Scan", "Workflow-first scan launcher"),
    ("Reports", "Review generated report artifacts"),
    ("Delivery Bundles", "Inspect client-delivery packages"),
    ("Runs / Registry", "Product run history and artifacts"),
    ("Workspace", "Portable workspace export/import"),
    ("Licenses", "Access, tester, dev, and paid keys"),
    ("Settings", "Paths, package notes, and defaults"),
]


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
        self.worker = None
        self.on_worker_finished = None
        self.setWindowTitle(APP_TITLE)
        self.resize(1380, 860)
        self.setMinimumSize(1040, 680)

        self._build_shell()
        self._apply_theme()
        self._refresh_reports()
        self._refresh_runs_table()
        self._refresh_scan_preview()

    def _build_shell(self):
        root = QWidget()
        root_layout = QVBoxLayout(root)
        root_layout.setContentsMargins(14, 12, 14, 12)
        root_layout.setSpacing(10)

        root_layout.addWidget(self._header())

        vertical_splitter = QSplitter(Qt.Vertical)
        horizontal_splitter = QSplitter(Qt.Horizontal)

        self.nav = QListWidget()
        self.nav.setObjectName("Sidebar")
        self.nav.setFixedWidth(245)
        for title, subtitle in NAV_ITEMS:
            item = QListWidgetItem(f"{title}\n{subtitle}")
            item.setData(Qt.UserRole, title)
            self.nav.addItem(item)
        self.nav.currentRowChanged.connect(self._set_page)

        self.stack = QStackedWidget()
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
        horizontal_splitter.setStretchFactor(1, 1)

        self.log_output = QTextEdit()
        self.log_output.setObjectName("LogOutput")
        self.log_output.setReadOnly(True)
        self.log_output.setMinimumHeight(170)
        log_panel = QGroupBox("Runtime Log")
        log_layout = QVBoxLayout(log_panel)
        log_layout.addWidget(self.log_output)

        vertical_splitter.addWidget(horizontal_splitter)
        vertical_splitter.addWidget(log_panel)
        vertical_splitter.setStretchFactor(0, 4)
        vertical_splitter.setStretchFactor(1, 1)

        root_layout.addWidget(vertical_splitter, 1)

        self.status_label = QLabel("Ready")
        self.progress = QProgressBar()
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        self.progress.setMaximumWidth(220)
        footer = QHBoxLayout()
        footer.addWidget(self.status_label, 1)
        footer.addWidget(self.progress)
        root_layout.addLayout(footer)

        self.setCentralWidget(root)
        self.nav.setCurrentRow(0)

    def _header(self):
        frame = QFrame()
        frame.setObjectName("Header")
        layout = QHBoxLayout(frame)
        layout.setContentsMargins(16, 12, 16, 12)

        title_box = QVBoxLayout()
        title = QLabel("SentinelHunter")
        title.setObjectName("AppTitle")
        subtitle = QLabel("API broken-access-control validation, delivery packaging, and product operations")
        subtitle.setObjectName("AppSubtitle")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)

        self.header_context = QLabel("Backend: existing SentinelHunter CLI")
        self.header_context.setObjectName("HeaderContext")

        layout.addLayout(title_box, 1)
        layout.addWidget(self.header_context)
        return frame

    def _dashboard_page(self):
        page = self._page("Dashboard", "Command-center view for common operator actions.")
        layout = page.layout()

        grid = QGridLayout()
        cards = [
            ("Workflow Coverage", "Scan, bounty, client delivery, manifest, and advanced custom workflows."),
            ("Delivery Layer", "Reports, bundles, handoff metadata, registry entries, and workspace exports."),
            ("Access Context", "Tester, dev, and paid/private license actions are available from the Licenses page."),
            ("Backend Strategy", "GUI actions call the existing CLI to preserve engine behavior and compatibility."),
        ]
        for index, (title, body) in enumerate(cards):
            grid.addWidget(self._card(title, body), index // 2, index % 2)
        layout.addLayout(grid)

        actions = QHBoxLayout()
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
        layout.addLayout(actions)
        layout.addStretch()
        return page

    def _page(self, title, subtitle):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(18, 18, 18, 18)
        heading = QLabel(title)
        heading.setObjectName("PageTitle")
        sub = QLabel(subtitle)
        sub.setObjectName("PageSubtitle")
        layout.addWidget(heading)
        layout.addWidget(sub)
        return page

    def _card(self, title, body):
        frame = QFrame()
        frame.setObjectName("Card")
        frame.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        layout = QVBoxLayout(frame)
        heading = QLabel(title)
        heading.setObjectName("CardTitle")
        text = QLabel(body)
        text.setWordWrap(True)
        text.setObjectName("CardBody")
        layout.addWidget(heading)
        layout.addWidget(text)
        return frame

    def _path_row(self, form, label, placeholder, file_mode=False, directory=False):
        edit = QLineEdit()
        edit.setPlaceholderText(placeholder)
        if placeholder and placeholder != "delivery_bundles/sentinelhunter_<scan_id>":
            edit.setText(placeholder)
        browse = QPushButton("Browse")
        browse.clicked.connect(lambda: self._browse_path(edit, file_mode=file_mode, directory=directory))
        row = QHBoxLayout()
        row.addWidget(edit, 1)
        row.addWidget(browse)
        form.addRow(label, row)
        return edit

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

    def _new_scan_page(self):
        page = self._page("New Scan", "Workflow-first launcher over the existing scan command.")
        layout = page.layout()

        container = QWidget()
        form = QFormLayout(container)
        form.setLabelAlignment(Qt.AlignRight)
        form.setFieldGrowthPolicy(QFormLayout.AllNonFixedFieldsGrow)

        self.workflow_combo = QComboBox()
        for key, defaults in WORKFLOW_DEFAULTS.items():
            self.workflow_combo.addItem(defaults["label"], key)
        self.workflow_combo.currentIndexChanged.connect(self._apply_workflow_defaults)
        form.addRow("Workflow", self.workflow_combo)

        self.target_edit = QLineEdit()
        self.target_edit.setPlaceholderText("https://api.example.com/v1/users/123")
        form.addRow("Target URL", self.target_edit)

        self.config_edit = self._path_row(form, "Scan config", "JSON config path", file_mode=True)
        self.config_edit.clear()
        self.manifest_edit = self._path_row(form, "Engagement manifest", "Manifest JSON path", file_mode=True)
        self.manifest_edit.clear()

        self.mode_combo = QComboBox()
        self.mode_combo.addItems(["quick", "balanced", "deep"])
        form.addRow("Mode", self.mode_combo)

        self.max_urls_spin = QSpinBox()
        self.max_urls_spin.setRange(1, 500)
        form.addRow("URL limit", self.max_urls_spin)

        self.no_crawl_check = QCheckBox("Exact target only / no crawl")
        self.safe_check = QCheckBox("Real-target-safe guardrails")
        self.bounty_check = QCheckBox("Bounty Mode")
        safety_row = QHBoxLayout()
        safety_row.addWidget(self.no_crawl_check)
        safety_row.addWidget(self.safe_check)
        safety_row.addWidget(self.bounty_check)
        safety_row.addStretch()
        form.addRow("Safety", safety_row)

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
        self.service_tags_edit.setPlaceholderText("client-handoff,bola,api-security")
        form.addRow("Service tags", self.service_tags_edit)

        self.auth_header_edit = QLineEdit()
        self.auth_header_edit.setPlaceholderText("Authorization: Bearer <TOKEN>")
        form.addRow("Auth header", self.auth_header_edit)

        self.auth_cookie_edit = QLineEdit()
        self.auth_cookie_edit.setPlaceholderText("session=<COOKIE>; csrf=<TOKEN>")
        form.addRow("Auth cookie", self.auth_cookie_edit)

        self.auth_label_edit = QLineEdit()
        self.auth_label_edit.setPlaceholderText("User A / User B / Operator")
        form.addRow("Auth label", self.auth_label_edit)

        self.bounty_header_edit = QLineEdit()
        self.bounty_header_edit.setPlaceholderText("X-HackerOne-Research: <username>")
        form.addRow("Bounty header", self.bounty_header_edit)

        self.bounty_scope_edit = QLineEdit()
        self.bounty_scope_edit.setPlaceholderText("api.example.com,*.example.com")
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
        self.scan_preview.setMinimumHeight(104)
        form.addRow("Run summary", self.scan_preview)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(container)
        layout.addWidget(scroll, 1)

        actions = QHBoxLayout()
        start_button = QPushButton("Start Scan")
        start_button.setObjectName("PrimaryButton")
        start_button.clicked.connect(self._start_scan)
        preview_button = QPushButton("Refresh Preview")
        preview_button.clicked.connect(self._refresh_scan_preview)
        open_json = QPushButton("Open Latest JSON")
        open_json.clicked.connect(lambda: self._open_latest_report("json"))
        open_html = QPushButton("Open Latest HTML")
        open_html.clicked.connect(lambda: self._open_latest_report("html"))
        open_folder = QPushButton("Open Reports Folder")
        open_folder.clicked.connect(lambda: self._open_path(self.out_dir_edit.text() or "reports"))
        for button in (start_button, preview_button, open_json, open_html, open_folder):
            actions.addWidget(button)
        actions.addStretch()
        layout.addLayout(actions)

        self._connect_scan_preview_signals()
        self._apply_workflow_defaults()
        return page

    def _reports_page(self):
        page = self._page("Reports", "Open generated JSON and HTML artifacts.")
        layout = page.layout()
        toolbar = QHBoxLayout()
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self._refresh_reports)
        open_selected = QPushButton("Open Selected")
        open_selected.clicked.connect(self._open_selected_report)
        open_folder = QPushButton("Open Reports Folder")
        open_folder.clicked.connect(lambda: self._open_path("reports"))
        toolbar.addWidget(refresh)
        toolbar.addWidget(open_selected)
        toolbar.addWidget(open_folder)
        toolbar.addStretch()
        layout.addLayout(toolbar)

        self.reports_table = QTableWidget(0, 4)
        self.reports_table.setHorizontalHeaderLabels(["Type", "File", "Modified", "Path"])
        self.reports_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.reports_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.reports_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.reports_table.doubleClicked.connect(self._open_selected_report)
        layout.addWidget(self.reports_table, 1)
        return page

    def _bundles_page(self):
        page = self._page("Delivery Bundles", "Inspect service delivery packages without leaving the desktop app.")
        layout = page.layout()
        form_box = QGroupBox("Bundle Inspector")
        form = QFormLayout(form_box)
        self.bundle_path_edit = self._path_row(form, "Bundle path", "delivery_bundles/sentinelhunter_<scan_id>", directory=True)
        actions = QHBoxLayout()
        inspect = QPushButton("Inspect Bundle")
        inspect.clicked.connect(self._inspect_bundle)
        open_folder = QPushButton("Open Bundle Folder")
        open_folder.clicked.connect(lambda: self._open_path(self.bundle_path_edit.text()))
        actions.addWidget(inspect)
        actions.addWidget(open_folder)
        actions.addStretch()
        form.addRow("", actions)
        layout.addWidget(form_box)

        self.bundle_output = QTextEdit()
        self.bundle_output.setReadOnly(True)
        layout.addWidget(self.bundle_output, 1)
        return page

    def _runs_page(self):
        page = self._page("Runs / Registry", "Browse saved run records and primary artifacts.")
        layout = page.layout()

        filters = QGroupBox("Filters")
        form = QFormLayout(filters)
        self.runs_registry_edit = self._path_row(form, "Registry", ".sentinelhunter/run_registry.json", file_mode=True)
        self.runs_review_edit = QLineEdit()
        self.runs_review_edit.setPlaceholderText("internal_review / approved_for_client / on_hold")
        form.addRow("Review state", self.runs_review_edit)
        self.runs_preset_edit = QLineEdit()
        form.addRow("Preset", self.runs_preset_edit)
        self.runs_target_edit = QLineEdit()
        form.addRow("Target contains", self.runs_target_edit)
        self.runs_delivery_combo = QComboBox()
        self.runs_delivery_combo.addItems(["", "true", "false"])
        form.addRow("Delivery ready", self.runs_delivery_combo)
        layout.addWidget(filters)

        toolbar = QHBoxLayout()
        refresh = QPushButton("Refresh Runs")
        refresh.clicked.connect(self._refresh_runs_table)
        detail = QPushButton("Show Detail")
        detail.clicked.connect(self._show_selected_run_detail)
        artifact = QPushButton("Open Primary Artifact")
        artifact.clicked.connect(self._open_selected_run_artifact)
        profiles = QPushButton("List Product Profiles")
        profiles.clicked.connect(self._list_product_profiles)
        for button in (refresh, detail, artifact, profiles):
            toolbar.addWidget(button)
        toolbar.addStretch()
        layout.addLayout(toolbar)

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
        self.runs_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.runs_table.horizontalHeader().setSectionResizeMode(7, QHeaderView.Stretch)
        self.runs_table.setSelectionBehavior(QTableWidget.SelectRows)
        layout.addWidget(self.runs_table, 1)

        self.run_detail_output = QTextEdit()
        self.run_detail_output.setReadOnly(True)
        self.run_detail_output.setMinimumHeight(150)
        layout.addWidget(self.run_detail_output)
        return page

    def _workspace_page(self):
        page = self._page("Workspace", "Export, import, and inspect portable workspaces.")
        layout = page.layout()

        export_box = QGroupBox("Export Workspace")
        export_form = QFormLayout(export_box)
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
        export_form.addRow("", export_action)
        layout.addWidget(export_box)

        import_box = QGroupBox("Import / Inspect Workspace")
        import_form = QFormLayout(import_box)
        self.workspace_import_archive = self._path_row(import_form, "Archive", ".sentinelhunter/workspace_export.zip", file_mode=True)
        self.workspace_destination_edit = self._path_row(import_form, "Destination", "imported_workspaces", directory=True)
        self.workspace_import_registry = self._path_row(import_form, "Destination registry", ".sentinelhunter/run_registry.json", file_mode=True)
        import_actions = QHBoxLayout()
        inspect = QPushButton("Inspect Workspace")
        inspect.clicked.connect(self._workspace_inspect)
        import_button = QPushButton("Import Workspace")
        import_button.clicked.connect(self._workspace_import)
        import_actions.addWidget(inspect)
        import_actions.addWidget(import_button)
        import_actions.addStretch()
        import_form.addRow("", import_actions)
        layout.addWidget(import_box)

        self.workspace_output = QTextEdit()
        self.workspace_output.setReadOnly(True)
        layout.addWidget(self.workspace_output, 1)
        return page

    def _licenses_page(self):
        page = self._page("Licenses", "Check access context, activate keys, and issue tester/dev/paid keys.")
        layout = page.layout()

        status_actions = QHBoxLayout()
        status = QPushButton("Refresh License Status")
        status.clicked.connect(self._license_status)
        status_actions.addWidget(status)
        status_actions.addStretch()
        layout.addLayout(status_actions)

        activate_box = QGroupBox("Activate License")
        activate_form = QFormLayout(activate_box)
        self.license_key_edit = QLineEdit()
        self.license_key_edit.setEchoMode(QLineEdit.Password)
        self.license_key_edit.setPlaceholderText("SHLK1.<payload>.<signature>")
        activate_form.addRow("License key", self.license_key_edit)
        activate_button = QPushButton("Activate")
        activate_button.clicked.connect(self._license_activate)
        activate_form.addRow("", activate_button)
        layout.addWidget(activate_box)

        issue_box = QGroupBox("Issue Offline Key")
        issue_form = QFormLayout(issue_box)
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
        issue_button = QPushButton("Issue Key")
        issue_button.clicked.connect(self._license_issue)
        issue_form.addRow("", issue_button)
        layout.addWidget(issue_box)

        self.license_output = QTextEdit()
        self.license_output.setReadOnly(True)
        layout.addWidget(self.license_output, 1)
        return page

    def _settings_page(self):
        page = self._page("Settings", "Runtime paths and package notes.")
        layout = page.layout()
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
        actions.addWidget(open_docs)
        actions.addStretch()
        layout.addLayout(actions)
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
            subprocess.list2cmdline(command),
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
        target_widget = output_widget or self.log_output
        if output_widget:
            output_widget.clear()
        rendered = subprocess.list2cmdline(command)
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
        self.log_output.append(line)
        if target_widget is not self.log_output:
            target_widget.append(line)

    def _command_finished(self, code, label):
        self.progress.setRange(0, 1)
        self.progress.setValue(1 if code == 0 else 0)
        self.status_label.setText(f"{label} finished with exit code {code}")
        self.log_output.append(f"[{label}] exit code {code}")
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

    def _apply_theme(self):
        QApplication.instance().setFont(QFont("Segoe UI", 9))
        self.setStyleSheet(
            """
            QMainWindow, QWidget {
                background: #10151d;
                color: #d8e2ef;
            }
            #Header {
                background: #141c26;
                border: 1px solid #273244;
                border-radius: 10px;
            }
            #AppTitle {
                color: #f3f7fb;
                font-size: 22px;
                font-weight: 700;
                letter-spacing: 0.5px;
            }
            #AppSubtitle, #HeaderContext, #PageSubtitle, #CardBody {
                color: #91a3b8;
            }
            #PageTitle {
                color: #f3f7fb;
                font-size: 18px;
                font-weight: 700;
            }
            #Sidebar {
                background: #121923;
                border: 1px solid #253244;
                border-radius: 10px;
                padding: 6px;
            }
            QListWidget::item {
                padding: 10px 8px;
                border-radius: 8px;
                color: #b9c7d9;
            }
            QListWidget::item:selected {
                background: #1c6f86;
                color: #ffffff;
            }
            QGroupBox, #Card {
                background: #141c26;
                border: 1px solid #273244;
                border-radius: 10px;
                margin-top: 12px;
                padding: 10px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 12px;
                padding: 0 4px;
                color: #a9d6df;
                font-weight: 600;
            }
            #CardTitle {
                color: #f3f7fb;
                font-weight: 700;
            }
            QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QTextEdit, QTableWidget {
                background: #0c1118;
                border: 1px solid #2b3a4e;
                border-radius: 6px;
                color: #e4edf7;
                padding: 6px;
                selection-background-color: #1f7f9a;
            }
            QHeaderView::section {
                background: #172231;
                color: #d8e2ef;
                border: 1px solid #2b3a4e;
                padding: 6px;
            }
            QPushButton {
                background: #1a2a3a;
                border: 1px solid #31506b;
                border-radius: 7px;
                color: #e4edf7;
                padding: 7px 12px;
            }
            QPushButton:hover {
                background: #23384c;
                border-color: #3d6f8c;
            }
            #PrimaryButton {
                background: #1f7f9a;
                border-color: #37a7c3;
                color: #ffffff;
                font-weight: 700;
            }
            QProgressBar {
                border: 1px solid #2b3a4e;
                border-radius: 6px;
                background: #0c1118;
                text-align: center;
            }
            QProgressBar::chunk {
                background: #1f7f9a;
                border-radius: 6px;
            }
            #LogOutput {
                font-family: Consolas, monospace;
                font-size: 9pt;
            }
            """
        )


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
