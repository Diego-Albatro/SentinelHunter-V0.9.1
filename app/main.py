from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional
from urllib.parse import urlparse, urlunparse

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field


SUPPORTED_SCAN_MODES = {"quick", "balanced", "deep"}
SCAN_STATUSES = {"queued", "running", "completed", "failed"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


def parse_utc_datetime(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


@dataclass(frozen=True)
class Settings:
    database_path: Path
    storage_root: Path
    jwt_secret: str
    project_root: Path
    jwt_issuer: str = "sentinelhunter"
    jwt_exp_minutes: int = 24 * 60
    scanner_timeout_seconds: int = 60 * 60
    worker_poll_interval_seconds: float = 5.0
    worker_recover_after_seconds: int = 6 * 60 * 60
    free_scan_limit: int = 5
    pro_scan_limit: int = 100
    scan_creation_throttle_seconds: float = 5.0
    user_max_running_scans: int = 2
    global_max_running_scans: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "database_path", Path(self.database_path))
        object.__setattr__(self, "storage_root", Path(self.storage_root))
        object.__setattr__(self, "project_root", Path(self.project_root))

    @classmethod
    def from_env(cls) -> "Settings":
        project_root = Path(__file__).resolve().parents[1]
        return cls(
            database_path=Path(
                os.getenv(
                    "SENTINELHUNTER_APP_DB",
                    str(project_root / ".sentinelhunter" / "saas" / "sentinelhunter_saas.db"),
                )
            ),
            storage_root=Path(
                os.getenv(
                    "SENTINELHUNTER_APP_STORAGE",
                    str(project_root / ".sentinelhunter" / "saas" / "reports"),
                )
            ),
            jwt_secret=os.getenv("SENTINELHUNTER_JWT_SECRET", "change-me-local-dev-secret"),
            project_root=project_root,
            jwt_exp_minutes=env_int("SENTINELHUNTER_JWT_EXP_MINUTES", 24 * 60),
            scanner_timeout_seconds=env_int("SENTINELHUNTER_SCANNER_TIMEOUT_SECONDS", 60 * 60),
            worker_poll_interval_seconds=max(
                0.1,
                env_float("SENTINELHUNTER_WORKER_POLL_INTERVAL_SECONDS", 5.0),
            ),
            worker_recover_after_seconds=max(
                0,
                env_int("SENTINELHUNTER_WORKER_RECOVER_AFTER_SECONDS", 6 * 60 * 60),
            ),
            free_scan_limit=max(0, env_int("SENTINELHUNTER_FREE_SCAN_LIMIT", 5)),
            pro_scan_limit=max(1, env_int("SENTINELHUNTER_PRO_SCAN_LIMIT", 100)),
            scan_creation_throttle_seconds=max(
                0.0,
                env_float("SENTINELHUNTER_SCAN_CREATE_THROTTLE_SECONDS", 5.0),
            ),
            user_max_running_scans=max(
                0,
                env_int("SENTINELHUNTER_USER_MAX_RUNNING_SCANS", 2),
            ),
            global_max_running_scans=max(
                0,
                env_int("SENTINELHUNTER_GLOBAL_MAX_RUNNING_SCANS", 0),
            ),
        )


@dataclass(frozen=True)
class User:
    user_id: str
    email: str
    password_hash: str
    created_at: str
    plan_type: str
    scans_used: int
    scans_limit: int
    last_scan_created_at: Optional[str]


@dataclass(frozen=True)
class Scan:
    scan_id: str
    user_id: str
    target: str
    requested_mode: str
    effective_mode: str
    max_urls: Optional[int]
    crawl_enabled: bool
    exact_target_only: bool
    status: str
    created_at: str
    started_at: Optional[str]
    completed_at: Optional[str]
    report_json_path: Optional[str]
    report_html_path: Optional[str]
    error_message: Optional[str]
    scanner_scan_id: Optional[str]


@dataclass(frozen=True)
class ReportMetadata:
    scan_id: str
    summary_total: int
    summary_by_severity: Dict[str, int]
    summary_by_type: Dict[str, int]
    validated_findings: int
    validated_auth_findings: int
    delivery_ready: bool
    created_at: str
    json_path: str
    html_path: str


@dataclass(frozen=True)
class ScannerRunResult:
    json_path: Path
    html_path: Path
    scanner_scan_id: Optional[str]
    summary: Dict[str, Any]


class DuplicateUserError(Exception):
    pass


class ScanLimitReachedError(Exception):
    pass


class ScanCreationThrottledError(Exception):
    def __init__(self, retry_after_seconds: float) -> None:
        super().__init__("Scan creation is throttled")
        self.retry_after_seconds = retry_after_seconds


class ScannerRunError(Exception):
    pass


class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=8, max_length=1024)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=1024)


class ScanCreateRequest(BaseModel):
    target: str = Field(..., min_length=8, max_length=2048)
    requested_mode: str = Field("quick", min_length=3, max_length=20)
    max_urls: Optional[int] = Field(default=None, ge=1, le=200)
    crawl_enabled: bool = True
    exact_target_only: bool = False


class AppDatabase:
    def __init__(
        self,
        path: Path,
        free_scan_limit: int = 5,
        pro_scan_limit: int = 100,
        scan_creation_throttle_seconds: float = 5.0,
        user_max_running_scans: int = 2,
        global_max_running_scans: int = 0,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.free_scan_limit = int(free_scan_limit)
        self.pro_scan_limit = int(pro_scan_limit)
        self.scan_creation_throttle_seconds = float(scan_creation_throttle_seconds)
        self.user_max_running_scans = int(user_max_running_scans)
        self.global_max_running_scans = int(global_max_running_scans)

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def initialize(self) -> None:
        with self.connection() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    plan_type TEXT NOT NULL DEFAULT 'free',
                    scans_used INTEGER NOT NULL DEFAULT 0,
                    scans_limit INTEGER NOT NULL DEFAULT 5,
                    last_scan_created_at TEXT
                )
                """
            )
            self._ensure_user_plan_columns(conn)
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    requested_mode TEXT NOT NULL,
                    effective_mode TEXT NOT NULL,
                    max_urls INTEGER,
                    crawl_enabled INTEGER NOT NULL,
                    exact_target_only INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    completed_at TEXT,
                    report_json_path TEXT,
                    report_html_path TEXT,
                    error_message TEXT,
                    scanner_scan_id TEXT,
                    FOREIGN KEY (user_id) REFERENCES users(user_id)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS reports (
                    scan_id TEXT PRIMARY KEY,
                    summary_total INTEGER NOT NULL,
                    summary_by_severity TEXT NOT NULL,
                    summary_by_type TEXT NOT NULL,
                    validated_findings INTEGER NOT NULL,
                    validated_auth_findings INTEGER NOT NULL,
                    delivery_ready INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    json_path TEXT NOT NULL,
                    html_path TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scans(user_id, created_at)")

    def _ensure_user_plan_columns(self, conn: sqlite3.Connection) -> None:
        rows = conn.execute("PRAGMA table_info(users)").fetchall()
        columns = {row["name"] for row in rows}
        if "plan_type" not in columns:
            conn.execute("ALTER TABLE users ADD COLUMN plan_type TEXT NOT NULL DEFAULT 'free'")
        if "scans_used" not in columns:
            conn.execute("ALTER TABLE users ADD COLUMN scans_used INTEGER NOT NULL DEFAULT 0")
        if "scans_limit" not in columns:
            conn.execute(
                "ALTER TABLE users ADD COLUMN scans_limit INTEGER NOT NULL DEFAULT 5"
            )
            conn.execute("UPDATE users SET scans_limit = ? WHERE plan_type = ?", (self.free_scan_limit, "free"))
        if "last_scan_created_at" not in columns:
            conn.execute("ALTER TABLE users ADD COLUMN last_scan_created_at TEXT")

    def create_user(self, email: str, password_hash: str) -> User:
        user = User(
            user_id=str(uuid.uuid4()),
            email=email,
            password_hash=password_hash,
            created_at=utc_now(),
            plan_type="free",
            scans_used=0,
            scans_limit=self.free_scan_limit,
            last_scan_created_at=None,
        )
        try:
            with self.connection() as conn:
                conn.execute(
                    """
                    INSERT INTO users (
                        user_id, email, password_hash, created_at,
                        plan_type, scans_used, scans_limit, last_scan_created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user.user_id,
                        user.email,
                        user.password_hash,
                        user.created_at,
                        user.plan_type,
                        user.scans_used,
                        user.scans_limit,
                        user.last_scan_created_at,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise DuplicateUserError from exc
        return user

    def get_user_by_email(self, email: str) -> Optional[User]:
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        return self._user_from_row(row)

    def get_user_by_id(self, user_id: str) -> Optional[User]:
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return self._user_from_row(row)

    def create_scan(
        self,
        user_id: str,
        target: str,
        requested_mode: str,
        effective_mode: str,
        max_urls: Optional[int],
        crawl_enabled: bool,
        exact_target_only: bool,
    ) -> Scan:
        created_at = utc_now()
        scan = Scan(
            scan_id=str(uuid.uuid4()),
            user_id=user_id,
            target=target,
            requested_mode=requested_mode,
            effective_mode=effective_mode,
            max_urls=max_urls,
            crawl_enabled=crawl_enabled,
            exact_target_only=exact_target_only,
            status="queued",
            created_at=created_at,
            started_at=None,
            completed_at=None,
            report_json_path=None,
            report_html_path=None,
            error_message=None,
            scanner_scan_id=None,
        )
        with self.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            user_row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
            if user_row is None:
                raise ValueError("User not found")

            scans_used = int(user_row["scans_used"] or 0)
            scans_limit = int(user_row["scans_limit"] or 0)
            if scans_used >= scans_limit:
                raise ScanLimitReachedError

            last_created = parse_utc_datetime(user_row["last_scan_created_at"])
            if last_created is not None and self.scan_creation_throttle_seconds > 0:
                elapsed = (datetime.now(timezone.utc) - last_created).total_seconds()
                if elapsed < self.scan_creation_throttle_seconds:
                    raise ScanCreationThrottledError(self.scan_creation_throttle_seconds - elapsed)

            conn.execute(
                """
                INSERT INTO scans (
                    scan_id, user_id, target, requested_mode, effective_mode,
                    max_urls, crawl_enabled, exact_target_only, status, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan.scan_id,
                    scan.user_id,
                    scan.target,
                    scan.requested_mode,
                    scan.effective_mode,
                    scan.max_urls,
                    int(scan.crawl_enabled),
                    int(scan.exact_target_only),
                    scan.status,
                    scan.created_at,
                ),
            )
            conn.execute(
                """
                UPDATE users
                SET scans_used = scans_used + 1, last_scan_created_at = ?
                WHERE user_id = ?
                """,
                (created_at, user_id),
            )
        return scan

    def upgrade_user_to_pro(self, user_id: str) -> Optional[User]:
        with self.connection() as conn:
            conn.execute(
                """
                UPDATE users
                SET plan_type = ?, scans_limit = ?
                WHERE user_id = ?
                """,
                ("pro", self.pro_scan_limit, user_id),
            )
            row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return self._user_from_row(row)

    def list_scans_for_user(self, user_id: str) -> List[Scan]:
        with self.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM scans WHERE user_id = ? ORDER BY created_at DESC",
                (user_id,),
            ).fetchall()
        return [self._scan_from_row(row) for row in rows]

    def get_scan(self, scan_id: str) -> Optional[Scan]:
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        return self._scan_from_row(row)

    def get_scan_for_user(self, scan_id: str, user_id: str) -> Optional[Scan]:
        with self.connection() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE scan_id = ? AND user_id = ?",
                (scan_id, user_id),
            ).fetchone()
        return self._scan_from_row(row)

    def mark_scan_running(self, scan_id: str) -> None:
        with self.connection() as conn:
            conn.execute(
                "UPDATE scans SET status = ?, started_at = ?, error_message = NULL WHERE scan_id = ?",
                ("running", utc_now(), scan_id),
            )

    def claim_next_queued_scan(self) -> Optional[Scan]:
        with self.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if self.global_max_running_scans > 0:
                running_count = conn.execute(
                    "SELECT COUNT(*) AS count FROM scans WHERE status = ?",
                    ("running",),
                ).fetchone()
                if int(running_count["count"] or 0) >= self.global_max_running_scans:
                    return None

            row = conn.execute(
                """
                SELECT candidate.scan_id
                FROM scans AS candidate
                WHERE candidate.status = ?
                  AND (
                    ? <= 0 OR (
                      SELECT COUNT(*)
                      FROM scans AS running_for_user
                      WHERE running_for_user.user_id = candidate.user_id
                        AND running_for_user.status = ?
                    ) < ?
                  )
                ORDER BY
                  (
                    SELECT MIN(user_queue.created_at)
                    FROM scans AS user_queue
                    WHERE user_queue.user_id = candidate.user_id
                      AND user_queue.status = ?
                  ) ASC,
                  candidate.created_at ASC
                LIMIT 1
                """,
                (
                    "queued",
                    self.user_max_running_scans,
                    "running",
                    self.user_max_running_scans,
                    "queued",
                ),
            ).fetchone()
            if row is None:
                return None

            started_at = utc_now()
            cursor = conn.execute(
                """
                UPDATE scans
                SET status = ?, started_at = ?, completed_at = NULL, error_message = NULL
                WHERE scan_id = ? AND status = ?
                """,
                ("running", started_at, row["scan_id"], "queued"),
            )
            if cursor.rowcount != 1:
                return None
            claimed = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (row["scan_id"],)).fetchone()
        return self._scan_from_row(claimed)

    def count_running_scans(self, user_id: Optional[str] = None) -> int:
        with self.connection() as conn:
            if user_id is None:
                row = conn.execute(
                    "SELECT COUNT(*) AS count FROM scans WHERE status = ?",
                    ("running",),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT COUNT(*) AS count FROM scans WHERE status = ? AND user_id = ?",
                    ("running", user_id),
                ).fetchone()
        return int(row["count"] or 0)

    def mark_scan_completed(
        self,
        scan_id: str,
        json_path: Path,
        html_path: Path,
        scanner_scan_id: Optional[str],
        summary: Dict[str, Any],
    ) -> None:
        created_at = utc_now()
        by_severity = summary.get("by_severity") if isinstance(summary.get("by_severity"), dict) else {}
        by_type = summary.get("by_type") if isinstance(summary.get("by_type"), dict) else {}
        with self.connection() as conn:
            conn.execute(
                """
                UPDATE scans
                SET status = ?, completed_at = ?, report_json_path = ?, report_html_path = ?,
                    error_message = NULL, scanner_scan_id = ?
                WHERE scan_id = ?
                """,
                ("completed", created_at, str(json_path), str(html_path), scanner_scan_id, scan_id),
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO reports (
                    scan_id, summary_total, summary_by_severity, summary_by_type,
                    validated_findings, validated_auth_findings, delivery_ready,
                    created_at, json_path, html_path
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    int(summary.get("total") or 0),
                    json.dumps(by_severity, sort_keys=True),
                    json.dumps(by_type, sort_keys=True),
                    int(summary.get("validated_findings") or 0),
                    int(summary.get("validated_auth_findings") or 0),
                    int(bool(summary.get("delivery_ready"))),
                    created_at,
                    str(json_path),
                    str(html_path),
                ),
            )

    def mark_scan_failed(self, scan_id: str, error_message: str) -> None:
        with self.connection() as conn:
            conn.execute(
                """
                UPDATE scans
                SET status = ?, completed_at = ?, error_message = ?
                WHERE scan_id = ?
                """,
                ("failed", utc_now(), error_message[:4000], scan_id),
            )

    def fail_stale_running_scans(self, older_than_seconds: int) -> int:
        if older_than_seconds <= 0:
            return 0
        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=older_than_seconds)).isoformat().replace("+00:00", "Z")
        message = "Worker recovery marked this scan failed after it stayed running too long."
        with self.connection() as conn:
            cursor = conn.execute(
                """
                UPDATE scans
                SET status = ?, completed_at = ?, error_message = ?
                WHERE status = ? AND started_at IS NOT NULL AND started_at < ?
                """,
                ("failed", utc_now(), message, "running", cutoff),
            )
            return int(cursor.rowcount or 0)

    def get_report(self, scan_id: str) -> Optional[ReportMetadata]:
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM reports WHERE scan_id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        return ReportMetadata(
            scan_id=row["scan_id"],
            summary_total=int(row["summary_total"]),
            summary_by_severity=json.loads(row["summary_by_severity"] or "{}"),
            summary_by_type=json.loads(row["summary_by_type"] or "{}"),
            validated_findings=int(row["validated_findings"]),
            validated_auth_findings=int(row["validated_auth_findings"]),
            delivery_ready=bool(row["delivery_ready"]),
            created_at=row["created_at"],
            json_path=row["json_path"],
            html_path=row["html_path"],
        )

    @staticmethod
    def _user_from_row(row: Optional[sqlite3.Row]) -> Optional[User]:
        if row is None:
            return None
        return User(
            user_id=row["user_id"],
            email=row["email"],
            password_hash=row["password_hash"],
            created_at=row["created_at"],
            plan_type=row["plan_type"],
            scans_used=int(row["scans_used"] or 0),
            scans_limit=int(row["scans_limit"] or 0),
            last_scan_created_at=row["last_scan_created_at"],
        )

    @staticmethod
    def _scan_from_row(row: Optional[sqlite3.Row]) -> Optional[Scan]:
        if row is None:
            return None
        return Scan(
            scan_id=row["scan_id"],
            user_id=row["user_id"],
            target=row["target"],
            requested_mode=row["requested_mode"],
            effective_mode=row["effective_mode"],
            max_urls=row["max_urls"],
            crawl_enabled=bool(row["crawl_enabled"]),
            exact_target_only=bool(row["exact_target_only"]),
            status=row["status"],
            created_at=row["created_at"],
            started_at=row["started_at"],
            completed_at=row["completed_at"],
            report_json_path=row["report_json_path"],
            report_html_path=row["report_html_path"],
            error_message=row["error_message"],
            scanner_scan_id=row["scanner_scan_id"],
        )


class ReportStorage:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def scan_dir(self, user_id: str, scan_id: str) -> Path:
        path = self.root / f"user_{user_id}" / f"scan_{scan_id}"
        path.mkdir(parents=True, exist_ok=True)
        return path

    def safe_report_path(self, raw_path: Optional[str]) -> Optional[Path]:
        if not raw_path:
            return None
        root = self.root.resolve()
        path = Path(raw_path).resolve()
        try:
            path.relative_to(root)
        except ValueError:
            return None
        return path


class ScannerCLIRunner:
    def __init__(self, project_root: Path, timeout_seconds: int) -> None:
        self.project_root = Path(project_root)
        self.timeout_seconds = timeout_seconds

    def run(self, scan: Scan, report_dir: Path) -> ScannerRunResult:
        report_dir.mkdir(parents=True, exist_ok=True)
        command = [
            sys.executable,
            "-m",
            "sentinelhunter",
            "scan",
            "-u",
            scan.target,
            "-m",
            scan.effective_mode,
            "--report",
            "--report-formats",
            "json,html",
            "--out-dir",
            str(report_dir),
        ]
        if not scan.crawl_enabled or scan.exact_target_only:
            command.append("--no-crawl")
        else:
            command.append("--crawl")
        if scan.max_urls is not None:
            command.extend(["--max-urls", str(scan.max_urls)])

        try:
            completed = subprocess.run(
                command,
                cwd=str(self.project_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ScannerRunError(f"Scanner timed out after {self.timeout_seconds} seconds") from exc

        if completed.returncode != 0:
            output = "\n".join([completed.stdout[-2000:], completed.stderr[-2000:]]).strip()
            raise ScannerRunError(output or f"Scanner exited with code {completed.returncode}")

        json_path = self._latest_report(report_dir, "*.json")
        html_path = self._latest_report(report_dir, "*.html")
        if json_path is None or html_path is None:
            raise ScannerRunError("Scanner completed but did not create both JSON and HTML reports")

        try:
            payload = json.loads(json_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ScannerRunError(f"Scanner JSON report could not be read: {exc}") from exc

        summary = payload.get("summary") if isinstance(payload.get("summary"), dict) else {}
        return ScannerRunResult(
            json_path=json_path,
            html_path=html_path,
            scanner_scan_id=payload.get("scan_id"),
            summary=summary,
        )

    @staticmethod
    def _latest_report(report_dir: Path, pattern: str) -> Optional[Path]:
        candidates = [path for path in report_dir.glob(pattern) if path.is_file()]
        if not candidates:
            return None
        return max(candidates, key=lambda path: path.stat().st_mtime)


class ScanService:
    def __init__(
        self,
        db: AppDatabase,
        storage: ReportStorage,
        runner: Any,
        settings: Settings,
    ) -> None:
        self.db = db
        self.storage = storage
        self.runner = runner
        self.settings = settings

    def create_scan(self, user: User, payload: ScanCreateRequest) -> Scan:
        target = validate_target_url(payload.target)
        requested_mode = payload.requested_mode.strip().lower()
        if requested_mode not in SUPPORTED_SCAN_MODES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="requested_mode must be one of: quick, balanced, deep",
            )

        exact_target_only = bool(payload.exact_target_only)
        crawl_enabled = bool(payload.crawl_enabled) and not exact_target_only
        max_urls = 1 if exact_target_only else payload.max_urls

        try:
            scan = self.db.create_scan(
                user_id=user.user_id,
                target=target,
                requested_mode=requested_mode,
                effective_mode=requested_mode,
                max_urls=max_urls,
                crawl_enabled=crawl_enabled,
                exact_target_only=exact_target_only,
            )
        except ScanLimitReachedError:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Scan limit reached. Upgrade your plan.",
            )
        except ScanCreationThrottledError as exc:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Please wait before creating another scan.",
                headers={"Retry-After": str(max(1, int(exc.retry_after_seconds)))},
            )
        return scan

    def process_next_queued_scan(self) -> Optional[Scan]:
        scan = self.db.claim_next_queued_scan()
        if scan is None:
            return None
        return self.run_claimed_scan(scan)

    def run_claimed_scan(self, running_scan: Scan) -> Scan:
        try:
            report_dir = self.storage.scan_dir(running_scan.user_id, running_scan.scan_id)
            result = self.runner.run(running_scan, report_dir)
            self.db.mark_scan_completed(
                scan_id=running_scan.scan_id,
                json_path=result.json_path,
                html_path=result.html_path,
                scanner_scan_id=result.scanner_scan_id,
                summary=result.summary,
            )
        except Exception as exc:
            self.db.mark_scan_failed(running_scan.scan_id, f"{type(exc).__name__}: {exc}")

        return self.db.get_scan(running_scan.scan_id) or running_scan


def normalize_email(email: str) -> str:
    return email.strip().lower()


def validate_email(email: str) -> None:
    if "@" not in email or email.startswith("@") or email.endswith("@"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Valid email is required")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    iterations = 210_000
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(
        iterations,
        base64.urlsafe_b64encode(salt).decode("ascii"),
        base64.urlsafe_b64encode(digest).decode("ascii"),
    )


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algorithm, raw_iterations, raw_salt, raw_digest = stored_hash.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        iterations = int(raw_iterations)
        salt = base64.urlsafe_b64decode(raw_salt.encode("ascii"))
        expected = base64.urlsafe_b64decode(raw_digest.encode("ascii"))
    except Exception:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


def encode_segment(data: Dict[str, Any]) -> str:
    raw = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode_segment(segment: str) -> Dict[str, Any]:
    padding = "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode((segment + padding).encode("ascii"))
    return json.loads(raw.decode("utf-8"))


def create_access_token(user: User, settings: Settings) -> str:
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "iss": settings.jwt_issuer,
        "sub": user.user_id,
        "email": user.email,
        "iat": now,
        "exp": now + (settings.jwt_exp_minutes * 60),
    }
    signing_input = f"{encode_segment(header)}.{encode_segment(payload)}"
    signature = hmac.new(
        settings.jwt_secret.encode("utf-8"),
        signing_input.encode("ascii"),
        hashlib.sha256,
    ).digest()
    encoded_signature = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    return f"{signing_input}.{encoded_signature}"


def decode_access_token(token: str, settings: Settings) -> Dict[str, Any]:
    try:
        header_segment, payload_segment, signature_segment = token.split(".", 2)
        header = decode_segment(header_segment)
        payload = decode_segment(payload_segment)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token") from exc

    if header.get("alg") != "HS256":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

    signing_input = f"{header_segment}.{payload_segment}"
    expected_signature = hmac.new(
        settings.jwt_secret.encode("utf-8"),
        signing_input.encode("ascii"),
        hashlib.sha256,
    ).digest()
    expected_segment = base64.urlsafe_b64encode(expected_signature).rstrip(b"=").decode("ascii")
    if not hmac.compare_digest(signature_segment, expected_segment):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

    if payload.get("iss") != settings.jwt_issuer or not payload.get("sub"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    if int(payload.get("exp") or 0) < int(time.time()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired")
    return payload


def validate_target_url(raw_target: str) -> str:
    target = raw_target.strip()
    if any(ord(char) < 32 for char in target):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Target URL is invalid")
    parsed = urlparse(target)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Target must be an http(s) URL")
    if parsed.username or parsed.password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target URL must not include credentials",
        )
    if parsed.fragment:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target URL must not include a fragment",
        )
    normalized = urlunparse(
        (
            parsed.scheme.lower(),
            parsed.netloc,
            parsed.path or "",
            "",
            parsed.query or "",
            "",
        )
    )
    return normalized


def user_payload(user: User) -> Dict[str, Any]:
    return {
        "user_id": user.user_id,
        "email": user.email,
        "created_at": user.created_at,
        "plan_type": user.plan_type,
        "scans_used": user.scans_used,
        "scans_limit": user.scans_limit,
    }


def report_payload(report: Optional[ReportMetadata]) -> Optional[Dict[str, Any]]:
    if report is None:
        return None
    return {
        "scan_id": report.scan_id,
        "summary": {
            "total": report.summary_total,
            "by_severity": report.summary_by_severity,
            "by_type": report.summary_by_type,
            "validated_findings": report.validated_findings,
            "validated_auth_findings": report.validated_auth_findings,
            "delivery_ready": report.delivery_ready,
        },
        "delivery_ready": report.delivery_ready,
        "created_at": report.created_at,
        "json_path": report.json_path,
        "html_path": report.html_path,
    }


def scan_payload(scan: Scan, report: Optional[ReportMetadata] = None) -> Dict[str, Any]:
    return {
        "scan_id": scan.scan_id,
        "user_id": scan.user_id,
        "target": scan.target,
        "requested_mode": scan.requested_mode,
        "effective_mode": scan.effective_mode,
        "max_urls": scan.max_urls,
        "crawl_enabled": scan.crawl_enabled,
        "exact_target_only": scan.exact_target_only,
        "status": scan.status,
        "created_at": scan.created_at,
        "started_at": scan.started_at,
        "completed_at": scan.completed_at,
        "report_json_path": scan.report_json_path,
        "report_html_path": scan.report_html_path,
        "error_message": scan.error_message,
        "scanner_scan_id": scan.scanner_scan_id,
        "report": report_payload(report),
    }


def require_completed_owned_scan(db: AppDatabase, scan_id: str, user: User) -> Scan:
    scan = db.get_scan_for_user(scan_id, user.user_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    if scan.status != "completed":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Scan is not completed")
    return scan


def create_app(settings: Optional[Settings] = None, scanner_runner: Optional[Any] = None) -> FastAPI:
    settings = settings or Settings.from_env()
    db = AppDatabase(
        settings.database_path,
        free_scan_limit=settings.free_scan_limit,
        pro_scan_limit=settings.pro_scan_limit,
        scan_creation_throttle_seconds=settings.scan_creation_throttle_seconds,
        user_max_running_scans=settings.user_max_running_scans,
        global_max_running_scans=settings.global_max_running_scans,
    )
    db.initialize()
    storage = ReportStorage(settings.storage_root)
    runner = scanner_runner or ScannerCLIRunner(
        project_root=settings.project_root,
        timeout_seconds=settings.scanner_timeout_seconds,
    )
    service = ScanService(db=db, storage=storage, runner=runner, settings=settings)
    bearer = HTTPBearer(auto_error=False)
    app = FastAPI(title="SentinelHunter SaaS API", version="0.1.0")
    app.state.settings = settings
    app.state.db = db
    app.state.storage = storage
    app.state.scan_service = service
    from app.billing import BillingService

    app.state.billing = BillingService.from_env()

    def current_user(
        credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer),
    ) -> User:
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
        payload = decode_access_token(credentials.credentials, settings)
        user = db.get_user_by_id(str(payload["sub"]))
        if user is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
        return user

    @app.post("/auth/register", status_code=status.HTTP_201_CREATED)
    def register(payload: RegisterRequest) -> Dict[str, Any]:
        email = normalize_email(payload.email)
        validate_email(email)
        try:
            user = db.create_user(email=email, password_hash=hash_password(payload.password))
        except DuplicateUserError:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email is already registered")
        return user_payload(user)

    @app.post("/auth/login")
    def login(payload: LoginRequest) -> Dict[str, Any]:
        email = normalize_email(payload.email)
        user = db.get_user_by_email(email)
        if user is None or not verify_password(payload.password, user.password_hash):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")
        return {"access_token": create_access_token(user, settings), "token_type": "bearer"}

    @app.get("/auth/me")
    def me(user: User = Depends(current_user)) -> Dict[str, Any]:
        return user_payload(user)

    @app.post("/billing/upgrade")
    def upgrade_plan(user: User = Depends(current_user)) -> Dict[str, Any]:
        upgraded = db.upgrade_user_to_pro(user.user_id)
        if upgraded is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
        return {
            "user": user_payload(upgraded),
            "billing": app.state.billing.status(),
        }

    @app.post("/scans", status_code=status.HTTP_201_CREATED)
    def create_scan(payload: ScanCreateRequest, user: User = Depends(current_user)) -> Dict[str, Any]:
        scan = service.create_scan(user, payload)
        return scan_payload(scan, db.get_report(scan.scan_id))

    @app.get("/scans")
    def list_scans(user: User = Depends(current_user)) -> Dict[str, Any]:
        scans = db.list_scans_for_user(user.user_id)
        return {"items": [scan_payload(scan, db.get_report(scan.scan_id)) for scan in scans]}

    @app.get("/scans/{scan_id}")
    def get_scan(scan_id: str, user: User = Depends(current_user)) -> Dict[str, Any]:
        scan = db.get_scan_for_user(scan_id, user.user_id)
        if scan is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
        return scan_payload(scan, db.get_report(scan.scan_id))

    @app.get("/scans/{scan_id}/report/json")
    def get_json_report(scan_id: str, user: User = Depends(current_user)) -> JSONResponse:
        scan = require_completed_owned_scan(db, scan_id, user)
        path = storage.safe_report_path(scan.report_json_path)
        if path is None or not path.is_file():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="JSON report not found")
        try:
            content = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc))
        return JSONResponse(content=content)

    @app.get("/scans/{scan_id}/report/html")
    def get_html_report(scan_id: str, user: User = Depends(current_user)) -> HTMLResponse:
        scan = require_completed_owned_scan(db, scan_id, user)
        path = storage.safe_report_path(scan.report_html_path)
        if path is None or not path.is_file():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="HTML report not found")
        try:
            return HTMLResponse(content=path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc))

    @app.get("/scans/{scan_id}/download/json")
    def download_json_report(scan_id: str, user: User = Depends(current_user)) -> FileResponse:
        scan = require_completed_owned_scan(db, scan_id, user)
        path = storage.safe_report_path(scan.report_json_path)
        if path is None or not path.is_file():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="JSON report not found")
        return FileResponse(path, media_type="application/json", filename=f"sentinelhunter-{scan.scan_id}.json")

    @app.get("/scans/{scan_id}/download/html")
    def download_html_report(scan_id: str, user: User = Depends(current_user)) -> FileResponse:
        scan = require_completed_owned_scan(db, scan_id, user)
        path = storage.safe_report_path(scan.report_html_path)
        if path is None or not path.is_file():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="HTML report not found")
        return FileResponse(path, media_type="text/html", filename=f"sentinelhunter-{scan.scan_id}.html")

    from app.ui import attach_ui_routes

    attach_ui_routes(app)

    return app


app = create_app()
