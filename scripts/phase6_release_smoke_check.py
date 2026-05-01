"""Final Phase 6 license release smoke checklist.

This script is safe to run before packaging. It performs no scans, does not
contact the license portal, and never prints secrets or raw license keys.
"""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional


REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.check_release_license_config import check_environment  # noqa: E402


REQUIRED_FILES = (
    "core/license_gate.py",
    "core/license_api_client.py",
    "core/license_cache.py",
    "core/device_fingerprint.py",
    "tools/check_release_license_config.py",
    "PAID_RELEASE_CHECKLIST.md",
)

DOC_FILES = (
    "docs/license_release_runbook.md",
    "PAID_RELEASE_CHECKLIST.md",
    "PRIVATE_INSTALL.md",
    "docs/windows_exe_packaging.md",
    "docs/configuration.md",
    "docs/access_tiers.md",
    "docs/desktop_gui.md",
)

DOC_PHRASES = {
    "HTTPS": ("https",),
    "license portal": ("license portal",),
    "no raw license keys in logs/screenshots": ("raw license key", "logs", "screenshots"),
    "local-dev bypass disabled for production": ("local-dev", "production"),
    "offline grace bounded": ("offline grace", "bounded"),
    "response signature HMAC/asymmetric risk": ("hmac", "asymmetric"),
}


@dataclass(frozen=True)
class SmokeResult:
    ok: bool
    messages: List[str]


def _read_docs(root: Path) -> str:
    chunks = []
    for relative in DOC_FILES:
        path = root / relative
        if not path.exists():
            continue
        try:
            chunks.append(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
    return "\n".join(chunks).lower()


def run_release_smoke_check(
    *,
    env: Optional[Dict[str, str]] = None,
    mode: str = "production",
    root: Optional[Path] = None,
) -> SmokeResult:
    root = Path(root or REPO_ROOT)
    selected_mode = str(mode or "production").strip().lower()
    messages: List[str] = []
    failures: List[str] = []

    for relative in REQUIRED_FILES:
        path = root / relative
        if path.exists():
            messages.append(f"PASS: required file exists: {relative}")
        else:
            failures.append(f"FAIL: required file is missing: {relative}")

    env_result = check_environment(env=env, mode=selected_mode)
    messages.extend(env_result.messages)
    if not env_result.ok:
        failures.append("FAIL: production release environment guardrails did not pass.")

    docs_text = _read_docs(root)
    for label, required_parts in DOC_PHRASES.items():
        if all(part in docs_text for part in required_parts):
            messages.append(f"PASS: docs mention {label}.")
        else:
            failures.append(f"FAIL: docs must mention {label}.")

    if failures:
        return SmokeResult(False, [*failures, *messages])

    return SmokeResult(True, [*messages, f"PASS: Phase 6 release smoke check passed in {selected_mode} mode."])


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run final SentinelHunter Phase 6 release smoke checks.")
    parser.add_argument(
        "--mode",
        choices=("production", "local"),
        default="production",
        help="Check mode. Production is strict and is the default.",
    )
    return parser


def main(argv: Optional[Iterable[str]] = None) -> int:
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    result = run_release_smoke_check(mode=args.mode)
    for message in result.messages:
        print(message)
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
