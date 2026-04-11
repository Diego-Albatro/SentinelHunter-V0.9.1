import logging
import os
import shutil
import textwrap
from logging.handlers import RotatingFileHandler

LOG_DIR = "logs"
LOG_FILE = os.path.join(LOG_DIR, "sentinel.log")

os.makedirs(LOG_DIR, exist_ok=True)

_logger = logging.getLogger("sentinelhunter")
_logger.setLevel(logging.INFO)
_verbose_console = False

DETAILED_CONSOLE_PREFIXES = (
    "[DEBUG]",
    "[DEBUG JWT]",
    "[Passive]",
    "[Active]",
    "[ContentType]",
    "[ParamDiscovery]",
    "[SQLi]",
    "[IDOR]",
    "[XSS]",
    "[DOM]",
    "[SSTI]",
    "[Header]",
    "[WAF]",
    "[Auth]",
    "[CSRF]",
    "[Upload]",
    "[JS]",
    "[API]",
    "[Race]",
    "[Enrichment]",
    "[ModuleRunner]"
)


class _ConsoleVerbosityFilter(logging.Filter):
    def filter(self, record):
        if _verbose_console:
            return True

        message = record.getMessage()
        return not str(message).startswith(DETAILED_CONSOLE_PREFIXES)


class _ResponsiveConsoleFormatter(logging.Formatter):
    def format(self, record):
        rendered = super().format(record)
        terminal_width = max(
            72,
            int(shutil.get_terminal_size(fallback=(120, 30)).columns or 120)
        )
        wrapped_lines = []

        for line in str(rendered).splitlines() or [str(rendered)]:
            wrapped_lines.append(
                textwrap.fill(
                    line,
                    width=terminal_width,
                    subsequent_indent="    ",
                    break_long_words=False,
                    break_on_hyphens=False
                )
            )

        return "\n".join(wrapped_lines)

# Prevent duplicate logs from root logger
_logger.propagate = False

if not _logger.handlers:

    formatter = logging.Formatter(
        "%(asctime)s - %(levelname)s - %(message)s"
    )

    # File handler (rotating, production safe)
    file_handler = RotatingFileHandler(
        LOG_FILE,
        maxBytes=5_000_000,
        backupCount=3
    )
    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(formatter)

    # Console handler (so you still see output live)
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(_ResponsiveConsoleFormatter("%(asctime)s - %(levelname)s - %(message)s"))
    console_handler.addFilter(_ConsoleVerbosityFilter())

    _logger.addHandler(file_handler)
    _logger.addHandler(console_handler)


# ==========================================================
# PUBLIC API (UNCHANGED)
# ==========================================================

def log_info(message: str):
    _logger.info(message)


def log_error(message: str):
    _logger.error(message)


def log_warning(message: str):
    _logger.warning(message)


def set_verbose(enabled: bool):
    global _verbose_console
    _verbose_console = bool(enabled)


def set_debug(enabled: bool):
    """
    Enable or disable debug logging dynamically.
    """
    set_verbose(enabled)
    level = logging.DEBUG if enabled else logging.INFO
    _logger.setLevel(level)

    for handler in _logger.handlers:
        handler.setLevel(level)
