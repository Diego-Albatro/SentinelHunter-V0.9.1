# ==========================================
# 🔒 FROZEN FILE — DO NOT MODIFY
# CLI presentation layer is stable.
# Any change must be explicitly approved.
# ==========================================

import logging
import sys

_verbose_console = False

handler = logging.StreamHandler(sys.stdout)
handler.setLevel(logging.INFO)

formatter = logging.Formatter(
    "%(asctime)s - %(levelname)s - %(message)s"
)
handler.setFormatter(formatter)

logger = logging.getLogger()
logger.handlers = []
logger.addHandler(handler)
logger.setLevel(logging.INFO)

_logger = logger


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
