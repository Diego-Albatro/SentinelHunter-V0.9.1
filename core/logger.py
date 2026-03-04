import logging
import os
from logging.handlers import RotatingFileHandler

LOG_DIR = "logs"
LOG_FILE = os.path.join(LOG_DIR, "sentinel.log")

os.makedirs(LOG_DIR, exist_ok=True)

_logger = logging.getLogger("sentinelhunter")
_logger.setLevel(logging.INFO)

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
    console_handler.setFormatter(formatter)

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


def set_debug(enabled: bool):
    """
    Enable or disable debug logging dynamically.
    """
    level = logging.DEBUG if enabled else logging.INFO
    _logger.setLevel(level)

    for handler in _logger.handlers:
        handler.setLevel(level)