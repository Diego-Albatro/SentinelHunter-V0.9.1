import logging
import os

LOG_DIR = "logs"
LOG_FILE = os.path.join(LOG_DIR, "sentinel.log")

# Ensure log directory exists
os.makedirs(LOG_DIR, exist_ok=True)

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)


def log_info(message: str):
    logging.info(message)


def log_error(message: str):
    logging.error(message)


def log_warning(message: str):
    logging.warning(message)
