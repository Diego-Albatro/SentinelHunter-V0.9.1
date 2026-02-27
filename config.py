# ===============================
# SentinelHunter Global Settings
# ===============================

# ---- Network ----
DEFAULT_TIMEOUT = 8
MAX_WORKERS = 5
RATE_LIMIT_DELAY = 0.05

# ---- Profiles ----
SCAN_PROFILES = {
    "Fast": 0,
    "Balanced": 1,
    "Aggressive": 2
}

DEFAULT_PROFILE = "Balanced"

# ---- Proxy ----
PROXY_HOST = "127.0.0.1"
PROXY_PORT = 8080
ENABLE_HTTPS_MITM = True

# ---- Database ----
DATABASE_FILE = "sentinel.db"

# ---- Reporting ----
REPORTS_FOLDER = "reports"

# ---- Features ----
ENABLE_WAF_DETECTION = True
ENABLE_PASSIVE_SCAN = True
ENABLE_ACTIVE_SCAN = True
ENABLE_AUTO_SAVE = True
