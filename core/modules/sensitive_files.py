from urllib.parse import urlparse, urlunparse

from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk


class SensitiveFilesModule:
    """
    Detects exposed sensitive files:
    - .env
    - .git
    - backup files
    - config leftovers
    - server-status
    - phpinfo
    """

    COMMON_PATHS = [
        "/.env",
        "/.git/config",
        "/.git/HEAD",
        "/.svn/entries",
        "/backup.zip",
        "/backup.tar.gz",
        "/config.php~",
        "/config.bak",
        "/.DS_Store",
        "/web.config",
        "/phpinfo.php",
        "/server-status",
    ]

    def __init__(self, request_engine):
        self.request_engine = request_engine

    def _is_interesting(self, path, response):
        if not response:
            return False

        status = response.get("status_code")
        body = (response.get("body") or "").lower()

        if status not in (200, 403):
            return False

        # Fingerprints
        fingerprints = {
            "/.env": ["db_password", "app_key", "secret", "database"],
            "/.git/config": ["repositoryformatversion", "[core]"],
            "/.git/HEAD": ["ref:"],
            "/.svn/entries": ["dir", "file"],
            "/phpinfo.php": ["php version", "phpinfo()"],
            "/server-status": ["apache server status", "server uptime"],
        }

        if path in fingerprints:
            for marker in fingerprints[path]:
                if marker in body:
                    return True

        # Backup / config generic heuristic
        if path.endswith((".zip", ".tar.gz", ".bak", "~")) and status == 200:
            return True

        if status == 403:
            # 403 on sensitive file is still interesting (exists but blocked)
            return True

        return False

    def _build_base_url(self, target: str) -> str:
        """
        Fixes URL building without changing detection logic:
        - removes query + fragment
        - uses directory base if the target path looks like a file
        """
        p = urlparse(target)

        # Strip query + fragment always (critical fix)
        path = p.path or ""

        # If target path looks like a file, scan its directory instead of "file.php/.env"
        if path and not path.endswith("/"):
            # keep directory part only
            if "/" in path:
                path = path.rsplit("/", 1)[0]
            else:
                path = ""

        base = urlunparse((p.scheme, p.netloc, path, "", "", ""))
        return base.rstrip("/")

    def detect(self, target):
        findings = []

        base_url = self._build_base_url(target)

        for path in self.COMMON_PATHS:
            url = base_url + path

            response = self.request_engine.get(url)

            if self._is_interesting(path, response):

                base = get_base_score("high")
                confidence = 0.9
                risk = calculate_risk(base, confidence)

                findings.append(validate_finding(Finding(
                    vuln_type="sensitive_file_exposed",
                    severity="high",
                    parameter=path,
                    url=url,
                    confidence=confidence,
                    risk_score=risk
                )))

        return findings