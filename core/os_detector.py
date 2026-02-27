import re


class OSResult:
    def __init__(self, os_type="unknown", confidence=0.0):
        self.os_type = os_type
        self.confidence = confidence


class OSDetector:
    WINDOWS_HINTS = [
        "microsoft-iis",
        "asp.net",
        "win32",
        "windows",
        "c:\\"
    ]

    LINUX_HINTS = [
        "apache",
        "nginx",
        "/var/www",
        "/etc/",
        "ubuntu",
        "debian"
    ]

    @staticmethod
    def detect(response_headers=None, response_body=""):
        score = {"windows": 0, "linux": 0}

        header_blob = ""
        if response_headers:
            header_blob = " ".join(
                f"{k}:{v}" for k, v in response_headers.items()
            ).lower()

        body_blob = response_body.lower()

        for hint in OSDetector.WINDOWS_HINTS:
            if hint in header_blob or hint in body_blob:
                score["windows"] += 1

        for hint in OSDetector.LINUX_HINTS:
            if hint in header_blob or hint in body_blob:
                score["linux"] += 1

        if score["windows"] > score["linux"] and score["windows"] > 0:
            return OSResult("windows", score["windows"] / 5)

        if score["linux"] > score["windows"] and score["linux"] > 0:
            return OSResult("linux", score["linux"] / 5)

        return OSResult("unknown", 0.0)