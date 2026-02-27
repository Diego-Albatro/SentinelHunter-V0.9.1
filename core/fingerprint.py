import re
import difflib


ERROR_PATTERNS = [
    "sql syntax",
    "mysql",
    "warning:",
    "fatal error",
    "stack trace",
    "exception",
    "undefined index",
    "odbc",
    "psql",
    "sqlite",
]


class ResponseFingerprint:

    def __init__(self, baseline_body):
        self.baseline_body = self._normalize(baseline_body)

    def _normalize(self, text):
        if not text:
            return ""
        # Remove dynamic numbers
        text = re.sub(r"\d+", "", text)
        # Remove excessive whitespace
        text = re.sub(r"\s+", " ", text)
        return text.strip().lower()

    def similarity(self, new_body):
        new_body = self._normalize(new_body)
        return difflib.SequenceMatcher(None, self.baseline_body, new_body).ratio()

    def reflection_detected(self, payload, response_body):
        if not payload:
            return False
        return payload.lower() in response_body.lower()

    def error_detected(self, response_body):
        lower = response_body.lower()
        for pattern in ERROR_PATTERNS:
            if pattern in lower:
                return True
        return False

    def anomaly_score(self, payload, new_body):
        similarity_ratio = self.similarity(new_body)
        error = self.error_detected(new_body)
        reflection = self.reflection_detected(payload, new_body)

        score = 0

        if similarity_ratio < 0.85:
            score += 1

        if error:
            score += 2

        if reflection:
            score += 1

        return score