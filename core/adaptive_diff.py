# core/adaptive_diff.py

import re
import hashlib
from core.utils.response_normalizer import normalize_body


class AdaptiveResponseDiff:

    def __init__(self, baseline_status, baseline_body):
        self.baseline_status = baseline_status
        self.baseline_body = normalize_body(baseline_body)
        self.baseline_length = len(self.baseline_body)
        self.baseline_hash = self._hash(self.baseline_body)

    def _hash(self, content):
        return hashlib.sha256(content.encode()).hexdigest()

    def _tokenize(self, content):
        tokens = re.findall(r"[a-zA-Z0-9_]+", content.lower())
        return set(tokens)

    def compare(self, new_status, new_body):

        new_body_norm = normalize_body(new_body)
        new_length = len(new_body_norm)
        new_hash = self._hash(new_body_norm)

        status_changed = (new_status != self.baseline_status)

        if max(self.baseline_length, new_length) == 0:
            length_ratio = 0
        else:
            length_ratio = abs(self.baseline_length - new_length) / max(self.baseline_length, new_length)

        base_tokens = self._tokenize(self.baseline_body)
        new_tokens = self._tokenize(new_body_norm)

        intersection = len(base_tokens & new_tokens)
        union = len(base_tokens | new_tokens)

        token_similarity = intersection / union if union else 1.0

        score = 0

        if status_changed:
            score += 0.4

        if length_ratio > 0.15:
            score += 0.3

        if token_similarity < 0.85:
            score += 0.3

        return {
            "significant": score >= 0.5,
            "score": round(score, 3),
            "status_changed": status_changed,
            "length_ratio": round(length_ratio, 3),
            "token_similarity": round(token_similarity, 3)
        }