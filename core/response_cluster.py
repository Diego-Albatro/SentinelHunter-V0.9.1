import hashlib
import difflib


class ResponseFingerprint:
    def __init__(self, status_code, content):
        self.status_code = status_code
        self.length = len(content)
        self.hash = hashlib.sha256(content.encode(errors="ignore")).hexdigest()
        self.content = content


class ResponseCluster:

    @staticmethod
    def similarity(a: ResponseFingerprint, b: ResponseFingerprint):
        if a.status_code != b.status_code:
            return 0.0

        ratio = difflib.SequenceMatcher(
            None,
            a.content[:5000],
            b.content[:5000]
        ).ratio()

        return ratio

    @staticmethod
    def is_significantly_different(base, candidate, threshold=0.85):
        sim = ResponseCluster.similarity(base, candidate)
        return sim < threshold