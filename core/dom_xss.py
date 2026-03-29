import re
from dataclasses import dataclass
from typing import List


@dataclass
class DOMXSSSignal:
    sink: str
    source: str
    snippet: str
    confidence: float
    direct_flow: bool
    sanitized: bool


class DOMXSSDetector:
    """
    Conservative DOM XSS detector:
    - keeps source/sink proximity as a heuristic signal
    - only treats direct, unsanitized, query-controllable source -> executable sink
      flows as strong enough for validation
    """

    SOURCES = [
        r"location\.hash",
        r"location\.search",
        r"document\.URL",
        r"document\.documentURI",
        r"document\.referrer",
        r"window\.name",
    ]

    SINKS = [
        r"\.innerHTML\s*=",
        r"\.outerHTML\s*=",
        r"document\.write\s*\(",
        r"document\.writeln\s*\(",
        r"eval\s*\(",
        r"setTimeout\s*\(",
        r"setInterval\s*\(",
        r"Function\s*\(",
        r"location\s*=",
        r"location\.href\s*=",
    ]

    QUERY_CONTROLLABLE_SOURCES = {
        r"location\.search",
        r"document\.URL",
        r"document\.documentURI",
    }

    EXECUTABLE_SINKS = {
        r"\.innerHTML\s*=",
        r"\.outerHTML\s*=",
        r"document\.write\s*\(",
        r"document\.writeln\s*\(",
        r"eval\s*\(",
        r"setTimeout\s*\(",
        r"setInterval\s*\(",
        r"Function\s*\(",
    }

    HARD_EXECUTABLE_SINKS = {
        r"document\.write\s*\(",
        r"document\.writeln\s*\(",
        r"eval\s*\(",
        r"Function\s*\(",
    }

    ASSIGNMENT_SINKS = {
        r"\.innerHTML\s*=",
        r"\.outerHTML\s*=",
        r"location\s*=",
        r"location\.href\s*=",
    }

    SANITIZERS = [
        r"encodeURI\s*\(",
        r"encodeURIComponent\s*\(",
        r"escape\s*\(",
        r"DOMPurify\.sanitize\s*\(",
        r"sanitize\s*\(",
    ]

    def _normalize_space(self, value: str) -> str:
        return re.sub(r"\s+", " ", value or "")

    def _pattern_label(self, pattern: str) -> str:
        label = pattern.replace(r"\.", ".")
        label = label.replace(r"\(", "(").replace(r"\)", ")")
        label = label.replace(r"\s*", " ")
        label = label.replace("\\", "")
        return " ".join(label.split())

    def _preview(self, value: str, limit: int = 180) -> str:
        compact = self._normalize_space(value)
        if len(compact) <= limit:
            return compact

        return compact[:limit - 3] + "..."

    def _has_direct_flow(self, snippet: str, sink: str, source: str) -> bool:
        compact = self._normalize_space(snippet)

        if sink in self.ASSIGNMENT_SINKS:
            pattern = rf"{sink}\s*(?:{source})\b"
        else:
            pattern = rf"{sink}\s*(?:{source})\b"

        return re.search(pattern, compact, re.IGNORECASE) is not None

    def scan_js_text(self, js: str) -> List[DOMXSSSignal]:
        signals: List[DOMXSSSignal] = []
        seen = set()

        if not js:
            return signals

        compact = self._normalize_space(js)

        for src in self.SOURCES:
            for sink in self.SINKS:
                pattern = rf"({sink}).{{0,200}}({src})|({src}).{{0,200}}({sink})"
                match = re.search(pattern, compact, re.IGNORECASE)
                if not match:
                    continue

                snippet = compact[max(0, match.start() - 80): min(len(compact), match.end() + 80)]
                sanitized = any(re.search(s, snippet, re.IGNORECASE) for s in self.SANITIZERS)
                direct_flow = self._has_direct_flow(snippet, sink, src)

                confidence = 0.85
                if direct_flow and sink in self.EXECUTABLE_SINKS:
                    confidence = 0.92
                if direct_flow and sink in self.HARD_EXECUTABLE_SINKS:
                    confidence = 0.96
                if sanitized:
                    confidence = min(confidence, 0.60)

                key = (sink, src, snippet)
                if key in seen:
                    continue

                seen.add(key)
                signals.append(DOMXSSSignal(
                    sink=sink,
                    source=src,
                    snippet=snippet,
                    confidence=confidence,
                    direct_flow=direct_flow,
                    sanitized=sanitized
                ))

        return signals

    def assess_signal(self, signal: DOMXSSSignal, source_mode: str = "query") -> dict:
        source_label = self._pattern_label(signal.source)
        sink_label = self._pattern_label(signal.sink)

        if signal.sanitized:
            return {
                "confirmed": False,
                "reason": "sanitizer_near_flow",
                "confidence": round(signal.confidence, 2),
                "evidence": None,
                "source_label": source_label,
                "sink_label": sink_label
            }

        if source_mode == "query" and signal.source not in self.QUERY_CONTROLLABLE_SOURCES:
            return {
                "confirmed": False,
                "reason": "source_not_query_controllable",
                "confidence": round(signal.confidence, 2),
                "evidence": None,
                "source_label": source_label,
                "sink_label": sink_label
            }

        if signal.sink not in self.EXECUTABLE_SINKS:
            return {
                "confirmed": False,
                "reason": "sink_not_xss_executable",
                "confidence": round(signal.confidence, 2),
                "evidence": None,
                "source_label": source_label,
                "sink_label": sink_label
            }

        if not signal.direct_flow:
            return {
                "confirmed": False,
                "reason": "heuristic_source_sink_proximity_only",
                "confidence": round(signal.confidence, 2),
                "evidence": None,
                "source_label": source_label,
                "sink_label": sink_label
            }

        confidence = 0.98 if signal.sink in self.HARD_EXECUTABLE_SINKS else 0.95

        return {
            "confirmed": True,
            "reason": "direct_query_controlled_dom_flow",
            "confidence": confidence,
            "evidence": (
                f"direct DOM flow {source_label} -> {sink_label}: "
                f"{self._preview(signal.snippet)}"
            ),
            "source_label": source_label,
            "sink_label": sink_label
        }

    def scan(self, html_text: str) -> List[DOMXSSSignal]:
        if not html_text:
            return []

        scripts = re.findall(
            r"<script[^>]*>(.*?)</script>",
            html_text,
            flags=re.IGNORECASE | re.DOTALL
        )
        signals: List[DOMXSSSignal] = []

        for script in scripts:
            signals.extend(self.scan_js_text(script))

        return signals
