import re
from dataclasses import dataclass
from typing import List, Optional

# Lightweight DOM XSS signal model (no architecture changes needed)
@dataclass
class DOMXSSSignal:
    sink: str
    source: str
    snippet: str
    confidence: float


class DOMXSSDetector:
    """
    Professional-ish DOM XSS heuristic:
    - detects source->sink patterns (not just sink presence)
    - assigns confidence tiers
    - designed to be safe and low-false-positive
    """

    # Common sources
    SOURCES = [
        r"location\.hash",
        r"location\.search",
        r"document\.URL",
        r"document\.documentURI",
        r"document\.referrer",
        r"window\.name",
    ]

    # Common sinks (assignment/calls)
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

    # Cheap “sanitization-ish” patterns (reduce confidence)
    SANITIZERS = [
        r"encodeURI\s*\(",
        r"encodeURIComponent\s*\(",
        r"escape\s*\(",
        r"DOMPurify\.sanitize\s*\(",
        r"sanitize\s*\(",
    ]

    def scan_js_text(self, js: str) -> List[DOMXSSSignal]:
        signals: List[DOMXSSSignal] = []
        if not js:
            return signals

        # Normalize whitespace to improve regex stability
        compact = re.sub(r"\s+", " ", js)

        for src in self.SOURCES:
            for sink in self.SINKS:
                # Very common direct flows:
                #   el.innerHTML = location.hash
                #   document.write(location.search)
                #   eval(location.hash)
                pattern = rf"({sink}).{{0,200}}({src})|({src}).{{0,200}}({sink})"
                m = re.search(pattern, compact, re.IGNORECASE)
                if not m:
                    continue

                snippet = compact[max(0, m.start() - 80): min(len(compact), m.end() + 80)]

                confidence = 0.85  # baseline for detected source+sink proximity

                # If sink is a “hard sink”, boost a bit
                if re.search(r"(eval\s*\(|Function\s*\(|document\.write)", sink, re.IGNORECASE):
                    confidence = 0.92

                # If we see a sanitizer near the snippet, reduce confidence
                if any(re.search(s, snippet, re.IGNORECASE) for s in self.SANITIZERS):
                    confidence = 0.60

                signals.append(DOMXSSSignal(
                    sink=sink,
                    source=src,
                    snippet=snippet,
                    confidence=confidence
                ))

        return signals

    def scan(self, html_text: str) -> List[DOMXSSSignal]:
        """
        Scan inline scripts only (safe, minimal, no crawling JS files).
        If you already fetch external JS elsewhere, you can also feed that text here.
        """
        if not html_text:
            return []

        scripts = re.findall(r"<script[^>]*>(.*?)</script>", html_text, flags=re.IGNORECASE | re.DOTALL)
        signals: List[DOMXSSSignal] = []

        for s in scripts:
            signals.extend(self.scan_js_text(s))

        return signals