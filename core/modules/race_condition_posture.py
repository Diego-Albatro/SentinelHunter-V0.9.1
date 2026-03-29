from urllib.parse import urljoin

from bs4 import BeautifulSoup

from core.logger import log_info


class RaceConditionPostureModule:

    RACE_KEYWORDS = [
        "checkout",
        "purchase",
        "buy",
        "order",
        "redeem",
        "coupon",
        "promo",
        "gift",
        "giftcard",
        "wallet",
        "balance",
        "transfer",
        "withdraw",
        "deposit",
        "payment",
        "pay",
        "refund",
        "cancel",
        "booking",
        "reserve",
        "claim",
        "reward",
        "points",
        "voucher",
        "apply"
    ]

    PROTECTIVE_FIELDS = [
        "nonce",
        "idempotency",
        "request_id",
        "version",
        "etag",
        "lock",
        "token"
    ]

    def __init__(self, request_engine):
        self.request_engine = request_engine
        self.race_surface_signals = []
        self._seen_signals = set()

    def _normalize_text(self, value):
        return " ".join(str(value or "").lower().split())

    def _looks_race_sensitive(self, text):
        return any(keyword in text for keyword in self.RACE_KEYWORDS)

    def _record_signal(self, signal):
        key = (
            signal.get("type"),
            signal.get("url"),
            signal.get("method"),
            tuple(signal.get("params") or [])
        )

        if key in self._seen_signals:
            return

        self._seen_signals.add(key)
        self.race_surface_signals.append(signal)

    def detect(self, target):
        self.race_surface_signals = []
        self._seen_signals = set()

        try:
            response = self.request_engine.get(target, allow_redirects=True)
        except TypeError:
            response = self.request_engine.get(target)

        if not response:
            return []

        body = response.get("body", "") or ""
        if not body:
            return []

        soup = BeautifulSoup(body, "html.parser")

        for form in soup.find_all("form"):
            action = form.get("action") or target
            method = (form.get("method") or "get").lower()
            action_url = urljoin(target, action)

            fields = form.find_all(["input", "textarea", "select", "button"])
            field_names = [field.get("name") or "" for field in fields]
            field_ids = [field.get("id") or "" for field in fields]
            field_values = [field.get("value") or "" for field in fields]
            form_text = form.get_text(" ", strip=True)

            descriptor = self._normalize_text(
                " ".join([action_url, form_text] + field_names + field_ids + field_values)
            )

            if not self._looks_race_sensitive(descriptor):
                continue

            protective_fields = [
                field_name for field_name in field_names
                if any(keyword in field_name.lower() for keyword in self.PROTECTIVE_FIELDS)
            ]

            self._record_signal({
                "type": "race_sensitive_form_surface",
                "url": action_url,
                "method": method,
                "params": [name for name in field_names if name],
                "protective_fields": protective_fields,
                "evidence": f"form action={action_url} method={method}"
            })

        for link in soup.find_all("a", href=True):
            href = link.get("href") or ""
            link_url = urljoin(target, href)
            descriptor = self._normalize_text(
                " ".join([
                    href,
                    link.get_text(" ", strip=True),
                    link.get("id") or "",
                    " ".join(link.get("class") or [])
                ])
            )

            if not self._looks_race_sensitive(descriptor):
                continue

            self._record_signal({
                "type": "race_sensitive_link_surface",
                "url": link_url,
                "method": "get",
                "params": [],
                "protective_fields": [],
                "evidence": "link text/href suggests race-sensitive workflow"
            })

        log_info(f"[Race] Race-sensitive workflow surfaces discovered: {len(self.race_surface_signals)}")

        return []
