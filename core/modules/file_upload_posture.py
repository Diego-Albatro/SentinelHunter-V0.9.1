from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from core.logger import log_info
from core.models import Finding
from core.scoring import calculate_risk, get_base_score
from core.validator import validate_finding


class FileUploadPostureModule:

    UPLOAD_HINTS = [
        "upload",
        "avatar",
        "profile photo",
        "profile image",
        "image",
        "photo",
        "picture",
        "document",
        "attachment",
        "resume",
        "media",
        "gallery",
        "content",
        "import",
        "file",
    ]

    SENSITIVE_HINTS = [
        "account",
        "profile",
        "user",
        "admin",
        "settings",
        "identity",
        "verification",
        "kyc",
        "invoice",
        "receipt",
        "statement",
        "gift",
        "registry",
        "support",
        "ticket",
    ]

    def __init__(self, request_engine):
        self.request_engine = request_engine
        self.upload_surface_signals = []
        self._seen_signals = set()
        self._seen_findings = set()

    def _normalize_text(self, value):
        return " ".join(str(value or "").lower().split())

    def _is_same_origin(self, base_url, action_url):
        base = urlparse(base_url)
        action = urlparse(action_url)

        base_host = (base.netloc or "").lower()
        action_host = (action.netloc or "").lower()

        return not action_host or action_host == base_host

    def _record_signal(self, signal):
        key = (
            signal.get("url"),
            signal.get("method"),
            signal.get("multipart"),
            tuple(signal.get("file_fields") or []),
        )

        if key in self._seen_signals:
            return

        self._seen_signals.add(key)
        self.upload_surface_signals.append(signal)

    def _looks_uploadish(self, descriptor):
        return any(hint in descriptor for hint in self.UPLOAD_HINTS)

    def _looks_sensitive(self, descriptor):
        return any(hint in descriptor for hint in self.SENSITIVE_HINTS)

    def _add_finding(self, findings, action_url, field_name, evidence):
        key = ("file_upload_missing_client_type_restriction", action_url, field_name)
        if key in self._seen_findings:
            return

        self._seen_findings.add(key)

        base = get_base_score("low")
        confidence = 0.9
        risk = calculate_risk(base, confidence)

        findings.append(validate_finding(Finding(
            vuln_type="file_upload_missing_client_type_restriction",
            severity="low",
            parameter=field_name or "FILE_INPUT",
            url=action_url,
            confidence=confidence,
            risk_score=risk,
            evidence=evidence
        )))

    def detect(self, target):
        findings = []
        self.upload_surface_signals = []
        self._seen_signals = set()
        self._seen_findings = set()

        try:
            response = self.request_engine.get(target, allow_redirects=True)
        except TypeError:
            response = self.request_engine.get(target)

        if not response:
            log_info("[Upload] Upload forms analyzed: 0 | multipart: 0 | sensitive: 0 | unrestricted: 0")
            return findings

        body = response.get("body", "") or ""
        if not body:
            log_info("[Upload] Upload forms analyzed: 0 | multipart: 0 | sensitive: 0 | unrestricted: 0")
            return findings

        soup = BeautifulSoup(body, "html.parser")

        analyzed_count = 0
        multipart_count = 0
        sensitive_count = 0
        unrestricted_count = 0

        for form in soup.find_all("form"):
            file_inputs = []
            for field in form.find_all("input"):
                field_type = self._normalize_text(field.get("type") or "text")
                if field_type == "file":
                    file_inputs.append(field)

            if not file_inputs:
                continue

            action = form.get("action") or target
            action_url = urljoin(target, action)

            if not self._is_same_origin(target, action_url):
                continue

            analyzed_count += 1

            method = self._normalize_text(form.get("method") or "post")
            enctype = self._normalize_text(form.get("enctype") or "")
            is_multipart = "multipart/form-data" in enctype

            if is_multipart:
                multipart_count += 1

            field_names = [field.get("name") or "" for field in file_inputs]
            accept_values = {
                (field.get("name") or field.get("id") or "file"): self._normalize_text(field.get("accept") or "")
                for field in file_inputs
            }

            all_fields = form.find_all(["input", "textarea", "select", "button"])
            all_field_names = [field.get("name") or "" for field in all_fields]
            all_field_ids = [field.get("id") or "" for field in all_fields]
            form_text = form.get_text(" ", strip=True)
            button_text = [button.get_text(" ", strip=True) for button in form.find_all("button")]

            descriptor = self._normalize_text(
                " ".join([action_url, method, enctype, form_text] + all_field_names + all_field_ids + button_text)
            )

            uploadish = self._looks_uploadish(descriptor)
            sensitive = self._looks_sensitive(descriptor)

            if uploadish or sensitive:
                sensitive_count += 1

            self._record_signal({
                "type": "file_upload_form",
                "url": action_url,
                "method": method,
                "multipart": is_multipart,
                "file_fields": [name for name in field_names if name],
                "accept": accept_values,
                "evidence": f"form action={action_url} method={method} enctype={enctype or 'default'}",
            })

            if not is_multipart:
                continue

            if not (uploadish or sensitive):
                continue

            for field_name, accept_value in accept_values.items():
                if accept_value:
                    continue

                unrestricted_count += 1
                self._add_finding(
                    findings,
                    action_url,
                    field_name,
                    (
                        f"multipart upload form on sensitive/upload surface lacks visible accept restriction "
                        f"for file field {field_name} on {target}"
                    )
                )

        log_info(
            f"[Upload] Upload forms analyzed: {analyzed_count} | "
            f"multipart: {multipart_count} | sensitive: {sensitive_count} | unrestricted: {unrestricted_count}"
        )

        return findings
