from bs4 import BeautifulSoup
from urllib.parse import parse_qsl, urljoin, urlparse


class FormParser:

    @staticmethod
    def _normalize_enctype(value):

        if not value:
            return "application/x-www-form-urlencoded"

        normalized = value.split(";", 1)[0].strip().lower()

        if not normalized:
            return "application/x-www-form-urlencoded"

        return normalized

    @staticmethod
    def extract_forms(html, base_url):

        forms = []

        soup = BeautifulSoup(html, "html.parser")

        for form in soup.find_all("form"):

            action = form.get("action") or base_url
            method = form.get("method", "get").lower()
            enctype = FormParser._normalize_enctype(form.get("enctype"))

            action_url = urljoin(base_url, action)

            params = []
            seen_params = set()
            file_params = []
            hidden_fields = []
            has_file_input = False

            for field in form.find_all(["input", "textarea", "select"]):

                name = field.get("name")
                field_type = (field.get("type") or "").strip().lower()
                value = field.get("value", "")

                if field.name == "input" and field_type == "hidden" and name:
                    hidden_fields.append({
                        "name": name,
                        "value": value
                    })

                if field.name == "input" and field_type == "file":
                    has_file_input = True

                    if name and name not in file_params:
                        file_params.append(name)

                if not name:
                    continue

                if name in seen_params:
                    continue

                seen_params.add(name)
                params.append(name)

            content_type = enctype
            action_params = [
                key
                for key, _value in parse_qsl(urlparse(action_url).query, keep_blank_values=True)
                if key
            ]

            if has_file_input:
                content_type = "multipart/form-data"

            forms.append({
                "action": action_url,
                "method": method,
                "params": params,
                "enctype": enctype,
                "content_type": content_type,
                "has_file_input": has_file_input,
                "file_params": file_params,
                "hidden_fields": hidden_fields,
                "hidden_params": [field["name"] for field in hidden_fields],
                "action_params": action_params
            })

        return forms
