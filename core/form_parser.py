from bs4 import BeautifulSoup
from urllib.parse import urljoin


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
            has_file_input = False

            for field in form.find_all(["input", "textarea", "select"]):

                name = field.get("name")
                field_type = (field.get("type") or "").strip().lower()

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

            if has_file_input:
                content_type = "multipart/form-data"

            forms.append({
                "action": action_url,
                "method": method,
                "params": params,
                "enctype": enctype,
                "content_type": content_type,
                "has_file_input": has_file_input,
                "file_params": file_params
            })

        return forms
