from bs4 import BeautifulSoup
from urllib.parse import urljoin


class FormParser:

    @staticmethod
    def extract_forms(html, base_url):

        forms = []

        soup = BeautifulSoup(html, "html.parser")

        for form in soup.find_all("form"):

            action = form.get("action") or base_url
            method = form.get("method", "get").lower()

            action_url = urljoin(base_url, action)

            params = []

            for field in form.find_all(["input", "textarea", "select"]):

                name = field.get("name")

                if not name:
                    continue

                params.append(name)

            forms.append({
                "action": action_url,
                "method": method,
                "params": params
            })

        return forms