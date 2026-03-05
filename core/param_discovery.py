from urllib.parse import urlparse, parse_qs
from bs4 import BeautifulSoup
import requests


def discover_parameters(url):

    params = set()

    parsed = urlparse(url)
    qs = parse_qs(parsed.query)

    for p in qs:
        params.add(p)

    try:
        r = requests.get(url, timeout=10)
        soup = BeautifulSoup(r.text, "html.parser")

        forms = soup.find_all("form")

        for form in forms:
            inputs = form.find_all("input")

            for i in inputs:
                name = i.get("name")
                if name:
                    params.add(name)

    except Exception:
        pass

    return list(params)