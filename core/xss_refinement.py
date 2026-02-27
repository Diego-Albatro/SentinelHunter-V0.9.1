import re
import html


def analyze_xss_context(response_text, payload):

    contexts = {
        "script": False,
        "attribute": False,
        "html_body": False,
        "comment": False,
        "encoded": False
    }

    lower = response_text.lower()

    # Encoded reflection
    if html.escape(payload) in response_text:
        contexts["encoded"] = True

    # Comment context
    if re.search(r"<!--.*?" + re.escape(payload) + r".*?-->", response_text, re.DOTALL):
        contexts["comment"] = True

    # Script context
    if re.search(r"<script[^>]*>.*?" + re.escape(payload) + r".*?</script>", lower, re.DOTALL):
        contexts["script"] = True

    # Attribute context
    if re.search(r"\w+\s*=\s*['\"].*?" + re.escape(payload) + r".*?['\"]", response_text, re.DOTALL):
        contexts["attribute"] = True

    # HTML body context
    if payload in response_text and not any(contexts.values()):
        contexts["html_body"] = True

    return contexts


def refine_xss_confidence(response_text, payload):

    contexts = analyze_xss_context(response_text, payload)

    # If safely encoded → ignore
    if contexts["encoded"]:
        return None

    if contexts["script"]:
        return 0.98

    if contexts["attribute"]:
        return 0.95

    if contexts["html_body"]:
        return 0.90

    if contexts["comment"]:
        return 0.60

    return 0.85