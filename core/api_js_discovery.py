import json
import re
from urllib.parse import parse_qsl, unquote, urljoin, urlparse, urldefrag, urlunparse

from bs4 import BeautifulSoup


STATIC_ASSET_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".css",
    ".woff", ".woff2", ".ttf", ".ico", ".map",
)
LOW_VALUE_STATIC_EXTENSIONS = STATIC_ASSET_EXTENSIONS + (
    ".webp", ".eot", ".mp4", ".mp3", ".avi", ".mov", ".webm",
    ".pdf", ".zip", ".rar", ".7z", ".bmp", ".avif", ".wasm", ".js",
)
JSON_SCRIPT_TYPES = {
    "application/json",
    "application/ld+json",
}
JSON_VALUE_KEYS = {"url", "endpoint", "path", "route", "href"}
ENDPOINT_PATH_PREFIXES = (
    "api/",
    "rest/",
    "graphql",
    "socket.io/",
    "v1/",
    "v2/",
    "search",
    "products",
    "account/",
    "profile/",
    "user/",
    "users/",
    "auth/",
    "login",
    "cart/",
    "checkout/",
    "order/",
    "orders/",
    "swagger",
    "openapi",
    "api-docs",
)
API_HINTS = {
    "graphql": ("/graphql",),
    "openapi": ("/openapi.json",),
    "swagger": ("/swagger.json", "/swagger-ui"),
}
JS_ENDPOINT_PATTERNS = (
    re.compile(r"""fetch\s*\(\s*["'`]([^"'`]{1,700})["'`]""", re.IGNORECASE),
    re.compile(
        r"""axios\.(?:get|post|put|patch|delete|request)\s*\(\s*["'`]([^"'`]{1,700})["'`]""",
        re.IGNORECASE,
    ),
    re.compile(r"""\$\.(?:get|post)\s*\(\s*["'`]([^"'`]{1,700})["'`]""", re.IGNORECASE),
    re.compile(
        r"""\$\.ajax\s*\(\s*\{[^}]*?\burl\s*:\s*["'`]([^"'`]{1,700})["'`]""",
        re.IGNORECASE | re.DOTALL,
    ),
    re.compile(
        r"""\.open\s*\(\s*["'`][A-Z]+["'`]\s*,\s*["'`]([^"'`]{1,700})["'`]""",
        re.IGNORECASE,
    ),
    re.compile(
        r"""["'`](?:endpoint|url|uri|path|route|href)["'`]\s*:\s*["'`]([^"'`]{1,700})["'`]""",
        re.IGNORECASE,
    ),
)
JS_QUOTED_ROUTE_RE = re.compile(
    r"""["'`]((?:https?://[^"'`<>\s]{3,700}|/?(?:api|rest|graphql|socket\.io|v[0-9]+|search|products?|account|profile|users?|auth|login|cart|checkout|orders?|swagger|openapi|api-docs|swagger-ui)[^"'`<>]{0,700}))["'`]""",
    re.IGNORECASE,
)
JS_QUOTED_URL_RE = re.compile(
    r"""["'`]((?:https?://|/)[^"'`<>\s\\]{2,700})["'`]""",
    re.IGNORECASE,
)
JS_JSON_ASSIGNMENT_RE = re.compile(
    r"""(?:window\.)?[A-Za-z_$][\w$]*\s*=\s*([\{\[][^\n;<>]{1,8000}[\}\]])\s*;""",
    re.DOTALL,
)
RAW_SCRIPT_SRC_RE = re.compile(
    r"""<script\b[^>]*?\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'=<>`]+))""",
    re.IGNORECASE,
)
APP_SCRIPT_MARKERS = {
    "main",
    "app",
    "application",
    "bundle",
    "index",
    "client",
    "routes",
    "router",
}
LOW_VALUE_SCRIPT_MARKERS = {
    "polyfills",
    "runtime",
    "scripts",
    "zone",
    "jquery",
    "bootstrap",
    "analytics",
    "tracking",
    "gtag",
    "googletagmanager",
    "hotjar",
    "newrelic",
    "sentry",
}


def _canonical_url(url):
    clean_url, _fragment = urldefrag(str(url or "").replace("&amp;", "&"))
    parsed = urlparse(clean_url)

    if parsed.path in ("", "/") and not parsed.params and not parsed.query:
        return urlunparse((parsed.scheme, parsed.netloc, "", "", "", ""))

    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, parsed.query, ""))


def _dedupe(values):
    deduped = []
    seen = set()
    for value in list(values or []):
        if not value or value in seen:
            continue
        seen.add(value)
        deduped.append(value)
    return deduped


def _clean_candidate(candidate):
    value = str(candidate or "").strip()
    if not value:
        return ""

    value = (
        value
        .replace("\\/", "/")
        .replace("\\u002f", "/")
        .replace("\\u002F", "/")
        .replace("\\x2f", "/")
        .replace("\\x2F", "/")
        .replace("&amp;", "&")
    )
    value = unquote(value)
    value = re.sub(r"\$\{[^}]*\}", "", value)
    value = re.sub(r"\{[A-Za-z0-9_\-:.]+\}", "", value)
    return value.strip().strip(";,)")


def _text_variants(text):
    content = str(text or "")
    variants = [content]

    slash_unescaped = (
        content
        .replace("\\/", "/")
        .replace("\\u002f", "/")
        .replace("\\u002F", "/")
        .replace("\\x2f", "/")
        .replace("\\x2F", "/")
    )
    variants.append(slash_unescaped)
    variants.append(unquote(slash_unescaped))

    return _dedupe(variants)


def coerce_response_text(response):
    if response is None:
        return ""

    if isinstance(response, bytes):
        return response.decode("utf-8", errors="replace")

    if isinstance(response, str):
        return response

    if isinstance(response, dict):
        for key in ("body", "text", "content"):
            if key in response and response.get(key) not in (None, ""):
                return coerce_response_text(response.get(key))
        return ""

    for attribute in ("text", "body", "content"):
        if hasattr(response, attribute):
            value = getattr(response, attribute)
            if value not in (None, ""):
                return coerce_response_text(value)

    if isinstance(response, (list, tuple)):
        for value in response:
            text = coerce_response_text(value)
            if text:
                return text

    return ""


def _endpoint_prefix_match(value):
    lowered = str(value or "").lstrip("./").lower()
    return any(lowered.startswith(prefix) for prefix in ENDPOINT_PATH_PREFIXES)


def is_static_asset_url(url):
    path = str(urlparse(str(url or "")).path or "").lower()
    return any(path.endswith(ext) for ext in STATIC_ASSET_EXTENSIONS)


def _is_low_value_static_url(url):
    path = str(urlparse(str(url or "")).path or "").lower()
    return any(path.endswith(ext) for ext in LOW_VALUE_STATIC_EXTENSIONS)


def is_same_origin(base_url, url):
    parsed_base = urlparse(str(base_url or ""))
    parsed_url = urlparse(str(url or ""))
    return bool(
        parsed_base.scheme in ("http", "https")
        and parsed_url.scheme == parsed_base.scheme
        and parsed_url.netloc.lower() == parsed_base.netloc.lower()
    )


def _looks_like_endpoint_candidate(candidate):
    cleaned = _clean_candidate(candidate)
    if not cleaned or cleaned.startswith("//"):
        return False

    parsed = urlparse(cleaned)
    path = str(parsed.path or "")
    lowered_path = path.lower()

    if parsed.scheme and parsed.scheme not in ("http", "https"):
        return False

    if not parsed.scheme and not cleaned.startswith("/") and not _endpoint_prefix_match(cleaned):
        return False

    if is_static_asset_url(cleaned):
        return False

    if parsed.query:
        return True

    return _endpoint_prefix_match(cleaned) or any(
        marker in lowered_path
        for marker in (
            "/api", "/rest", "/graphql", "/v1", "/v2", "/search",
            "/product", "/account", "/profile", "/user", "/auth",
            "/login", "/cart", "/checkout", "/order", "/socket.io", "swagger",
            "openapi", "/api-docs",
        )
    )


def normalize_candidate_url(base_url, candidate):
    cleaned = _clean_candidate(candidate)
    if not _looks_like_endpoint_candidate(cleaned):
        return None

    if not urlparse(cleaned).scheme and not cleaned.startswith("/") and _endpoint_prefix_match(cleaned):
        cleaned = f"/{cleaned.lstrip('./')}"

    normalized = _canonical_url(urljoin(base_url, cleaned))
    parsed = urlparse(normalized)

    if parsed.scheme not in ("http", "https"):
        return None

    if not is_same_origin(base_url, normalized):
        return None

    if is_static_asset_url(normalized):
        return None

    return normalized


def extract_endpoints_from_js(js_text, base_url):
    candidates = []

    for content in _text_variants(js_text):
        for pattern in JS_ENDPOINT_PATTERNS:
            for match in pattern.finditer(content):
                candidates.append(match.group(1))

        for match in JS_QUOTED_ROUTE_RE.finditer(content):
            candidates.append(match.group(1))

        for match in JS_QUOTED_URL_RE.finditer(content):
            candidates.append(match.group(1))

    return _dedupe(
        url
        for url in (normalize_candidate_url(base_url, candidate) for candidate in candidates)
        if url
    )


def _json_loads_safely(raw_value):
    try:
        return json.loads(str(raw_value or "").strip())
    except Exception:
        return None


def _extract_urls_from_json_value(value, base_url, parent_key=None):
    candidates = []

    if isinstance(value, dict):
        for key, nested in value.items():
            candidates.extend(_extract_urls_from_json_value(nested, base_url, str(key or "").lower()))
        return candidates

    if isinstance(value, list):
        for nested in value:
            candidates.extend(_extract_urls_from_json_value(nested, base_url, parent_key))
        return candidates

    if isinstance(value, str):
        normalized = normalize_candidate_url(base_url, value)
        if normalized and (parent_key in JSON_VALUE_KEYS or _looks_like_endpoint_candidate(value)):
            candidates.append(normalized)

    return candidates


def _extract_json_assignment_urls(script_content, base_url):
    candidates = []
    for match in JS_JSON_ASSIGNMENT_RE.finditer(str(script_content or "")):
        parsed = _json_loads_safely(match.group(1))
        if parsed is None:
            continue
        candidates.extend(_extract_urls_from_json_value(parsed, base_url))
    return candidates


def extract_endpoints_from_hydration(html, base_url):
    try:
        soup = BeautifulSoup(str(html or ""), "html.parser")
    except Exception:
        return []

    candidates = []
    for script in soup.find_all("script"):
        script_type = str(script.get("type") or "").split(";", 1)[0].strip().lower()
        script_id = str(script.get("id") or "").strip()
        script_content = script.string or script.get_text("\n", strip=True)

        if not script_content:
            continue

        if script_id == "__NEXT_DATA__" or script_type in JSON_SCRIPT_TYPES:
            parsed = _json_loads_safely(script_content)
            if parsed is not None:
                candidates.extend(_extract_urls_from_json_value(parsed, base_url))

        candidates.extend(_extract_json_assignment_urls(script_content, base_url))

    return _dedupe(candidates)


def extract_api_hint_urls(text, base_url):
    lowered = str(text or "").lower()
    candidates = []

    if "/api" in lowered or '"api"' in lowered or "'api'" in lowered:
        candidates.append("/api")

    for marker, paths in API_HINTS.items():
        if marker in lowered:
            candidates.extend(paths)

    return _dedupe(
        url
        for url in (normalize_candidate_url(base_url, candidate) for candidate in candidates)
        if url
    )


def extract_form_discovery(html, base_url):
    try:
        soup = BeautifulSoup(str(html or ""), "html.parser")
    except Exception:
        return []

    forms = []
    for form in soup.find_all("form"):
        action = form.get("action") or base_url
        action_url = _canonical_url(urljoin(base_url, str(action or "")))

        if not is_same_origin(base_url, action_url):
            continue

        method = str(form.get("method") or "get").strip().lower() or "get"
        params = []
        seen_params = set()
        hidden_fields = []

        for field in form.find_all(["input", "textarea", "select"]):
            name = str(field.get("name") or "").strip()
            if not name:
                continue

            field_type = str(field.get("type") or "").strip().lower()
            if field.name == "input" and field_type == "hidden":
                hidden_fields.append({"name": name, "value": field.get("value", "")})

            if name in seen_params:
                continue
            seen_params.add(name)
            params.append(name)

        action_params = [
            key
            for key, _value in parse_qsl(urlparse(action_url).query, keep_blank_values=True)
            if key
        ]

        forms.append({
            "action": action_url,
            "url": action_url,
            "method": method,
            "params": params,
            "hidden_fields": hidden_fields,
            "hidden_params": [field["name"] for field in hidden_fields],
            "action_params": action_params,
            "source": "form_action",
            "form_action": True,
        })

    return forms


def extract_script_srcs(html, base_url):
    raw_html = str(html or "")
    try:
        soup = BeautifulSoup(raw_html, "html.parser")
    except Exception:
        soup = None

    urls = []
    raw_sources = []

    if soup is not None:
        for script in soup.find_all("script", src=True):
            raw_sources.append(str(script.get("src") or "").strip())

    for match in RAW_SCRIPT_SRC_RE.finditer(raw_html):
        raw_sources.append(next((group for group in match.groups() if group), "").strip())

    for src in raw_sources:
        if not src:
            continue

        parsed_src = urlparse(src)
        if parsed_src.scheme and parsed_src.scheme.lower() not in ("http", "https"):
            continue

        script_url = _canonical_url(urljoin(base_url, src))
        parsed = urlparse(script_url)
        path = str(parsed.path or "").lower()

        if parsed.scheme not in ("http", "https"):
            continue
        if not is_same_origin(base_url, script_url):
            continue
        if path.endswith(".map"):
            continue
        if not path.endswith(".js"):
            continue

        urls.append(script_url)

    return _dedupe(urls)


def _script_stem_tokens(script_url):
    path = str(urlparse(str(script_url or "")).path or "").lower()
    filename = path.rsplit("/", 1)[-1]
    stem = filename[:-3] if filename.endswith(".js") else filename
    return [token for token in re.split(r"[^a-z0-9]+", stem) if token], path


def _script_source_endpoint_score(script_url):
    tokens, path = _script_stem_tokens(script_url)
    token_set = set(tokens)
    score = 0

    if path.endswith(".map") or not path.endswith(".js"):
        return -100

    if token_set & APP_SCRIPT_MARKERS:
        score += 80
    if any(marker in path for marker in ("/main.", "/app.", "/application.", "/bundle.", "/index.")):
        score += 40
    if "/chunks/" in path and token_set & APP_SCRIPT_MARKERS:
        score += 20

    if token_set & LOW_VALUE_SCRIPT_MARKERS:
        score -= 70
    if any(marker in path for marker in ("/polyfills", "/runtime", "/scripts", "/zone", "/jquery", "/bootstrap")):
        score -= 20
    if any(marker in path for marker in ("analytics", "tracking", "googletagmanager", "hotjar")):
        score -= 30

    return score


def rank_script_sources_for_endpoint_discovery(script_urls):
    candidates = []
    seen = set()

    for index, script_url in enumerate(list(script_urls or [])):
        normalized = _canonical_url(script_url)
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)

        normalized_path = str(urlparse(normalized).path or "").lower()
        if not normalized_path.endswith(".js"):
            continue
        if is_static_asset_url(normalized):
            continue

        candidates.append((
            -_script_source_endpoint_score(normalized),
            index,
            normalized,
        ))

    return [script_url for _score, _index, script_url in sorted(candidates)]


def select_script_sources_for_endpoint_discovery(script_urls, limit):
    ranked = rank_script_sources_for_endpoint_discovery(script_urls)
    try:
        max_count = max(1, int(limit or 1))
    except Exception:
        max_count = 1
    return ranked[:max_count]


def _is_api_like_url(url):
    path = str(urlparse(str(url or "")).path or "").lower()
    return any(
        marker in path
        for marker in ("/api", "/rest", "/graphql", "/v1", "/v2", "/v3", "swagger", "openapi", "/api-docs")
    )


def _is_auth_like_url(url):
    path = str(urlparse(str(url or "")).path or "").lower()
    return any(
        marker in path
        for marker in (
            "/auth", "/login", "/signin", "/account", "/profile",
            "/cart", "/checkout", "/order", "/orders", "/user",
            "/users", "/admin",
        )
    )


def candidate_actionability_metadata(url, source=None, extra_metadata=None):
    parsed = urlparse(str(url or ""))
    extra_metadata = dict(extra_metadata or {})
    hidden_fields = extra_metadata.get("hidden_fields") or []
    params = list(extra_metadata.get("params") or [])
    action_params = list(extra_metadata.get("action_params") or [])
    query_params = [
        name
        for name, _value in parse_qsl(parsed.query, keep_blank_values=True)
        if name
    ]
    hidden_count = len(hidden_fields) if isinstance(hidden_fields, list) else 0
    source_name = str(source or extra_metadata.get("source") or "")
    path = str(parsed.path or "").lower()

    return {
        "api_like": _is_api_like_url(url),
        "has_query": bool(parsed.query),
        "has_parameters": bool(query_params or params or action_params or hidden_count),
        "form_action": source_name == "form_action" or bool(extra_metadata.get("form_action")),
        "hidden_fields": hidden_count,
        "graphql_like": "/graphql" in path,
        "openapi_like": any(marker in path for marker in ("openapi", "swagger", "api-docs")),
        "auth_like": _is_auth_like_url(url),
        "low_value_static": _is_low_value_static_url(url),
    }


def merge_actionability_metadata(existing, incoming):
    merged = dict(existing or {})
    for key, value in dict(incoming or {}).items():
        if key == "hidden_fields":
            merged[key] = max(int(merged.get(key) or 0), int(value or 0))
        elif isinstance(value, bool):
            merged[key] = bool(merged.get(key)) or value
        else:
            merged[key] = value
    return merged


def _actionability_score(metadata):
    metadata = dict(metadata or {})
    if metadata.get("low_value_static"):
        return -50

    score = 0
    if metadata.get("graphql_like") or metadata.get("openapi_like"):
        score += 45
    if metadata.get("api_like"):
        score += 40
    if metadata.get("has_query"):
        score += 25
    if metadata.get("has_parameters"):
        score += 20
    if metadata.get("form_action"):
        score += 20
    if metadata.get("hidden_fields"):
        score += 10
    if metadata.get("auth_like"):
        score += 15
    return score


def rank_discovery_candidates(urls_or_records, metadata_by_url=None):
    metadata_by_url = dict(metadata_by_url or {})
    buckets = {"high": [], "medium": [], "low": []}
    scored = []
    seen = set()

    for item in list(urls_or_records or []):
        if isinstance(item, dict):
            url = item.get("url") or item.get("action")
            item_metadata = item
        else:
            url = item
            item_metadata = {}

        normalized_url = _canonical_url(url)
        if not normalized_url or normalized_url in seen:
            continue
        seen.add(normalized_url)

        metadata = merge_actionability_metadata(
            candidate_actionability_metadata(normalized_url, extra_metadata=item_metadata),
            metadata_by_url.get(normalized_url),
        )
        score = _actionability_score(metadata)

        if score >= 40:
            bucket = "high"
        elif score >= 10:
            bucket = "medium"
        else:
            bucket = "low"

        buckets[bucket].append(normalized_url)
        scored.append((bucket, -score, len(str(normalized_url)), str(normalized_url), normalized_url))

    ranked = [item[-1] for item in sorted(scored)]
    return ranked, {name: len(items) for name, items in buckets.items()}


def summarize_api_js_discovery(
    inline_endpoints=None,
    hydration_endpoints=None,
    external_script_endpoints=None,
    form_records=None,
    all_candidates=None,
    rank_counts=None,
):
    form_records = list(form_records or [])
    return {
        "inline_endpoint_candidates": len(set(inline_endpoints or [])),
        "hydration_endpoint_candidates": len(set(hydration_endpoints or [])),
        "external_script_endpoint_candidates": len(set(external_script_endpoints or [])),
        "form_actions": len({record.get("action") for record in form_records if record.get("action")}),
        "hidden_fields": sum(len(record.get("hidden_fields") or []) for record in form_records),
        "api_like_candidates": sum(
            1
            for url in set(all_candidates or [])
            if candidate_actionability_metadata(url).get("api_like")
        ),
        "ranked_actionable_candidates": dict(rank_counts or {"high": 0, "medium": 0, "low": 0}),
    }
