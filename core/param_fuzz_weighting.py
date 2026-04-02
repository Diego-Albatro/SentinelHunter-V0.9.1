import re


OBJECT_REFERENCE_NAMES = {
    "id",
    "user",
    "user_id",
    "account",
    "account_id",
    "profile",
    "order",
    "cart",
    "item",
    "product",
    "variant",
}

AUTH_SESSION_NAMES = {
    "token",
    "auth",
    "session",
    "key",
    "api_key",
}

REDIRECT_URL_NAMES = {
    "redirect",
    "url",
    "next",
    "return",
    "dest",
    "callback",
}

FILE_PATH_NAMES = {
    "file",
    "path",
    "download",
    "upload",
    "image",
}

SEARCH_QUERY_NAMES = {
    "q",
    "query",
    "search",
    "lang",
    "email",
}

FRONTEND_INTERNAL_HINTS = (
    "innerhtml",
    "outerhtml",
    "onclick",
    "onload",
    "style",
    "class",
    "aria",
    "data-",
    "data_",
    "react",
    "vue",
)


def normalize_param_name(name: str) -> str:
    value = str(name or "").strip().lower()
    value = value.replace("[]", "")
    value = value.replace("[", "_").replace("]", "")
    value = re.sub(r"[^a-z0-9_-]+", "_", value)
    value = re.sub(r"_+", "_", value).strip("_-")
    return value


def _tokenize(name: str) -> set[str]:
    normalized = normalize_param_name(name)
    if not normalized:
        return set()

    return {
        token
        for token in normalized.replace("-", "_").split("_")
        if token
    }


def _contains_any(normalized_name: str, tokens: set[str]) -> bool:
    normalized_tokens = _tokenize(normalized_name)
    if normalized_name in tokens:
        return True

    return any(token in tokens for token in normalized_tokens)


def _priority_for_score(score: int) -> str:
    if score >= 8:
        return "high"
    if score >= 4:
        return "medium"
    return "low"


def score_param(name: str, source: str = "", reflected: bool = False, context: str = "") -> int:
    normalized_name = normalize_param_name(name)
    source_lower = str(source or "").lower()
    context_lower = str(context or "").lower()
    score = 0

    if _contains_any(normalized_name, OBJECT_REFERENCE_NAMES):
        score += 5

    if _contains_any(normalized_name, AUTH_SESSION_NAMES):
        score += 5

    if _contains_any(normalized_name, REDIRECT_URL_NAMES):
        score += 4

    if _contains_any(normalized_name, FILE_PATH_NAMES):
        score += 4

    if _contains_any(normalized_name, SEARCH_QUERY_NAMES):
        score += 2

    if reflected:
        score += 3

    if "form" in source_lower:
        score += 2
    elif "url" in source_lower or "query" in source_lower:
        score += 2

    if any(hint in normalized_name or hint in context_lower for hint in FRONTEND_INTERNAL_HINTS):
        score -= 10

    if len(normalized_name) > 25:
        score -= 3

    return max(0, score)


def rank_params(params: list) -> list:
    ranked_entries = []

    for index, item in enumerate(list(params or [])):
        if isinstance(item, dict):
            entry = dict(item)
            name = (
                entry.get("name")
                or entry.get("param")
                or entry.get("parameter")
                or entry.get("key")
                or ""
            )
        else:
            entry = {"name": str(item or ""), "original": item}
            name = entry["name"]

        source = entry.get("source", "")
        reflected = bool(entry.get("reflected", False))
        context = entry.get("context", "")
        score = score_param(name, source=source, reflected=reflected, context=context)

        entry["name"] = str(name or "")
        entry["fuzz_score"] = score
        entry["fuzz_priority"] = _priority_for_score(score)
        ranked_entries.append((index, entry))

    ranked_entries.sort(key=lambda item: (-item[1]["fuzz_score"], item[0]))
    return [entry for _, entry in ranked_entries]
