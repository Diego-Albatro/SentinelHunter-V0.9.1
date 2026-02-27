import uuid
from datetime import datetime
import base64

from core.stage_engine import Stage, StageEngine
from core.result_store import ResultStore
from core.request_engine import RequestEngine
from core.crawler import run_crawler
from core.scope import ScopeController

from core.stages.passive_stage import PassiveStage
from core.stages.active_stage import ActiveStage
from core.stages.enrichment_stage import EnrichmentStage


# ==========================================================
# AUTH PROFILE HANDLER
# ==========================================================

def apply_auth_profile(request_engine, profile):

    if not profile:
        return

    login_config = profile.get("login")
    if login_config:
        login_url = login_config.get("url")
        method = login_config.get("method", "POST").upper()
        data = login_config.get("data", {})

        if login_url:
            if method == "POST":
                request_engine.post(login_url, data=data)
            else:
                request_engine.get(login_url, params=data)

    cookies = profile.get("cookies")
    if cookies:
        cookie_domain = profile.get("cookie_domain")
        for name, value in cookies.items():
            request_engine.set_cookie(name, value, domain=cookie_domain)

    headers = profile.get("headers")
    if headers:
        request_engine.update_headers(headers)

    bearer = profile.get("bearer_token")
    if bearer:
        request_engine.update_headers({
            "Authorization": f"Bearer {bearer}"
        })

    basic_auth = profile.get("basic_auth")
    if basic_auth:
        username = basic_auth.get("username")
        password = basic_auth.get("password")

        if username is not None and password is not None:
            credentials = f"{username}:{password}"
            encoded = base64.b64encode(credentials.encode()).decode()

            request_engine.update_headers({
                "Authorization": f"Basic {encoded}"
            })


# ==========================================================
# MAIN SCAN FUNCTION
# ==========================================================

def run_scan(target, profile=None, mode="quick"):

    mode = mode.lower()

    # ==========================================================
    # MODE PROFILE CONFIGURATION (FIXED & CLEAN)
    # ==========================================================

    if mode == "deep":
        crawl_depth = 4
    elif mode == "balanced":
        crawl_depth = 2
    else:
        crawl_depth = 1

    scan_id = str(uuid.uuid4())
    timestamp = datetime.utcnow().isoformat()

    request_engine = RequestEngine(
        timeout=10,
        retries=2,
        requests_per_second=5,
        proxies=None,
        verify_ssl=False
    )

    apply_auth_profile(request_engine, profile)

    scope_controller = ScopeController(
        base_target=target,
        allow_subdomains=True
    )

    # ==========================================================
    # CRAWLER
    # ==========================================================

    discovered_urls = run_crawler(
        base_url=target,
        depth=crawl_depth,
        session=request_engine.session,
        scope_controller=scope_controller
    )

    if not discovered_urls:
        discovered_urls = [target]

    # ==========================================================
    # STAGES
    # ==========================================================

    passive = PassiveStage(mode=mode)

    active = ActiveStage(
        attacker_host="test.loopteck.com",
        mode=mode
    )

    enrichment = EnrichmentStage()

    stages = [
        Stage("Passive Analysis", 30, passive.execute),
        Stage("Active Scanning", 50, active.execute, timeout=180),
        Stage("Enrichment", 20, enrichment.execute)
    ]

    engine = StageEngine(stages)

    all_findings = []

    for url in discovered_urls:
        print(f"[Crawler] Scanning: {url}")
        findings = engine.run(url, profile, request_engine)
        all_findings.extend(findings)

    # ==========================================================
    # GLOBAL DEDUPLICATION
    # ==========================================================

    deduplicated = []
    seen = set()

    for f in all_findings:
        key = (f.vuln_type, f.parameter)

        if key not in seen:
            seen.add(key)
            deduplicated.append(f)

    # ==========================================================
    # STORE RESULTS
    # ==========================================================

    store = ResultStore()
    store.store(deduplicated)

    results = []

    for f in deduplicated:
        results.append({
            "type": f.vuln_type,
            "severity": f.severity,
            "parameter": f.parameter,
            "url": f.url,
            "confidence": f.confidence,
            "risk_score": f.risk_score,
            "scan_id": scan_id,
            "timestamp": timestamp
        })

    store.close()

    print('**************************************************************************')
    print('Scanner ID:\n')
    for s in scan_id:
        print(s)

    print('Results:\n')
    for index, result in enumerate(results):
        print(f"Result {index}: {result}")
    print("\n")
    print('**************************************************************************')

    return scan_id, results