import argparse
from core.scan_controller import ScanController
from core.logger import log_info


def run_scan(target, profile=None, mode="quick", no_crawl=False):
    controller = ScanController(
        target=target,
        profile=profile,
        mode=mode,
        no_crawl=no_crawl
    )
    return controller.run()


def main():
    log_info("HARDENED SSRF DETECTOR ACTIVE")

    parser = argparse.ArgumentParser(description="SentinelHunter Scanner")

    parser.add_argument("-u", "--url", required=True, help="Target URL")

    parser.add_argument(
        "-m", "--mode",
        default="quick",
        choices=["quick", "balanced", "deep"],
        help="Scan mode"
    )

    parser.add_argument(
        "--no-crawl",
        action="store_true",
        help="Disable crawling and scan only the provided URL"
    )

    # NEW: Optional external modules layer
    parser.add_argument(
        "--enable-modules",
        action="store_true",
        help="Enable external modular checks (safe extension layer)"
    )

    args = parser.parse_args()

    # -----------------------------
    # CORE SCAN (UNCHANGED)
    # -----------------------------
    scan_id, results = run_scan(
        target=args.url,
        profile=None,
        mode=args.mode,
        no_crawl=args.no_crawl
    )

    # -----------------------------
    # OPTIONAL MODULE LAYER
    # -----------------------------
    if args.enable_modules:
        try:
            from core.request_engine import RequestEngine
            from core.module_runner import ModuleRunner

            log_info("[ModuleRunner] Running external modules")

            engine = RequestEngine()

            # Inject your active session cookie
            engine.set_cookie(
                name="PHPSESSID",
                value="occkcsscod4nt012oijv020ms9",
                domain="test.loopteck.com"
            )
            runner = ModuleRunner(engine)

            extra_findings = runner.run_modules(args.url)

            results.extend(extra_findings)

        except Exception as e:
            log_info(f"[ModuleRunner] Error: {e}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())