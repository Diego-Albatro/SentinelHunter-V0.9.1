import argparse
from core.scan_controller import ScanController
from core.logger import log_info


def run_scan(target, profile=None, mode="quick", no_crawl=False):
    controller = ScanController(
        target=target,
        profile=profile,
        mode=mode,
        no_crawl=no_crawl  # NEW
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

    # NEW FLAG
    parser.add_argument(
        "--no-crawl",
        action="store_true",
        help="Disable crawling and scan only the provided URL"
    )

    args = parser.parse_args()

    scan_id, _ = run_scan(
        target=args.url,
        profile=None,
        mode=args.mode,
        no_crawl=args.no_crawl  # NEW
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())