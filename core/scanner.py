import argparse
from core.scan_controller import ScanController
from core.logger import log_info
from core.cli_menu import main as menu_main


def run_scan(target, profile=None, mode="quick", no_crawl=False, verify_ssl=False):

    controller = ScanController(
        target=target,
        profile=profile,
        mode=mode,
        no_crawl=no_crawl,
        verify_ssl=verify_ssl
    )

    return controller.run()


def show_banner():

    print(r"""
        ┏┓┏┓┳┓┳┳┓┏┓┓ 
        ┗┓┣ ┃┃┃┃┃┣ ┃ 
        ┗┛┗┛┛┗┻┛┗┗┛┗┛
        ┓┏┳┳┳┓┏┳┓┏┓┳┓
        ┣┫┃┃┃┃ ┃ ┣ ┣┫
        ┛┗┗┛┛┗ ┻ ┗┛┛┗

                SentinelHunter v2
    """)


def show_warning():

    print("="*60)
    print("⚠️  WARNING")
    print("="*60)
    print("SentinelHunter is for authorized security testing only.")
    print("Do NOT scan systems without explicit permission.")
    print("Unauthorized scanning may violate laws in your country.")
    print("="*60)

    confirm = input("Type 'I AGREE' to continue: ").strip()

    if confirm != "I AGREE":
        print("Exiting SentinelHunter.")
        exit(0)


def main():

    log_info("HARDENED SSRF DETECTOR ACTIVE")

    show_banner()
    show_warning()

    parser = argparse.ArgumentParser(description="SentinelHunter Scanner")

    parser.add_argument("-u", "--url", help="Target URL")

    parser.add_argument(
        "-m",
        "--mode",
        default="quick",
        choices=["quick", "balanced", "deep"],
        help="Scan mode"
    )

    parser.add_argument(
        "--no-crawl",
        action="store_true",
        help="Disable crawling and scan only the provided URL"
    )

    parser.add_argument(
        "--verify-ssl",
        action="store_true",
        help="Enable SSL certificate verification for HTTPS scans"
    )

    parser.add_argument(
        "--menu",
        action="store_true",
        help="Launch interactive SentinelHunter CLI menu"
    )

    args = parser.parse_args()

    # -----------------------------------
    # If arguments are provided → normal CLI
    # -----------------------------------

    if args.menu:
        return menu_main()

    if args.url:

        scan_id, _ = run_scan(
            target=args.url,
            profile=None,
            mode=args.mode,
            no_crawl=args.no_crawl,
            verify_ssl=args.verify_ssl
        )

        return 0

    # -----------------------------------
    # Interactive CLI Menu (original logic kept)
    # -----------------------------------

    # -----------------------------------
    # Launch real CLI menu
    # -----------------------------------

    return menu_main()

    
if __name__ == "__main__":
    raise SystemExit(main())