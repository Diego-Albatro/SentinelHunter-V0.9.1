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
        "-m", "--mode",
        choices=["quick", "balanced", "deep"],
        help="Scan mode"
    )

    parser.add_argument(
        "--no-crawl",
        action="store_true",
        help="Disable crawling"
    )

    args = parser.parse_args()

    # -----------------------------------
    # If arguments are provided → normal CLI
    # -----------------------------------

    if args.url:
        scan_id, _ = run_scan(
            target=args.url,
            profile=None,
            mode=args.mode or "quick",
            no_crawl=args.no_crawl
        )
        return 0

    # -----------------------------------
    # Interactive CLI Menu
    # -----------------------------------

    while True:

        print("\nSentinelHunter CLI")
        print("-------------------")
        print("1) Scan Website")
        print("2) Crawl Target (coming soon)")
        print("3) Fuzz Parameters (coming soon)")
        print("4) View Reports (coming soon)")
        print("5) Exit\n")

        choice = input("Select option: ").strip()

        if choice == "1":

            target = input("\nEnter target URL: ").strip()

            print("\nSelect Scan Mode:")
            print("1) Quick")
            print("2) Balanced")
            print("3) Deep")

            mode_choice = input("Enter choice: ").strip()

            if mode_choice == "1":
                mode = "quick"
            elif mode_choice == "2":
                mode = "balanced"
            elif mode_choice == "3":
                mode = "deep"
            else:
                print("Invalid mode.")
                continue

            run_scan(
                target=target,
                profile=None,
                mode=mode,
                no_crawl=False
            )

        elif choice == "5":
            print("Exiting SentinelHunter.")
            break

        else:
            print("Feature coming soon.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())