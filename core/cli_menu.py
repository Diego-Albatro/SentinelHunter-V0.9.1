from core.logger import log_info
from core.scan_controller import ScanController
from core.crawler import run_crawler
from core.result_store import ResultStore
from core.param_discovery import discover_parameters
from core.fuzz_engine import fuzz_parameter

def caution_banner():
    print("\n" + "=" * 60)
    print("CAUTION")
    print("- Run scans only on systems you own or have permission to test.")
    print("- HTTPS verification may be disabled depending on your settings.")
    print("=" * 60 + "\n")


def ask_mode_menu():
    print("\nSelect scan mode")
    print("1) Quick")
    print("2) Balanced")
    print("3) Deep")

    choice = input("Select: ").strip()

    if choice == "1":
        return "quick"
    if choice == "2":
        return "balanced"
    if choice == "3":
        return "deep"

    print("Invalid choice, defaulting to Balanced.")
    return "balanced"


def progress_bar(percent, width=40):
    done = int((percent / 100) * width)
    left = width - done
    return "[" + ("#" * done) + ("-" * left) + f"] {percent:3d}%"


def scan_website():
    caution_banner()

    url = input("Enter target URL: ").strip()
    mode = ask_mode_menu()

    no_crawl = input("Disable crawl? (y/N): ").strip().lower() == "y"

    vuln_count = 0

    def progress_cb(stage_name, total_percent):
        bar = progress_bar(total_percent)
        print(
            f"\r{bar}  Stage: {stage_name}  Vulns: {vuln_count}",
            end="",
            flush=True,
        )

    verify_ssl = input("Verify HTTPS cert? (Y/n): ").strip().lower() != "n"

    controller = ScanController(
        target=url,
        mode=mode,
        no_crawl=no_crawl,
        verify_ssl=verify_ssl,
        cli_mode=True,
    )

    scan_id, results = controller.run()

    vuln_count = len(results or [])

    print("\n")
    print(f"Scan completed: {scan_id}")
    print(f"Findings: {vuln_count}\n")


def crawl_target():
    caution_banner()

    url = input("Enter target URL: ").strip()

    depth_in = input("Crawl depth (default 2): ").strip()
    depth = int(depth_in) if depth_in.isdigit() else 2

    print("\nCrawling...\n")

    urls = run_crawler(base_url=url, depth=depth)

    print("Crawl Results")
    print("-" * 60)

    for u in urls:
        print(u)

    print("-" * 60)
    print(f"Total: {len(urls)}\n")


def fuzz_parameters():
    caution_banner()

    url = input("Enter target URL: ").strip()

    print("\nFuzz Parameters is integrated but currently minimal.\n")
    print("Next upgrade will add:")
    print("- common param discovery")
    print("- reflection checks")
    print("- queue into ActiveStage\n")


def view_reports():
    store = ResultStore()

    findings = store.get_all()

    if not findings:
        print("\nNo saved reports.\n")
        store.close()
        return

    print("\nSaved Reports")
    print("-" * 60)

    for f in findings:
        print(f"Type: {f.get('type')}")
        print(f"Severity: {f.get('severity')}")
        print(f"Parameter: {f.get('parameter')}")
        print(f"URL: {f.get('url')}")
        print(f"Confidence: {f.get('confidence')}")
        print("-" * 60)

    store.close()
    print("")


def main():
    log_info("SentinelHunter CLI started")

    while True:
        print("\nSentinelHunter CLI")
        print("-------------------")
        print("1) Scan Website")
        print("2) Crawl Target")
        print("3) Fuzz Parameters")
        print("4) View Reports")
        print("5) Exit")

        option = input("\nSelect option: ").strip()

        if option == "1":
            scan_website()

        elif option == "2":
            crawl_target()

        elif option == "3":
            fuzz_parameters()

        elif option == "4":
            view_reports()

        elif option == "5":
            print("\nBye.\n")
            return 0

        else:
            print("Invalid option.")

def fuzz_parameters():

    caution_banner()

    url = input("Enter target URL: ").strip()

    print("\nDiscovering parameters...\n")

    params = discover_parameters(url)

    if not params:
        print("No parameters discovered.\n")
        return

    print("Discovered parameters:")

    for i, p in enumerate(params, 1):
        print(f"{i}) {p}")

    choice = input(
        "\nSelect parameters to fuzz (comma separated or ALL): "
    ).strip()

    if choice.upper() == "ALL":
        selected = params
    else:
        idx = [int(x)-1 for x in choice.split(",")]
        selected = [params[i] for i in idx]

    findings = []

    for p in selected:

        print(f"\nFuzzing parameter: {p}")

        res = fuzz_parameter(url, p)

        findings.extend(res)

    print("\nFuzzing complete.\n")

    for f in findings:
        print(f"[+] Reflection detected in {f['parameter']}")


if __name__ == "__main__":
    raise SystemExit(main())