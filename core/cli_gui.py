from rich.console import Console
from rich.prompt import Prompt

console = Console()


def select_mode():

    console.print("\n[bold cyan]SentinelHunter Scan Mode[/bold cyan]\n")

    console.print("[1] Quick Scan")
    console.print("[2] Balanced Scan")
    console.print("[3] Deep Scan\n")

    choice = Prompt.ask(
        "Select mode",
        choices=["1", "2", "3"],
        default="1"
    )

    if choice == "1":
        return "quick"
    elif choice == "2":
        return "balanced"
    elif choice == "3":
        return "deep"

    # fallback (should never happen)
    return "quick"