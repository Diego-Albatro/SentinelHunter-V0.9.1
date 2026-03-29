"""Project-level CLI launcher for SentinelHunter."""

from core.scanner import main as scanner_main


def main():
    return scanner_main()
