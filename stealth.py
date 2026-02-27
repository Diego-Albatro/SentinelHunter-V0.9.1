import random
import time

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
    "Mozilla/5.0 (X11; Linux x86_64)",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 14_0 like Mac OS X)"
]

EXTRA_HEADERS = [
    {"Accept-Language": "en-US,en;q=0.9"},
    {"Accept-Language": "en-GB,en;q=0.8"},
    {"Accept-Encoding": "gzip, deflate"},
    {"Cache-Control": "no-cache"}
]


def apply_stealth(session):
    """
    Randomize headers for stealth behavior.
    """
    session.headers.update({
        "User-Agent": random.choice(USER_AGENTS)
    })

    session.headers.update(random.choice(EXTRA_HEADERS))


def random_delay(min_delay=0.5, max_delay=2.0):
    """
    Introduce random delay between requests.
    """
    time.sleep(random.uniform(min_delay, max_delay))
