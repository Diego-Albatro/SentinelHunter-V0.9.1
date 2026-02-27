import threading

class ScanCancelled(Exception):
    pass

class CancellationToken:
    def __init__(self) -> None:
        self._flag = threading.Event()

    def cancel(self) -> None:
        self._flag.set()

    def is_cancelled(self) -> bool:
        return self._flag.is_set()

    def raise_if_cancelled(self) -> None:
        if self.is_cancelled():
            raise ScanCancelled("Scan cancelled by user")