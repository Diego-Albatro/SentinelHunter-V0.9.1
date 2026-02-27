from datetime import datetime
import threading


class TrafficStore:
    def __init__(self):
        self.entries = []
        self.lock = threading.Lock()

    def add(self, request, response):
        summary = request.split(b"\r\n")[0].decode(errors="ignore")

        entry = {
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "request": request,
            "response": response,
            "summary": summary
        }

        with self.lock:
            self.entries.append(entry)

    def get_all(self):
        with self.lock:
            return list(self.entries)

    def get_last(self, count=20):
        with self.lock:
            return self.entries[-count:]

    def clear(self):
        with self.lock:
            self.entries.clear()


traffic_store = TrafficStore()
