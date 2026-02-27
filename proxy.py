import socket
import threading
import queue

from core.passive_engine import analyze_response
from core.database import insert_passive_vulnerability

# =============================
# GLOBAL QUEUES (UI Access)
# =============================

traffic_queue = queue.Queue()
intercept_queue = queue.Queue()
release_queue = queue.Queue()
replay_queue = queue.Queue()   # ✅ REQUIRED FOR GUI


# =============================
# PROXY SERVER
# =============================

class ProxyServer:

    def __init__(self, host="127.0.0.1", port=8080):
        self.host = host
        self.port = port
        self.running = False

    def start(self):
        self.running = True
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind((self.host, self.port))
        server.listen(100)
        print(f"[+] Proxy running on {self.host}:{self.port}")

        while self.running:
            client_socket, addr = server.accept()
            threading.Thread(
                target=self.handle_client,
                args=(client_socket,),
                daemon=True
            ).start()

    def handle_client(self, client_socket):
        try:
            request = client_socket.recv(8192)
            if not request:
                client_socket.close()
                return

            decoded_request = request.decode(errors="ignore")

            # Push to live traffic
            traffic_queue.put(decoded_request)

            # Intercept support
            intercept_queue.put(decoded_request)

            # Wait for release (optional modification)
            modified_request = release_queue.get()

            # Extract host
            host = self.extract_host(modified_request)
            if not host:
                client_socket.close()
                return

            # Forward request
            remote = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            remote.connect((host, 80))
            remote.send(modified_request.encode())

            response = remote.recv(8192)

            decoded_response = response.decode(errors="ignore")

            # Passive analysis
            findings = analyze_response(decoded_request, decoded_response)

            for finding in findings:
                insert_passive_vulnerability(finding)

            # Send back to client
            client_socket.send(response)

            # Add to replay queue
            replay_queue.put({
                "request": decoded_request,
                "response": decoded_response
            })

            remote.close()
            client_socket.close()

        except Exception as e:
            print("Proxy error:", e)
            client_socket.close()

    def extract_host(self, request_text):
        lines = request_text.split("\n")
        for line in lines:
            if line.lower().startswith("host:"):
                return line.split(":")[1].strip()
        return None


# =============================
# START FUNCTION
# =============================

def start_proxy():
    proxy = ProxyServer()
    threading.Thread(target=proxy.start, daemon=True).start()
