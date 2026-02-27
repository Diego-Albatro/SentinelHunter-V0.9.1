import socket
import ssl

def parse_request(raw_request):
    text = raw_request.decode(errors="ignore")
    lines = text.split("\r\n")

    request_line = lines[0]
    method, path, protocol = request_line.split(" ")

    headers = {}
    body = ""

    i = 1
    while i < len(lines) and lines[i]:
        if ":" in lines[i]:
            k, v = lines[i].split(":", 1)
            headers[k.strip()] = v.strip()
        i += 1

    if i + 1 < len(lines):
        body = "\r\n".join(lines[i + 1:])

    return method, path, protocol, headers, body


def build_request(method, path, protocol, headers, body):
    request_line = f"{method} {path} {protocol}\r\n"
    header_lines = ""

    for k, v in headers.items():
        header_lines += f"{k}: {v}\r\n"

    return (request_line + header_lines + "\r\n" + body).encode()


def send_request(host, port, raw_request):
    sock = socket.create_connection((host, port), timeout=10)

    if port == 443:
        context = ssl.create_default_context()
        sock = context.wrap_socket(sock, server_hostname=host)

    sock.sendall(raw_request)

    response = b""
    while True:
        try:
            data = sock.recv(8192)
            if not data:
                break
            response += data
        except:
            break

    sock.close()
    return response
