import gc
import json
import network
import socket
import time


# ===================== CONFIG =====================
# This file is for ESP8266 MicroPython honeypot.
IDS_SSID = "IDS_SECURE_AP"
IDS_PASSWORD = "idsproject123"
DEVICE_ID = "ESP8266_HONEYPOT_01"

# The laptop IP on the IDS WiFi may change. This board will auto-discover
# whichever 192.168.4.x device is serving the backend on port 8000.
BACKEND_PORT = 8000
BACKEND_PATH = "/honeypot"
BACKEND_DISCOVERY_RANGE = range(3, 21)
backend_honeypot_url = None

HONEYPOT_IP = "192.168.4.2"
GATEWAY_IP = "192.168.4.1"
SUBNET = "255.255.255.0"
DNS = "8.8.8.8"
SERVER_PORT = 80
CONNECT_TIMEOUT_SECONDS = 25
REQUEST_BUFFER_SIZE = 1024
MAX_PAYLOAD_LENGTH = 700
# ==================================================


def safe_decode(data):
    try:
        return data.decode()
    except Exception:
        try:
            return str(data, "utf-8")
        except Exception:
            return str(data)


def connect_to_ids_ap():
    ap = network.WLAN(network.AP_IF)
    ap.active(False)

    sta = network.WLAN(network.STA_IF)
    sta.active(True)
    sta.ifconfig((HONEYPOT_IP, SUBNET, GATEWAY_IP, DNS))

    while not sta.isconnected():
        print("Connecting to IDS AP:", IDS_SSID)
        print("Expected IDS IP:", GATEWAY_IP)
        sta.disconnect()
        time.sleep(1)
        sta.connect(IDS_SSID, IDS_PASSWORD)

        start = time.time()
        while not sta.isconnected() and time.time() - start < CONNECT_TIMEOUT_SECONDS:
            print("WiFi status:", sta.status())
            time.sleep(1)

        if not sta.isconnected():
            print("Could not connect yet. Check that IDS ESP32 AP is ON and SSID/password match.")
            time.sleep(3)

    print()
    print("Honeypot connected")
    print("IP:", sta.ifconfig()[0])
    return sta


def parse_request(request_text):
    lines = request_text.split("\r\n")
    first_line = lines[0] if lines else ""
    parts = first_line.split(" ")

    method = parts[0] if len(parts) > 0 else "UNKNOWN"
    path = parts[1] if len(parts) > 1 else "/"
    user_agent = ""

    for line in lines:
        if line.lower().startswith("user-agent:"):
            user_agent = line.split(":", 1)[1].strip()

    return method, path, user_agent


def send_honeypot_log(ip, method, path, payload, user_agent):
    backend_url = discover_backend_url()
    if not backend_url:
        print("Skipping honeypot log: backend not found")
        return

    try:
        import urequests

        gc.collect()
        data = {
            "device_id": DEVICE_ID,
            "ip": ip,
            "method": method,
            "path": path,
            "payload": payload[:MAX_PAYLOAD_LENGTH],
            "user_agent": user_agent[:120],
        }

        response = urequests.post(
            backend_url,
            data=json.dumps(data),
            headers={"Content-Type": "application/json"},
        )
        print("Backend status:", response.status_code)
        response.close()
    except Exception as error:
        print("Honeypot log error:", error)
        retry_url = discover_backend_url(force=True)
        if retry_url and retry_url != backend_url:
            try:
                response = urequests.post(
                    retry_url,
                    data=json.dumps(data),
                    headers={"Content-Type": "application/json"},
                )
                print("Backend retry status:", response.status_code)
                response.close()
            except Exception as retry_error:
                print("Honeypot retry failed:", retry_error)


def http_response(body):
    response = "HTTP/1.1 200 OK\r\n"
    response += "Content-Type: text/html\r\n"
    response += "Connection: close\r\n"
    response += "\r\n"
    response += body
    return response


def send_text(conn, text):
    data = text.encode("utf-8")
    try:
        conn.sendall(data)
    except AttributeError:
        conn.send(data)


def build_backend_url(host, path):
    return "http://{}:{}{}".format(host, BACKEND_PORT, path)


def probe_backend(host):
    sock = None
    try:
        addr = socket.getaddrinfo(host, BACKEND_PORT)[0][-1]
        sock = socket.socket()
        sock.settimeout(1)
        sock.connect(addr)
        request = (
            "GET /health HTTP/1.1\r\n"
            "Host: {}\r\n"
            "Connection: close\r\n\r\n"
        ).format(host)
        sock.send(request.encode("utf-8"))
        response = safe_decode(sock.recv(160))
        return "200 OK" in response
    except Exception:
        return False
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass


def discover_backend_url(force=False):
    global backend_honeypot_url

    if (not force) and backend_honeypot_url:
        return backend_honeypot_url

    candidates = []
    if backend_honeypot_url and "://" in backend_honeypot_url:
        cached_host = backend_honeypot_url.split("://", 1)[1].split(":", 1)[0]
        candidates.append(cached_host)

    for last_octet in BACKEND_DISCOVERY_RANGE:
        host = "192.168.4.{}".format(last_octet)
        if host not in candidates and host != HONEYPOT_IP:
            candidates.append(host)

    print("Searching backend on IDS network...")
    for host in candidates:
        print("Checking backend host:", host)
        if probe_backend(host):
            backend_honeypot_url = build_backend_url(host, BACKEND_PATH)
            print("Backend discovered:", backend_honeypot_url)
            return backend_honeypot_url

    backend_honeypot_url = None
    print("Backend discovery failed")
    return None


def fake_login_page():
    return """<!doctype html>
<html>
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>IoT Admin Panel</title>
  <style>
    body{margin:0;font-family:Arial,sans-serif;background:#eef3f8;color:#1b2430}
    .page{max-width:960px;margin:0 auto;padding:24px}
    .top{background:linear-gradient(135deg,#0d6efd,#00a6a6);color:#fff;padding:18px 20px;border-radius:8px 8px 0 0}
    .top h1{margin:0;font-size:26px}
    .top p{margin:6px 0 0;opacity:.92}
    .wrap{display:grid;grid-template-columns:1.3fr .9fr;gap:18px;background:#fff;border:1px solid #dbe4ee;border-top:0;border-radius:0 0 8px 8px;padding:18px}
    .panel{border:1px solid #d7e1eb;border-radius:8px;padding:16px;background:#fbfdff}
    .muted{color:#617089;font-size:14px}
    .badge{display:inline-block;background:#e7f1ff;color:#0d6efd;border-radius:999px;padding:6px 10px;font-size:12px;font-weight:700}
    .meta{display:grid;grid-template-columns:repeat(2,minmax(120px,1fr));gap:10px;margin-top:14px}
    .stat{background:#f3f7fb;border-radius:8px;padding:12px}
    .stat b{display:block;font-size:12px;color:#617089;margin-bottom:4px}
    label{display:block;font-size:13px;font-weight:700;margin:0 0 6px}
    input{width:100%;box-sizing:border-box;padding:11px 12px;border:1px solid #c9d5e3;border-radius:8px;margin-bottom:12px;background:#fff}
    button{width:100%;padding:12px;border:0;border-radius:8px;background:#0d6efd;color:#fff;font-weight:700}
    .links a{display:block;color:#0d6efd;text-decoration:none;padding:8px 0}
    @media(max-width:700px){.wrap{grid-template-columns:1fr}}
  </style>
</head>
<body>
  <div class="page">
    <div class="top">
      <h1>Device Operations Console</h1>
      <p>Secure access required for configuration, diagnostics, and remote maintenance.</p>
    </div>
    <div class="wrap">
      <div class="panel">
        <span class="badge">Online</span>
        <div class="meta">
          <div class="stat"><b>Firmware</b>v1.0.3</div>
          <div class="stat"><b>Model</b>EdgeSensor-X2</div>
          <div class="stat"><b>Region</b>Lab Cluster A</div>
          <div class="stat"><b>Last Sync</b>2 min ago</div>
        </div>
        <h3>Administrator Access</h3>
        <p class="muted">Use your device credentials to continue to the management workspace.</p>
        <form method="POST" action="/login">
          <label>Username</label>
          <input name="username" placeholder="admin">
          <label>Password</label>
          <input name="password" type="password" placeholder="Enter password">
          <button type="submit">Sign In</button>
        </form>
      </div>
      <div class="panel">
        <h3>Quick Links</h3>
        <div class="links">
          <a href="/config">Network configuration</a>
          <a href="/sensors">Sensor calibration</a>
          <a href="/logs">Event history</a>
          <a href="/debug">Debug console</a>
        </div>
        <p class="muted">Scheduled maintenance window: 23:00 to 23:30 IST.</p>
      </div>
    </div>
  </div>
</body>
</html>
"""


def handle_client(conn, addr):
    attacker_ip = addr[0]
    request = conn.recv(REQUEST_BUFFER_SIZE)
    if not request:
        return
    request_text = safe_decode(request)
    method, path, user_agent = parse_request(request_text)

    print("Honeypot hit:", attacker_ip, method, path)
    send_honeypot_log(attacker_ip, method, path, request_text, user_agent)
    send_text(conn, http_response(fake_login_page()))


def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    except Exception:
        pass
    server.bind(("0.0.0.0", SERVER_PORT))
    server.listen(2)
    print("Honeypot HTTP server listening on port", SERVER_PORT)
    return server


def main():
    connect_to_ids_ap()
    discover_backend_url()
    server = start_server()

    while True:
        conn = None
        try:
            conn, addr = server.accept()
            conn.settimeout(3)
            handle_client(conn, addr)
        except Exception as error:
            print("Honeypot server error:", error)
        finally:
            if conn:
                conn.close()
            gc.collect()


main()
