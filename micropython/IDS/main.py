import gc
import json
import network
import socket
import time
from machine import Pin
import dht


# ===================== CONFIG =====================
AP_SSID = "IDS_SECURE_AP"
AP_PASSWORD = "idsproject123"
DEVICE_ID = "ESP32_IDS_01"

# The laptop IP on the IDS WiFi may change. This board will auto-discover
# whichever 192.168.4.x device is serving the backend on port 8000.
BACKEND_PORT = 8000
BACKEND_PATH = "/log"
BACKEND_DISCOVERY_RANGE = range(3, 21)
backend_log_url = None
HONEYPOT_URL = "http://192.168.4.2/"
WHITELISTED_IPS = [
    # Example:
    # "192.168.4.3",
]

DHT_PIN = 14
PIR_PIN = 26
BUZZER_PIN = 25
BUZZER_ACTIVE_LOW = True

MAX_CLIENTS = 12
DOS_WINDOW_SECONDS = 10
DOS_LIMIT = 18
RAPID_GAP_MS = 700
RAPID_LIMIT = 7
TRUST_WARNING_THRESHOLD = 60
TRUST_REDIRECT_THRESHOLD = 30
SERVER_PORT = 80
# ==================================================


dht_sensor = dht.DHT11(Pin(DHT_PIN))
pir_sensor = Pin(PIR_PIN, Pin.IN, Pin.PULL_DOWN)
BUZZER_ON = 0 if BUZZER_ACTIVE_LOW else 1
BUZZER_OFF = 1 if BUZZER_ACTIVE_LOW else 0
buzzer = Pin(BUZZER_PIN, Pin.OUT, value=BUZZER_OFF)

clients = {}


def safe_decode(data):
    try:
        return data.decode()
    except Exception:
        try:
            return str(data, "utf-8")
        except Exception:
            return str(data)


def ticks_diff(now, old):
    return time.ticks_diff(now, old)


def risk_from_trust(trust):
    if trust >= 80:
        return "LOW"
    if trust >= 60:
        return "MEDIUM"
    if trust >= 30:
        return "HIGH"
    return "CRITICAL"


def is_whitelisted_ip(ip):
    return ip in WHITELISTED_IPS


def get_client(ip):
    if ip in clients:
        return clients[ip]

    if len(clients) >= MAX_CLIENTS:
        return None

    clients[ip] = {
        "trust": 100,
        "request_count": 0,
        "rapid_count": 0,
        "window_start": time.time(),
        "last_request": time.ticks_ms(),
        "last_path": "",
        "whitelisted": is_whitelisted_ip(ip),
    }
    return clients[ip]


def reduce_trust(client, value):
    client["trust"] -= value
    if client["trust"] < 0:
        client["trust"] = 0


def beep_for_alert(trust):
    if trust < TRUST_REDIRECT_THRESHOLD:
        print("Buzzer trigger: CRITICAL trust score", trust)
        buzzer.value(BUZZER_ON)
        time.sleep_ms(180)
        buzzer.value(BUZZER_OFF)
    elif trust < TRUST_WARNING_THRESHOLD:
        print("Buzzer trigger: WARNING trust score", trust)
        buzzer.value(BUZZER_ON)
        time.sleep_ms(60)
        buzzer.value(BUZZER_OFF)


def read_sensors():
    temperature = 0
    motion = 0

    try:
        dht_sensor.measure()
        temperature = dht_sensor.temperature()
        humidity = dht_sensor.humidity()
        print("DHT11 connected: temperature={}C humidity={}%".format(temperature, humidity))
    except Exception as error:
        print("DHT11 not connected or read failed:", error)

    try:
        motion = pir_sensor.value()
        if motion:
            print("PIR connected: motion detected, value=1")
        else:
            print("PIR value=0: no motion or PIR not connected")
    except Exception as error:
        print("PIR not connected or read failed:", error)

    return temperature, motion


def send_backend_log(
    ip, trust, risk, event_type, reason, action, temperature, submitted_temperature, motion
):
    payload = {
        "device_id": DEVICE_ID,
        "ip": ip,
        "trust": trust,
        "risk": risk,
        "severity": risk,
        "attack": event_type,
        "reason": reason,
        "action": action,
        "temperature": temperature,
        "submitted_temperature": submitted_temperature,
        "motion": motion,
    }

    backend_url = discover_backend_url()
    if not backend_url:
        print("Skipping backend log: backend not found")
        return

    try:
        import urequests

        response = urequests.post(
            backend_url,
            data=json.dumps(payload),
            headers={"Content-Type": "application/json"},
        )
        print("Backend status:", response.status_code)
        response.close()
    except Exception as error:
        print("Backend log error:", error)
        retry_url = discover_backend_url(force=True)
        if retry_url and retry_url != backend_url:
            try:
                response = urequests.post(
                    retry_url,
                    data=json.dumps(payload),
                    headers={"Content-Type": "application/json"},
                )
                print("Backend retry status:", response.status_code)
                response.close()
            except Exception as retry_error:
                print("Backend retry failed:", retry_error)


def parse_request(request_text):
    first_line = request_text.split("\r\n")[0]
    parts = first_line.split(" ")

    if len(parts) < 2:
        return "GET", "/", {}

    method = parts[0]
    full_path = parts[1]
    path = full_path
    query = {}

    if "?" in full_path:
        path, query_text = full_path.split("?", 1)
        for item in query_text.split("&"):
            if "=" in item:
                key, value = item.split("=", 1)
                query[key] = value

    return method, path, query


def is_suspicious_endpoint(path):
    suspicious_words = ["admin", "login", "config", "cmd", "shell", "wp-"]
    lowered = path.lower()
    for word in suspicious_words:
        if word in lowered:
            return True
    return False


def http_response(status, content_type, body, extra_headers=""):
    reason = {
        200: "OK",
        302: "Found",
        503: "Service Unavailable",
    }.get(status, "OK")

    response = "HTTP/1.1 {} {}\r\n".format(status, reason)
    response += "Content-Type: {}\r\n".format(content_type)
    response += "Connection: close\r\n"
    response += extra_headers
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
    global backend_log_url

    if (not force) and backend_log_url:
        return backend_log_url

    candidates = []
    if backend_log_url and "://" in backend_log_url:
        cached_host = backend_log_url.split("://", 1)[1].split(":", 1)[0]
        candidates.append(cached_host)

    for last_octet in BACKEND_DISCOVERY_RANGE:
        host = "192.168.4.{}".format(last_octet)
        if host not in candidates and host != "192.168.4.2":
            candidates.append(host)

    print("Searching backend on IDS network...")
    for host in candidates:
        print("Checking backend host:", host)
        if probe_backend(host):
            backend_log_url = build_backend_url(host, BACKEND_PATH)
            print("Backend discovered:", backend_log_url)
            return backend_log_url

    backend_log_url = None
    print("Backend discovery failed")
    return None


def start_access_point():
    ap = network.WLAN(network.AP_IF)
    ap.active(True)
    ap.ifconfig(("192.168.4.1", "255.255.255.0", "192.168.4.1", "8.8.8.8"))

    try:
        authmode = network.AUTH_WPA_WPA2_PSK
    except AttributeError:
        authmode = 3

    ap.config(essid=AP_SSID, password=AP_PASSWORD, authmode=authmode)

    print("IDS Access Point started")
    print("SSID:", AP_SSID)
    print("Password:", AP_PASSWORD)
    print("IP:", ap.ifconfig()[0])
    return ap


def handle_client(conn, addr):
    client_ip = addr[0]
    client = get_client(client_ip)

    if client is None:
        response = http_response(503, "text/plain", "Client limit reached")
        send_text(conn, response)
        return

    request = conn.recv(2048)
    request_text = safe_decode(request)
    method, path, query = parse_request(request_text)

    print("Request:", client_ip, method, path)

    event_type = "NORMAL"
    reason = "Normal request"
    action = "ALLOW"
    submitted_temp_text = "None"
    submitted_temp_value = None
    sensor_note = "No injected sensor value"
    now_seconds = time.time()
    now_ms = time.ticks_ms()

    if now_seconds - client["window_start"] > DOS_WINDOW_SECONDS:
        client["request_count"] = 0
        client["window_start"] = now_seconds

    client["request_count"] += 1

    if ticks_diff(now_ms, client["last_request"]) < RAPID_GAP_MS:
        client["rapid_count"] += 1
    else:
        client["rapid_count"] = 1

    client["last_request"] = now_ms

    if not client["whitelisted"]:
        if client["request_count"] > DOS_LIMIT:
            reduce_trust(client, 18)
            event_type = "DOS_DETECTED"
            reason = "Too many requests within 10 seconds"

        if client["rapid_count"] > RAPID_LIMIT and path != client["last_path"]:
            reduce_trust(client, 15)
            event_type = "PORT_SCAN_DETECTED"
            reason = "Many different endpoints requested quickly"

        if is_suspicious_endpoint(path):
            reduce_trust(client, 10)
            event_type = "SUSPICIOUS_ENDPOINT"
            reason = "Client requested sensitive or fake admin endpoint"
    else:
        action = "WHITELIST_ALLOW"
        reason = "Client IP is whitelisted"

    if "temperature" in query:
        submitted_temp_text = query["temperature"]
        try:
            supplied_temp = float(query["temperature"])
            submitted_temp_value = supplied_temp
            sensor_note = "Client submitted temperature={}".format(supplied_temp)
            if not client["whitelisted"] and (supplied_temp < 0 or supplied_temp > 55):
                reduce_trust(client, 25)
                event_type = "FAKE_SENSOR_DATA"
                reason = "Submitted temperature is outside physical limits"
                sensor_note = "Fake sensor injection detected: submitted temperature={}".format(
                    supplied_temp
                )
            elif client["whitelisted"]:
                sensor_note = "Whitelisted client submitted temperature={}".format(supplied_temp)
        except Exception:
            if not client["whitelisted"]:
                reduce_trust(client, 15)
                event_type = "MALFORMED_SENSOR_DATA"
                reason = "Submitted temperature value is malformed"
                sensor_note = "Malformed sensor injection detected: submitted temperature={}".format(
                    submitted_temp_text
                )
            else:
                sensor_note = "Whitelisted client submitted malformed temperature={}".format(
                    submitted_temp_text
                )

    client["last_path"] = path

    temperature, motion = read_sensors()
    if client["whitelisted"]:
        client["trust"] = 100
    trust = client["trust"]
    risk = risk_from_trust(trust)
    trust_badge = "Whitelisted" if client["whitelisted"] else risk
    operator_note = (
        "Whitelisted device: monitoring only, no penalties or honeypot redirect."
        if client["whitelisted"]
        else reason
    )

    if (not client["whitelisted"]) and trust < TRUST_REDIRECT_THRESHOLD:
        action = "REDIRECT_TO_HONEYPOT"
        send_backend_log(
            client_ip,
            trust,
            risk,
            event_type,
            reason,
            action,
            temperature,
            submitted_temp_value,
            motion,
        )
        beep_for_alert(trust)
        response = http_response(
            302,
            "text/plain",
            "Redirecting to honeypot",
            "Location: {}\r\n".format(HONEYPOT_URL),
        )
        send_text(conn, response)
        return

    if (not client["whitelisted"]) and (event_type != "NORMAL" or trust < TRUST_WARNING_THRESHOLD):
        send_backend_log(
            client_ip,
            trust,
            risk,
            event_type,
            reason,
            action,
            temperature,
            submitted_temp_value,
            motion,
        )
        beep_for_alert(trust)

    body = """<!doctype html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Secure IoT Node</title>
<style>
body{{margin:0;font-family:Arial,sans-serif;background:#0b1020;color:#e8ecf4}}
.shell{{max-width:900px;margin:0 auto;padding:24px}}
.hero{{background:linear-gradient(135deg,#1f9d8b,#173b6d);padding:22px;border-radius:8px;box-shadow:0 12px 28px rgba(0,0,0,.28)}}
.hero h2{{margin:0 0 8px;font-size:28px}}
.hero p{{margin:0;opacity:.92}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-top:18px}}
.tile{{background:#131a30;border:1px solid #26345e;border-radius:8px;padding:14px}}
.label{{font-size:12px;text-transform:uppercase;color:#8fa0c4;margin-bottom:6px}}
.value{{font-size:22px;font-weight:700;word-break:break-word}}
.sub{{margin-top:18px;background:#0f1529;border:1px solid #233254;border-radius:8px;padding:16px}}
.good{{color:#73e2a7}}.warn{{color:#ffd166}}.bad{{color:#ff7b7b}}.info{{color:#74c0fc}}
</style>
</head>
<body>
<div class="shell">
  <div class="hero">
    <h2>Secure IoT Sensor Node</h2>
    <p>Edge monitoring, live trust scoring, and honeypot diversion for suspicious traffic.</p>
  </div>
  <div class="grid">
    <div class="tile"><div class="label">Client IP</div><div class="value">{}</div></div>
    <div class="tile"><div class="label">Trust Score</div><div class="value">{}</div></div>
    <div class="tile"><div class="label">Status</div><div class="value info">{}</div></div>
    <div class="tile"><div class="label">Real DHT11 Temperature</div><div class="value">{} C</div></div>
    <div class="tile"><div class="label">Submitted Temperature</div><div class="value">{}</div></div>
    <div class="tile"><div class="label">PIR Motion</div><div class="value">{}</div></div>
  </div>
  <div class="sub">
    <div class="label">Sensor Injection Status</div>
    <div class="value">{}</div>
    <div style="margin-top:12px" class="label">Decision</div>
    <div>{}</div>
  </div>
</div>
</body>
</html>
""".format(
        client_ip,
        trust,
        trust_badge,
        temperature,
        submitted_temp_text,
        motion,
        sensor_note,
        operator_note,
    )

    send_text(conn, http_response(200, "text/html", body))


def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", SERVER_PORT))
    server.listen(5)
    print("IDS HTTP server listening on port", SERVER_PORT)
    return server


def main():
    start_access_point()
    server = start_server()
    read_sensors()
    discover_backend_url()

    while True:
        conn = None
        try:
            conn, addr = server.accept()
            conn.settimeout(3)
            handle_client(conn, addr)
        except Exception as error:
            print("Server error:", error)
        finally:
            if conn:
                conn.close()
            gc.collect()


main()
