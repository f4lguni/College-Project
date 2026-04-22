import requests


API = "http://127.0.0.1:8000"

ids_log = {
    "device_id": "ESP32_IDS_01",
    "ip": "192.168.4.10",
    "trust": 25,
    "risk": "CRITICAL",
    "severity": "CRITICAL",
    "attack": "DOS_DETECTED",
    "reason": "Too many requests within 10 seconds",
    "action": "REDIRECT_TO_HONEYPOT",
    "temperature": 31.5,
    "motion": 1,
}

honeypot_log = {
    "device_id": "ESP32_HONEYPOT_01",
    "ip": "192.168.4.10",
    "method": "POST",
    "path": "/login",
    "payload": "username=admin&password=' OR '1'='1",
    "user_agent": "demo-client",
}

print(requests.post(f"{API}/log", json=ids_log, timeout=5).json())
print(requests.post(f"{API}/honeypot", json=honeypot_log, timeout=5).json())
print(requests.get(f"{API}/summary", timeout=5).json())
