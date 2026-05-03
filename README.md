# Hybrid Edge-Based IoT IDS, IPS, Honeypot, and Dashboard

This folder contains the final practical code for your cybersecurity and IoT project.

## 1. Folder Structure

```text
Final_Project/
  backend/
    app.py
    requirements.txt
  dashboard/
    index.html
  micropython/
    IDS/
      boot.py
      main.py
    Honeypot/
      main.py
    README_MICROPYTHON.md
  test_send_logs.py
```

## 2. Hardware Connections

IDS ESP32:

```text
DHT11 data pin  -> GPIO 14
PIR output      -> GPIO 26
Buzzer positive -> GPIO 25
GND pins        -> ESP32 GND
VCC pins        -> 3.3V or 5V as supported by your modules
```

Honeypot ESP8266:

```text
No sensor is required.
It connects to the IDS ESP32 WiFi and runs a fake vulnerable web page.
```

## 3. Network Setup

```text
IDS ESP32 AP IP   : 192.168.4.1
Honeypot ESP8266 IP : 192.168.4.2
Laptop backend IP : dynamic on 192.168.4.x
Backend port      : 8000
Dashboard URL     : http://<laptop-ip>:8000
```

The MicroPython IDS and honeypot code now auto-discover the laptop backend by
checking `/health` on likely `192.168.4.x` addresses, so you do not need to
edit the laptop IP in the board code each time it changes.

After connecting your laptop to `IDS_SECURE_AP`, run:

```powershell
ipconfig
```

Use the WiFi adapter IPv4 address only to open the dashboard in your browser.

## 4. Start Backend

Open PowerShell in:

```text
D:\College Project\Final_Project\backend
```

Run:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app:app --host 0.0.0.0 --port 8000
```

Open these URLs:

```text
http://127.0.0.1:8000
http://127.0.0.1:8000/health
http://127.0.0.1:8000/docs
```

## 5. Upload IDS ESP32 MicroPython Code

Upload these files to the first ESP32 using Thonny, ampy, mpremote, or PyMakr:

```text
D:\College Project\Final_Project\micropython\IDS\boot.py  -> boot.py
D:\College Project\Final_Project\micropython\IDS\main.py
```

The `boot.py` file keeps the buzzer pin OFF as soon as MicroPython starts.

The IDS ESP32 creates:

```text
SSID     : IDS_SECURE_AP
Password : idsproject123
IP       : 192.168.4.1
```

Required MicroPython modules:

```text
network, socket, machine, dht, json, time, gc, urequests
```

## 6. Upload Honeypot ESP8266 MicroPython Code

Upload these files to the ESP8266:

```text
D:\College Project\Final_Project\micropython\Honeypot\boot.py  -> boot.py
D:\College Project\Final_Project\micropython\Honeypot\main.py
```

The `boot.py` file reduces noisy ESP8266 startup logs so `mpremote` is more stable.

It connects to the ESP32 IDS AP and uses:

```text
IP: 192.168.4.2
```

## 7. Demo Flow

1. Start FastAPI backend on the laptop.
2. Power on the IDS ESP32.
3. Power on the honeypot ESP8266.
4. Connect laptop to `IDS_SECURE_AP`.
5. Check your laptop WiFi IP with `ipconfig`, then open dashboard:

```text
http://<laptop-ip>:8000
```

6. Open the IDS page:

```text
http://192.168.4.1
```

7. Generate suspicious requests:

```text
http://192.168.4.1/admin
http://192.168.4.1/config
http://192.168.4.1/?temperature=99
```

8. When trust drops below 30, IDS redirects the client to:

```text
http://192.168.4.2
```

## 8. Simple Viva Explanation

```text
The IDS ESP32 acts as a WiFi access point and security gateway.
Each client starts with a trust score of 100.
Suspicious behavior reduces the trust score.
If the score becomes too low, the IDS redirects the client to the honeypot.
The honeypot looks like a vulnerable IoT admin panel and captures attacker input.
The FastAPI backend stores IDS and honeypot logs in SQLite.
The dashboard shows alerts, trust scores, sensor data, and honeypot logs in real time.
```

## 9. Detection Logic

DoS detection:

```text
Too many requests within 10 seconds reduces trust.
```

Port scan detection:

```text
Many different paths requested quickly reduces trust.
```

Fake sensor injection detection:

```text
Submitted temperature below 0 or above 55 is treated as fake data.
```

Zero Trust:

```text
No client is permanently trusted. Every request is checked.
```

Prevention:

```text
Trust below 30 causes redirection to the honeypot.
```

Deception:

```text
The honeypot captures attacker payloads without exposing the real IoT node.
```
## Screenshots & Outputs
- Dashboard
<img width="1888" height="910" alt="Screenshot 2026-04-21 202343" src="https://github.com/user-attachments/assets/324acb2b-0556-4da2-b9dc-ce1e1403ad7b" />
<img width="1880" height="630" alt="Screenshot 2026-04-21 202323" src="https://github.com/user-attachments/assets/fd117c46-2c74-461c-a86e-4c0ed6a9e3a9" />

- IDS Web Interface
<img width="998" height="479" alt="Screenshot 2026-04-21 201038" src="https://github.com/user-attachments/assets/cdde1abf-1c23-4006-84c3-4a6b9376dc30" />

- Honeypot Login Page
<img width="961" height="595" alt="Screenshot 2026-04-21 201013" src="https://github.com/user-attachments/assets/80ede6b2-e159-4358-bc38-6ee237302c9c" />


## 10. Practical Limitations

```text
ESP32 has limited RAM and CPU.
This project uses lightweight rule-based detection instead of heavy machine learning.
HTTPS is not enabled because certificate handling is difficult in a local ESP32 AP demo.
The system is designed for prototype, lab, and educational IoT security demonstrations.
```

## Contributors 

> Vinay Kumar
> Falguni Pal