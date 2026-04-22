# MicroPython ESP32 Upload Guide

Use these files when your IDS board has ESP32 MicroPython firmware and your honeypot board has ESP8266 MicroPython firmware.

## Files

```text
micropython/
  IDS/
    boot.py
    main.py
  Honeypot/
    boot.py
    main.py
```

Upload `IDS/boot.py` to the ESP32 IDS board as `boot.py`.

Upload `IDS/main.py` to the ESP32 IDS board as `main.py`.

Upload `Honeypot/boot.py` to the ESP8266 honeypot board as `boot.py`.

Upload `Honeypot/main.py` to the ESP8266 honeypot board as `main.py`.

## Required MicroPython Modules

These are normally available in ESP32 and ESP8266 MicroPython:

```text
network
socket
machine
dht
json
time
gc
```

For backend logging, both boards also need:

```text
urequests
```

If your MicroPython build does not include `urequests`, install `urequests.py` on the board, or add it manually using Thonny.

## Pin Connections for IDS ESP32

```text
DHT11 data pin  -> GPIO 14
PIR output      -> GPIO 26
Buzzer positive -> GPIO 25
GND             -> GND
VCC             -> 3.3V or 5V depending on module
```

## Important IP Setting

After connecting your laptop to `IDS_SECURE_AP`, run:

```powershell
ipconfig
```

Find your laptop WiFi IPv4 address. It will usually look like:

```text
192.168.4.3
```

You no longer need to hardcode that IP in the board code.
Both MicroPython apps now auto-discover the backend by probing `/health`
on likely `192.168.4.x` addresses at port `8000`.

Use the laptop IP only for opening the dashboard in your browser:

```text
http://<laptop-ip>:8000
```

## ESP8266 Honeypot Notes

The ESP8266 has less RAM than ESP32, so the honeypot code uses a smaller request buffer and stores shorter payloads.

Make sure the ESP32 IDS AP is already running before restarting the ESP8266 honeypot.

The ESP8266 `boot.py` disables noisy WiFi debug output to make `mpremote repl` more stable.

Expected honeypot network:

```text
ESP8266 honeypot IP : 192.168.4.2
ESP32 IDS AP IP     : 192.168.4.1
```

## Run Backend on Laptop

```powershell
cd "D:\College Project\Final_Project\backend"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app:app --host 0.0.0.0 --port 8000
```

Open:

```text
http://127.0.0.1:8000
```

## Demo URLs

Normal IDS page:

```text
http://192.168.4.1
```

Suspicious requests:

```text
http://192.168.4.1/admin
http://192.168.4.1/config
http://192.168.4.1/?temperature=99
```

Honeypot page:

```text
http://192.168.4.2
```
