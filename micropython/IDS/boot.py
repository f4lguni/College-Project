from machine import Pin


# Keep the buzzer silent as soon as MicroPython starts.
BUZZER_PIN = 25
BUZZER_ACTIVE_LOW = True
BUZZER_OFF = 1 if BUZZER_ACTIVE_LOW else 0

Pin(BUZZER_PIN, Pin.OUT, value=BUZZER_OFF)
