import gc

try:
    import esp

    esp.osdebug(None)
except Exception:
    pass

gc.collect()
