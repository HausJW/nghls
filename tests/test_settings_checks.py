# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""Prüfungen der Einstellungsseite - synthetisch, ohne echte Umgebung."""

import sys
sys.path.insert(0, "/app")

import settings_page as sp

CTX = {
    "exporters": {"192.0.2.1", "192.0.2.54"},
    # „INTERNAL_CIDR passt" braucht ein Asset im Netz 10.0.0.0/8.

    # Ohne eines ist die Prüfung zu Recht rot.
    "asset_ips": ["192.0.2.5", "192.0.2.52", "10.1.2.3"],
}


def entry(name, value, secret=False):
    return {"name": name, "value": value, "secret": secret}


CASES = [
    # (Beschreibung, Eintrag, erwartet)
    ("INTERNAL_CIDR passt", entry("INTERNAL_CIDR", "10.0.0.0/8"), "ok"),
    ("INTERNAL_CIDR passt nicht", entry("INTERNAL_CIDR", "172.16.0.0/12"), "bad"),
    ("INTERNAL_CIDR unlesbar", entry("INTERNAL_CIDR", "kein-netz"), "bad"),
    ("Exporter gesehen", entry("EXPORTER_EXTERNAL", ["192.0.2.1"]), "ok"),
    ("Exporter erfunden", entry("EXPORTER_EXTERNAL", ["192.0.2.99"]), "bad"),
    ("Zeitzone gültig", entry("DISPLAY_TZ", "Europe/Berlin"), "ok"),
    ("Zeitzone erfunden", entry("DISPLAY_TZ", "Mars/Olympus"), "bad"),
    ("Retention 0", entry("OBS_RETENTION_DAYS", 0), "bad"),
    ("Retention 91", entry("OBS_RETENTION_DAYS", 91), "bad"),
    ("Retention 7", entry("OBS_RETENTION_DAYS", 7), "ok"),
    ("Alert-Schwelle 61", entry("ALERT_MIN_SCORE", 61), "bad"),
    ("Alert-Schwelle 20", entry("ALERT_MIN_SCORE", 20), "ok"),
    ("NX_THRESHOLD >= NX_HIGH", entry("NX_THRESHOLD", 900), "bad"),
    ("NX_THRESHOLD klein", entry("NX_THRESHOLD", 50), "ok"),
    ("OTX leer → gelb", entry("OTX_API_KEY", "", secret=True), "warn"),
]

fail = 0
for desc, e, expect in CASES:
    level, text = sp.check(e, CTX)
    ok = level == expect
    fail += 0 if ok else 1
    print(f"{'OK  ' if ok else 'FEHL'} {desc:30} -> {level:5} ({text[:52]})")

# Maskierung: ein Secret darf nie vollständig erscheinen
key = "0123456789abcdef0123456789abcdef"
masked = sp.mask(key)
print()
print("Maske:", masked, "| enthält Schlüssel:", key in masked,
      "| Endung sichtbar:", key[-4:] in masked)
fail += 0 if (key not in masked and key[-4:] in masked) else 1

sys.exit(0 if fail == 0 else 1)
