"""C-9: Ein Test darf die Produktions-Einstellungen nicht anfassen.

Der Test zeigt beides: mit eigenem SETTINGS_FILE bleibt die Produktionsdatei
unberührt, und die Cloud-Sperre greift in dieser isolierten Umgebung.
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, "/app")
os.environ["SETTINGS_FILE"] = "/tmp/isolation_settings.json"

PROD = "/app/data/settings.json"
TEMP = "/tmp/isolation_settings.json"

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{str(info)[:70]}]" if info else ""))


def hash_von(pfad):
    try:
        with open(pfad, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except FileNotFoundError:
        return None


# isolierte Datei vorbereiten
with open(TEMP, "w", encoding="utf-8") as fh:
    json.dump({"ASSISTANT_MODEL": "gemma4:31b-cloud",
               "ASSISTANT_ALLOW_CLOUD": "false",
               "ASSISTANT_BASE_URL": "http://192.0.2.143:11434/v1"}, fh)

vorher = hash_von(PROD)

import settings
import assistant

check("SETTINGS_FILE zeigt auf die Testdatei", settings.SETTINGS_FILE == TEMP,
      settings.SETTINGS_FILE)

settings.file_set("TEST_MARKER", "1")
settings.file_set("ASSISTANT_MODEL", "gemma4:31b-cloud")

nachher = hash_von(PROD)
check("Produktionsdatei unverändert", vorher == nachher)
check("Testdatei enthält den Marker",
      json.load(open(TEMP, encoding="utf-8")).get("TEST_MARKER") == "1")

# Cloud-Sperre in der isolierten Umgebung (ohne Netz: nur die Logik)
st = assistant.modell_status()
check("Cloud-Modell ohne Freigabe nicht nutzbar", st["nutzbar"] is False)
check("Grund nennt die fehlende Freigabe", "Freigabe" in (st["grund"] or ""), st["grund"])

os.remove(TEMP)
sys.exit(0 if ok else 1)
