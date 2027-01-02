# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""-Auflage: fehlende sources.yaml beim Start anlegen.


Der Collector darf nicht stillschweigend mit "alles unbekannt" laufen, nur
weil niemand die Datei angelegt hat. Fehlt sie, schreiben wir eine leere
Datei mit erklaerendem Kopf - der Formular-Schreibpfad braucht sie sowieso.

Wichtig: Das ist NICHT der Ort, an dem Daten hineingehoeren. Die Datei gehoert
1000:1000 (das Formular im Container schreibt). Wenn wir sie als root anlegen,
kann der Collector sie nicht mehr ersetzen - also uebergeben wir sie beim
Anlegen an dieselbe UID, falls moeglich.

Rueckgabe: True, wenn angelegt wurde.
"""
import os

KOPF = """# NDR-Quellen - welche IP gehoert zu welcher Geraeteart.
#
# Aufbau:
#   <art>:
#     - 10.0.0.1
#     - 10.0.0.10-10.0.0.20     (Bereich)
#
# Die Art bestimmt den Parser. Unbekannte Adressen landen unter "unbekannt"
# und werden gezaehlt, nicht geraten.
#
# Zeitzonen je Art (fehlt eine, gilt UTC):
#   zonen:
#     udm: utc
#     unifi-ap: Europe/Berlin

zonen:
"""


def sicherstellen(pfad):
    """Datei anlegen, wenn sie fehlt. True = selbst angelegt."""
    if not pfad:
        return False
    if os.path.exists(pfad):
        return False
    try:
        ordner = os.path.dirname(pfad)
        if ordner:
            os.makedirs(ordner, exist_ok=True)
        with open(pfad, "w", encoding="utf-8") as f:
            f.write(KOPF)
        # Dem Collector-Benutzer gehoeren lassen, damit das Formular sie
        # spaeter ersetzen kann. Scheitert das (kein root), ist es auch gut.
        try:
            import pwd
            for name in ("appuser", "collector", "ndr"):
                try:
                    p = pwd.getpwnam(name)
                    if os.geteuid() == 0:
                        os.chown(pfad, p.pw_uid, p.pw_gid)
                    break
                except KeyError:
                    continue
        except Exception:
            pass
        print(f"[sources] {pfad} fehlte - mit erklaerendem Kopf angelegt",
              flush=True)
        return True
    except Exception as e:
        print(f"[sources] {pfad} konnte nicht angelegt werden: {str(e)[:80]}",
              flush=True)
        return False
