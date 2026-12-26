""" - „erreichbar" ist nicht „liefert".


Der Assistent sagte "ok", solange die API antwortete; die Quellenleiste
zeigte "down", weil keine Dokumente ankamen. Jetzt gilt beides, und der
Assistent liest dieselbe Messung wie die Leiste (`system.build_sources`).
"""
import sys

sys.path.insert(0, "/src/ui")

import einrichtung
import einrichtung_assistent as ea
import system

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


ROWS = [{"key": "dns:adguard", "last_seen_s": 25, "count_current": 12,
         "current_display": "12", "status": "ok"}]
system.build_sources = lambda: (ROWS, {})

stand = einrichtung.datenstand("adguard")
check("adguard misst die Leistenzeile dns:adguard",
      stand.get("key") == "dns:adguard", stand)
check("25 s alt gilt als frisch", stand.get("frisch") is True)
check("Zahl kommt aus derselben Messung",
      stand.get("count") == 12, stand)

ROWS[0]["last_seen_s"] = 1200
stand = einrichtung.datenstand("adguard")
check("20 Minuten gelten als nicht frisch", stand.get("frisch") is False)
check("Leistenstatus wird mitgegeben", stand.get("status") == "ok")

stand = einrichtung.datenstand("proxmox")
check("fehlende Leistenzeile wird erkannt",
      stand.get("messbar") is True and stand.get("fehlt") is True, stand)
check("unbekannte Quelle ist nicht messbar",
      einrichtung.datenstand("gibtsnicht").get("messbar") is False)

# --- source_check: Verbindung UND Daten ---------------------------------
QUELLEN = {"ADGUARD_URL": "http://adguard.local", "ADGUARD_USER": "u",
           "ADGUARD_PASS": "p",
           "PROXMOX_URL": "https://pve.local", "PROXMOX_TOKEN": "t"}
ea.einrichtung.quellen_lesen = lambda: dict(QUELLEN)
ea.einrichtung.PRUEFUNGEN = dict(ea.einrichtung.PRUEFUNGEN)
gemerkt = {}
ea.einrichtung.pruefung_merken = lambda n, o, s, zustand=None: gemerkt.update(
    {n: {"ok": o, "satz": s, "zustand": zustand}})


def verbindung(ok_wert, satz):
    ea.einrichtung.PRUEFUNGEN["adguard"] = lambda w: (ok_wert, satz)


ROWS[0]["last_seen_s"] = 25
verbindung(True, "47 Clients")
r = ea.source_check("adguard")
check("frisch + verbunden = ok", r.get("status") == "ok", r)
check("ok nennt dieselbe Zahl wie die Leiste", r.get("anzahl") == 12, r)
check("ok-Satz nennt die Zeilen",
      "12 Zeilen" in gemerkt.get("adguard", {}).get("satz", ""),
      gemerkt.get("adguard"))
check("ok wird so gemerkt", gemerkt.get("adguard", {}).get("zustand") == "ok")

ROWS[0]["last_seen_s"] = 1200
r = ea.source_check("adguard")
check("verbunden, aber keine Daten", r.get("status") == "keine_daten", r)
check("Satz nennt den naechsten Schritt",
      "Nächster Schritt" in gemerkt.get("adguard", {}).get("satz", ""),
      gemerkt.get("adguard"))
check("keine_daten wird als solches gemerkt",
      gemerkt.get("adguard", {}).get("zustand") == "keine_daten")

verbindung(False, "Login abgelehnt")
r = ea.source_check("adguard")
check("abgelehnte Verbindung bleibt abgelehnt",
      r.get("status") == "abgelehnt", r)

# Quelle ohne Messzeile: Verbindung gilt, aber der Satz sagt die Luecke.
ea.einrichtung.PRUEFUNGEN["proxmox"] = lambda w: (True, "Proxmox 8.2")
r = ea.source_check("proxmox")
check("Quelle ohne Messzeile bleibt ok", r.get("status") == "ok", r)
check("Satz nennt die fehlende Datenmessung",
      "nicht verfügbar" in gemerkt.get("proxmox", {}).get("satz", ""),
      gemerkt.get("proxmox"))

sys.exit(0 if ok else 1)
