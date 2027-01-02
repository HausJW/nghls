""": Ein paar Zahlen zum Rechner, auf dem NGHLS laeuft.


Alles aus /proc und statvfs - keine zusaetzliche Abhaengigkeit, kein
Netzwerk. Im Container zeigen RAM und Last den Container, die Platten
die Dateisysteme, auf denen sie liegen.
"""

from __future__ import annotations

import os
import shutil


def _gb(bytes_: float) -> str:
    return f"{bytes_ / 1024 / 1024 / 1024:.1f} GB".replace(".", ",")


def _prozent(teil: float, ganz: float) -> int:
    if not ganz:
        return 0
    return max(0, min(100, round(teil / ganz * 100)))


def _speicher() -> dict:
    werte: dict[str, int] = {}
    try:
        with open("/proc/meminfo", encoding="ascii") as datei:
            for zeile in datei:
                name, _, rest = zeile.partition(":")
                teile = rest.split()
                if teile:
                    werte[name] = int(teile[0]) * 1024
    except OSError:
        return {}
    gesamt = werte.get("MemTotal", 0)
    verfuegbar = werte.get("MemAvailable", werte.get("MemFree", 0))
    # Im Container gilt das cgroup-Limit, nicht der Host.
    for pfad in ("/sys/fs/cgroup/memory.max",
                 "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        try:
            with open(pfad, encoding="ascii") as datei:
                grenze = datei.read().strip()
            if grenze and grenze != "max":
                gesamt = min(gesamt, int(grenze))
                verfuegbar = min(verfuegbar, gesamt)
                break
        except (OSError, ValueError):
            continue
    belegt = max(0, gesamt - verfuegbar)
    return {"gesamt": gesamt, "belegt": belegt,
            "prozent": _prozent(belegt, gesamt),
            "text": f"{_gb(belegt)} von {_gb(gesamt)}"}


def _last() -> dict:
    try:
        with open("/proc/loadavg", encoding="ascii") as datei:
            teile = datei.read().split()
        eins, fuenf, fuenfzehn = (float(x) for x in teile[:3])
    except (OSError, ValueError):
        return {}
    kerne = os.cpu_count() or 1
    return {"eins": eins, "fuenf": fuenf, "fuenfzehn": fuenfzehn,
            "kerne": kerne, "prozent": _prozent(eins, kerne),
            "text": f"{eins:.2f} · {fuenf:.2f} · {fuenfzehn:.2f} "
                    f"({kerne} Kerne)"}


def _platte(pfad: str, name: str) -> dict | None:
    try:
        groesse = shutil.disk_usage(pfad)
    except OSError:
        return None
    return {"name": name, "prozent": _prozent(groesse.used, groesse.total),
            "text": f"{_gb(groesse.used)} von {_gb(groesse.total)}",
            "frei": _gb(groesse.free)}


def _laufzeit() -> str:
    try:
        with open("/proc/uptime", encoding="ascii") as datei:
            sekunden = int(float(datei.read().split()[0]))
    except (OSError, ValueError):
        return ""
    tage, rest = divmod(sekunden, 86400)
    stunden = rest // 3600
    if tage:
        return f"{tage} T {stunden} h"
    return f"{stunden} h"


def _system() -> str:
    try:
        with open("/etc/os-release", encoding="utf-8") as datei:
            for zeile in datei:
                if zeile.startswith("PRETTY_NAME="):
                    return zeile.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return os.uname().sysname


def sammeln() -> dict:
    platten = [p for p in (_platte("/", "System"),
                           _platte("/app/data", "Daten"),
                           _platte("/repo-ui", "Programm")) if p]
    # Doppelte Platten (gleiches Dateisystem) nicht zweimal zeigen.
    gesehen, eindeutig = set(), []
    for platte in platten:
        schluessel = (platte["text"], platte["prozent"])
        if schluessel not in gesehen:
            gesehen.add(schluessel)
            eindeutig.append(platte)
    return {"last": _last(), "speicher": _speicher(),
            "platten": eindeutig, "laufzeit": _laufzeit(),
            "system": _system()}
