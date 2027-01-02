""": Die Rolle eines Exporteurs steht an der Quelle.


`data/sources.yaml` sagt bereits, wer exportiert: `udm` (Firewall, sieht
gerouteten Verkehr) ist extern, `ipfix` (softflowd auf dem Proxmox-Host)
ist intern. Die Einstellungen EXPORTER_INTERNAL/EXPORTER_EXTERNAL bleiben
nur als Ueberschreiben fuer Sonderfaelle; SOURCE_INTERNAL wird daraus
gelesen, statt an einer zweiten Stelle gepflegt zu werden.
"""
import ipaddress
import os
import re

try:
    import settings
except Exception:
    settings = None


def _quellen_datei():
    """Einfache Rueckfallebene fuer den Discovery-Container ohne UI."""
    for pfad in (os.getenv("NGHLS_SOURCES", ""), "/app/data/sources.yaml",
                 "data/sources.yaml"):
        if not pfad or not os.path.isfile(pfad):
            continue
        try:
            text = open(pfad, encoding="utf-8", errors="ignore").read()
        except Exception:
            continue
        aus = {}
        for art in ("udm", "ipfix"):
            m = re.search(r"(?ms)^" + art + r":\s*\n(.*?)(?=^\S|\Z)", text)
            if not m:
                continue
            for zeile in m.group(1).splitlines():
                mm = re.match(r"^\s*-\s*([0-9a-fA-F:.]+)\s*$", zeile)
                if mm:
                    aus.setdefault(art, []).append(mm.group(1))
        if aus:
            return aus
    return {}


def quellen():
    """Exporteure aus data/sources.yaml (leer, wenn nicht lesbar)."""
    try:
        from sources_page import load_sources
        daten, _ = load_sources()
    except Exception:
        daten = _quellen_datei()
    return {"udm": [str(x) for x in (daten.get("udm") or []) if x],
            "ipfix": [str(x) for x in (daten.get("ipfix") or []) if x]}


def _setting(name, default=None):
    if settings is not None:
        return settings.get(name, default)
    return os.getenv(name, default)


def ueberschrieben():
    """True, wenn die Einstellungen die abgeleitete Rolle ersetzen."""
    return bool(_setting("EXPORTER_EXTERNAL")
                or _setting("EXPORTER_INTERNAL"))


def rollen():
    """{extern: [...], intern: [...], herkunft: quellen|einstellungen}."""
    q = quellen()
    if ueberschrieben():
        return {"extern": list(_setting("EXPORTER_EXTERNAL") or []),
                "intern": list(_setting("EXPORTER_INTERNAL") or []),
                "herkunft": "einstellungen", "quellen": q}
    return {"extern": list(q["udm"]), "intern": list(q["ipfix"]),
            "herkunft": "quellen", "quellen": q}


def netze():
    """Eigene Netze aus den Einstellungen (INTERNAL_CIDR/PREFIXES)."""
    roh = []
    cidr = _setting("INTERNAL_CIDR")
    roh += cidr if isinstance(cidr, list) else ([cidr] if cidr else [])
    pref = _setting("INTERNAL_PREFIXES")
    roh += pref if isinstance(pref, list) else ([pref] if pref else [])
    aus = []
    for wert in roh:
        try:
            aus.append(ipaddress.ip_network(str(wert), strict=False))
        except Exception:
            pass
    return aus


def ausserhalb(ip):
    """Netze, in denen `ip` NICHT liegt. None heisst: keine Aussage moeglich.

    : Eine Exporteur-Adresse, die in keinem eigenen Netz liegt, ist

    kein Fehler - aber sie muss an der Einstellung sichtbar sein.
    """
    meine = netze()
    if not meine:
        return None
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    if any(a in n for n in meine):
        return None
    return [str(n) for n in meine]
