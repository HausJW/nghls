# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Invarianten und Praesenz.


Diese Datei haelt zwei Dinge, die zusammengehoeren: was ein Asset-Dokument
**nie** verletzen darf (I1..I6), und wie ein Geraet altert (drei Stufen).

Warum Invarianten im Code und nicht in der Anzeige: zwei Handkorrekturen
waren nach fuenf Minuten weg, weil `discovery` den Namen bei jedem Lauf
neu schrieb. Solange die Regel nicht hier steht, ist jede Bereinigung
Kosmetik.
"""
import hashlib
import re
from datetime import datetime, timedelta, timezone

# ---------------------------------------------------------------- MAC

# Zweites Bit im ersten Oktett gesetzt = lokal verwaltet = randomisiert.
# Gemessen: `1e`, `d2`, `6e`, `02` sind typische randomisierte Adressen.
_LOKAL = re.compile(r"^.[26ae]$", re.I)


def mac_randomisiert(mac):
    """Ist die MAC lokal verwaltet (randomisiert)?

    Windows und iOS wuerfeln pro WLAN eine neue MAC. Wer darauf
    zusammenlegt, verschmilzt zwei fremde Geraete.
    """
    if not mac:
        return False
    erstes = str(mac).split(":")[0]
    return bool(_LOKAL.match(erstes))


# ---------------------------------------------------------------- Namen

def saeubere_name(name):
    """Trim, Mehrfach-Leerzeichen zu einem, keine Steuerzeichen.

    Gehoert an JEDE Stelle, die einen Namen schreibt (UniFi, AdGuard,
    Agent) - nicht in die Anzeige. Ein Name mit Leerzeichen ist ein
    Datenfehler, kein Anzeigefehler.
    """
    if name is None:
        return None
    text = " ".join(str(name).split())
    return text or None


# ---------------------------------------------------------------- Praesenz

STUFEN = (
    # (Tage, Zustand)
    (7, "normal"),
    (30, "schlaeft"),
    (10 ** 6, "archiviert"),
)


def _als_zeit(wert):
    if not wert:
        return None
    try:
        s = str(wert).replace("Z", "+00:00")
        d = datetime.fromisoformat(s)
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d
    except Exception:
        return None


def zustand_aus_alter(letzte_sichtung, jetzt=None):
    """Welche der drei Stufen gilt?

    < 7 Tage   normal
    7-30 Tage  schlaeft
    > 30 Tage  archiviert

    Ein Geraet ohne Zeitangabe wird nie archiviert - man weiss nichts
    ueber sein Alter, also altert es auch nicht.
    """
    d = _als_zeit(letzte_sichtung)
    if d is None:
        return "normal", None
    jetzt = jetzt or datetime.now(timezone.utc)
    tage = (jetzt - d).days
    for grenze, zustand in STUFEN:
        if tage < grenze:
            return zustand, tage
    return "archiviert", tage


def baue_praesenz(client_daten, jetzt=None):
    """Aus UniFi-Daten ein `praesenz`-Abschnitt.

    Quelle: `stat/sta` (online) und `stat/alluser?within=720` (bekannt).
    """
    if not client_daten:
        return None
    letzte = (client_daten.get("last_seen")
              or client_daten.get("letzte_sichtung"))
    if isinstance(letzte, (int, float)) and letzte > 1e12:
        letzte = datetime.fromtimestamp(letzte / 1000, timezone.utc).isoformat()
    elif isinstance(letzte, (int, float)):
        letzte = datetime.fromtimestamp(letzte, timezone.utc).isoformat()

    erste = (client_daten.get("first_seen")
             or client_daten.get("erste_verbindung"))
    if isinstance(erste, (int, float)) and erste > 1e12:
        erste = datetime.fromtimestamp(erste / 1000, timezone.utc).isoformat()
    elif isinstance(erste, (int, float)):
        erste = datetime.fromtimestamp(erste, timezone.utc).isoformat()

    zustand, tage = zustand_aus_alter(letzte, jetzt)
    # Online schlaegt alles: wer gerade verbunden ist, altert nicht.
    if client_daten.get("online") is True:
        zustand, tage = "normal", 0

    return {
        "online": bool(client_daten.get("online")),
        "zuletzt": letzte,
        "erste_verbindung": erste,
        "zustand": zustand,
        "tage_seit_sichtung": tage,
        "quelle": "unifi",
    }


def archiv_entscheidung(praesenz, jetzt=None):
    """(archiviert, archiviert_am, zurueckgeholt)

    Regel 1: Archivieren ist kein Loeschen.
    Regel 3: Wieder gesehen -> zurueck (automatisch).

    Gibt (bool archiviert, iso oder None, bool zurueckgeholt)
    """
    if not praesenz:
        # Keine Quelle kennt das Geraet - nicht archivieren, nichts wissen.
        return False, None, False

    jetzt = jetzt or datetime.now(timezone.utc)
    zustand = praesenz.get("zustand") or "normal"

    # Regel 3: gerade gesehen -> zurueckholen. Der Test ist "online oder
    # heute gesehen", nicht der Zustand: `baue_praesenz` setzt bei
    # online=true den Zustand schon auf "normal", damit ist "war
    # archiviert" von aussen nicht mehr sichtbar.
    if praesenz.get("online"):
        return False, None, True

    if zustand == "archiviert":
        return True, jetzt.isoformat(), False

    # das Alter selbst rechnen. Vorher wartete die Funktion auf einen

    # Zustand, den niemand setzte - die Stufe konnte nie greifen.
    # die Stufe aus dem Alter ableiten. `zuletzt` schreibt

    # `baue_praesenz`, `last_seen` ist der Rohwert der Quelle. Fehlt beides,
    # gibt es kein Urteil - dann nicht archivieren.
    letzte = praesenz.get("zuletzt") or praesenz.get("last_seen")
    stufe, tage = zustand_aus_alter(letzte, jetzt)
    if tage is None:
        # Kein Datum, kein Urteil. Nicht raten.
        return False, None, False
    if stufe == "archiviert":
        return True, jetzt.isoformat(), False
    return False, None, False


# ---------------------------------------------------------------- Invarianten

def pruefe_invarianten(docs):
    """I1..I6 ueber eine Liste von Asset-Dokumenten.

    Gibt {"verstoesse": [...], "zahlen": {...}}. Jeder Verstoss nennt die
    Regel, die _id und ein Beispiel.
    """
    verstoss = []
    ips = {}
    macs = {}
    ip_alt_zu = {}

    for d in docs:
        _id = d.get("asset_key") or d.get("ip") or "?"
        ip = d.get("ip")
        mac = str(d.get("mac") or "").lower()
        name = d.get("hostname")

        # I1: jede ip genau einmal
        if ip:
            if ip in ips:
                verstoss.append({"regel": "I1", "id": _id,
                                 "text": f"ip {ip} auch bei {ips[ip]}"})
            else:
                ips[ip] = _id

        # I3: eine MAC -> ein Asset
        if mac:
            if mac in macs:
                verstoss.append({"regel": "I3", "id": _id,
                                 "text": f"mac {mac} auch bei {macs[mac]}"})
            else:
                macs[mac] = _id

        # I4: Namen normalisiert
        if name and name != saeubere_name(name):
            verstoss.append({"regel": "I4", "id": _id,
                             "text": f"name {name!r} nicht normalisiert"})

        # I5: ohne MAC und ohne UUID -> schwach
        uuids = d.get("uuid_liste") or ([d.get("uuid")] if d.get("uuid") else [])
        if not mac and not uuids:
            if d.get("identifikation") != "schwach":
                verstoss.append({"regel": "I5", "id": _id,
                                 "text": "ohne MAC und UUID, identifikation fehlt"})

        # I6: first_seen <= last_seen
        fs = _als_zeit(d.get("first_seen"))
        ls_ = _als_zeit(d.get("last_seen"))
        if fs and ls_ and fs > ls_:
            verstoss.append({"regel": "I6", "id": _id,
                             "text": f"first_seen {fs} > last_seen {ls_}"})

        # Sammlung fuer I2
        for alt in (d.get("ip_alt") or []):
            ip_alt_zu.setdefault(alt, []).append(_id)

    # I2: keine ip_alt ist die ip eines anderen Assets
    for alt, besitzer in ip_alt_zu.items():
        if alt in ips and ips[alt] not in besitzer:
            verstoss.append({
                "regel": "I2",
                "id": besitzer[0],
                "text": f"ip_alt {alt} gehoert {ips[alt]}",
            })

    zahlen = {}
    for v in verstoss:
        zahlen[v["regel"]] = zahlen.get(v["regel"], 0) + 1

    return {
        "verstoesse": verstoss,
        "zahlen": {f"I{i}": zahlen.get(f"I{i}", 0) for i in range(1, 7)},
        "assets": len(docs),
        "geprueft_am": datetime.now(timezone.utc).isoformat(),
    }


def ip_alt_bereinigen(docs):
    """I2 herstellen: ip_alt-Adressen entfernen, die ein anderer hat.

    Vor dem Schreiben aufrufen. Gibt {asset_key: [entfernte adressen]}.
    """
    ips = {}
    for d in docs:
        if d.get("ip"):
            ips[d["ip"]] = d.get("asset_key") or d["ip"]

    entfernt = {}
    for d in docs:
        eigene = d.get("asset_key") or d.get("ip")
        alt = d.get("ip_alt") or []
        behalten = []
        for a in alt:
            besitzer = ips.get(a)
            if besitzer and besitzer != eigene:
                entfernt.setdefault(eigene, []).append(a)
                continue
            behalten.append(a)
        if len(behalten) != len(alt):
            d["ip_alt"] = behalten
    return entfernt


if __name__ == "__main__":
    print("=== MAC-Randomisierung ===")
    for mac in ("1e:aa:bb:cc:dd:ee", "d2:11:22:33:44:55", "02:00:00:00:00:01",
                "aa:bb:cc:dd:ee:bd", "aa:bb:cc:dd:ee:2d", "aa:bb:cc:dd:ee:33",
                "00:00:5e:00:53:01", "00:00:5e:00:53:02",
                "00:00:5e:00:53:03"):
        print(f"  {mac}  randomisiert={mac_randomisiert(mac)}")

    print()
    print("=== Namen ===")
    for n in ("Alexa Badezimmer ", "  PC  Testuser  ", "nghls", "", None):
        print(f"  {n!r:22} -> {saeubere_name(n)!r}")

    print()
    print("=== Alter ===")
    jetzt = datetime(2026, 11, 15, tzinfo=timezone.utc)
    for tage in (0, 3, 7, 15, 31, 400):
        ts = (jetzt - timedelta(days=tage)).isoformat()
        z, t = zustand_aus_alter(ts, jetzt)
        print(f"  vor {tage:3} Tagen -> {z:12} ({t} Tage)")
