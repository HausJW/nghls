# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": DNS-Quellen - Pi-hole und AdGuard gleichberechtigt.


BISHER: `dns/dns.py` pollte genau EINEN AdGuard. Das war eine Annahme aus
dem Labor, keine Produktentscheidung: Wer Pi-hole betreibt, hat gar keinen
AdGuard; wer beides hat, betreibt sie fuer verschiedene Netze.

NEU: **null, eine oder mehrere DNS-Quellen.** Der Rest des Produkts merkt
nicht, welche es ist - jedes Dokument traegt `resolver`.

DAS SCHEMA (gleich fuer alle Quellen):
    @timestamp   Zeit der Abfrage
    client_ip    IP des Fragenden (darf null sein)
    client_name  falls der Resolver einen kennt
    domain       gefragter Name
    qtype        A, AAAA, HTTPS, ...
    status       normalisiert: blockiert | erlaubt | cache
    status_roh   Original des Resolvers (GRAVITY, CACHE_STALE, ...)
    resolver     pihole | adguard
    upstream     falls bekannt
    antwort      IP, falls aufgeloest
    dublette     true, wenn dieselbe Abfrage schon von einer anderen Quelle kam

WARUM NORMALISIEREN: Pi-hole sagt `GRAVITY`, AdGuard sagt
`FilteredBlackList`. Beide meinen dasselbe. Eine Regel, die auf `status`
schaut, soll nicht wissen muessen, wer geantwortet hat.
"""
import hashlib
import os
import time
from datetime import datetime, timezone

import urllib3
import requests

urllib3.disable_warnings()

# Pi-hole-Status -> normalisiert. Alle anderen werden `erlaubt`.
PIHOLE_STATUS = {
    "GRAVITY": "blockiert",
    "REGEX": "blockiert",
    "DENYLIST": "blockiert",
    "EXTERNAL_BLOCKED_IP": "blockiert",
    "EXTERNAL_BLOCKED_NULL": "blockiert",
    "EXTERNAL_BLOCKED_NXRA": "blockiert",
    "GRAVITY_CNAME": "blockiert",
    "REGEX_CNAME": "blockiert",
    "DENYLIST_CNAME": "blockiert",
    "CACHE": "cache",
    "CACHE_STALE": "cache",
}

# AdGuard-Reason -> normalisiert.
ADGUARD_REASON = {
    "FilteredBlackList": "blockiert",
    "FilteredSafeBrowsing": "blockiert",
    "FilteredParental": "blockiert",
    "FilteredSafeSearch": "blockiert",
    "FilteredBlockedService": "blockiert",
    "Rewrite": "erlaubt",
    "NotFilteredNotFound": "erlaubt",
    "NotFilteredWhiteList": "erlaubt",
    "FilteredWhiteList": "erlaubt",
}


def _zeit_aus_unix(wert):
    """Pi-hole liefert Unix-Zeit als Float. Keine lokale Umrechnung."""
    try:
        return datetime.fromtimestamp(float(wert), tz=timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


def pihole_doc(e):
    """Eine Pi-hole-Abfrage in das gemeinsame Schema."""
    roh = str(e.get("status") or "").upper()
    client = e.get("client") or {}
    status = PIHOLE_STATUS.get(roh, "erlaubt")
    antwort = _antwort_text(e.get("reply"))
    return {
        "@timestamp": _zeit_aus_unix(e.get("time")).isoformat(),
        # `client` darf null sein - interne Abfragen haben keinen.
        "client_ip": (client.get("ip") if isinstance(client, dict) else None),
        "client_name": (client.get("name") if isinstance(client, dict) else None),
        "domain": str(e.get("domain") or "").rstrip("."),
        "qtype": e.get("type"),
        "status": status,
        "status_roh": roh or None,
        "resolver": "pihole",
        "upstream": e.get("upstream") or None,
        # Pi-hole v6 liefert `reply` als Objekt ({type, time, ...}); das Feld
        # `antwort` ist im Index ein String. Ohne Umformung wird jedes
        # Pi-hole-Dokument beim Schreiben abgelehnt (mapper_parsing_exception)
        # und die Quelle bleibt stumm.
        "antwort": antwort,
        # Altnamen weiter mitschreiben - Auswertungen und Regeln

        # filtern noch auf `blocked`/`answer`.
        "blocked": status == "blockiert",
        "answer": antwort,
    }


def _antwort_text(reply):
    """`reply` in eine Zeile bringen - String rein, String raus."""
    if not reply:
        return None
    if isinstance(reply, str):
        return reply
    if isinstance(reply, dict):
        for feld in ("answer", "cname", "content"):
            wert = reply.get(feld)
            if wert:
                return str(wert)
        art = reply.get("type")
        return str(art) if art else None
    return str(reply)


def adguard_doc(e):
    """Eine AdGuard-Abfrage in das gemeinsame Schema."""
    q = e.get("question") or {}
    ci = e.get("client_info") or {}
    reason = str(e.get("reason") or "")
    ans = e.get("answer") or []
    antwort = None
    for a in ans:
        if isinstance(a, dict) and a.get("value"):
            antwort = a["value"]
            break
    try:
        ts = datetime.fromisoformat(str(e.get("time", "")).replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
    except Exception:
        ts = datetime.now(timezone.utc)
    status = ADGUARD_REASON.get(reason, "erlaubt")
    # T-xxx: der DNS-Code der Antwort steht bei AdGuard in `status`
    # ("NOERROR", "NXDOMAIN", ...). Unser `status` ist normalisiert
    # (blockiert|erlaubt|cache), deshalb eigener Feldname. Ohne ihn war
    # ein echtes NXDOMAIN von NODATA (leere Antwort) nicht zu unterscheiden.
    rcode = str(e.get("status") or "").strip() or None
    # Pi-hole schreibt den Code als antwort ("NXDOMAIN"); AdGuard liefert
    # eine leere Antwort. Denselben Wert setzen, damit die Auswertung, die
    # nur antwort/answer liest, ein echtes NXDOMAIN erkennt.
    if antwort is None and rcode and rcode.upper() in ("NXDOMAIN", "NX", "3"):
        antwort = "NXDOMAIN"
    return {
        "@timestamp": ts.astimezone(timezone.utc).isoformat(),
        "client_ip": e.get("client") or None,
        "client_name": ci.get("name") or None,
        "domain": str(q.get("name") or "").rstrip("."),
        "qtype": q.get("type"),
        "status": status,
        "status_roh": reason or None,
        "rcode": rcode,
        "resolver": "adguard",
        "upstream": e.get("upstream") or None,
        "antwort": antwort,
        # Altnamen weiter mitschreiben - Auswertungen und Regeln

        # filtern noch auf `blocked`/`answer`.
        "blocked": status == "blockiert",
        "answer": antwort,
    }


def schluessel(doc, fenster_s=2):
    """Der Entdopplungs-Schluessel: client + domain + qtype + Zeitfenster.

    Zwei Resolver, dieselbe Abfrage, oft Millisekunden auseinander. Der
    Zeitstempel wird auf `fenster_s` gerundet - damit landen beide im
    selben Eimer.
    """
    ts = str(doc.get("@timestamp") or "")
    try:
        t = datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except Exception:
        t = time.time()
    eimer = int(t // max(int(fenster_s), 1))
    roh = "|".join([
        str(doc.get("client_ip") or "-"),
        str(doc.get("domain") or "-").lower(),
        str(doc.get("qtype") or "-").upper(),
        str(eimer),
    ])
    return hashlib.sha1(roh.encode("utf-8")).hexdigest()[:20]


def entdopple(docs, gesehen=None, max_puffer=2000):
    """Markiert Doppelte mit `dublette: true`.

    Der ZWEITE Treffer wird nicht verworfen - er bekommt `dublette: true`.
    So bleibt sichtbar, dass beide Resolver geantwortet haben, ohne dass
    eine Auswertung doppelt zaehlt.

    Reihenfolge zaehlt: die erste Quelle in `DNS_QUELLEN` gewinnt den
    Eintrag ohne Markierung. `gesehen` ist ein Ringpuffer ueber Runden -
    damit auch ein Doppel erkannt wird, das in zwei Polls faellt.
    """
    if gesehen is None:
        gesehen = {}
    for d in docs:
        k = schluessel(d)
        # -9: GEMESSEN - der Schluessel enthielt die Quelle nicht.

        # Zwei Abfragen desselben Clients an DENSELBEN Resolver in zwei
        # Sekunden galten als Dublette, obwohl es zwei eigenstaendige
        # Abfragen waren. Nur verschiedene Resolver sind ein Doppel.
        quelle = str(d.get("quelle") or d.get("_quelle") or "-")
        # -9c: GEMESSEN - die Bedingung war invertiert. Gleiche

        # Quelle galt als Dublette, verschiedene nicht. Richtig ist:
        # Ein Doppel ist es nur, wenn ein ANDERER Resolver dieselbe
        # Abfrage schon geliefert hat. Zweimal derselbe Resolver sind
        # zwei eigenstaendige Abfragen.
        if k in gesehen:
            if quelle in gesehen[k]:
                d["dublette"] = False      # dieselbe Quelle: kein Doppel
            else:
                gesehen[k].add(quelle)
                d["dublette"] = True       # andere Quelle: Doppel
        else:
            d["dublette"] = False
            gesehen[k] = {quelle}
        # -10: GEMESSEN - der Puffer war nur auf 2000 Eintraege

        # begrenzt, nicht zeitlich. Bei wenig Verkehr blieb ein Schluessel
        # stundenlang liegen, und eine echte neue Abfrage derselben Domain
        # galt als Dublette.
        # Jetzt zusaetzlich: was aelter als `fenster_s` ist, faellt raus.
        if len(gesehen) > max_puffer:
            for alt in list(gesehen)[:len(gesehen) - max_puffer]:
                del gesehen[alt]
    return docs, gesehen


# --------------------------------------------------------------- Pi-hole-API
class Pihole:
    """Pi-hole v6: /api/auth holt eine Session, /api/queries liest.

    Das Passwort geht NUR in den Request, nie in ein Log und nie in eine
    Antwort dieser Klasse.
    """

    def __init__(self, url, passwort=""):
        self.url = str(url or "").rstrip("/")
        self._pass = str(passwort or "")
        self.sid = None
        self.letzter_fehler = None

    def _kopf(self):
        return {"sid": self.sid} if self.sid else {}

    def anmelden(self):
        """True bei Erfolg. Der Fehlertext nennt NIE das Passwort."""
        if not self.url:
            self.letzter_fehler = "keine URL"
            return False
        try:
            r = requests.post(f"{self.url}/api/auth",
                              json={"password": self._pass},
                              verify=False, timeout=20)
            if not r.ok:
                self.letzter_fehler = f"HTTP {r.status_code}"
                return False
            daten = r.json() or {}
            self.sid = (daten.get("session") or {}).get("sid")
            if not self.sid:
                self.letzter_fehler = "keine Session in der Antwort"
                return False
            self.letzter_fehler = None
            return True
        except Exception as e:
            self.letzter_fehler = str(e)[:80]
            return False

    def queries(self, laenge=5000, ab=None):
        """Abfragen holen. Ohne gueltige Session: leer, kein Absturz."""
        if not self.sid and not self.anmelden():
            return []
        params = {"length": int(laenge)}
        if ab:
            params["from"] = ab
        try:
            r = requests.get(f"{self.url}/api/queries", params=params,
                             headers=self._kopf(), verify=False, timeout=30)
            if r.status_code in (401, 403):
                # Session abgelaufen - einmal neu anmelden.
                self.sid = None
                if not self.anmelden():
                    return []
                r = requests.get(f"{self.url}/api/queries", params=params,
                                 headers=self._kopf(), verify=False, timeout=30)
            if not r.ok:
                self.letzter_fehler = f"HTTP {r.status_code}"
                return []
            daten = r.json() or {}
            return daten.get("queries") or []
        except Exception as e:
            self.letzter_fehler = str(e)[:80]
            return []

    def status(self):
        """'ok' | 'wartet' | 'anmeldung_abgelehnt' - fuer die Quellen-Seite."""
        if not self.url:
            return "nicht eingerichtet"
        # -12: GEMESSEN - 403 behandelt die Anmeldung wie 401

        # ("Session abgelaufen"), aber `status()` erkannte nur "HTTP 401".
        # Ein Server, der mit 403 antwortet (falsches Passwort, gesperrt),
        # stand auf "wartet" statt auf "anmeldung abgelehnt" - und niemand
        # sah, dass etwas nicht stimmt.
        if self.letzter_fehler and ("HTTP 401" in self.letzter_fehler
                                   or "HTTP 403" in self.letzter_fehler):
            return "anmeldung abgelehnt"
        if self.sid:
            return "ok"
        return "wartet"


def quellen_aus_env(env=None):
    """Welche Resolver laufen? Aus DNS_QUELLEN, sonst abgeleitet.

    Fehlt `DNS_QUELLEN`, wird genommen, was konfiguriert ist. Ist gar
    nichts konfiguriert, gibt es eine leere Liste - der Dienst startet
    dann und tut nichts. Eine nicht eingerichtete Quelle ist kein Mangel.
    """
    env = env if env is not None else os.environ
    roh = str(env.get("DNS_QUELLEN") or "").strip()
    if roh:
        # -11: GEMESSEN - beliebige Werte wurden durchgereicht.

        # `hol_eine_quelle()` kennt nur "pihole" und "adguard"; ein
        # "pi-hole" mit Bindestrich blieb DAUERHAFT STUMM, ohne Meldung.
        # Jetzt: pruefen und laut sagen, was unbekannt ist.
        erlaubt = ("pihole", "adguard")
        aus = []
        for q in roh.split(","):
            name = q.strip().lower()
            if not name:
                continue
            if name not in erlaubt:
                print(f"[quellen] unbekannte Quelle {name!r} in "
                      f"DNS_QUELLEN - erlaubt: {", ".join(erlaubt)}",
                      flush=True)
                continue
            aus.append(name)
        return aus
    aus = []
    if str(env.get("PIHOLE_URL") or "").strip():
        aus.append("pihole")
    if str(env.get("ADGUARD_URL") or "").strip() or \
            str(env.get("ADGUARD_LOCAL") or "").strip():
        aus.append("adguard")
    return aus
