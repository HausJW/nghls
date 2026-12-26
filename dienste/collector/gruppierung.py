# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Gleiche Meldung im Fenster zusammenfassen.


Gemessen 16.11.: `ndr-syslog` hat 1.982.085 Dokumente, davon 919.061 von den
UniFi-APs. Die Zeilen unterscheiden sich nur in MAC und AP-Name:

    wifi0ap4: STA 4c:eb:d6:69:29:28 WPA: sending 1/4 msg of 4-Way Handshake
    wifi0ap1: STA 9a:00:50:aa:91:85 WPA: sending 1/4 msg of 4-Way Handshake

Das ist dieselbe Aussage. 700.000 Zeilen davon sind kein Wissen.

    Gruppierung:  quelle + dienst + normalisierte Meldung
    Fenster:      5 Minuten, gleitend
    Dokument:     {anzahl, von, bis, letzte_meldung, ...}

**Nicht** zusammengefasst werden Beobachtungen und Alarme - nur Rohereignisse.
Ein Alarm zweimal ist ein anderer Alarm.
"""
import hashlib
import re
import time
from datetime import datetime, timezone

FENSTER_S = 300      # 5 Minuten

# Was in einer Meldung Rauschen ist: MACs, IPs, Zahlen, Zeitstempel.
_MAC = re.compile(r"\b[0-9a-f]{2}(:[0-9a-f]{2}){5}\b", re.I)
_IP = re.compile(r"\b\d{1,3}(\.\d{1,3}){3}\b")
_ZEIT = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?\b")
_ZAHL = re.compile(r"\b\d+\b")
_AP = re.compile(r"\b(wifi\d+ap\d+|vap-\d+)\b", re.I)


def normalisiere(meldung):
    """Alles Variierende raus - dann bleiben gleiche Meldungen gleich."""
    s = str(meldung or "")
    s = _ZEIT.sub("<zeit>", s)
    s = _MAC.sub("<mac>", s)
    s = _IP.sub("<ip>", s)
    s = _AP.sub("<ap>", s)
    s = _ZAHL.sub("<n>", s)
    return " ".join(s.split())[:300]


def schluessel(doc):
    """(quelle, dienst, normalisierte Meldung) -> stabile Id.

    Was NICHT gruppiert wird: alles, was kein Rohereignis ist. Eine
    Beobachtung oder ein Alarm zweimal ist ein anderer Vorgang.
    """
    if doc.get("event_type") in ("alert", "observation"):
        return None
    quelle = doc.get("source_kind") or "unbekannt"
    dienst = doc.get("app") or doc.get("device") or "-"
    text = normalisiere(doc.get("message") or doc.get("raw") or "")
    if not text:
        return None
    roh = f"{quelle}|{dienst}|{text}"
    return hashlib.sha1(roh.encode("utf-8")).hexdigest()[:24]


class Sammlung:
    """Puffer im Collector: gleiche Meldungen im Fenster zusammenfassen.

    Warum im Collector und nicht in ingest: der Collector sieht die Zeilen
    als erster und in einem Strom. Bis sie im Index liegen, ist der Zug
    abgefahren - 900.000 Dokumente lassen sich nicht mehr ungeschehen
    machen, ohne den Index neu zu bauen.
    """

    def __init__(self, fenster_s=FENSTER_S, max_gruppen=5000):
        self.fenster = fenster_s
        self.max_gruppen = max_gruppen
        self.gruppen = {}          # schluessel -> {count, von, bis, doc}
        self.verworfen = 0         # Gruppen ueber der Grenze

    def _jetzt(self):
        return datetime.now(timezone.utc)

    def aufnehmen(self, doc):
        """Ein Ereignis einordnen. Gibt True, wenn es neu aufgenommen wurde."""
        k = schluessel(doc)
        if k is None:
            return False           # Alarme/Beobachtungen gehen direkt durch

        jetzt = self._jetzt()
        g = self.gruppen.get(k)
        if g is None:
            if len(self.gruppen) >= self.max_gruppen:
                # Ueber der Grenze: nicht gruppieren, aber auch nicht
                # verschlucken - der Aufrufer schreibt es einzeln.
                self.verworfen += 1
                return False
            self.gruppen[k] = {
                "id": k, "count": 1,
                "von": doc.get("@timestamp") or jetzt.isoformat(),
                "bis": doc.get("@timestamp") or jetzt.isoformat(),
                "erste_meldung": str(doc.get("message"))[:500],
                "letzte_meldung": str(doc.get("message"))[:500],
                "doc": doc,
                "seit": time.time(),
            }
            return True

        g["count"] += 1
        g["bis"] = doc.get("@timestamp") or jetzt.isoformat()
        g["letzte_meldung"] = str(doc.get("message"))[:500]
        return True

    def faellig(self, jetzt=None, entfernen=True):
        """Welche Gruppen haben ihr Fenster voll? Gibt eine Liste Dokumente.

        -2: GEMESSEN - die Gruppen wurden HIER entfernt. Schlug das

        Schreiben danach fehl, waren sie weg: die Zeilen fehlten im
        Index endgueltig. Jetzt entfernt der Aufrufer sie erst NACH dem
        erfolgreichen Schreiben (`entfernen()`).
        """
        jetzt = jetzt or time.time()
        fertig = []
        for k in list(self.gruppen):
            g = self.gruppen[k]
            if jetzt - g["seit"] >= self.fenster:
                fertig.append(self._als_dokument(g))
                if entfernen:
                    del self.gruppen[k]
        return fertig

    def schluessel_faellig(self, jetzt=None):
        """-2: die Schluessel der faelligen Gruppen, ohne sie zu

        entfernen. Der Aufrufer raeumt nach dem erfolgreichen Schreiben."""
        jetzt = jetzt or time.time()
        return [k for k, g in self.gruppen.items()
                if jetzt - g["seit"] >= self.fenster]

    def entfernen(self, schluessel):
        """-2: nach dem erfolgreichen Schreiben aufraeumen."""

        for k in schluessel:
            self.gruppen.pop(k, None)

    def hat_faellige(self, jetzt=None):
        """Gibt es eine Gruppe, deren Fenster voll ist? Billig, ohne Liste."""
        jetzt = jetzt or time.time()
        for g in self.gruppen.values():
            if jetzt - g["seit"] >= self.fenster:
                return True
        return False

    def alle(self):
        """Alles rausgeben (Herunterfahren, oder wenn der Puffer voll ist)."""
        fertig = [self._als_dokument(g) for g in self.gruppen.values()]
        self.gruppen = {}
        return fertig

    def _als_dokument(self, g):
        """Aus einer Gruppe ein Dokument machen.

        Felder, die bleiben: quelle, dienst, schweregrad, event_type.
        Neu: anzahl, von, bis, letzte_meldung.
        Die Id ist der Schluessel - ein zweites Fenster mit derselben
        Meldung ueberschreibt nicht, es bekommt ein neues Dokument mit
        anderem Zeitraum.

        Warum je Fenster eine eigene Id: mit der Gruppierungs-Id allein
        wuerde ein Dokument entstehen, das ueber Tage waechst und nie
        zeigt, WANN etwas passiert ist.
        """
        doc = dict(g["doc"])
        doc["message"] = g["erste_meldung"]
        doc["letzte_meldung"] = g["letzte_meldung"]
        doc["anzahl"] = g["count"]
        doc["von"] = g["von"]
        doc["bis"] = g["bis"]
        doc["@timestamp"] = g["bis"]
        doc["gruppe"] = g["id"]
        doc["zusammengefasst"] = g["count"] > 1
        # Id: Gruppe + Fensteranfang in Minuten - damit zwei Fenster
        # derselben Meldung zwei Dokumente ergeben, nicht eins.
        fenster = str(g["von"])[:16].replace(":", "").replace("-", "")
        doc["_id"] = f"{g['id']}-{fenster}"
        return doc


def statistik(sammlung, gesamt_aufgenommen, gesamt_geschrieben):
    """Was hat die Gruppierung gespart?"""
    return {
        "aufgenommen": gesamt_aufgenommen,
        "geschrieben": gesamt_geschrieben,
        "gespart": max(0, gesamt_aufgenommen - gesamt_geschrieben),
        "anteil": (round(100 * (1 - gesamt_geschrieben / gesamt_aufgenommen), 1)
                   if gesamt_aufgenommen else 0),
    }


if __name__ == "__main__":
    beispiele = [
        "wifi0ap4: STA 4c:eb:d6:69:29:28 WPA: sending 1/4 msg of 4-Way Handshake",
        "wifi0ap1: STA 9a:00:50:aa:91:85 WPA: sending 1/4 msg of 4-Way Handshake",
        "wlan: [0:I:ANY] vap-2(wifi0ap4): [4c:eb:d6:69:29:28]recv auth frame",
        "wlan: [0:I:ANY] vap-5(wifi0ap9): [aa:bb:cc:dd:ee:ff]recv auth frame",
        "Accepted publickey for nghls from 192.0.2.80 port 56512 ssh2",
        "Accepted publickey for root from 192.0.2.81 port 12345 ssh2",
    ]
    print("=== Normalisierung ===")
    for b in beispiele:
        print(f"  {b[:52]:54} -> {normalisiere(b)[:46]}")

    print()
    print("=== Gleiche Meldung, andere MAC ===")
    a = normalisiere(beispiele[0])
    c = normalisiere(beispiele[1])
    print(f"  gleich: {a == c}")
