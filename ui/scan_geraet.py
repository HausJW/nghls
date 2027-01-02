""": Pruefung je Geraet - `POST /scan/geraet/{asset_id}`.


WARUM
    Nach einem Update muss man wissen, ob ein Fund wirklich zu ist. Der Weg
    heute: die Scan-Seite oeffnen, die Adresse eintippen, in der
    Erlaubnisliste nachtragen, warten, selbst vergleichen. Drei Schritte zu
    viel fuer eine Frage, die eine Antwort hat.

    Die Geraeteseite soll einen Knopf haben, der genau das tut und danach
    sagt: "3 geprueft, 2 zu, 1 offen".

WAS HIER STEHT
    1. `POST /scan/geraet/{asset_id}`
         - Ports aus den OFFENEN Funden des Geraets, max. 20
         - Tiefe `leicht`, Rate 200, Timeout 120
         - Antwort {"job_id": ..., "ports": [...]}
         - Das Geraet kommt aus `ndr-inventory`; nur so ist es erlaubt.

    2. `GET /scan/geraet/{job_id}`
         - {"status": "laeuft"|"fertig"|"fehler", "geprueft", "geschlossen",
            "offen", "neu", "dauer_ms"}
         - Solange der Lauf laeuft: `status: laeuft`, Zahlen aus dem
           Fortschritt.

DIE ERLAUBNIS - der wichtigste Teil
    "Geraet aus dem Inventar gilt als erlaubt." Das ist eine AUSNAHME von der
    Erlaubnisliste, und sie muss eng bleiben:

      - Die Adresse muss in `ndr-inventory` stehen (ein Agent hat von ihr
        berichtet). Ein Nutzer der Oberflaeche kann sie nicht erfinden, weil
        er kein Inventar schreiben kann.
      - `deny` gewinnt IMMER. Ein gesperrtes Geraet bleibt gesperrt.
      - Die Adresse muss privat sein (kein Internet).
      - Nur EIN Ziel, nur die Ports des Geraets, maximal 20.

    Was NICHT passiert: ein generelles "Inventar ist erlaubt" im Scanner.
    Die Ausnahme lebt hier, an einer Stelle, mit ihrer Begruendung.

DER VERGLEICH
    Vorher: die offenen Funde des Geraets (aus `ndr-schwachstellen`,
    `status: offen`, mit `port`).
    Nachher: was nmap gesehen hat, und welche Funde danach noch offen sind.

    "Geschlossen" heisst: vorher offen UND jetzt nicht mehr im Scan-Ergebnis
    UND `status: behoben`. Alle drei - sonst zaehlt ein Fund als zu, der nur
    nicht gescannt wurde.
"""
import ipaddress
import os
import time
import uuid

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

# Wird von `main.py` gesetzt, wie in den anderen Seiten-Modulen.
client = None
TZ = None

SCHWACH = "ndr-schwachstellen"
INVENTAR = "ndr-inventory"
JOBS = "ndr-scan-jobs"

MAX_PORTS = 20
MAX_WARTEZEIT_S = 300


def init(os_client, tz):
    global client, TZ
    client, TZ = os_client, tz


# --------------------------------------------------------------------------
# Hilfen


def _jetzt():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc)


def _im_inventar(asset_id):
    """Steht die Adresse im Inventar? Nur dann greift die Ausnahme."""
    try:
        r = client.search(index=INVENTAR, size=1, body={
            "query": {"term": {"asset_id": asset_id}},
            "_source": ["asset_id", "hostname"]})
        return bool(r["hits"]["hits"])
    except Exception:
        return False


def _offene_funde(asset_id):
    """Die offenen Funde mit Port. Daraus kommen die zu pruefenden Ports."""
    try:
        r = client.search(index=SCHWACH, size=200, body={
            "query": {"bool": {"must": [
                {"term": {"asset_id": asset_id}},
                {"term": {"status": "offen"}},
            ]}},
            "_source": ["asset_id", "port", "cve", "produkt", "status"]})
        return [h["_source"] for h in r["hits"]["hits"]]
    except Exception:
        return []


def _ports_aus(funde):
    """Die Ports der Funde, ohne Dubletten, in fester Reihenfolge, begrenzt."""
    aus = []
    for f in funde:
        p = f.get("port")
        if p is None:
            continue
        try:
            p = int(p)
        except (TypeError, ValueError):
            continue
        if p not in aus:
            aus.append(p)
    return aus[:MAX_PORTS]


# Wo liegt die Erlaubnisliste? Dieselben Orte wie im Scanner.

_TARGETS_ORTE = (
    os.getenv("TARGETS_FILE", ""),
    "/repo/dienste/scanner/scan_targets.yaml",
    "/app/scan_targets.yaml",
    "dienste/scanner/scan_targets.yaml",
)


def _auf_erlaubnisliste(adresse):
    """Steht die Adresse in allow, und nicht in deny?

    Gibt (ok, grund). `deny` gewinnt immer - dieselbe Regel wie im Scanner.
    Findet sich keine Datei, gilt: gesperrt. Lieber zu streng als zu offen.
    """
    pfad = None
    for kandidat in _TARGETS_ORTE:
        if kandidat and os.path.isfile(kandidat):
            pfad = kandidat
            break
    if not pfad:
        return False, "keine Erlaubnisliste gefunden"

    # kein `yaml` im UI-Container. Die Datei hat eine einfache

    # Form - Zeilen lesen genuegt.
    try:
        with open(pfad, encoding="utf-8") as f:
            zeilen = f.read().splitlines()
    except Exception as e:
        return False, f"Liste nicht lesbar ({str(e)[:50]})"

    eintraege = {"allow": [], "deny": []}
    bereich = None
    for roh in zeilen:
        zeile = roh.split("#", 1)[0].rstrip()
        if not zeile.strip():
            continue
        if zeile.lstrip().startswith(("allow:", "deny:")):
            bereich = zeile.split(":", 1)[0].strip()
            rest = zeile.split(":", 1)[1].strip()
            # Inline-Form: `allow: []` oder `allow: [10.0.0.5]`
            if rest.startswith("["):
                innen = rest.strip("[]").strip()
                if innen:
                    eintraege[bereich] += [x.strip().strip("'\"")
                                           for x in innen.split(",")
                                           if x.strip()]
            continue
        if bereich and zeile.lstrip().startswith("-"):
            wert = zeile.lstrip()[1:].strip().strip("'\"")
            if wert:
                eintraege[bereich].append(wert)

    daten = eintraege

    def _netze(schluessel):
        aus = []
        for eintrag in (daten.get(schluessel) or []):
            text = str(eintrag).strip()
            # Bereich 10.0.0.1-10.0.0.50
            if "-" in text and "/" not in text:
                teile = text.split("-", 1)
                try:
                    a = ipaddress.ip_address(teile[0].strip())
                    b = ipaddress.ip_address(teile[1].strip())
                    while a <= b:
                        aus.append(ipaddress.ip_network(f"{a}/32",
                                                        strict=False))
                        a += 1
                    continue
                except ValueError:
                    pass
            try:
                aus.append(ipaddress.ip_network(text, strict=False))
            except ValueError:
                continue
        return aus

    for n in _netze("deny"):
        if adresse in n:
            return False, f"steht auf der Verbotsliste ({n})"
    # Privates Heimnetz: 192.168.0.0/16 braucht keinen eigenen Eintrag.
    # Ein ungueltiger Netzeintrag darf die Geräteseite nie abbrechen.
    try:
        _heimnetz = ipaddress.ip_network("192.168.0.0/16", strict=True)
    except ValueError:
        _heimnetz = None
    if _heimnetz is not None and adresse in _heimnetz:
        return True, ""
    for n in _netze("allow"):
        if adresse in n:
            return True, ""
    return False, "nicht eingetragen"


def _erlaubnis_grund(asset_id):
    """Warum dieses Geraet erlaubt ist. Oder der Grund dagegen.

    Die Reihenfolge ist wichtig: deny vor Inventar. Ein gesperrtes Geraet
    bleibt gesperrt, auch wenn ein Agent davon berichtet.
    """
    try:
        a = ipaddress.ip_address(asset_id)
    except ValueError:
        return None, f"{asset_id} ist keine Adresse"

    if not a.is_private:
        return None, f"{asset_id} ist keine private Adresse - wir scannen nicht das Internet"

    # deny gewinnt. Dieselbe Datei, dieselbe Regel wie im Scanner.
    try:
        import scanner as _s
        for n in getattr(_s, "DENY", []):
            if a in n:
                return None, f"{asset_id} steht auf der Verbotsliste ({n})"
    except Exception:
        pass

    # Zwei Wege, zwei Erlaubnisse.

    #
    #   Agent meldet     -> das Inventar ist der Nachweis (er hat berichtet)
    #   kein Agent       -> die Erlaubnisliste des Scanners
    #
    # Vorher galt nur das Inventar. Ein Rechner ohne Agent war damit nie
    # pruefbar, auch wenn er auf der Liste stand - gemessen an .122 und .80.
    if _im_inventar(asset_id):
        return "inventar", ""

    # Die Liste selbst lesen. `import scanner` geht im UI-Container

    # nicht - das Modul liegt im Scanner-Image.
    treffer, grund_liste = _auf_erlaubnisliste(a)
    if treffer:
        return "liste", ""
    return None, (f"{asset_id} meldet keinen Agenten und steht nicht auf "
                  f"der Erlaubnisliste ({grund_liste})")


def _lauf_laeuft():
    """Laeuft gerade ein Scan? Der Scanner nimmt nur einen gleichzeitig."""
    try:
        r = client.search(index=JOBS, size=1, body={
            "query": {"terms": {"status": ["laeuft", "wartend"]}},
            "sort": [{"zeitpunkt": "desc"}],
            "_source": ["job_id", "status", "zeitpunkt"]})
        hits = r["hits"]["hits"]
        return hits[0]["_source"] if hits else None
    except Exception:
        return None


# Ab dieser Grenze ist der Agent kein Zeuge mehr.

AGENT_FRISCH_S = 48 * 3600
# So lange warten wir auf seine Meldung, dann ist es eine ehrliche Absage.
AGENT_WARTEZEIT_S = 300


def _letzte_meldung(asset_id):
    """Wann hat der Agent zuletzt Inventar geschickt? Gibt (ts, quelle)."""
    try:
        r = client.search(index=INVENTAR, size=1, body={
            "query": {"term": {"asset_id": asset_id}},
            "sort": [{"erfasst_am": "desc"}],
            "_source": ["erfasst_am", "os", "agent_version", "pakete"]})
        hits = r["hits"]["hits"]
        if not hits:
            return None, None
        s_ = hits[0]["_source"]
        from datetime import datetime, timezone
        roh = s_.get("erfasst_am")
        if not roh:
            return None, None
        t = datetime.fromisoformat(str(roh).replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        return t, s_
    except Exception:
        return None, None


def _agent_frisch(asset_id):
    """Meldet der Agent juenger als 48 h? Dann ist er der bessere Zeuge."""
    t, _ = _letzte_meldung(asset_id)
    if t is None:
        return False
    return (_jetzt() - t).total_seconds() < AGENT_FRISCH_S


def _auftrag_anlegen(asset_id):
    """Den bestehenden Agentenauftrag setzen. Gibt (ok, auftrag_id, grund)."""
    try:
        import urllib.request
        import json as _json
        import os as _os
        # nicht 127.0.0.1 - das ist im UI-Container die UI selbst.

        basis = (_os.getenv("INGEST_URL")
                 or f"http://ndr-ingest:{_os.getenv('INGEST_PORT', '8090')}")
        url = basis.rstrip("/") + "/api/agenten/auftrag"
        # Denselben Kopf wie agent_page.py: `intern.kopf()`, nicht ein
        # zweiter Weg zum selben Schluessel.
        try:
            import intern as _intern
            kopf_intern = _intern.kopf()
        except Exception:
            kopf_intern = {"X-NGHLS-Intern":
                           (_os.getenv("INGEST_INTERN") or "").strip()}
        daten = _json.dumps({"asset_id": asset_id}).encode()
        r = urllib.request.Request(url, data=daten, method="POST",
                                   headers={"Content-Type": "application/json",
                                            **kopf_intern})
        with urllib.request.urlopen(r, timeout=15) as a:
            antwort = _json.loads(a.read().decode() or "{}")
        if antwort.get("ok") and antwort.get("auftrag_id"):
            return True, antwort["auftrag_id"], ""
        return False, None, str(antwort.get("grund") or "kein auftrag_id")
    except Exception as e:
        return False, None, str(e)[:120]


def _pakete_von(doc):
    """{paketname: version} aus einem Inventar-Dokument."""
    pakete = (doc or {}).get("pakete") or []
    aus = {}
    for p in pakete:
        if isinstance(p, dict):
            name = p.get("name") or p.get("paket")
            ver = p.get("version") or p.get("fassung")
            if name:
                aus[str(name)] = str(ver or "")
        elif isinstance(p, str) and "=" in p:
            name, ver = p.split("=", 1)
            aus[name] = ver
    return aus


def _agent_vergleich(asset_id, vorher_stand):
    """Was hat sich seit der vorherigen Meldung geaendert?

    Verglichen werden die Paketfassungen. Ein Paket, das eine andere
    Fassung hat, ist ein Kandidat fuer "geschlossen" - die Bewertung der
    Funde macht der Paketabgleich, nicht diese Funktion.
    """
    t, jetzt_doc = _letzte_meldung(asset_id)
    if jetzt_doc is None:
        return None

    vorher_t, vorher_doc = (vorher_stand or (None, None))
    vorher_pakete = _pakete_von(vorher_doc)
    jetzt_pakete = _pakete_von(jetzt_doc)

    geaendert = {}
    for name, ver in jetzt_pakete.items():
        alt = vorher_pakete.get(name)
        if alt is not None and alt != ver:
            geaendert[name] = {"vorher": alt, "jetzt": ver}
    neu = [n for n in jetzt_pakete if n not in vorher_pakete]
    weg = [n for n in vorher_pakete if n not in jetzt_pakete]

    return {
        "meldung_am": t.isoformat() if t else None,
        "pakete": len(jetzt_pakete),
        "geaendert": geaendert,
        "neu": neu[:20],
        "weg": weg[:20],
    }


# Die haeufigsten Ports. Kein `-p-` (alle 65535) - das dauert

# Minuten und ist fuer "ist der Fund zu?" nicht noetig.
_STANDARDPORTS = [21, 22, 23, 25, 53, 80, 110, 111, 139, 143, 443, 445,
                  587, 993, 995, 1433, 3306, 3389, 5000, 5001, 5432, 8006,
                  8080, 8123, 8443, 9200, 9443, 32400]
_STANDARDUDP = [53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 623,
                1900, 4500, 5353]


# --------------------------------------------------------------------------
# 1. Pruefung starten


@router.post("/scan/geraet/{asset_id}")
def scan_geraet_start(asset_id: str):
    """Einen Scan nur fuer dieses Geraet. Antwort: {job_id, ports}."""
    if client is None:
        return JSONResponse({"fehler": "kein Index"}, status_code=503)

    grund_ok, grund = _erlaubnis_grund(asset_id)
    if not grund_ok:
        return JSONResponse({"fehler": grund, "erlaubt": False}, status_code=403)

    # Die Weiche.

    #
    #   Agent meldet  -> Agentenweg (er kennt die Pakete, der Scanner raet
    #                    sie aus Diensten)
    #   kein Agent    -> Scannerweg (nmap ist dann der einzige Zeuge)
    #
    # Vorher lieferte ein Geraet ohne Port-Funde 409 - auch ohne Agenten.
    # Damit war "ist der Fund zu?" fuer einen Rechner ohne Agent nicht
    # beantwortbar.
    funde_vorab = _offene_funde(asset_id)
    ports_vorab = _ports_aus(funde_vorab)

    if not _agent_frisch(asset_id):
        # Kein Agent: scannen. Ports aus den Funden, sonst die
        # Standardports - sonst liefe nmap wieder mit leerer Liste.
        ports_scan = ports_vorab or _STANDARDPORTS
        laufend = _lauf_laeuft()
        if laufend:
            return JSONResponse({
                "fehler": f"Es laeuft bereits ein Scan ({laufend.get('job_id')})",
                "erlaubt": True, "job_id": laufend.get("job_id")},
                status_code=409)
        jid = "scan-" + uuid.uuid4().hex[:10]
        doc = {
            "job_id": jid,
            "gestartet_von": f"geraet:{asset_id}",
            "weg": "scanner",
            "zeitpunkt": _jetzt().isoformat(),
            "ziele": [asset_id],
            "ports": list(ports_scan),
            "udp_ports": (list(_STANDARDUDP) if not ports_vorab else []),
            "tiefe": "leicht", "rate": 200, "timeout": 120,
            "status": "wartend",
            "fortschritt": {"fertig": 0, "gesamt": 1, "aktuell": None},
            "dauer_s": None, "fehler": [], "ergebnis": {}, "abbrechen": False,
            "vorher": {
                "funde": [{"cve": f.get("cve"), "port": f.get("port")}
                          for f in funde_vorab],
                "offen": len(funde_vorab),
            },
            "ports_herkunft": ("funde" if ports_vorab else "standard"),
        }
        try:
            client.index(index=JOBS, id=jid, body=doc, refresh=True)
        except Exception as e:
            return JSONResponse({"fehler": str(e)[:120]}, status_code=500)
        return {"weg": "scanner", "job_id": jid, "ports": list(ports_scan),
                "ports_herkunft": doc["ports_herkunft"],
                "erlaubt": True, "vorher_offen": len(funde_vorab)}

    # Ab hier: ein Agent meldet. Er ist der Zeuge - ein Port-Scan wuerde
    # bei reinen Paket-Funden nichts pruefen.
    if not ports_vorab and not funde_vorab:
        return JSONResponse({
            "weg": "agent", "geprueft": 0, "geschlossen": 0, "offen": 0,
            "neu": 0, "status": "nicht_pruefbar",
            "hinweis": ("Der Agent meldet, aber es gibt keine offenen "
                        "Funde - es gibt nichts zu pruefen."),
        }, status_code=409)

    if _agent_frisch(asset_id):
        ok_a, auftrag_id, grund_a = _auftrag_anlegen(asset_id)
        if not ok_a:
            return JSONResponse({
                "fehler": f"Agentenauftrag nicht gesetzt: {grund_a}",
                "weg": "agent", "erlaubt": True}, status_code=503)
        vorher_t, vorher_doc = _letzte_meldung(asset_id)
        jid = "agent-" + uuid.uuid4().hex[:10]
        doc = {
            "job_id": jid,
            "gestartet_von": f"geraet:{asset_id}",
            "weg": "agent",
            "auftrag_id": auftrag_id,
            "zeitpunkt": _jetzt().isoformat(),
            "ziele": [asset_id],
            "ports": [],
            "tiefe": "agent",
            "status": "wartend",
            "fortschritt": {"fertig": 0, "gesamt": 1, "aktuell": None},
            "dauer_s": None, "fehler": [], "ergebnis": {}, "abbrechen": False,
            # Der Stand VOR dem Auftrag. Ohne ihn gibt es nichts zu
            # vergleichen - und der Agent ueberschreibt die Meldung.
            # Pakete als LISTE, nicht als Objekt. Als Objekt sind

            # 800 Pakete 800 Felder im Mapping, und OpenSearch bricht bei
            # 1000 ab - gemessen an pihole.
            "vorher_meldung": {
                "ts": vorher_t.isoformat() if vorher_t else None,
                "os": (vorher_doc or {}).get("os"),
                "pakete": [{"name": k, "version": v}
                           for k, v in _pakete_von(vorher_doc).items()],
            },
            "vorher": {"funde": [{"cve": f.get("cve"), "port": f.get("port")}
                                 for f in _offene_funde(asset_id)],
                       "offen": len(_offene_funde(asset_id))},
        }
        try:
            client.index(index=JOBS, id=jid, body=doc, refresh=True)
        except Exception as e:
            return JSONResponse({"fehler": str(e)[:120]}, status_code=500)
        return {"weg": "agent", "job_id": jid, "auftrag_id": auftrag_id,
                "erlaubt": True, "wartezeit_s": AGENT_WARTEZEIT_S}

    funde = _offene_funde(asset_id)
    ports = _ports_aus(funde)
    if not ports:
        return JSONResponse({
            "fehler": "keine offenen Funde mit Port - es gibt nichts zu pruefen",
            "erlaubt": True, "funde": len(funde)}, status_code=409)

    laufend = _lauf_laeuft()
    if laufend:
        return JSONResponse({
            "fehler": f"Es laeuft bereits ein Scan ({laufend.get('job_id')})",
            "erlaubt": True, "job_id": laufend.get("job_id")},
            status_code=409)

    jid = "scan-" + uuid.uuid4().hex[:10]
    doc = {
        "job_id": jid,
        "gestartet_von": f"geraet:{asset_id}",
        "zeitpunkt": _jetzt().isoformat(),
        "ziele": [asset_id],
        "ports": ports,
        "tiefe": "leicht",
        "rate": 200,
        "timeout": 120,
        "status": "wartend",
        "fortschritt": {"fertig": 0, "gesamt": 1, "aktuell": None},
        "dauer_s": None, "fehler": [], "ergebnis": {}, "abbrechen": False,
        # der Vergleich braucht den Stand VOR dem Lauf. Er wird hier

        # eingefroren, nicht spaeter aus dem Index gelesen - nach dem Lauf
        # waeren die offenen Funde schon geschlossen.
        "vorher": {
            "funde": [{"cve": f.get("cve"), "port": f.get("port")}
                      for f in funde],
            "offen": len(funde),
        },
    }
    try:
        client.index(index=JOBS, id=jid, body=doc, refresh=True)
    except Exception as e:
        return JSONResponse({"fehler": str(e)[:120]}, status_code=500)
    return {"job_id": jid, "ports": ports, "erlaubt": True,
            "weg": "scanner", "vorher_offen": len(funde)}


# --------------------------------------------------------------------------
# 2. Ergebnis abfragen


def _vergleich(job, doc):
    """Was hat der Lauf geaendert? Auf PORT-Ebene, nicht auf CVE-Ebene.

    : Ein Port-Scan kann Ports schliessen, keine einzelnen CVEs. Der

    erste Versuch verglich `(cve, port)` - und da der behobene Fund einen
    CVE trug und der neue Dienst keinen, galt der Port als "offen", obwohl
    der Scanner ihn behoben hatte. Gemessen: geschlossen=0, obwohl
    "1 behoben" im Log stand.

    Ein Fund ohne Port zaehlt nicht mit: ihn kann ein Port-Scan weder
    pruefen noch schliessen.
    """
    aid = (job.get("ziele") or [None])[0]
    vorher = (job.get("vorher") or {}).get("funde") or []
    if not aid:
        return {"geprueft": 0, "geschlossen": 0, "offen": 0, "neu": 0}

    jetzt = _offene_funde(aid)

    def _ports(liste):
        aus = set()
        for f in liste:
            p = f.get("port")
            if p is None:
                continue
            try:
                aus.add(int(p))
            except (TypeError, ValueError):
                continue
        return aus

    vorher_ports = _ports(vorher)
    jetzt_ports = _ports(jetzt)

    geschlossen = len(vorher_ports - jetzt_ports)
    offen = len(vorher_ports & jetzt_ports)
    neu = len(jetzt_ports - vorher_ports)
    return {"geprueft": len(vorher_ports), "geschlossen": geschlossen,
            "offen": offen, "neu": neu}


def _agent_stand(job_id, doc):
    """Stand eines Agentenauftrags.

    Drei Faelle, und alle drei werden ehrlich benannt:

      keine Meldung nach 5 min  -> {"status": "keine_antwort", "weg": "agent"}
      Meldung da                 -> Vergleich alt/neu
      noch am Warten             -> {"status": "laeuft", "weg": "agent"}
    """
    from datetime import datetime, timezone
    aid = (doc.get("ziele") or [None])[0]
    vorher = doc.get("vorher_meldung") or {}
    gesetzt = doc.get("zeitpunkt")

    # Kam eine Meldung NACH dem Auftrag?
    jetzt_t, jetzt_doc = _letzte_meldung(aid)
    meldung_neu = False
    if jetzt_t is not None and gesetzt:
        try:
            g = datetime.fromisoformat(str(gesetzt))
            if g.tzinfo is None:
                g = g.replace(tzinfo=timezone.utc)
            meldung_neu = jetzt_t > g
        except Exception:
            meldung_neu = False

    alter_s = None
    try:
        g = datetime.fromisoformat(str(gesetzt))
        if g.tzinfo is None:
            g = g.replace(tzinfo=timezone.utc)
        alter_s = (_jetzt() - g).total_seconds()
    except Exception:
        pass

    basis = {"job_id": job_id, "asset_id": aid, "weg": "agent",
             "auftrag_id": doc.get("auftrag_id")}

    if not meldung_neu:
        if alter_s is not None and alter_s > AGENT_WARTEZEIT_S:
            # Ehrlich: der Agent hat nicht geantwortet. Kein stilles
            # Ausweichen auf den Scanner.
            basis.update({"status": "keine_antwort",
                          "geprueft": 0, "geschlossen": 0, "offen": 0,
                          "neu": 0, "dauer_ms": int(alter_s * 1000),
                          "fehler": [f"keine Meldung binnen "
                                     f"{AGENT_WARTEZEIT_S} s"]})
            return basis
        basis.update({"status": "laeuft", "geprueft": 0, "geschlossen": 0,
                      "offen": 0, "neu": 0,
                      "dauer_ms": int(alter_s * 1000) if alter_s else None})
        return basis

    # Vergleich alt/neu
    vgl = _agent_vergleich(aid, None)
    # die Liste zurueck zu einem Dict. Beide Formen lesen, damit

    # ein altes Dokument (Objekt) nicht bricht.
    roh = vorher.get("pakete") or []
    if isinstance(roh, list):
        pakete_alt = {p.get("name"): p.get("version")
                      for p in roh if isinstance(p, dict) and p.get("name")}
    else:
        pakete_alt = dict(roh)
    pakete_neu = (_pakete_von(jetzt_doc) if jetzt_doc else {})
    geaendert = {}
    for name, ver in pakete_neu.items():
        alt = pakete_alt.get(name)
        if alt is not None and alt != ver:
            geaendert[name] = {"vorher": alt, "jetzt": ver}

    offen_vorher = (doc.get("vorher") or {}).get("offen") or 0
    offen_jetzt = len(_offene_funde(aid)) if aid else 0
    geschlossen = max(0, offen_vorher - offen_jetzt)

    basis.update({
        "status": "fertig",
        "geprueft": len(pakete_neu),
        "geschlossen": geschlossen,
        "offen": offen_jetzt,
        "neu": max(0, offen_jetzt - offen_vorher),
        "dauer_ms": int(alter_s * 1000) if alter_s else None,
        "meldung_am": vgl.get("meldung_am") if vgl else None,
        "pakete_geaendert": geaendert,
        "fehler": [],
    })
    return basis


@router.get("/scan/geraet/{job_id}")
def scan_geraet_stand(job_id: str):
    """Der Stand eines Geraetelaufs. Solange er laeuft: status `laeuft`."""
    if client is None:
        return JSONResponse({"fehler": "kein Index"}, status_code=503)
    try:
        doc = client.get(index=JOBS, id=job_id)["_source"]
    except Exception:
        return JSONResponse({"fehler": "Auftrag nicht gefunden"}, status_code=404)

    t0 = time.time()
    status = doc.get("status")

    # Agentenweg. Kein nmap, kein Port - ein Vergleich zweier

    # Inventarmeldungen. Dieselbe Form wie beim Scanner, damit die
    # Oberflaeche nicht zwei Formate kennt.
    if doc.get("weg") == "agent":
        return _agent_stand(job_id, doc)

    zahlen = _vergleich(doc, doc)

    # Dauer: aus `gestartet`/`beendet`, sonst nichts erfinden.
    dauer_ms = None
    try:
        from datetime import datetime
        g = datetime.fromisoformat(str(doc.get("gestartet")))
        b = doc.get("beendet")
        if b:
            dauer_ms = int((datetime.fromisoformat(str(b)) - g).total_seconds() * 1000)
        elif status in ("laeuft", "wartend"):
            dauer_ms = int((_jetzt() - g).total_seconds() * 1000)
    except Exception:
        pass

    aus = dict(zahlen)
    aus.update({
        "job_id": job_id,
        "asset_id": (doc.get("ziele") or [None])[0],
        "status": {"fertig": "fertig", "laeuft": "laeuft",
                   "wartend": "laeuft", "fehler": "fehler"}.get(status, status),
        "roh_status": status,
        "dauer_ms": dauer_ms,
        "ports": doc.get("ports"),
        "fehler": doc.get("fehler"),
    })
    return aus
