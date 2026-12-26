# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""/ - Knopf „Updates laden": Backend.


ZWEI DINGE, DIE HEUTE NUR AUF DER KOMMANDOZEILE GEHEN
    ./aktualisieren.sh Programm-Update auf den neuesten Tag

    scanner/feeds_nvd.py    CVE-Feed (NVD) neu laden

DREI ENDPUNKTE, ALLE POST

    /api/update/pruefen      git fetch + Vergleich. NUR LESEN.
    /api/update/einspielen   startet aktualisieren.sh (ohne Argumente)
    /api/feed/laden          startet den NVD-Abruf
    /api/update/lage/<id>    GET - Fortschritt und Log-Zeilen

DIE REGELN, DIE ZUM BAUEN GEHOEREN

    Sperre: je Aktion nur ein Lauf. Zweiter Aufruf -> 409 „läuft bereits".
    Die Sperre steht als Dokument in ndr-system mit Zeitstempel - sie
    ueberlebt einen Absturz. Ein Flag im Speicher tut das nicht.

    Keine Eingaben aus der Oberflaeche. Das Skript bekommt NICHTS: kein
    Tag, kein Pfad, keine Option. Was ein Formular schicken kann, kann
    niemand einschleusen.

    Audit: jeder Start und jedes Ergebnis als Dokument in ndr-system.
    Damit ist „wer hat heute Nacht aktualisiert" beantwortbar.

    Fehler sichtbar: bricht das Skript ab, steht der Grund in der
    Lage-Antwort. Das Skript rollt selbst zurueck - der Endpunkt

    darf das nicht ueberspielen.
"""
import json
import os
import subprocess
import time
import sys
import threading
import uuid
from datetime import datetime, timedelta, timezone

# /: /app haengt hinten. Das Repo (/src) muss gewinnen, sonst

# laufen Aenderungen in die Image-Kopie (gemessen: sources_page aus /app).
if "/app" not in sys.path:
    sys.path.append("/app")

SYSTEM = "ndr-system"
LAEUFE = "ndr-update-laeufe"

# Ein Lauf, der laenger als das hier „laeuft", gilt als abgestuerzt.
LAUF_MAX_S = 45 * 60

client = None
TZ = None

# Repo-Wurzel und Skript. Auf .80 liegen sie unter /repo (Mount), auf einer
# Installation unter /app.
_REPO_ORTE = ("/repo", "/app", os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))


def init(os_client, tz):
    global client, TZ
    client, TZ = os_client, tz


def _jetzt():
    return datetime.now(timezone.utc)


def ist_entwicklung():
    """: Ist dieser Rechner ein Bauhof?


    Auf `.80` wird gebaut, dort darf kein Update-Knopf etwas anrichten.
    Kennzeichen ist `NGHLS_ENTWICKLUNG=1` in der Umgebung - bewusst eine
    ausdrueckliche Angabe und keine Vermutung ueber den Rechnernamen.
    """
    return os.getenv("NGHLS_ENTWICKLUNG", "").strip() == "1"


def _baum_problem():
    """: Warum ist dieser Arbeitsbaum kein guter Update-Ort?


    Gibt einen lesbaren Grund oder None.
    """
    ort = _repo()
    if not ort or not _git_da():
        return None

    def _git(*args):
        r = subprocess.run(["git", "-C", ort, *args], capture_output=True,
                           text=True, timeout=20)
        return (r.stdout or "").strip()

    try:
        zweig = _git("rev-parse", "--abbrev-ref", "HEAD")
        if not zweig or zweig == "HEAD":
            return ("Der Arbeitsbaum ist an einem Tag abgehängt (detached "
                    "HEAD). Ein Update würde Commits verlieren.")
        schmutz = _git("status", "--porcelain")
        if schmutz:
            return ("Die Arbeitskopie hat ungespeicherte Änderungen. Ein "
                    "Update würde sie überschreiben.")
    except Exception:
        return None
    return None


def _git_da():
    """Gibt es `git` in diesem Container?"""
    from shutil import which
    return which("git") is not None


def _repo():
    """Wo liegen aktualisieren.sh und .git?"""
    for ort in _REPO_ORTE:
        if ort and os.path.isfile(os.path.join(ort, "aktualisieren.sh")):
            return ort
    return None


# --------------------------------------------------------------------------
# Sperre


def _sperre_pruefen(art):
    """Laeuft dieselbe Aktion schon? Gibt (laufend, info) zurueck.

    Ein Lauf, dessen `gestartet` aelter als LAUF_MAX_S ist, gilt als
    abgestuerzt - die Sperre darf nicht ewig halten.
    """
    if client is None:
        return None, None
    try:
        r = client.search(index=LAEUFE, size=1, body={
            "query": {"bool": {"must": [
                {"term": {"art": art}},
                {"term": {"fertig": False}},
            ]}},
            "sort": [{"gestartet": "desc"}],
            "_source": ["id", "art", "gestartet", "wer"]})
        hits = r["hits"]["hits"]
        if not hits:
            return None, None
        d = hits[0]["_source"]
        g = datetime.fromisoformat(str(d["gestartet"]).replace("Z", "+00:00"))
        if g.tzinfo is None:
            g = g.replace(tzinfo=timezone.utc)
        if (_jetzt() - g).total_seconds() > LAUF_MAX_S:
            # Abgestuerzt: als fertig markieren, Sperre freigeben.
            _ende(d["id"], fehler="Lauf abgestürzt (Zeitüberschreitung)")
            return None, None
        return d, None
    except Exception:
        return None, None


def _start(art, wer):
    """Einen Lauf anlegen. Gibt (id, fehler)."""
    if client is None:
        return None, "kein Index"
    laufend, _ = _sperre_pruefen(art)
    if laufend:
        return None, "läuft bereits"

    lid = f"{art}-{uuid.uuid4().hex[:10]}"
    doc = {
        "id": lid,
        "art": art,
        "wer": str(wer)[:60],
        "gestartet": _jetzt().isoformat(),
        "fertig": False,
        "log": [],
        "ergebnis": None,
        "fehler": None,
    }
    try:
        client.index(index=LAEUFE, id=lid, body=doc, refresh=True)
    except Exception as e:
        return None, str(e)[:100]
    _audit("update_start", wer, {"art": art, "lauf": lid})
    return lid, None


def _ende(lid, fehler=None, ergebnis=None):
    if client is None:
        return
    try:
        client.update(index=LAEUFE, id=lid, body={"doc": {
            "fertig": True,
            "beendet": _jetzt().isoformat(),
            "fehler": fehler,
            "ergebnis": ergebnis,
        }}, refresh=True)
    except Exception:
        pass


def _log(lid, zeile):
    if client is None:
        return
    try:
        client.update(index=LAEUFE, id=lid, body={
            "script": {"source": ("if (ctx._source.log == null) "
                                  "{ ctx._source.log = new ArrayList(); } "
                                  "ctx._source.log.add(params.z); "
                                  "if (ctx._source.log.size() > 200) "
                                  "{ ctx._source.log.remove(0); }"),
                       "params": {"z": str(zeile)[:300]}}})
    except Exception:
        pass


def _audit(art, wer, daten):
    """Jeder Start und jedes Ergebnis in ndr-system."""
    if client is None:
        return
    try:
        client.index(index=SYSTEM, refresh=True, body={
            "art": art,
            "wer": str(wer)[:60],
            "zeit": _jetzt().isoformat(),
            **(daten or {}),
        })
    except Exception:
        pass


# --------------------------------------------------------------------------
# Die Aktionen


def _laufende_fassung():
    """: die Fassung, die WIRKLICH laeuft - aus dem Image.


    Vorher kam `laufend` aus `git describe` im Checkout. Nach einem Update
    ist der Checkout schon auf dem neuen Tag, das alte Image laeuft aber
    noch - die Seite behauptete dann "aktuell", waehrend der Container
    zwei Releases hinterher hing. Das Image weiss es besser: /app/VERSION
    wird beim Build geschrieben.
    """
    for p in ("/app/VERSION",
              os.path.join(os.getenv("NGHLS_INSTALL_DIR") or "", "ui", "VERSION")):
        try:
            with open(p, encoding="utf-8") as f:
                roh = f.read().strip()
        except OSError:
            continue
        if roh:
            return roh if roh.startswith("v") else "v" + roh
    return ""


def _lage_datei(max_alter=900):
    """/: was der Abholer zuletzt ermittelt hat.


    Nur frische Meldungen zaehlen. Eine Datei von gestern behauptete hier
    noch "verfuegbar v0.11.133", waehrend laengst 0.11.151 lief - und weil
    der Abholer nicht mehr laeuft, waere das fuer immer so geblieben. Eine
    veraltete Auskunft ist schlimmer als keine.
    """
    for ort in _REPO_ORTE:
        if not ort:
            continue
        pfad = os.path.join(ort, "data", "update_lage.json")
        try:
            if time.time() - os.path.getmtime(pfad) > max_alter:
                continue
            with open(pfad, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            continue
    return {}


def _fassung(wert):
    """'v0.11.151' -> (0, 11, 151) zum Vergleichen; sonst ()."""
    roh = str(wert or "").strip().lstrip("vV")
    teile = roh.split(".")
    if not roh or not all(t.isdigit() for t in teile):
        return ()
    return tuple(int(t) for t in teile)


def _quellen_werte():
    """Zugangsdaten aus `config/quellen.env` (dort liegen alle Zugänge)."""
    for ort in _REPO_ORTE:
        if not ort:
            continue
        try:
            with open(os.path.join(ort, "config", "quellen.env"),
                      encoding="utf-8") as f:
                roh = f.read()
        except OSError:
            continue
        werte = {}
        for zeile in roh.splitlines():
            zeile = zeile.strip()
            if not zeile or zeile.startswith("#") or "=" not in zeile:
                continue
            k, _, v = zeile.partition("=")
            werte[k.strip()] = v.strip().strip('"').strip("'")
        return werte
    return {}


_OEFFENTLICH = {"zeit": 0.0, "wert": ""}


def _oeffentlich(repo, ttl=300):
    """: oeffentliches Repo ohne Token abfragen (5 min gemerkt).


    Ist das Repo oeffentlich, braucht die Anzeige keinen Zugang - dann
    soll auch niemand einen Token hinterlegen muessen.
    """
    if time.time() - _OEFFENTLICH["zeit"] < ttl:
        return _OEFFENTLICH["wert"]
    wert = _github_fassung(repo, "")
    _OEFFENTLICH.update({"zeit": time.time(), "wert": wert})
    return wert


def _github_fassung(repo, token, seiten=3):
    """: dieselbe Abfrage nicht bei jedem Seitenaufruf.


    GEMESSEN auf .117: /system brauchte 660-790 ms, davon 626 ms in
    `_github_fassung` - ein HTTPS-Aufruf zur GitHub-API pro Aufruf, obwohl
    die Versionsnummer sich nicht im Sekundentakt aendert. Jetzt 5 Minuten
    zwischengespeichert; der Schluessel enthaelt Repo und Seitenzahl.
    """
    if not repo or not token:
        return ""
    jetzt = time.time()
    if _GH["wert"] and jetzt - _GH["zeit"] < _GH_TTL:
        return _GH["wert"]
    if _GH["wert"]:
        # Alter Wert bleibt stehen, waehrend im Hintergrund geholt wird.
        # So wartet keine Seite auf die GitHub-API.
        _gh_im_hintergrund(repo, token, seiten)
        return _GH["wert"]
    return _gh_holen(repo, token, seiten)      # erster Aufruf nach dem Start


_GH = {"wert": "", "zeit": 0.0, "laeuft": False}
_GH_TTL = 300


def _gh_holen(repo, token, seiten):
    wert = _github_fassung_berechnen(repo, token, seiten)
    if wert:
        _GH["wert"], _GH["zeit"] = wert, time.time()
    return wert


def _gh_im_hintergrund(repo, token, seiten):
    if _GH["laeuft"]:
        return
    _GH["laeuft"] = True
    import threading

    def lauf():
        try:
            _gh_holen(repo, token, seiten)
        finally:
            _GH["laeuft"] = False
    threading.Thread(target=lauf, daemon=True).start()


def _github_fassung_berechnen(repo, token, seiten=3):
    """: neuesten Tag beim Wirt abfragen - nur lesen, nur anzeigen.


    Die Oberfläche hat weder git noch einen Schlüssel. Für die *Anzeige*
    genügt ein Lesetoken: die Tags kommen über die API. Eingespielt wird
    weiterhin von Hand - hier wird nichts verändert.
    """
    if not repo or not token:
        return ""
    import urllib.request

    namen = []
    for seite in (1, 2, 3):
        url = (f"https://api.github.com/repos/{repo}/tags"
               f"?per_page=100&page={seite}")
        kopf = {"Accept": "application/vnd.github+json",
                "User-Agent": "nghls"}
        if token:
            kopf["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(url, headers=kopf)
        try:
            with urllib.request.urlopen(req, timeout=4) as r:
                daten = json.loads(r.read().decode("utf-8"))
        except Exception:
            return ""
        if not isinstance(daten, list) or not daten:
            break
        namen += [str(d.get("name") or "") for d in daten]
        if len(daten) < 100:
            break
    tags = [n for n in namen if n.startswith("v") and _fassung(n)]
    return max(tags, key=_fassung) if tags else ""


def lage_kurz():
    """: die neueste Fassung fuer die Kopfzeile der Versionskarte.


    Nur lesen, mit den schon vorhandenen Quellen: Tags beim Wirt (gemerkt),
    sonst die Lagemeldung des Wirts. Kein `git fetch` - das gehoert in den
    Knopf, nicht in jeden Seitenaufruf.
    """
    q = _quellen_werte()
    repo = q.get("GITHUB_REPO") or "HausJW/nghls"
    tok = (q.get("GITHUB_TOKEN") or "").strip()
    wert = _github_fassung(repo, tok) if tok else _oeffentlich(repo)
    if not wert:
        wert = (_lage_datei() or {}).get("verfuegbar") or ""
    return wert


def quelle_anzeige():
    """: was fuer die Anzeige hinterlegt ist - ohne den Token selbst."""

    q = _quellen_werte()
    return {"repo": q.get("GITHUB_REPO") or "HausJW/nghls",
            "token": bool((q.get("GITHUB_TOKEN") or "").strip())}


def hinweis():
    """: warum hier keine neuere Fassung steht - in einem Satz.


    Auf einer Installation ohne Repo (die UI hat nur `ui/` als `/repo-ui`)
    und ohne laufenden Auftragsabholer bleibt `verfuegbar` leer. Dann sieht
    der Nutzer zwei gleiche Zahlen und keinen Hinweis, warum der Knopf
    nichts findet. Das ist die Erklaerung, und zugleich der Befehl, der es
    repariert.
    """
    if _repo() and _git_da():
        return ""
    if (_lage_datei() or {}).get("verfuegbar"):
        return ""
    q = _quellen_werte()
    if (q.get("GITHUB_TOKEN") or "").strip():
        return ""
    # oeffentliches Repo - kein Token noetig.

    if _oeffentlich(q.get("GITHUB_REPO") or "HausJW/nghls"):
        return ""
    return ("Die neueste Fassung wird hier nicht angezeigt: diese Oberfläche "
            "hat kein Repo und keinen Zugang zum Wirt. Ein Lesetoken unter "
            "„Fassung anzeigen“ eintragen (Repo + Token) - er wird nur zum "
            "Lesen der Tag-Liste benutzt, eingespielt wird weiterhin von Hand.")


def pruefen():
    """git fetch und Vergleich. NUR LESEN - ändert nichts."""
    ort = _repo()
    if not ort:
        # kein Repo, aber ein Lesetoken - dann die Tag-Liste beim

        # Wirt abfragen. Nur Anzeige, kein Einspielen.
        q = _quellen_werte()
        repo0 = q.get("GITHUB_REPO") or "HausJW/nghls"
        tok0 = (q.get("GITHUB_TOKEN") or "").strip()
        # ohne Token zuerst oeffentlich versuchen - ein oeffentliches

        # Repo braucht keinen Zugang fuer die blosse Anzeige.
        verf0 = _github_fassung(repo0, tok0) if tok0 else _oeffentlich(repo0)
        if verf0:
            laufend0 = _laufende_fassung() or ""
            return {"laufend": laufend0, "verfuegbar": verf0,
                    "commits": 0, "quelle": "github",
                    # Ein Entwicklungsstand darf vor dem letzten Tag
                    # liegen - dann ist er nicht "veraltet".
                    "aktuell": bool(_fassung(laufend0))
                    and _fassung(laufend0) >= _fassung(verf0)}, 200
        # gemessen - die UI hat weder git noch das Repo. Das ist

        # kein Fehler, den man reparieren kann, ohne ihr den Docker-Socket
        # zu geben. Also sagen, was Sache ist.
        lage = _lage_datei()
        # Nie eine aeltere Fassung als "verfuegbar" anbieten.
        if (lage.get("verfuegbar") and _fassung(lage["verfuegbar"])
                and _fassung(_laufende_fassung())
                and _fassung(lage["verfuegbar"]) < _fassung(_laufende_fassung())):
            lage = {}
        if lage.get("verfuegbar"):
            laufend = _laufende_fassung()
            return {"laufend": laufend,
                    "verfuegbar": lage["verfuegbar"],
                    "commits": 0,
                    "aktuell": bool(laufend) and laufend == lage["verfuegbar"],
                    "quelle": "host"}, 200
        # "Nach Updates sehen" soll wirklich nachsehen: die UI hat kein
        # git, also beauftragt sie den Host (Abholer, Aktion "lage"), die
        # Tag-Liste frisch zu holen und die Lage-Datei zu schreiben.
        lid, afehler = _auftrag("lage", "update-pruefung")
        if lid:
            return {"laufend": _laufende_fassung(), "verfuegbar": "",
                    "commits": 0, "laeuft": True, "quelle": "host",
                    "hinweis": "Der Host holt die Tag-Liste - gleich nochmal sehen."}, 200
        # 200 statt 503 - der Knopf soll den Grund anzeigen und

        # nicht "Fehler 503".
        return {"fehler": "Diese Oberfläche hat keinen Zugriff auf das Repo - "
                          "das Update läuft über den Host (Auftrag schreiben)",
                "hinweis": fehler or hinweis(), "moeglich": False}, 200

    if not _git_da():
        return {"fehler": "git fehlt in diesem Container - das Update "
                          "läuft über den Host", "hinweis": hinweis(),
                "moeglich": False}, 200

    try:
        # ohne --tags bleibt die lokale Tag-Liste stehen. Dann war

        # "verfuegbar" der Tag von gestern, obwohl laengst ein neuer da war.
        subprocess.run(["git", "-C", ort, "fetch", "--quiet",
                        "--tags", "--force", "--prune"],
                       capture_output=True, text=True, timeout=60)
    except Exception as e:
        return {"fehler": f"git fetch: {str(e)[:100]}"}, 503

    def _git(*args):
        r = subprocess.run(["git", "-C", ort, *args], capture_output=True,
                           text=True, timeout=30)
        return (r.stdout or "").strip()

    laufend = _laufende_fassung() or _git("describe", "--tags", "--abbrev=0") \
        or _git("rev-parse", "--short", "HEAD")

    # Gegen den NEUESTEN TAG messen, nicht gegen origin/main.

    # `aktualisieren.sh` holt `git tag --list 'v*' --sort=-v:refname | head -1`
    # - also den Tag. Lag zwischen Tag und main nur ein README-Commit,
    # meldete die Pruefung "Update verfuegbar", und ein Klick spielte
    # denselben Stand noch einmal ein.
    try:
        roh_tags = _git("tag", "--list", "v*", "--sort=-v:refname")
        verfuegbar = (roh_tags.splitlines() or [""])[0]
    except Exception:
        verfuegbar = ""
    if not verfuegbar:
        # Kein Tag vorhanden: dann bleibt origin/main die beste Auskunft.
        verfuegbar = _git("describe", "--tags", "--abbrev=0", "origin/main")

    # "aktuell" heisst: der laufende Tag IST der neueste. Wie viele

    # Commits main voraus ist, spielt keine Rolle - die werden nicht
    # eingespielt.
    # eine aeltere "verfuegbare" Fassung ist keine - dann lieber

    # nichts anbieten als ein Herunterziehen.
    if (verfuegbar and _fassung(verfuegbar) and _fassung(laufend)
            and _fassung(verfuegbar) < _fassung(laufend)):
        verfuegbar = ""
    gleich = bool(laufend) and laufend == verfuegbar

    commits = 0
    if not gleich:
        try:
            roh = _git("rev-list", "--count",
                       f"{laufend}..{verfuegbar}" if laufend and verfuegbar
                       else "HEAD..origin/main")
            commits = int(roh or 0)
        except Exception:
            commits = 0

    return {"laufend": laufend, "verfuegbar": verfuegbar,
            "commits": commits, "aktuell": gleich}, 200


def einspielen(wer):
    """startet `aktualisieren.sh` OHNE Argumente. Gibt (id, fehler)."""
    ort = _repo()
    skript = os.path.join(ort, "aktualisieren.sh") if ort else ""
    if not ort or not os.path.isfile(skript):
        # Die UI kann das Skript nicht ausfuehren (kein Repo, kein

        # Docker-Socket). Also einen Auftrag schreiben, den der Host-Dienst
        # abholt - derselbe Weg wie bei den Agenten.
        return _auftrag("update", wer)

    if not _git_da():
        return _auftrag("update", wer)

    lid, fehler = _start("update", wer)
    if fehler:
        return None, fehler

    def _lauf():
        try:
            p = subprocess.Popen(["/bin/bash", skript], cwd=ort,
                                 stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True,
                                 bufsize=1)
            for zeile in (p.stdout or []):
                _log(lid, zeile.rstrip())
            code = p.wait(timeout=LAUF_MAX_S)
            if code == 0:
                _ende(lid, ergebnis={"exit": 0})
                _audit("update_fertig", wer, {"lauf": lid, "exit": 0})
            else:
                _ende(lid, fehler=f"aktualisieren.sh endete mit {code}",
                      ergebnis={"exit": code})
                _audit("update_fehlgeschlagen", wer,
                       {"lauf": lid, "exit": code})
        except Exception as e:
            _ende(lid, fehler=str(e)[:150])
            _audit("update_fehlgeschlagen", wer,
                   {"lauf": lid, "fehler": str(e)[:150]})

    threading.Thread(target=_lauf, daemon=True).start()
    return lid, None


def _auftrag(art, wer):
    """: einen Auftrag fuer den Host schreiben, statt selbst zu laufen.


    Die UI hat keinen Docker-Socket und kein Repo. Ein Host-Dienst (oder ein
    Timer) holt den Auftrag und fuehrt ihn aus. Der Lauf wird trotzdem
    angelegt, damit die Lage-Antwort funktioniert.
    """
    lid, fehler = _start(art, wer)
    if fehler:
        return None, fehler
    try:
        client.index(index=SYSTEM, refresh=True, body={
            "art": "host_auftrag",
            "was": art,
            "lauf": lid,
            "wer": str(wer)[:60],
            "zeit": _jetzt().isoformat(),
            "erledigt": False,
        })
    except Exception as e:
        _ende(lid, fehler=f"Auftrag nicht geschrieben: {str(e)[:80]}")
        return None, "Auftrag nicht geschrieben"
    _log(lid, f"Auftrag '{art}' geschrieben - wartet auf den Host")
    return lid, None


def feed_laden(wer):
    """: der NVD-Abruf braucht `scanner/` und ein beschreibbares

    NVD_CACHE - beides gibt es im UI-Container nicht. Also derselbe Weg
    wie beim Programm-Update: Auftrag schreiben, Host fuehrt aus.

    Vorher stand hier ein Thread mit `import feeds_nvd as N`; das Modul
    liegt in `scanner/` und warf `No module named 'feeds_nvd'`.
    """
    return _auftrag("feed", wer)

    def _lauf():
        try:
            from opensearchpy import OpenSearch
            import feeds_nvd as N
            c = OpenSearch(hosts=[{"host": os.getenv("OS_HOST", "opensearch"),
                                   "port": int(os.getenv("OS_PORT", "9200"))}])
            _log(lid, "NVD-Feed laden …")
            r = N.aktualisiere(c)
            _log(lid, f"fertig: {r.get('geschrieben')} geschrieben, "
                      f"{r.get('cves')} im Index")
            _ende(lid, ergebnis={"cves": r.get("cves"),
                                 "geschrieben": r.get("geschrieben")})
            _audit("feed_fertig", wer, {"lauf": lid, "cves": r.get("cves")})
        except Exception as e:
            _ende(lid, fehler=str(e)[:150])
            _audit("feed_fehlgeschlagen", wer,
                   {"lauf": lid, "fehler": str(e)[:150]})

    threading.Thread(target=_lauf, daemon=True).start()
    return lid, None


# Punkt 3: Nach dieser Zeit ohne Abholung sagt das Panel, warum.

# Gemessen auf .117: der Auftrag lag liegen, das Panel sagte "wartet auf
# den Host" - und niemand wusste, dass kein Abholer eingerichtet ist.
WARTE_MAX_S = 5 * 60


def _abholer_da():
    """Hat der Abholer in der letzten Stunde einen Auftrag geholt?

    : Vorher reichte irgendein Auftrag mit `geholt` - auf.80 ist das

    richtig, auf einer Installation ohne Abholer falsch: dort liegt ein
    alter Auftrag von der Einrichtung. Also ein Zeitfenster: wer seit einer
    Stunde nichts geholt hat, ist nicht da.
    """
    if client is None:
        return True
    try:
        r = client.search(index=SYSTEM, size=1, body={
            "query": {"bool": {"must": [
                {"term": {"art": "host_auftrag"}},
                {"exists": {"field": "geholt"}},
                {"range": {"geholt": {"gte": "now-1h"}}},
            ]}},
            "_source": ["geholt"]})
        return bool(r["hits"]["hits"])
    except Exception:
        return True


def lage(lid):
    """Fortschritt und die letzten Log-Zeilen."""
    if client is None:
        return None
    try:
        d = client.get(index=LAEUFE, id=lid)["_source"]
    except Exception:
        return None
    d["log"] = (d.get("log") or [])[-20:]

    # Steht der Lauf noch auf "nicht fertig" und wartet laenger als

    # WARTE_MAX_S, ist der Abholer nicht eingerichtet. Klartext statt
    # "wartet auf den Host".
    if not d.get("fertig"):
        try:
            g = datetime.fromisoformat(
                str(d.get("gestartet")).replace("Z", "+00:00"))
            if g.tzinfo is None:
                g = g.replace(tzinfo=timezone.utc)
            gewartet = (_jetzt() - g).total_seconds()
        except Exception:
            gewartet = 0

        if gewartet > WARTE_MAX_S and not _abholer_da():
            minuten = int(gewartet // 60)
            d["hinweis"] = (
                "Kein Abholer eingerichtet: der Auftrag liegt seit "
                f"{minuten} Minuten. Einrichten mit: "
                "sudo ./werkzeuge/einrichten.sh - Anleitung in "
                "werkzeuge/systemd/LIESMICH.md")
            d["hinweis_grund"] = "kein_abholer"
    return d


# ---------------------------------------------------------------- Endpunkte

def registriere(app):
    from fastapi import Request
    from fastapi.responses import JSONResponse

    def _wer(request):
        """Angemeldeter Benutzer oder None."""
        try:
            b = getattr(request.state, "benutzer", None)
            if b:
                return str(b)
        except Exception:
            pass
        return None

    @app.post("/api/update/pruefen")
    async def api_update_pruefen(request: Request):
        wenn = _wer(request)
        if not wenn:
            return JSONResponse({"fehler": "nicht angemeldet"}, status_code=401)
        if ist_entwicklung():
            return JSONResponse(
                {"fehler": "Entwicklungsrechner - kein Update aus der "
                           "Oberfläche", "entwicklung": True}, status_code=403)
        daten, code = pruefen()
        _audit("update_pruefung", wenn, daten)
        return JSONResponse(daten, status_code=code)

    @app.post("/api/update/einspielen")
    async def api_update_einspielen(request: Request):
        wenn = _wer(request)
        if not wenn:
            return JSONResponse({"fehler": "nicht angemeldet"}, status_code=401)
        # Auf dem Bauhof gibt es kein Update aus der Oberflaeche.

        if ist_entwicklung():
            return JSONResponse(
                {"fehler": "Dieser Rechner ist ein Entwicklungsrechner "
                           "(NGHLS_ENTWICKLUNG=1). Updates laufen hier "
                           "nicht über die Oberfläche."}, status_code=403)
        grund = _baum_problem()
        if grund:
            return JSONResponse({"fehler": grund}, status_code=409)
        lid, fehler = einspielen(wenn)
        if fehler == "läuft bereits":
            return JSONResponse({"fehler": "läuft bereits"}, status_code=409)
        if fehler:
            return JSONResponse({"fehler": fehler}, status_code=503)
        return {"gestartet": True, "lauf": lid}

    @app.post("/api/feed/laden")
    async def api_feed_laden(request: Request):
        wenn = _wer(request)
        if not wenn:
            return JSONResponse({"fehler": "nicht angemeldet"}, status_code=401)
        lid, fehler = feed_laden(wenn)
        if fehler == "läuft bereits":
            return JSONResponse({"fehler": "läuft bereits"}, status_code=409)
        if fehler:
            return JSONResponse({"fehler": fehler}, status_code=503)
        return {"gestartet": True, "lauf": lid}

    @app.get("/api/update/lage/{lid}")
    def api_update_lage(lid: str, request: Request):
        if not _wer(request):
            return JSONResponse({"fehler": "nicht angemeldet"}, status_code=401)
        d = lage(lid)
        if not d:
            return JSONResponse({"fehler": "Lauf nicht gefunden"},
                                status_code=404)
        return d
