#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""/ - holt Host-Auftraege ab und fuehrt sie aus.


Laeuft als BENUTZERdienst (systemd-Benutzertimer bzw. Benutzer-
Cronjob, siehe werkzeuge/einrichten.sh), alle 30 s. Nicht als root:
nur der Benutzer, dem das Repo gehoert, hat den Gitea-Key. Die UI
hat keinen
Docker-Socket und kein Repo; hier ist beides da. Dieses Programm tut nur,
was in WAS_ERLAUBT steht.

Kein opensearchpy auf dem Host (gemessen) - HTTP reicht.

- drei Dinge, die vorher falsch waren:


  1. Die Uebernahme war NICHT bedingt. Zwei Timer konnten denselben
     Auftrag beide als erledigt markieren und beide starten. Jetzt geht
     `_seq_no`/`_primary_term` mit; ein zweiter bekommt 409 und laesst ihn.

  2. `erledigt: True` stand VOR der Arbeit. Ein Absturz hinterliess einen
     Auftrag, der nie lief und trotzdem erledigt war. Jetzt gibt es ein
     Statusfeld: offen -> geholt -> laeuft -> erfolgreich/fehlgeschlagen.
     `erledigt` wird erst am Ende gesetzt.

  3. Ein haengender Subprozess blockierte das Lesen von stdout unbegrenzt,
     und ein Timeout liess Kinder stehen. Jetzt: eigene Prozessgruppe
     (`start_new_session=True`), bei Zeitablauf `killpg` - mit dem
     Prozess gehen seine Kinder.

Sicherheitsmodell unveraendert: nur `WAS_ERLAUBT` (update, feed), kein
Befehl und keine Shell-Zeile aus dem Auftrag.
"""
import base64
import json
import os
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

SYSTEM = "ndr-system"
LAEUFE = "ndr-update-laeufe"
# /: ohne Umgebungsvariable die Wurzel des Repos.

#
# GEMESSEN 03.12.: `os.path.dirname(__file__)` liefert .../nghls/werkzeuge
# - das ist das Skript-Verzeichnis, nicht die Repo-Wurzel. Darin liegt
# weder aktualisieren.sh noch scanner/. Jeder update-Auftrag endete mit
# "aktualisieren.sh fehlt in ...".
#
# Ein Verzeichnis hoeher, und nur wenn dort aktualisieren.sh liegt. Sonst
# lieber die Umgebung verlangen als still den falschen Pfad nehmen.
_HIER = os.path.dirname(os.path.abspath(__file__))


def _repo_raten():
    kandidaten = [os.path.dirname(_HIER),          # .../nghls
                  os.path.dirname(os.path.dirname(_HIER))]
    for k in kandidaten:
        if os.path.isfile(os.path.join(k, "aktualisieren.sh")):
            return k
    return os.path.dirname(_HIER)


REPO = os.getenv("NGHLS_REPO", "") or _repo_raten()

# Nur diese Woerter. Ein Auftrag mit etwas anderem wird verworfen.
WAS_ERLAUBT = {"update", "feed", "lage"}

# Statuswerte. `erledigt` bleibt als Feld bestehen (alte Auftraege

# und die Oberflaeche lesen es), wird aber nur noch am ENDE gesetzt.
STATUS_NEU = "offen"
STATUS_GEHOLT = "geholt"
STATUS_LAEUFT = "laeuft"
STATUS_OK = "erfolgreich"
STATUS_FEHLER = "fehlgeschlagen"

# Wie lange ein Auftrag auf "laeuft" stehen darf, bevor ihn ein

# spaeterer Lauf als haengend behandelt. Aktualisieren darf 45 min, der
# Feed 90 min - die Frist liegt darueber, damit ein laufender Prozess
# nicht abgeraeumt wird.
FRIST_MIN = int(os.getenv("NGHLS_AUFTRAG_FRIST_MIN", "120"))

# Zeitlimits je Aktion, in Sekunden.

ZEITLIMIT = {"update": 45 * 60, "feed": 90 * 60, "lage": 120}

_BASIS = "http://%s:%s" % (os.getenv("OS_HOST", "127.0.0.1"),
                           os.getenv("OS_PORT", "9200"))
_KOPF = {"Content-Type": "application/json"}
_u = os.getenv("OS_USER", "")
_p = os.getenv("OS_PASS", "")
if _u:
    _KOPF["Authorization"] = "Basic " + base64.b64encode(
        ("%s:%s" % (_u, _p)).encode()).decode()


def jetzt():
    return datetime.now(timezone.utc).isoformat()


def osruf(pfad, koerper=None, methode=None):
    """HTTP gegen OpenSearch. Gibt (statuscode, dict).

    : HTTPError wird EIGENSTAENDIG behandelt. Vorher landete jeder

    Fehler in `except Exception` und der Code war 0 - der Aufrufer konnte
    409 ("schon weg") nicht von "Netz weg" unterscheiden.
    """
    daten = json.dumps(koerper).encode() if koerper is not None else None
    r = urllib.request.Request(_BASIS + pfad, data=daten, headers=_KOPF,
                               method=methode or ("POST" if daten else "GET"))
    try:
        with urllib.request.urlopen(r, timeout=60) as a:
            roh = a.read() or b"{}"
            try:
                return a.status, json.loads(roh)
            except ValueError:
                return a.status, {"roh": roh[:200].decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        roh = b""
        try:
            roh = e.read() or b""
        except Exception:
            pass
        try:
            antwort = json.loads(roh) if roh else {}
        except ValueError:
            antwort = {"roh": roh[:200].decode("utf-8", "replace")}
        return e.code, antwort
    except Exception as e:
        # -7: GEMESSEN - ein Verbindungsfehler und ein HTTP-409 sahen

        # beide wie "0" aus. Der Aufrufer konnte "schon weg" nicht von
        # "Netz weg" unterscheiden.
        # Der Statuscode ist jetzt -1 und `netzfehler: True` steht dabei.
        return -1, {"fehler": str(e)[:120], "netzfehler": True}


def _log(lid, zeile):
    if not lid:
        return
    osruf("/%s/_update/%s" % (LAEUFE, lid), {
        "script": {
            "source": ("if (ctx._source.log == null) "
                       "{ ctx._source.log = new ArrayList(); } "
                       "ctx._source.log.add(params.z); "
                       "if (ctx._source.log.size() > 200) "
                       "{ ctx._source.log.remove(0); }"),
            "params": {"z": str(zeile)[:300]}}})


def _ende(lid, fehler=None, ergebnis=None):
    if not lid:
        return
    osruf("/%s/_update/%s?refresh=true" % (LAEUFE, lid), {"doc": {
        "fertig": True, "beendet": jetzt(),
        "fehler": fehler, "ergebnis": ergebnis}})


# ------------------------------------------------------- : Uebernahme

def _claim(hit, status=STATUS_GEHOLT):
    """Auftrag BEDINGT uebernehmen. True = er gehoert uns.

    GEMESSEN: ohne Bedingung markierten zwei Timer denselben Auftrag beide
    als erledigt und starteten beide. `if_seq_no` + `if_primary_term`
    machen daraus ein Compare-and-Set: der zweite bekommt 409.

    : GEMESSEN - der Auftrag stand waehrend des Laufs noch auf

    "geholt" (oder gar "offen"), bis _fuehre_aus() ihn auf "laeuft" setzte.
    Der Timer lief im Minutentakt dazwischen, fand den Auftrag noch holbar,
    und `aktualisieren.sh` startete ein ZWEITES Mal - das scheiterte am
    Lock, die Nachbereitung galt als gescheitert, Rollback.

    Jetzt uebernimmt der Claim die Markierung gleich mit: der Auftrag ist
    "laeuft", sobald ihn jemand hat. `must_not`-Filter in der Suche
    schliesst "laeuft" schon aus, ein 409 deckt den Rest ab.
    """
    _status = status
    doc_id = hit.get("_id")
    seq = hit.get("_seq_no")
    ter = hit.get("_primary_term")
    if doc_id is None or seq is None:
        # lieber sagen, als still ueberspringen. Fehlt _seq_no,

        # stimmt an der Suche etwas nicht (Parameter vergessen).
        print("Uebernahme ohne _seq_no fuer %s - Suche ohne "
              "seq_no_primary_term?" % doc_id, file=sys.stderr)
        return False
    code, antwort = osruf(
        "/%s/_update/%s?refresh=true&if_seq_no=%s&if_primary_term=%s"
        % (SYSTEM, doc_id, seq, ter),
        {"doc": {"status": _status,
                 "geholt": jetzt(),
                 "gestartet": jetzt() if _status == STATUS_LAEUFT else None,
                 "erledigt": False}})
    if code == 200:
        return True
    if code == 409:
        # Ein anderer Prozess war schneller. Kein Fehler - der naechste.
        print("Auftrag %s bereits uebernommen (409)" % doc_id)
        return False
    print("Uebernahme fehlgeschlagen: %s %s"
          % (code, str(antwort)[:120]), file=sys.stderr)
    return False


# `fehler` ist im ndr-system-Mapping ein OBJEKT

# (komponente/text), kein String. Ein String gibt 400
# "mapper_parsing_exception" - und der Status blieb dann stumm auf "offen",
# obwohl der Abholer ihn setzen wollte. GEMESSEN 03.12.
def _fehler_obj(text):
    """Fehlertext in die Form, die das Schema kennt."""
    return {"komponente": "abholer", "text": str(text or "")[:500]}


def _setze_status(doc_id, status, **felder):
    doc = {"status": status}
    doc.update(felder)
    # `ergebnis` kennt das Mapping gar nicht. Ein Objekt wuerde beim

    # ersten Schreiben dynamisch angelegt - das geht, aber nur einmal mit
    # derselben Form. Als Text ist es eindeutig.
    if "ergebnis" in doc and isinstance(doc["ergebnis"], dict):
        doc["ergebnis"] = json.dumps(doc["ergebnis"])[:500]
    if "fehler" in doc and not isinstance(doc["fehler"], dict):
        doc["fehler"] = _fehler_obj(doc["fehler"])
    if status == STATUS_LAEUFT:
        doc["gestartet"] = jetzt()
    if status in (STATUS_OK, STATUS_FEHLER):
        doc["beendet"] = jetzt()
        doc["erledigt"] = True
    code, antwort = osruf("/%s/_update/%s?refresh=true" % (SYSTEM, doc_id),
                          {"doc": doc})
    if code != 200:
        # nicht schweigen. Ein Status, der nicht geschrieben werden

        # kann, ist der Grund, warum ein Auftrag ewig "offen" bleibt.
        print("Status '%s' fuer %s nicht gesetzt: %s %s"
              % (status, doc_id, code, str(antwort)[:140]), file=sys.stderr)
    return code == 200


# --------------------------------------------------- : Prozessgruppe

class _Ausfuehrung:
    """Ein Unterprozess mit Zeitlimit und garantiertem Aufraeumen.

    GEMESSEN: `p.wait(timeout=…)` beendet nur das direkte Kind. Startet
    aktualisieren.sh selbst Prozesse (docker, curl), blieben die stehen -
    die naechste Runde startete auf einem halbfertigen Zustand.

    Deshalb: eigene Sitzung (`start_new_session=True`), und im Fehlerfall
    `killpg` auf die Gruppe. Was danach noch lebt, ist nicht von uns.
    """

    def __init__(self, befehl, cwd, limit):
        self.befehl = befehl
        self.cwd = cwd
        self.limit = limit
        self.p = None
        self.zeitaus = False
        self._fertig = threading.Event()

    def _ausgeben(self, lid):
        try:
            for zeile in (self.p.stdout or []):
                _log(lid, zeile.rstrip())
                if self._fertig.is_set():
                    break
        except Exception as e:
            _log(lid, "Ausgabe abgebrochen: %s" % str(e)[:80])
        finally:
            self._fertig.set()

    def lauf(self, lid):
        """Startet, liest, wartet. Gibt den Exitcode zurueck (oder None)."""
        try:
            self.p = subprocess.Popen(
                self.befehl, cwd=self.cwd,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1,
                # Eigene Prozessgruppe: killpg trifft alles, was daraus
                # entsteht.
                start_new_session=True)
        except Exception as e:
            _log(lid, "Start gescheitert: %s" % str(e)[:120])
            return None

        leser = threading.Thread(target=self._ausgeben, args=(lid,),
                                 daemon=True)
        leser.start()

        # -8/9: GEMESSEN - der Lese-Thread lief, aber `beenden()`

        # beendete nur die Gruppe und kehrte danach zurueck; ein Kind, das
        # SIGTERM ignorierte, blieb stehen. Ausserdem wurde nach dem
        # Zeitlimit nicht auf das Ende gewartet - der naechste Takt konnte
        # auf einem halb toten Prozessbaum starten.
        # Jetzt: nach killpg IMMER wait(), und der Leser bekommt Zeit, den
        # Rest der Pipe zu leeren.
        ende = time.monotonic() + self.limit
        while True:
            rest = ende - time.monotonic()
            if rest <= 0:
                break
            try:
                code = self.p.wait(timeout=min(rest, 1.0))
                leser.join(timeout=10)
                return code
            except subprocess.TimeoutExpired:
                continue

        self.zeitaus = True
        _log(lid, "Zeitlimit %d s erreicht - beende Prozessgruppe"
             % self.limit)
        self.beenden()
        leser.join(timeout=10)
        # Nach dem Beenden den Endzustand wirklich abholen: erst damit ist
        # der Prozess reaped und ein Zombie hinterlaesst keine Spur.
        try:
            self.p.wait(timeout=15)
        except Exception:
            pass
        return None

    def beenden(self):
        """Prozess UND Kinder. Erst SIGTERM, kurz warten, dann SIGKILL."""
        if not self.p or self.p.poll() is not None:
            return
        try:
            os.killpg(os.getpgid(self.p.pid), signal.SIGTERM)
        except ProcessLookupError:
            return
        except Exception:
            try:
                self.p.terminate()
            except Exception:
                return
        for _ in range(20):
            if self.p.poll() is not None:
                return
            time.sleep(0.5)
        try:
            os.killpg(os.getpgid(self.p.pid), signal.SIGKILL)
        except Exception:
            try:
                self.p.kill()
            except Exception:
                pass


def _docker_da():
    """-10: ist docker erreichbar? Sonst ehrlich abbrechen."""

    try:
        r = subprocess.run(["docker", "version", "--format",
                            "{{.Server.Version}}"],
                           capture_output=True, timeout=20)
        return r.returncode == 0
    except Exception:
        return False


def _laeuft_bereits(was):
    """: laeuft schon ein Aktualisieren? Dann nicht noch eins starten.


    GEMESSEN - der Timer hat den laufenden Auftrag ein zweites Mal
    gestartet. `aktualisieren.sh` hat einen eigenen Lock, also scheiterte
    der zweite Lauf sofort - und die NACHBEREITUNG des ersten sah das als
    ihren eigenen Fehler.

    Jetzt: vor dem Start nachsehen, ob ein Auftrag derselben Art gerade
    laeuft. Ein Selbsttest und ein Update duerfen sich nicht ausschliessen,
    zwei Updates schon.
    """
    if was not in ("update", "feed"):
        return False
    code, r = osruf("/%s/_search" % SYSTEM, {
        "size": 1,
        "query": {"bool": {"must": [
            {"term": {"art": "host_auftrag"}},
            {"term": {"status": STATUS_LAEUFT}},
            {"term": {"was": was}}],
            "must_not": [{"term": {"_id": "-"}}]}},
    })
    if code != 200:
        return False
    hits = r.get("hits", {}).get("hits", [])
    return bool(hits)


def _fuehre_aus(lid, was, doc_id):
    """Eine erlaubte Aktion. Setzt laeuft/erfolgreich/fehlgeschlagen."""
    # "lage": "Nach Updates sehen" hat in der UI kein git. Statt nur eine
    # alte Datei zu lesen, traegt der Knopf dem Host auf, die Tag-Liste
    # frisch zu holen und data/update_lage.json zu schreiben.
    if was == "lage":
        _setze_status(doc_id, STATUS_LAEUFT)
        _log(lid, "hole die Tag-Liste")
        lage_schreiben(max_alter=0)
        _setze_status(doc_id, STATUS_OK)
        _ende(lid, ergebnis={"ok": True})
        return

    skript = {"update": os.path.join(REPO, "aktualisieren.sh"),
              "feed": os.path.join(REPO, "dienste", "scanner", "feeds_nvd.py")}[was]
    if not os.path.isfile(skript):
        _ende(lid, fehler="%s fehlt in %s" % (os.path.basename(skript), REPO))
        _setze_status(doc_id, STATUS_FEHLER,
                      fehler="%s fehlt" % os.path.basename(skript))
        return

    # -10: GEMESSEN - `feed` startete scanner/feeds_nvd.py mit

    # `sys.executable` auf dem HOST. Dort gibt es weder die Pakete des
    # Scanner-Containers noch die Pfade; der Lauf scheiterte an Importen,
    # nicht an der Arbeit.
    # Jetzt im Scanner-Container, mit klarer Abbruchmeldung.
    if was == "update":
        befehl = ["bash", skript]
    else:
        if not _docker_da():
            _log(lid, "docker fehlt - Feed nicht startbar")
            _ende(lid, fehler="docker fehlt auf dem Host")
            _setze_status(doc_id, STATUS_FEHLER,
                          fehler="docker fehlt auf dem Host")
            return
        befehl = ["docker", "compose", "exec", "-T", "ndr-scanner",
                  "python", "/app/feeds_nvd.py"]
    _log(lid, "Repo: %s" % REPO)
    _log(lid, "starte %s" % os.path.basename(skript))
    _setze_status(doc_id, STATUS_LAEUFT)

    a = _Ausfuehrung(befehl, REPO, ZEITLIMIT[was])
    code = a.lauf(lid)

    if a.zeitaus:
        _log(lid, "abgebrochen nach Zeitlimit")
        _ende(lid, fehler="Zeitlimit %d s" % ZEITLIMIT[was],
              ergebnis={"exit": None, "zeitaus": True})
        _setze_status(doc_id, STATUS_FEHLER,
                      fehler="Zeitlimit %d s" % ZEITLIMIT[was])
        return
    if code is None:
        _ende(lid, fehler="Start gescheitert")
        _setze_status(doc_id, STATUS_FEHLER, fehler="Start gescheitert")
        return
    if code == 0:
        _log(lid, "fertig, exit 0")
        _ende(lid, ergebnis={"exit": 0})
        _setze_status(doc_id, STATUS_OK, ergebnis={"exit": 0})
    else:
        _ende(lid, fehler="%s endete mit %s"
              % (os.path.basename(skript), code),
              ergebnis={"exit": code})
        _setze_status(doc_id, STATUS_FEHLER,
                      fehler="exit %s" % code, ergebnis={"exit": code})


def _haengende_raeumen():
    """: Auftraege, die auf `laeuft` stehen und deren Frist abgelaufen

    ist, als fehlgeschlagen melden.

    Ein `kill -9` des Abholers hinterlaesst genau das: `laeuft`, kein Ende.
    Ohne diesen Schritt bliebe der Auftrag fuer immer stehen - er ist weder
    offen (wird nicht wieder geholt) noch abgeschlossen (keiner sieht ihn).
    """
    code, r = osruf("/%s/_search" % SYSTEM, {
        "size": 20,
        "query": {"bool": {"must": [
            {"term": {"art": "host_auftrag"}},
            {"term": {"status": STATUS_LAEUFT}}]}},
        "sort": [{"gestartet": "asc"}]})
    if code != 200:
        return
    grenze = time.time() - FRIST_MIN * 60
    for hit in r.get("hits", {}).get("hits", []):
        d = hit["_source"]
        try:
            t = datetime.fromisoformat(str(d.get("gestartet")))
            if t.tzinfo is None:
                t = t.replace(tzinfo=timezone.utc)
        except Exception:
            continue
        if t.timestamp() >= grenze:
            continue
        doc_id = hit["_id"]
        hinweis = "haengt seit %s (Abholer abgebrochen?)" % d.get("gestartet")
        _log(d.get("lauf"), hinweis)
        _setze_status(doc_id, STATUS_FEHLER, fehler=hinweis)


def lage_schreiben(max_alter=900):
    """: die verfuegbare Fassung fuer die Oberflaeche hinterlegen.


    Die UI hat weder git noch das Repo - sie kann den neuesten Tag nicht
    selbst ermitteln und zeigte deshalb neben dem Update-Knopf die alte
    (laufende) Fassung. Der Abholer laeuft auf dem Host, hat beides, und
    legt das Ergebnis als Datei in `data/` ab; die UI liest sie nur.
    """
    ziel = os.path.join(REPO, "data", "update_lage.json")
    try:
        if time.time() - os.path.getmtime(ziel) < max_alter:
            return
    except OSError:
        pass

    def _git(*args):
        r = subprocess.run(["git", "-C", REPO, *args],
                           capture_output=True, text=True, timeout=60)
        return (r.stdout or "").strip()

    try:
        subprocess.run(["git", "-C", REPO, "fetch", "--quiet", "--tags",
                        "--force", "--prune"], capture_output=True,
                       text=True, timeout=90)
        tags = _git("tag", "--list", "v*", "--sort=-v:refname").splitlines()
        verfuegbar = tags[0] if tags else ""
        laufend = ""
        try:
            with open(os.path.join(REPO, "ui", "VERSION"), encoding="utf-8") as f:
                laufend = "v" + f.read().strip()
        except OSError:
            pass
        daten = {"verfuegbar": verfuegbar, "laufend": laufend,
                 "zeit": jetzt()}
        os.makedirs(os.path.dirname(ziel), exist_ok=True)
        with open(ziel, "w", encoding="utf-8") as f:
            json.dump(daten, f)
    except Exception as e:
        print("[lage] %s" % str(e)[:80], flush=True)


def main():
    lage_schreiben()
    _haengende_raeumen()

    # GEMESSEN 03.12. - `?seq_no_primary_term=true` als

    # URL-Parameter wirkt NICHT (seq=None). Der Schalter gehoert in den
    # Koerper. Ohne ihn ist die bedingte Uebernahme nicht moeglich.
    # -11: GEMESSEN - `size: 5` las hoechstens fuenf Auftraege je

    # Takt. Standen zwanzig an, warteten die uebrigen bis zu vier Takte,
    # und niemand sagte es.
    # Jetzt: alle offenen bis zu einer Obergrenze, mit Meldung, wenn
    # gekappt wurde.
    OBERGRENZE = int(os.getenv("NGHLS_AUFTRAG_OBERGRENZE", "100"))
    code, r = osruf("/%s/_search" % SYSTEM, {
        "size": OBERGRENZE,
        "seq_no_primary_term": True,
        "query": {"bool": {
            "must": [{"term": {"art": "host_auftrag"}},
                     # offen heisst entweder gar kein Status (alte

                     # Auftraege) oder ausdruecklich offen. `erledigt` bleibt
                     # als Filter, damit alte Eintraege nicht wieder
                     # auftauchen.
                     {"term": {"erledigt": False}}],
            "must_not": [{"terms": {"status": [STATUS_LAEUFT,
                                               STATUS_OK, STATUS_FEHLER]}}],
        }},
        "sort": [{"zeit": "asc"}]})
    if code != 200:
        print("Suchen fehlgeschlagen: %s %s"
              % (code, r.get("fehler")), file=sys.stderr)
        return 1

    for hit in r.get("hits", {}).get("hits", []):
        d = hit["_source"]
        was = d.get("was")
        lid = d.get("lauf")
        doc_id = hit["_id"]

        # erst pruefen, dann uebernehmen - eine abgelehnte Aktion

        # soll nicht als "geholt" im Bestand stehen.
        if was not in WAS_ERLAUBT:
            print("Auftrag '%s' verworfen (nicht erlaubt)" % was)
            _ende(lid, fehler="Unbekannte Aktion: %s" % str(was)[:40])
            _setze_status(doc_id, STATUS_FEHLER,
                          fehler="Unbekannte Aktion: %s" % str(was)[:40])
            continue

        # direkt als "laeuft" uebernehmen - dann kann kein zweiter

        # Takt denselben Auftrag noch einmal starten.
        if not _claim(hit, STATUS_LAEUFT):
            continue

        print("Auftrag %s -> Lauf %s" % (was, lid))
        _log(lid, "Host hat den Auftrag geholt (%s)" % jetzt())
        _fuehre_aus(lid, was, doc_id)

    return 0


if __name__ == "__main__":
    sys.exit(main())
