# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""": Proxmox Backup Server als Quelle - Bestand, Sicherungen, Aufgaben.


Zwei Wege, beide:
  - Syslog: PBS ist Debian, schreibt nach /var/log/syslog. Das erledigt der
    vorhandene Syslog-Pfad (`source_kind` = `pbs` ueber die Netzzuordnung).
  - API (dieses Modul): Bestand, Sicherungen, Datastores, Job-Ergebnisse.

NUR GET. Kein Schreiben in den PBS, keine Ausnahme.

ZERTIFIKAT (TOFU)
PBS liefert ab Werk ein selbstsigniertes Zertifikat. Pauschal "pruefen aus"
waere falsch: dann merkt niemand, wenn jemand anderes antwortet.
Beim ersten Verbinden wird der SHA-256-Fingerabdruck gemerkt
(`data/pbs-zertifikat.json`), danach verglichen. Weicht er ab, ist das ein
BEFUND - die Daten werden nicht uebernommen.

RECHTE
Eigener Benutzer, Token mit Audit auf `/`. Kein DatastoreAdmin, kein
Sys.Modify. Ein 401 ist ein Befund ("Token/Rechte"), nicht "keine Daten".
"""
import hashlib
import json
import os
import ssl
import socket
import time
import urllib.error
import urllib.request

QUELLEN = os.getenv("NGHLS_QUELLEN", "/app/config/quellen.env")
TAKT = int(os.getenv("PBS_TAKT", "300"))

INDEX_BACKUPS = os.getenv("PBS_BACKUP_INDEX", "ndr-backups")
INDEX_JOBS = os.getenv("PBS_JOB_INDEX", "ndr-backup-jobs")
INDEX_DATASTORES = os.getenv("PBS_DATASTORE_INDEX", "ndr-datastores")

FINGERPRINT_DATEI = os.getenv("PBS_FINGERPRINT",
                               "/app/data/pbs-zertifikat.json")

_stand = {"letzte": 0.0, "gemeldet": False, "fehler": None, "zustand": ""}


# ------------------------------------------------------------- Zugang
def _quellen():
    werte = {}
    try:
        with open(QUELLEN, encoding="utf-8") as f:
            for zeile in f:
                zeile = zeile.strip()
                if not zeile or zeile.startswith("#") or "=" not in zeile:
                    continue
                k, v = zeile.split("=", 1)
                werte[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return werte


def zerlege_token(roh):
    """-Nachtrag: "benutzer@pbs!tokenname:geheim" -> (id, secret).


    Der Nutzer traegt EINEN Token ein, wie bei Proxmox VE. Getrennt wird am
    ERSTEN `:` oder `=` - der Doppelpunkt im Realm (`benutzer@pbs`) bleibt
    damit heil. Ein Token ohne Trenner ist ein Fehler, kein halber Zugang.
    """
    t = str(roh or "").strip()
    if not t:
        return "", ""
    for trenner in (":", "="):
        i = t.find(trenner)
        if i > 0:
            return t[:i].strip(), t[i + 1:].strip()
    return "", ""


def zugang():
    """(url, token_id, token_secret, node) aus quellen.env / Umgebung.

    -Nachtrag: quellen.env haelt `PBS_URL` und `PBS_TOKEN`. Die alten

    Einzelfelder (`PBS_TOKEN_ID`/`PBS_TOKEN_SECRET`) gelten weiter, damit
    eine bestehende Installation nicht bricht - aber nur als Rueckfall.
    """
    q = _quellen()

    def w(name):
        return str(q.get(name) or os.getenv(name) or "").strip()

    url = w("PBS_URL").rstrip("/")
    roh = w("PBS_TOKEN")
    if roh:
        tok_id, tok_secret = zerlege_token(roh)
    else:
        tok_id, tok_secret = w("PBS_TOKEN_ID"), w("PBS_TOKEN_SECRET")
    return (url, tok_id, tok_secret, w("PBS_NODE") or "")


# ------------------------------------------------------------- Zertifikat
def _host_port(url):
    """Host und Port aus der Adresse; ohne Port gilt der Standard des Schemas."""
    rest = url.split("://", 1)[-1]
    host = rest.split("/", 1)[0]
    schema = url.split("://", 1)[0].lower() if "://" in url else "https"
    standard = 443 if schema == "https" else 80
    if host.startswith("["):
        i = host.find("]")
        nach = host[i + 1:]
        hostname = host[1:i]
        port = int(nach[1:]) if nach.startswith(":") and nach[1:].isdigit() \
            else standard
    elif ":" in host:
        hostname, p = host.rsplit(":", 1)
        port = int(p) if p.isdigit() else standard
    else:
        hostname, port = host, standard
    return hostname, port


def _fingerprint(url, timeout=8):
    """SHA-256 des Server-Zertifikats. Wirft bei Netzfehlern."""
    hostname, port = _host_port(url)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((hostname, port), timeout=timeout) as s:
        with ctx.wrap_socket(s, server_hostname=hostname) as ss:
            der = ss.getpeercert(binary_form=True)
    return hashlib.sha256(der or b"").hexdigest()


def _gemerkt():
    try:
        with open(FINGERPRINT_DATEI, encoding="utf-8") as f:
            return str((json.load(f) or {}).get("sha256") or "")
    except (OSError, ValueError):
        return ""


def _merken(sha):
    try:
        os.makedirs(os.path.dirname(FINGERPRINT_DATEI) or ".", exist_ok=True)
        tmp = FINGERPRINT_DATEI + ".neu"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"sha256": sha, "gemerkt": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, f, indent=1)
        os.replace(tmp, FINGERPRINT_DATEI)
    except OSError:
        pass


def _beglaubigt(url, timeout=8):
    """True, wenn Name und Kette gegen den System-Speicher pruefen.

    Ein oeffentliches Zertifikat (etwa Let's Encrypt) wechselt bei jeder
    Erneuerung den Fingerabdruck. Das ist normaler Betrieb und kein Grund,
    keine Sicherungen mehr zu holen.
    """
    hostname, port = _host_port(url)
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=hostname):
                return True
    except Exception:
        return False


def zertifikat_pruefen(url):
    """(ok, befund): beglaubigt gilt so, sonst TOFU-Vergleich.

    Beim ersten Mal merken, danach vergleichen. Nur fuer selbstsignierte
    Zertifikate gilt der gemerkte Fingerabdruck als Bindung.
    """
    try:
        sha = _fingerprint(url)
    except Exception as e:
        return False, f"Zertifikat nicht lesbar ({type(e).__name__})"
    if _beglaubigt(url):
        if _gemerkt() != sha:
            _merken(sha)
        return True, ""
    gemerkt = _gemerkt()
    if not gemerkt:
        _merken(sha)
        return True, f"Fingerabdruck gemerkt: {sha[:16]}…"
    if gemerkt == sha:
        return True, ""
    return False, (f"Zertifikat hat sich geaendert (erwartet {gemerkt[:16]}…, "
                   f"bekommen {sha[:16]}…) - Daten nicht uebernommen")


# ------------------------------------------------------------- API
class Client:
    """Lesender PBS-Client. Wirft nie, nennt den Grund."""

    def __init__(self, url, token_id, token_secret, node=""):
        self.url = url
        self.token = f"{token_id}:{token_secret}" if token_id else ""
        self.node = str(node or "").strip()
        self.fehler = None
        self.zustand = ""
        self._fingerprint_ok = False

    def _anfrage(self, pfad, timeout=20):
        # Token im Kopf. PBS erwartet `PBSAPIToken=<id>:<secret>`

        # (der Auftrag schreibt es verkuerzt; die Doku nennt den Praefix).
        kopf = {"Authorization": f"PBSAPIToken={self.token}"}
        req = urllib.request.Request(self.url + pfad, headers=kopf)
        ctx = ssl.create_default_context()
        # TOFU: der Fingerabdruck ist vorher geprueft. Danach darf die
        # Verbindung fortgesetzt werden, ohne die Kette zu pruefen - das ist
        # genau der Punkt: WIR kennen das Zertifikat, nicht die CA.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with urllib.request.urlopen(req, timeout=timeout,
                                        context=ctx) as a:
                roh = a.read() or b"{}"
                return json.loads(roh).get("data"), None
        except urllib.error.HTTPError as e:
            if e.code == 401:
                return None, "401: Token abgelehnt (Token-ID oder Secret falsch, oder Rechte fehlen)"
            if e.code == 403:
                return None, "403: Rechte fehlen (Audit auf / genuegt; DatastoreAdmin wird nicht gebraucht)"
            return None, f"PBS antwortet {e.code}"
        except urllib.error.URLError as e:
            return None, f"nicht erreichbar ({getattr(e, 'reason', e)})"
        except Exception as e:
            return None, f"{type(e).__name__}: {str(e)[:80]}"

    def pruefe(self):
        """Erreichbarkeit, Zertifikat, Rechte - in dieser Reihenfolge."""
        if not (self.url and self.token):
            self.fehler = "Zugang fehlt (PBS_URL, PBS_TOKEN_ID, PBS_TOKEN_SECRET)"
            self.zustand = "down"
            return False
        ok, befund = zertifikat_pruefen(self.url)
        self._fingerprint_ok = ok
        if not ok:
            self.fehler = befund
            self.zustand = "warn"
            return False
        d, f = self._anfrage("/api2/json/version")
        if f:
            self.fehler = f
            self.zustand = "down"
            return False
        self.version = d
        # -Nachtrag: den Knoten holen, wenn keiner eingetragen ist.

        if not self.node:
            self.node, _f = knoten(self)
        self.fehler = None
        self.zustand = "ok"
        return True


# ------------------------------------------------------------- Sammeln
def datastores(c):
    d, f = c._anfrage("/api2/json/status/datastore-usage")
    if f:
        return [], f
    return d or [], None


def knoten(c):
    """-Nachtrag: welchen Knoten gibt es? PBS hat genau einen.


    GEMESSEN - die API verlangt ihn im Pfad, der Nutzer soll ihn nicht
    eintragen muessen. `GET /api2/json/nodes` liefert die Liste.
    """
    d, f = c._anfrage("/api2/json/nodes")
    if f:
        return "", f
    for k in (d or []):
        name = str(k.get("node") or "").strip()
        if name:
            return name, None
    return "", "kein Knoten in der Antwort"


def knoten_status(c, node):
    d, f = c._anfrage(f"/api2/json/nodes/{node}/status")
    return d, f


def datastore_status(c, store):
    d, f = c._anfrage(f"/api2/json/admin/datastore/{store}/status")
    return d, f


def aufgaben(c, node, limit=100):
    d, f = c._anfrage(f"/api2/json/nodes/{node}/tasks?limit={int(limit)}")
    return d or [], f


def aufgabe_detail(c, node, upid):
    d, f = c._anfrage(f"/api2/json/nodes/{node}/tasks/{upid}/status")
    return d, f


def snapshots(c, store, backup_type):
    d, f = c._anfrage(
        f"/api2/json/admin/datastore/{store}/snapshots?backup-type={backup_type}")
    return d or [], f


# ------------------------------------------------------------- Abbilden
def _zeit(sekunden):
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(sekunden)))
    except (TypeError, ValueError):
        return ""


def backup_dokumente(snapshots_liste, store):
    """: ein Dokument je Sicherung, `_id` = store:id:zeit.


    Die feste Kennung ist der Grund, warum ein zweiter Lauf nichts
    dupliziert.
    """
    aus = []
    for s in snapshots_liste or []:
        gast = str(s.get("backup-id") or "").strip()
        typ = str(s.get("backup-type") or "").strip()
        z = _zeit(s.get("backup-time"))
        if not (gast and z):
            continue
        aus.append({
            "_id": f"{store}:{typ}:{gast}:{z}",
            "datastore": store,
            "backup_type": typ,
            "id": f"{typ}/{gast}",
            "gast": gast,
            "zeit": z,
            "groesse": s.get("size"),
            "verify_state": s.get("verification") or s.get("verify_state"),
            "kommentar": str(s.get("comment") or "")[:200],
        })
    return aus


def job_dokumente(aufgaben_liste, details=None):
    """: ein Dokument je Aufgabe, UPID als `_id`."""

    details = details or {}
    aus = []
    for a in aufgaben_liste or []:
        upid = str(a.get("upid") or "").strip()
        if not upid:
            continue
        det = details.get(upid) or {}
        zustand = str(a.get("status") or det.get("status") or "")
        aus.append({
            "_id": upid,
            "typ": str(a.get("worker_type") or "").strip(),
            "worker_id": str(a.get("worker_id") or "").strip(),
            "start": _zeit(a.get("starttime")),
            "ende": _zeit(a.get("endtime")),
            "status": zustand,
            "fehler": (zustand.lower() == "error"),
            "exitstatus": str(det.get("exitstatus") or "")[:200],
            "knoten": str(det.get("node") or ""),
        })
    return aus


def datastore_dokumente(usage, details=None):
    """: ein Dokument je Datastore - Verlauf fuer die Karte."""

    details = details or {}
    aus = []
    for u in usage or []:
        store = str(u.get("store") or "").strip()
        if not store:
            continue
        d = details.get(store) or {}
        aus.append({
            "_id": store,
            "datastore": store,
            "gesamt": u.get("total"),
            "belegt": u.get("used"),
            "frei": u.get("avail"),
            "anteil": u.get("used_fraction"),
            "dedup": d.get("deduplication_factor"),
            "chunks": d.get("chunk_count"),
            "zeit": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        })
    return aus


def rueckgabe(c, node):
    """Alles einsammeln. Gibt (daten, fehler) - daten mit drei Listen."""
    if not c.pruefe():
        return None, c.fehler

    usage, f1 = datastores(c)
    auf, f2 = aufgaben(c, node)
    ds_details = {}
    for u in usage:
        store = str(u.get("store") or "")
        if not store:
            continue
        d, _f = datastore_status(c, store)
        if d:
            ds_details[store] = d

    # Nur die letzten Aufgaben im Detail nachfragen - die aelteren stehen
    # in der Liste mit ihrem Status.
    det = {}
    for a in auf[:20]:
        upid = str(a.get("upid") or "")
        if not upid:
            continue
        d, _f = aufgabe_detail(c, node, upid)
        if d:
            det[upid] = d

    fehler = [x for x in (f1, f2) if x]
    return {"usage": usage, "aufgaben": auf, "details": det,
            "datastores": ds_details}, (fehler[0] if fehler else None)
