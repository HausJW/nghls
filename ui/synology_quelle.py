"""nghls - Synology DSM als Quelle.


Holt ueber die DSM-API, was die NAS ueber sich sagt: Modell, DSM-Fassung,
installierte Pakete, Volumes und Laufwerke. Schreibt das in das Asset der
NAS (Anreicherung, wie UniFi und FRITZ!Box es mit Namen tun) und setzt
einen Herzschlag ins Syslog, damit die Quellenleiste "liefert" zeigt.

Nur lesend. Kein Paket wird installiert, keine Freigabe angefasst.

GEMESSEN auf .117 (DS923+, DSM 7.4.1, Konto ohne Adminrechte):
  SYNO.Core.System/info              -> Modell, Seriennummer, Fassung
  SYNO.Core.Package/list             -> 39 Pakete
  SYNO.Core.Network.Interface/list   -> eigene IP (10.0.20.215)
  SYNO.Storage.CGI.Storage/load_info -> Volumes und Platten
  SYNO.Core.Storage.Volume/list      -> ohne Adminrechte leer, nicht nutzen
"""
import os
import socket
from datetime import datetime, timezone

import requests
from urllib3.exceptions import InsecureRequestWarning

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

ASSET_INDEX = "ndr-assets"
SYSLOG_INDEX = "ndr-syslog"
QUELLEN = "/app/config/quellen.env"


def _config():
    """Zugangsdaten: Umgebung zuerst, dann config/quellen.env."""
    werte = {"url": os.getenv("SYNOLOGY_URL", ""),
             "user": os.getenv("SYNOLOGY_USER", ""),
             "pass": os.getenv("SYNOLOGY_PASS", "")}
    if all(werte.values()):
        return werte
    try:
        with open(QUELLEN, encoding="utf-8") as f:
            for zeile in f:
                zeile = zeile.strip()
                if not zeile or zeile.startswith("#") or "=" not in zeile:
                    continue
                k, v = zeile.split("=", 1)
                k, v = k.strip(), v.strip().strip('"').strip("'")
                if k == "SYNOLOGY_URL":
                    werte["url"] = v
                elif k == "SYNOLOGY_USER":
                    werte["user"] = v
                elif k == "SYNOLOGY_PASS":
                    werte["pass"] = v
    except OSError:
        pass
    return werte


def _basis(url):
    """Adresse so nehmen, wie sie gespeichert ist.

    GEMESSEN auf .117: `nas.example.test` zeigt auf den nginx (10.0.20.167),
    DSM haengt dahinter an 443. Ein festes `:5001` macht daraus eine
    geschlossene Tuer - die Pruefung im Formular klappt, der Sammler nicht.
    """
    b = str(url or "").strip().rstrip("/")
    if not b:
        return ""
    if not b.startswith(("http://", "https://")):
        b = "https://" + b
    return b


class Dsm:
    def __init__(self, basis, benutzer, passwort, timeout=20):
        self.basis = basis
        self.benutzer = benutzer
        self.passwort = passwort
        self.sid = ""
        self.fehler = ""
        self.letzter_fehler = ""
        self.timeout = timeout

    def anmelden(self):
        try:
            a = requests.get(
                f"{self.basis}/webapi/auth.cgi", timeout=self.timeout,
                verify=False,
                params={"api": "SYNO.API.Auth", "version": "6",
                        "method": "login", "account": self.benutzer,
                        "passwd": self.passwort, "session": "Core",
                        "format": "sid"}).json()
        except Exception as e:
            self.fehler = f"nicht erreichbar ({str(e)[:70]})"
            return False
        if not a.get("success"):
            code = (a.get("error") or {}).get("code")
            self.fehler = {400: "Benutzer oder Passwort falsch",
                           403: "Konto gesperrt oder 2FA aktiv",
                           404: "Konto ohne Rechte"}.get(
                               code, f"Anmeldung abgelehnt (Code {code})")
            return False
        self.sid = (a.get("data") or {}).get("sid") or ""
        if not self.sid:
            self.fehler = "Anmeldung ohne Sitzung"
            return False
        return True

    def hole(self, api, methode="list", version="1", **extra):
        """Ein Aufruf. Fehlende Rechte sind kein Abbruch.

        : `extra` fuer Aufrufe, die Parameter brauchen (Container

        verlangen limit/offset). Der Fehlercode wird gemerkt, damit die
        Oberflaeche sagen kann, WARUM nichts kommt: 102 = API gibt es
        nicht (Paket fehlt), 105 = keine Berechtigung.
        """
        if not self.sid:
            return None
        params = {"api": api, "version": version, "method": methode,
                  "_sid": self.sid}
        params.update(extra)
        try:
            r = requests.get(f"{self.basis}/webapi/entry.cgi",
                             timeout=self.timeout, verify=False,
                             params=params).json()
        except Exception as e:
            self.letzter_fehler = type(e).__name__
            return None
        if not r.get("success"):
            code = (r.get("error") or {}).get("code")
            self.letzter_fehler = f"{api}: Fehlercode {code}"
            return None
        self.letzter_fehler = ""
        return r.get("data")

    def abmelden(self):
        if not self.sid:
            return
        try:
            requests.get(f"{self.basis}/webapi/auth.cgi", timeout=5,
                         verify=False,
                         params={"api": "SYNO.API.Auth", "version": "6",
                                 "method": "logout", "session": "Core"})
        except Exception:
            pass


def _eigene_ip(d):
    schnittstellen = d.hole("SYNO.Core.Network.Interface", "list") or []
    if isinstance(schnittstellen, dict):
        schnittstellen = schnittstellen.get("interfaces") or []
    for s in schnittstellen:
        if not isinstance(s, dict):
            continue
        ip = s.get("ip") or ""
        if s.get("status") == "connected" and ip and not ip.startswith("169.254"):
            return ip
    return ""


def _zahl(x):
    try:
        return int(float(x))
    except (TypeError, ValueError):
        return None


def _abbilder(d):
    """: Abbilder lesen - Tag, Stand, Groesse, Kennung.


    Der Container-Aufruf nennt nur Name, Image-Tag und Zustand. Ob ein
    `:latest` von 2023 oder von gestern laeuft, sagt er nicht. Das steht
    am Abbild: `created`, `size`, `id` und die Repo-Tags.

    Gleiche Falle wie bei den Containern: die Vorgabe ist limit=1, also
    wird geblaettert. Fehlt die API, kommt ein leeres Verzeichnis zurueck
    und der Container bleibt ohne Stand - kein Abbruch.
    """
    roh = d.hole("SYNO.Docker.Image", "list", limit=100, offset=0)
    if roh is None:
        roh = d.hole("SYNO.Docker.Image", "list")
    if roh is None:
        return {}

    eimer = roh.get("images") if isinstance(roh, dict) else roh
    roh_liste = list(eimer or [])
    gesamt = _zahl(roh.get("total")) if isinstance(roh, dict) else None

    offset = len(roh_liste)
    for _ in range(40):
        if gesamt is not None and len(roh_liste) >= gesamt:
            break
        if gesamt is None and len(roh_liste) < 100:
            break
        weiter = d.hole("SYNO.Docker.Image", "list", limit=100, offset=offset)
        if weiter is None:
            break
        neue = (weiter.get("images") if isinstance(weiter, dict)
                else weiter) or []
        if not neue:
            break
        roh_liste.extend(neue)
        offset = len(roh_liste)
        if gesamt is None and len(neue) < 100:
            break

    karte = {}
    for b in roh_liste:
        if not isinstance(b, dict):
            continue
        stand = b.get("created") or b.get("created_at") or ""
        groesse = _zahl(b.get("size"))
        kennung = b.get("id") or ""
        eintrag = {"stand": stand, "groesse": groesse,
                   "kennung": (kennung or "")[:12],
                   "version": ""}
        for tag in (b.get("repo_tags") or b.get("repoTags") or []):
            if isinstance(tag, str) and tag:
                karte[tag] = eintrag
        if kennung:
            karte[kennung] = eintrag
            karte[kennung[:12]] = eintrag
    return karte


def _container_seite(d, limit, offset):
    """Eine Seite Container. None heisst: Aufruf ging nicht."""
    return d.hole("SYNO.Docker.Container", "list",
                  limit=limit, offset=offset)


def _container(d):
    """: Container Manager auslesen.


    GEMESSEN auf der DS923+ (DSM 7.4): der Aufruf OHNE `limit` liefert
    genau EINEN Container - der Vorgabewert der API ist 1, nicht "alle".
    Deshalb wird geblaettert: limit=100, dann offset weiter, bis `total`
    erreicht ist. `limit=-1` quittiert DSM mit einem Fehler und ist raus.

    Rueckgabe (liste, fehlertext, gesamt). `gesamt` ist die Zahl, die die
    API selbst nennt - daran sieht man, ob wirklich alles gelesen wurde.
    """
    roh = _container_seite(d, 100, 0)
    if roh is None:
        # aeltere Fassung ohne limit/offset
        roh = d.hole("SYNO.Docker.Container", "list")
    if roh is None:
        return [], (d.letzter_fehler or "Container Manager antwortet nicht"), 0

    eimer = roh.get("containers") if isinstance(roh, dict) else roh
    gesamt = _zahl(roh.get("total")) if isinstance(roh, dict) else None
    roh_liste = list(eimer or [])

    # Blaettern, solange die API eine Gesamtzahl nennt oder volle Seiten liefert.
    seite = 100
    offset = len(roh_liste)
    for _ in range(40):                      # Obergrenze 4000 Container
        if gesamt is not None and len(roh_liste) >= gesamt:
            break
        if gesamt is None and len(roh_liste) < seite:
            break
        if not roh_liste:
            break
        weiter = _container_seite(d, seite, offset)
        if weiter is None:
            break
        neue = (weiter.get("containers") if isinstance(weiter, dict)
                else weiter) or []
        if not neue:
            break
        roh_liste.extend(neue)
        offset = len(roh_liste)
        if gesamt is None and len(neue) < seite:
            break

    abbilder = _abbilder(d)
    aus = []
    for c in roh_liste:
        if not isinstance(c, dict):
            continue
        ports = []
        for p in (c.get("ports") or []):
            if isinstance(p, dict):
                host = p.get("host_port") or p.get("hostPort")
                ziel = p.get("container_port") or p.get("containerPort")
                if host and ziel:
                    ports.append(f"{host}->{ziel}")
        # Fassung, falls das Abbild sie als Label mitbringt
        ver = ""
        lab = c.get("labels") or {}
        if isinstance(lab, dict):
            ver = lab.get("org.opencontainers.image.version") or ""
        elif isinstance(lab, list):
            for l in lab:
                if isinstance(l, str) and l.startswith(
                        "org.opencontainers.image.version="):
                    ver = l.split("=", 1)[1]
                    break
        tag = c.get("image") or ""
        b = (abbilder.get(tag) or abbilder.get(c.get("image_id") or "")
             or abbilder.get((c.get("image_id") or "")[:12]) or {})
        aus.append({"name": c.get("name") or "",
                    "image": tag,
                    "status": c.get("status") or "",
                    "ports": ports,
                    "stand": b.get("stand") or "",
                    "groesse": b.get("groesse"),
                    "kennung": b.get("kennung") or "",
                    # Nur wenn Container oder Abbild eine Fassung mitbringen.
                    "version": ver or b.get("version") or ""})
    aus.sort(key=lambda x: (x["name"] or "").lower())
    return aus, "", (gesamt if gesamt is not None else len(aus))


def holen():
    """Alles Lesbare einsammeln. Gibt (daten, fehler) zurueck."""
    cfg = _config()
    basis = _basis(cfg.get("url"))
    if not basis:
        return None, "Adresse fehlt"
    if not (cfg.get("user") and cfg.get("pass")):
        return None, "Benutzer oder Passwort fehlt"
    d = Dsm(basis, cfg["user"], cfg["pass"])
    if not d.anmelden():
        return None, d.fehler
    try:
        system = d.hole("SYNO.Core.System", "info") or {}
        if isinstance(system, list):
            system = system[0] if system else {}
        ip = _eigene_ip(d)
        roh = d.hole("SYNO.Core.Package", "list") or {}
        pakete = roh.get("packages") if isinstance(roh, dict) else roh
        speicher = d.hole("SYNO.Storage.CGI.Storage", "load_info") or {}
        container, container_fehler, container_gesamt = _container(d)

        sauber_pakete = []
        for x in (pakete or []):
            if isinstance(x, dict):
                sauber_pakete.append({"id": x.get("id") or "",
                                      "name": x.get("name") or x.get("id") or "",
                                      "version": x.get("version") or ""})
        sauber_pakete.sort(key=lambda y: y["name"].lower())

        sauber_vol = []
        for v in (speicher.get("volumes") or []) if isinstance(speicher, dict) else []:
            if not isinstance(v, dict):
                continue
            groesse = v.get("size") or {}
            total, used = _zahl(groesse.get("total")), _zahl(groesse.get("used"))
            sauber_vol.append({
                "id": v.get("id") or "",
                "status": v.get("status") or "",
                "dateisystem": v.get("fs_type") or "",
                "total": total, "used": used,
                "prozent": round(used * 100 / total) if total and used else None})

        sauber_disk = []
        for x in (speicher.get("disks") or []) if isinstance(speicher, dict) else []:
            if not isinstance(x, dict):
                continue
            sauber_disk.append({"id": x.get("id") or "",
                                "status": x.get("status") or "",
                                "smart": x.get("smart_status") or "",
                                "modell": x.get("model") or "",
                                "temperatur": x.get("temp")})

        return {"modell": system.get("model") or "",
                "seriennummer": system.get("serial") or "",
                "dsm": system.get("firmware_ver") or "",
                "laufzeit": system.get("uptime") or "",
                "ip": ip, "pakete": sauber_pakete,
                "volumes": sauber_vol, "platten": sauber_disk,
                "container": container, "container_fehler": container_fehler,
                "container_gesamt": container_gesamt,
                "speicher_lesbar": bool(sauber_vol or sauber_disk),
                "basis": basis}, ""
    finally:
        d.abmelden()


def schreibe(daten, client):
    """Asset anreichern. Vorhandene Felder bleiben, neue kommen dazu."""
    ip = daten.get("ip") or ""
    if not ip:
        return {"ok": False, "fehler": "IP der NAS nicht ermittelbar"}
    jetzt = datetime.now(timezone.utc).isoformat()
    inventar = {"os": daten.get("dsm") or "",
                "hersteller": "Synology",
                "modell": daten.get("modell") or "",
                "seriennummer": daten.get("seriennummer") or ""}
    syn = {"modell": daten.get("modell") or "",
           "dsm": daten.get("dsm") or "",
           "laufzeit": daten.get("laufzeit") or "",
           "pakete": daten.get("pakete") or [],
           "volumes": daten.get("volumes") or [],
           "platten": daten.get("platten") or [],
           "speicher_lesbar": daten.get("speicher_lesbar", False),
           # Container Manager, sofern die API antwortet

           "container": daten.get("container") or [],
           "container_gesamt": daten.get("container_gesamt") or 0,
           "container_fehler": daten.get("container_fehler") or "",
           "stand": jetzt}
    doc = {"asset_key": ip, "ip": ip,
           "hostname": daten.get("modell") or "Synology",
           "os": daten.get("dsm") or "",
           "inventar": inventar, "synology": syn,
           "sources": ["synology"], "updated_at": jetzt}
    # Das Asset kann unter seiner MAC statt unter der IP liegen. Dann
    # muss der DSM-Block an diesen Dokument haengen, sonst sieht die
    # Quellenkarte "keine Daten", obwohl der Abruf laeuft.
    ziel_id = ip
    quelle = {}
    suchfehler = False
    try:
        alt = client.get(index=ASSET_INDEX, id=ip, ignore=[404])
        quelle = (alt or {}).get("_source") or {}
    except Exception as e:
        suchfehler = True
        print(f"[synology] Asset lesen: {str(e)[:80]}", flush=True)
    if not quelle and not suchfehler:
        try:
            r = client.search(index=ASSET_INDEX, body={
                "size": 1,
                "query": {"bool": {"should": [
                    {"term": {"ip": ip}},
                    {"term": {"asset_key": ip}}],
                    "minimum_should_match": 1}}})
            treffer = (r.get("hits", {}) or {}).get("hits", [])
            if treffer:
                ziel_id = treffer[0].get("_id") or ip
                quelle = treffer[0].get("_source") or {}
        except Exception as e:
            suchfehler = True
            print(f"[synology] Asset suchen: {str(e)[:80]}", flush=True)
    if suchfehler:
        return {"ok": False, "fehler": "Asset-Bestand nicht lesbar"}
    try:
        if quelle:
            # Bestehendes Asset: nur Teil-Update, Schutzfelder bleiben.
            upd = {k: v for k, v in doc.items()
                   if v and k not in ("asset_key", "first_seen", "role",
                                      "hostname_override", "role_override")}
            upd["sources"] = sorted(set((quelle.get("sources") or [])
                                        + ["synology"]))
            client.update(index=ASSET_INDEX, id=ziel_id,
                          body={"doc": upd}, refresh=True)
        else:
            doc.setdefault("first_seen", jetzt)
            client.index(index=ASSET_INDEX, id=ziel_id, body=doc,
                         op_type="create", refresh=True)
    except Exception as e:
        return {"ok": False, "fehler": str(e)[:100]}
    return {"ok": True, "ip": ip,
            "pakete": len(syn["pakete"]), "volumes": len(syn["volumes"]),
            "platten": len(syn["platten"]),
            "container": len(syn["container"]),
            "container_fehler": syn["container_fehler"]}


def herzschlag(client, daten):
    """Eine Zeile je Lauf - die Quellenleiste misst daran."""
    jetzt = datetime.now(timezone.utc).isoformat()
    try:
        client.index(index=SYSLOG_INDEX, body={
            "@timestamp": jetzt, "ingested_at": jetzt,
            "source": "synology", "source_kind": "synology",
            "host": daten.get("modell") or "Synology",
            "ip": daten.get("ip") or "", "action": "poll",
            "message": (f"DSM {daten.get('dsm') or '?'}: "
                        f"{len(daten.get('pakete') or [])} Pakete, "
                        f"{len(daten.get('volumes') or [])} Volumes, "
                        f"{len(daten.get('container') or [])} Container")})
        return True
    except Exception:
        return False


def lauf(client):
    daten, fehler = holen()
    if fehler:
        return {"ok": False, "fehler": fehler}
    res = schreibe(daten, client)
    if res.get("ok"):
        herzschlag(client, daten)
    return res
