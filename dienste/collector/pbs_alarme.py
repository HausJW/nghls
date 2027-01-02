# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Aus den PBS-Indizes Alarme und Kennzahlen ableiten.


Die drei Indizes (ndr-backups, ndr-backup-jobs, ndr-datastores) werden von
gefuellt. Niemand las sie aus. Hier entstehen daraus:


  - Sofort-Alarme (Aufgabe fehlgeschlagen, haengt, Prune/GC, Verify, voll)
  - Frist-Alarme (kein Lauf, Verify fehlt)
  - Hinweise (Groessensprung, verwaist)
  - die Kachel "Sicherungen"

Die Regeln sind reine Funktionen ueber Listen - testbar ohne Index. Der
Schreibpfad (`lauf()`) holt die Dokumente und schreibt die Alarme.

KEINE DOPPELALARME
Fuer dieselbe `regel_id` und denselben Gast innerhalb von 24 h nur einer.
Dieselbe Pruefung wie in alerts_from_risk (`_letzter_alarm`), nur mit der
Regel im Filter.
"""
import os
import json
import re

try:
    import alarmstufen as _alarmstufen
except Exception:
    _alarmstufen = None
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

LOKAL = ZoneInfo(os.getenv("DISPLAY_TZ") or "UTC")

BACKUP_INDEX = os.getenv("PBS_BACKUP_INDEX", "ndr-backups")
JOB_INDEX = os.getenv("PBS_JOB_INDEX", "ndr-backup-jobs")
STORE_INDEX = os.getenv("PBS_DATASTORE_INDEX", "ndr-datastores")
ALERT_INDEX = os.getenv("ALERT_INDEX", "ndr-alerts")
ASSET_INDEX = os.getenv("ASSET_INDEX", "ndr-assets")

FRIST_H = int(os.getenv("PBS_FRIST_H", "48"))
VERIFY_FRIST_TAGE = int(os.getenv("PBS_VERIFY_FRIST_TAGE", "30"))
HAENGT_H = 2
RUHE_H = 24
# geschlossene PBS-Alarme duerfen nach dieser Ruhezeit wieder

# aufgehen (die Oberflaeche verspricht "sieben Tage Ruhe").
RUHE_TAGE = 7


def _jetzt():
    return datetime.now(timezone.utc)


def _nicht_gefunden(e):
    return (getattr(e, "status_code", None) == 404
            or "404" in str(e) or "NotFound" in type(e).__name__)


def _lokal(d):
    """UTC-Zeit fuer die Anzeige in der eingestellten Ortszeit."""
    if d is None:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(LOKAL)


def _ts(wert):
    """ISO-Zeitstempel -> datetime (UTC). None bei Unbrauchbarem."""
    if not wert:
        return None
    try:
        d = datetime.fromisoformat(str(wert).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _ausgenommen():
    """: Gaeste, die absichtlich nicht gesichert werden.


    Gelesen aus `PBS_AUSGENOMMEN` (Komma-Liste, VMID oder Name) - erst aus
    der Umgebung, dann aus derselben Datei, die die Oberflaeche schreibt.
    """
    roh = os.getenv("PBS_AUSGENOMMEN", "")
    pfad = os.getenv("NGHLS_QUELLEN", "/app/config/quellen.env")
    try:
        with open(pfad, encoding="utf-8") as f:
            for zeile in f:
                if zeile.strip().startswith("PBS_AUSGENOMMEN="):
                    roh = zeile.split("=", 1)[1].strip()
    except OSError:
        pass
    aus = set()
    for t in roh.replace(";", ",").split(","):
        t = t.strip().strip('"').strip("'")
        if not t:
            continue
        if ":" in t or "=" in t or "|" in t:
            a, b = re.split(r"[:=|]", t, 1)
            aus.add(a.strip().lower() + ":" + b.strip().lower())
        else:
            aus.add(t.lower())
    return aus


def _ist_ausgenommen(vmid, name, ausgenommen):
    """Paar vmid:name muss passen; alte Einzelwerte gelten weiter.

    Wird eine VMID fuer einen anderen Gast vergeben, passt der Name nicht
    mehr und die Ausnahme gilt nicht.
    """
    v = str(vmid or "").strip().lower()
    n = str(name or "").strip().lower()
    for e in (ausgenommen or set()):
        e = str(e).strip().lower()
        if ":" in e or "=" in e or "|" in e:
            a, b = re.split(r"[:=|]", e, 1)
            if a.strip() == v and b.strip() == n:
                return True
        elif e in (v, n) and e:
            return True
    return False


def _gast(b):
    """Der Gasteintrag: Kommentar zuerst, dann `id`. Nie leer lassen."""
    k = str(b.get("kommentar") or "").strip()
    if k:
        return k
    return str(b.get("gast") or b.get("id") or "?").strip()


# ------------------------------------------------------- Sofort-Alarme
def regel_job_fehlgeschlagen(jobs):
    """`fehler: true` oder `status != "OK"` -> hoch."""
    aus = []
    for j in (jobs or []):
        status = str(j.get("status") or "").strip()
        fehler = bool(j.get("fehler")) or (status and status.upper() != "OK")
        if not fehler:
            continue
        aus.append({
            "regel_id": "pbs_job_fehlgeschlagen",
            "schwere": "hoch",
            "gast": str(j.get("worker_id") or j.get("typ") or "?"),
            "zeit": j.get("start") or j.get("ende"),
            "text": (f"Sicherung fehlgeschlagen: {j.get('worker_id') or j.get('typ')} "
                     f"({str(j.get('typ') or '?')}, "
                     f"{str(j.get('start') or '?')[:19]}), "
                     f"Status {status or '?'} - {str(j.get('exitstatus') or 'kein Exitstatus')[:160]}"),
        })
    return aus


def regel_job_haengt(jobs, jetzt=None):
    """`ende` fehlt und `start` aelter als 2 Stunden -> mittel."""
    jetzt = jetzt or _jetzt()
    aus = []
    for j in (jobs or []):
        if j.get("ende"):
            continue
        start = _ts(j.get("start"))
        if not start:
            continue
        if (jetzt - start) < timedelta(hours=HAENGT_H):
            continue
        aus.append({
            "regel_id": "pbs_job_haengt",
            "schwere": "mittel",
            "gast": str(j.get("worker_id") or "?"),
            "zeit": j.get("start"),
            "text": (f"Aufgabe haengt seit {str(j.get('start'))[:19]}: "
                     f"{j.get('worker_id') or '?'} ({j.get('typ') or '?'}) "
                     f"- mehr als {HAENGT_H} Stunden ohne Ende"),
        })
    return aus


def regel_prune_gc_fehler(jobs):
    aus = []
    for j in (jobs or []):
        if str(j.get("typ") or "").lower() not in ("prune", "gc"):
            continue
        if not j.get("fehler"):
            continue
        aus.append({
            "regel_id": "pbs_prune_gc_fehler",
            "schwere": "mittel",
            "gast": str(j.get("worker_id") or j.get("typ")),
            "zeit": j.get("start"),
            "text": (f"{str(j.get('typ')).upper()} fehlgeschlagen: "
                     f"{j.get('worker_id') or '?'} - "
                     f"{str(j.get('exitstatus') or '')[:160]}"),
        })
    return aus


def regel_verify_fehler(backups):
    aus = []
    for b in (backups or []):
        st = str(b.get("verify_state") or "").strip().lower()
        if st not in ("failed", "bad", "verification failed"):
            continue
        aus.append({
            "regel_id": "pbs_verify_fehler",
            "schwere": "hoch",
            "gast": _gast(b),
            "zeit": b.get("zeit"),
            "text": (f"Verifikation fehlgeschlagen: {_gast(b)}, "
                     f"Sicherung vom {str(b.get('zeit') or '?')[:19]} "
                     f"(Datastore {b.get('datastore') or '?'})"),
        })
    return aus


def regel_datastore_voll(stores, jetzt=None):
    """`avail/total < 0.10` Warnung, `< 0.05` hoch.

    Zusaetzlich: eine Prognose "voll in unter 7 Tagen" ist hoch - der
    Speicher reicht dann nicht mal bis zum naechsten Wochenende.
    """
    jetzt = jetzt or _jetzt()
    aus = []
    for s in (stores or []):
        try:
            total = float(s.get("gesamt") or s.get("total") or 0)
            avail = float(s.get("frei") or s.get("avail") or 0)
        except (TypeError, ValueError):
            continue
        if total <= 0:
            continue
        anteil = avail / total
        schwere = ""
        if anteil < 0.05:
            schwere = "hoch"
        elif anteil < 0.10:
            schwere = "mittel"
        # Prognose
        voll = _ts(s.get("estimated_full_date") or s.get("voll_am"))
        if voll and (voll - jetzt) < timedelta(days=7):
            schwere = "hoch"
        if not schwere:
            continue
        zusatz = ""
        if voll:
            zusatz = f", voll geschaetzt am {_lokal(voll).strftime('%d.%m.%Y')}"
        aus.append({
            "regel_id": "pbs_datastore_voll",
            "schwere": schwere,
            "gast": str(s.get("datastore") or s.get("store") or "?"),
            "zeit": s.get("zeit"),
            "text": (f"Datastore {s.get('datastore') or s.get('store') or '?'} "
                     f"hat {avail / (1024 ** 3):.1f} GiB frei von "
                     f"{total / (1024 ** 3):.1f} GiB "
                     f"({anteil * 100:.1f} %){zusatz}"),
        })
    return aus


# ------------------------------------------------------- Frist-Alarme
def regel_kein_lauf(backups, jetzt=None, frist_h=None, namen=None,
                     ausgenommen=None, geloescht=None):
    """Je Gast: die juengste `zeit` aelter als die Frist -> mittel.

    Ein Gast, der selbst juenger ist als die Frist, ist NICHT rot - sonst
    meldet ein gerade angelegter Gast sofort "kein Lauf".
    """
    jetzt = jetzt or _jetzt()
    frist = timedelta(hours=frist_h or FRIST_H)
    # gruppiert wird nach VMID, nicht nach dem Kommentar der

    # aeltesten Sicherung. Sonst hiess VMID 113 ewig "OpenClaw", obwohl
    # dort laengst "postgresql" laeuft.
    juengste = {}
    beschriftung = {}
    for b in (backups or []):
        g = str(b.get("gast") or "").strip() or _gast(b)
        t = _ts(b.get("zeit"))
        if not g or not t:
            continue
        beschriftung.setdefault(g, _gast(b))
        if g not in juengste or t > juengste[g]:
            juengste[g] = t
    aus = []
    for g, t in juengste.items():
        if (jetzt - t) <= frist:
            continue
        tage = (jetzt - t).days
        name = (namen or {}).get(g) or beschriftung.get(g) or g
        if geloescht and str(g).lower() in {str(x).lower() for x in geloescht}:
            continue
        if _ist_ausgenommen(g, name, ausgenommen):
            continue
        if ausgenommen and (str(g).lower() in ausgenommen
                            or str(name).lower() in ausgenommen):
            continue
        anzeige = f"{name} ({g})" if str(name) != str(g) else g
        aus.append({
            "regel_id": "pbs_kein_lauf",
            "schwere": "mittel",
            "gast": g,
            "zeit": t.isoformat(),
            "text": (f"Keine Sicherung fuer {anzeige} seit {tage} Tag(en) "
                     f"(Frist {frist_h or FRIST_H} h) - juengste vom "
                     f"{_lokal(t).strftime('%d.%m.%Y %H:%M')}"),
        })
    return aus


def regel_verify_fehlt(backups, jetzt=None):
    """Alle Sicherungen eines Gasts ohne verify_state, juengste aelter als 30 Tage.

    GEMESSEN 07.12.: 97 von 97 ohne Verifikation. Das ist kein Fehler der
    Regel, sondern der Zustand. Der Alarm gehoert deshalb als EINE Zeile
    in die Zentrale, nicht 97-mal - die Fristen sind hier bewusst traege.
    """
    jetzt = jetzt or _jetzt()
    frist = timedelta(days=VERIFY_FRIST_TAGE)
    letzte = {}
    mit_verify = set()
    for b in (backups or []):
        g = _gast(b)
        if not g:
            continue
        if str(b.get("verify_state") or "").strip():
            mit_verify.add(g)
        t = _ts(b.get("zeit"))
        if t and (g not in letzte or t > letzte[g]):
            letzte[g] = t
    aus = []
    for g, t in letzte.items():
        if g in mit_verify:
            continue
        if (jetzt - t) <= frist:
            continue
        aus.append({
            "regel_id": "pbs_verify_fehlt",
            "schwere": "niedrig",
            "gast": g,
            "zeit": t.isoformat(),
            "text": (f"Nie verifiziert: {g} - juengste Sicherung vom "
                     f"{_lokal(t).strftime('%d.%m.%Y')}, keine Verifikation in den "
                     f"letzten {VERIFY_FRIST_TAGE} Tagen"),
        })
    return aus


# ------------------------------------------------------- Hinweise
def hinweis_groesse_sprung(backups):
    """> 50 % ueber dem Median der letzten sieben desselben Gasts."""
    je_gast = {}
    for b in (backups or []):
        g = _gast(b)
        try:
            groesse = float(b.get("groesse") or 0)
        except (TypeError, ValueError):
            continue
        t = _ts(b.get("zeit"))
        if not g or groesse <= 0 or not t:
            continue
        je_gast.setdefault(g, []).append((t, groesse, b))
    aus = []
    for g, liste in je_gast.items():
        liste.sort(key=lambda x: x[0])
        letzte = liste[-7:]
        if len(letzte) < 3:
            continue
        werte = sorted(x[1] for x in letzte[:-1])
        median = werte[len(werte) // 2]
        neu = letzte[-1]
        if median > 0 and neu[1] > median * 1.5:
            aus.append({
                "regel_id": "pbs_groesse_sprung",
                "schwere": "info",
                "gast": g,
                "zeit": neu[2].get("zeit"),
                "text": (f"Groessensprung bei {g}: {neu[1] / (1024 ** 3):.1f} GiB "
                         f"gegen Median {median / (1024 ** 3):.1f} GiB "
                         f"(+{((neu[1] / median) - 1) * 100:.0f} %)"),
            })
    return aus


def _zeit_iso(v):
    """Sekunden aus PBS -> ISO. Sonst liest OpenSearch sie als
    Millisekunden und zeigt 1970 (gesehen: 10.12.2019)."""
    if v in (None, "", 0):
        return None
    if isinstance(v, (int, float)):
        try:
            return datetime.fromtimestamp(float(v), timezone.utc).isoformat()
        except Exception:
            return None
    return str(v).strip() or None


def _backup_zeit(b):
    w = str((b or {}).get("zeit") or "").strip()
    if not w:
        return None
    try:
        d = datetime.fromisoformat(w.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d
    except Exception:
        return None


def _gast_im_stand(b, proxmox):
    g = str((b or {}).get("gast") or "").strip()
    if not g:
        return True
    paare = set((str(i), str(v)) for i, v in (proxmox.get("paare") or set()))
    vmids = set(str(v) for v in (proxmox.get("vmids") or set()))
    if (b or {}).get("instanz") is not None:
        return (str(b.get("instanz")), g) in paare
    if any(v == g for _i, v in paare):
        return True
    return g in vmids


def hinweis_verwaist(backups, assets, bekannte_vmids=None, proxmox=None,
                     jetzt=None, max_alter_tage=7):
    """Sicherungen ohne Gast in der AKTUELLEN Proxmox-Liste (Instanz+VMID).

    Grundsatz: keine Vermutung. Ist die Proxmox-Liste nicht frisch oder
    unvollstaendig, gibt es keinen Hinweis. Existiert der Gast dort (auch
    unter anderem Namen), ist die Sicherung nie verwaist. Sicherungen
    juenger als 7 Tage sind nie verwaist.
    """
    if not proxmox or proxmox.get("frisch") is not True:
        return []
    jetzt = jetzt or _jetzt()
    juengste = {}
    for b in (backups or []):
        g = str((b or {}).get("gast") or "").strip()
        if not g:
            continue
        if _gast_im_stand(b, proxmox):
            continue
        t = _backup_zeit(b)
        if t is None:
            continue
        alt = juengste.get(g)
        if alt is None or t > alt[0]:
            juengste[g] = (t, b)
    offen = []
    for g, (t, b) in juengste.items():
        if (jetzt - t) < timedelta(days=max_alter_tage):
            continue
        offen.append((g, t, b))
    if not offen:
        return []
    offen.sort(key=lambda x: (x[1], x[0]))
    teile = []
    for g, t, b in offen[:12]:
        name = str((b or {}).get("kommentar") or "ohne Namen").strip()
        datum = t.date().isoformat()
        teile.append(f"{name} ({g}) vom {datum}")
    text = (f"{len(offen)} Sicherung(en) ohne Gast in Proxmox: "
            + "; ".join(teile) + " - bitte pruefen")
    return [{
        "regel_id": "pbs_verwaist",
        "schwere": "info",
        "gast": "gesamt",
        "zeit": offen[-1][1].isoformat(),
        "text": text,
        "verwaiste": [g for g, _t, _b in offen],
    }]


# ------------------------------------------------------- Kennzahlen
def kachel(backups, jobs, stores, jetzt=None):
    """Die Kachel "Sicherungen". Keine Daten -> None, nicht 0."""
    jetzt = jetzt or _jetzt()
    gast_juengste = {}
    for b in (backups or []):
        g = _gast(b)
        t = _ts(b.get("zeit"))
        if g and t and (g not in gast_juengste or t > gast_juengste[g]):
            gast_juengste[g] = t
    if not gast_juengste:
        return None
    alle = list(gast_juengste.values())
    juengste = max(alle)
    aelteste_gast = min(gast_juengste, key=lambda g: gast_juengste[g])
    seit = (jetzt - timedelta(hours=24)).isoformat()
    fehl_24 = 0
    for j in (jobs or []):
        if not j.get("fehler"):
            continue
        st = _ts(j.get("start"))
        if st and st >= jetzt - timedelta(hours=24):
            fehl_24 += 1
    store = (stores or [{}])[0] if stores else {}
    return {
        "gaeste_mit_sicherung": len(gast_juengste),
        "juengste": juengste.isoformat(),
        "aelteste_gast": aelteste_gast,
        "aelteste": gast_juengste[aelteste_gast].isoformat(),
        "fehlgeschlagen_24h": fehl_24,
        "datastore": {
            "gesamt": store.get("gesamt") or store.get("total"),
            "belegt": store.get("belegt") or store.get("used"),
            "frei": store.get("frei") or store.get("avail"),
        } if store else None,
    }


def proxmox_stand_aus_docs(docs, jetzt=None, max_alter_h=2):
    """Aktuelle Proxmox-Gastliste aus ndr-proxmox, mit Frischepruefung.

    Loeschte Gaeste bleiben dort als alte Dokumente stehen. Aktuell ist
    ein Gast nur, wenn Knoten frisch und online sind und sein Dokument
    den letzten Lauf gesehen hat.
    """
    jetzt = jetzt or _jetzt()
    node_docs = [d for d in (docs or []) if str(d.get("art") or "") == "node"]
    guest_docs = [d for d in (docs or []) if str(d.get("art") or "") == "guest"]
    if not node_docs:
        return {"frisch": False, "vmids": set(), "namen": {}, "paare": set()}
    node_ts = []
    for d in node_docs:
        t = _ts(d.get("@timestamp"))
        if t is None:
            return {"frisch": False, "vmids": set(), "namen": {}, "paare": set()}
        node_ts.append(t)
        if str(d.get("status") or "").strip().lower() != "online":
            return {"frisch": False, "vmids": set(), "namen": {}, "paare": set()}
        if d.get("vollstaendig") is not True:
            return {"frisch": False, "vmids": set(), "namen": {}, "paare": set()}
    if (jetzt - max(node_ts)) >= timedelta(hours=max_alter_h):
        return {"frisch": False, "vmids": set(), "namen": {}, "paare": set()}
    if any((jetzt - t) >= timedelta(hours=max_alter_h) for t in node_ts):
        return {"frisch": False, "vmids": set(), "namen": {}, "paare": set()}
    marke = max(node_ts) - timedelta(minutes=5)
    vmids = set()
    namen = {}
    for d in guest_docs:
        t = _ts(d.get("@timestamp"))
        if t is None or t < marke:
            continue
        v = d.get("vmid")
        if v is None:
            continue
        vmids.add(str(v))
        namen[str(v)] = str(d.get("name") or "")
    paare = set()
    for d in guest_docs:
        t = _ts(d.get("@timestamp"))
        if t is None or t < marke:
            continue
        if d.get("vmid") is None:
            continue
        paare.add((str(d.get("instanz") if d.get("instanz") is not None else ""),
                   str(d.get("vmid"))))
    if not vmids:
        return {"frisch": False, "vmids": set(), "namen": {}, "paare": set()}
    return {"frisch": True, "vmids": vmids, "namen": namen, "paare": paare}


def _gast_state_pfad(pfad=None):
    return pfad or os.getenv("PBS_GAST_STATE", "/app/data/pbs-gast-state.json")


def _gast_state_laden(pfad=None):
    try:
        with open(_gast_state_pfad(pfad), encoding="utf-8") as f:
            d = json.load(f) or {}
        return set(str(x) for x in (d.get("fehlend") or []) if x)
    except Exception:
        return set()


def _gast_state_speichern(fehlend, pfad=None):
    try:
        ziel = _gast_state_pfad(pfad)
        tmp = ziel + ".neu"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"fehlend": sorted(fehlend)}, f)
        os.replace(tmp, ziel)
    except Exception as e:
        print(f"[pbs-alarme] Gast-Zustand: {type(e).__name__}: {str(e)[:80]}",
              flush=True)


def _fehlende_vmids(stand, backups):
    if not stand.get("frisch"):
        return set()
    aktuell = set(str(x) for x in (stand.get("vmids") or set()))
    paare = set((str(a), str(b)) for a, b in (stand.get("paare") or set()))
    fehlt = set()
    for b in (backups or []):
        g = str(b.get("gast") or "").strip()
        if not g:
            continue
        if b.get("instanz") is not None:
            if (str(b.get("instanz")), g) not in paare:
                fehlt.add(g)
        elif g not in aktuell:
            fehlt.add(g)
    return fehlt


def proxmox_stand(client, jetzt=None):
    try:
        r = client.search(index=os.getenv("PROXMOX_INDEX", "ndr-proxmox"),
                          body={"size": 5000, "query": {"match_all": {}},
                                "_source": ["art", "node", "vmid", "name",
                                            "status", "instanz", "vollstaendig", "@timestamp"]})
        docs = [h.get("_source") or {} for h in r["hits"]["hits"]]
        return proxmox_stand_aus_docs(docs, jetzt)
    except Exception as e:
        print(f"[pbs-alarme] Proxmox-Stand: {type(e).__name__}: {str(e)[:90]}",
              flush=True)
        return {"frisch": False, "vmids": set(), "namen": {}, "paare": set()}


def _schliesse_geloeschte(client, vmids, jetzt=None):
    """Offene 'keine Sicherung'-Alarme geloeschter Gaeste schliessen."""
    if not vmids:
        return
    jetzt = jetzt or _jetzt()
    try:
        client.update_by_query(index=ALERT_INDEX, body={
            "query": {"bool": {"filter": [
                {"term": {"rule": "pbs_kein_lauf"}},
                {"term": {"status": "open"}},
                {"terms": {"pbs_gast.keyword": sorted(vmids)}}]}},
            "script": {
                "source": ("ctx._source.status = 'closed'; "
                           "ctx._source.status_note = params.r; "
                           "ctx._source.closed_reason = params.r; "
                           "ctx._source.behoben_grund = params.r; "
                           "ctx._source.status_changed_at = params.t; "
                           "ctx._source.status_changed_by = 'pbs';"),
                "params": {"r": "automatisch: Gast in Proxmox gelöscht",
                           "t": jetzt.isoformat()}}},
            conflicts="proceed", refresh=True)
    except Exception as e:
        print(f"[pbs-alarme] geloeschte Gaeste schliessen: "
              f"{type(e).__name__}: {str(e)[:90]}", flush=True)


def _proxmox_karte(client, assets):
    """: VMIDs, deren Proxmox-Gast ueber MAC oder IP im Bestand steht."""

    macs = set()
    ips = set()
    for a in assets or []:
        for m in [a.get("mac")] + list(a.get("macs") or []):
            if m:
                macs.add(str(m).strip().lower())
        if a.get("ip"):
            ips.add(str(a["ip"]).strip())
    aus = set()
    namen = {}
    try:
        r = client.search(index=os.getenv("PROXMOX_INDEX", "ndr-proxmox"),
                          body={"size": 2000,
                                "_source": ["vmid", "mac", "ip", "name"]})
        for h in r["hits"]["hits"]:
            s = h["_source"]
            mac = str(s.get("mac") or "").strip().lower()
            ip = str(s.get("ip") or "").strip()
            if (mac and mac in macs) or (ip and ip in ips and ip != "None"):
                aus.add(str(s.get("vmid")))
            if s.get("vmid") is not None and s.get("name"):
                namen[str(s.get("vmid"))] = str(s.get("name"))
    except Exception as e:
        print(f"[pbs-alarme] Proxmox-Abgleich: {type(e).__name__}: {str(e)[:90]}",
              flush=True)
    return aus, namen


def alle_alarme(backups, jobs, stores, assets=None, jetzt=None,
                 bekannte_vmids=None, proxmox_namen=None, ausgenommen=None,
                 geloescht=None, proxmox=None):
    """Alles zusammen. `schwere: info` ist ein Hinweis, kein Alarm."""
    jetzt = jetzt or _jetzt()
    alarme = []
    alarme += regel_job_fehlgeschlagen(jobs)
    alarme += regel_job_haengt(jobs, jetzt)
    alarme += regel_prune_gc_fehler(jobs)
    alarme += regel_verify_fehler(backups)
    alarme += regel_datastore_voll(stores, jetzt)
    alarme += regel_kein_lauf(backups, jetzt, namen=proxmox_namen,
                                 ausgenommen=ausgenommen, geloescht=geloescht)
    alarme += regel_verify_fehlt(backups, jetzt)
    alarme += hinweis_groesse_sprung(backups)
    if assets is not None:
        alarme += hinweis_verwaist(backups, assets, bekannte_vmids,
                                   proxmox=proxmox, jetzt=jetzt)
    return alarme


# ------------------------------------------------------- Zuordnung + Lauf
# EINE Fassung. Diese Datei hatte den Block zweimal -

# die zweite ueberschrieb die erste und war nicht committet.
def asset_fuer(backup, assets):
    """: Sicherung -> Asset. Reihenfolge wie im Auftrag.


    1. `kommentar` gegen den Namen (exakt, dann normalisiert)
    2. `gast` (`vm/101`) gegen die Proxmox-Kennung
    3. keine Zuordnung -> None. Der Alarm bleibt, nur ohne Asset-Bezug.
    """
    kommentar = str(backup.get("kommentar") or "").strip().lower()
    gast = str(backup.get("gast") or "").strip()
    if kommentar:
        for a in assets or []:
            name = str(a.get("hostname") or "").strip()
            if name and name.lower() == kommentar:
                return a
        for a in assets or []:
            name = str(a.get("hostname") or "").strip()
            if name and kommentar in name.lower():
                return a
    if gast:
        for a in assets or []:
            for feld in ("proxmox_vmid", "proxmox", "vmid", "asset_key", "ip"):
                if str(a.get(feld) or "").strip() == gast:
                    return a
    return None


def _bereits_gemeldet(client, regel_id, gast, stunden=RUHE_H):
    """/: dieselbe Regel fuer denselben Gast nur einmal.


    : GEMESSEN auf.117 - ein mit "erledigt" geschlossener Alarm war

    eine Minute spaeter wieder da, weil der Zustand (keine Sicherung fuer
    113) weiter besteht und der Filter nur OFFENE Dokumente sah. Jetzt
    zaehlt jedes Dokument der letzten 7 Tage, egal welcher Status: wer
    erledigt, hat sieben Tage Ruhe. Dauerhaft geht ueber PBS_AUSGENOMMEN.
    """
    seit = (_jetzt() - timedelta(days=RUHE_TAGE)).isoformat()
    try:
        if not gast:
            # Ohne Gast (Sammel-Hinweis) zaehlt nur Regel + Zeitfenster.
            r = client.search(index=ALERT_INDEX, body={
                "size": 1,
                "query": {"bool": {"must": [
                    {"match": {"rule": regel_id}},
                    {"range": {"@timestamp": {"gte": seit}}},
                ]}},
            })
            return r["hits"]["total"]["value"] > 0
        r = client.search(index=ALERT_INDEX, body={
            "size": 1,
            "query": {"bool": {"must": [
                {"term": {"rule_id": regel_id}},
                # GEMESSEN - `pbs_gast` ist im Mapping `text` mit

                # `.keyword`. Ein `term` auf das Textfeld trifft nie, weil
                # der Analysator den Wert zerlegt. Darum fand die Pruefung
                # NICHTS und der Alarm entstand alle 5 Minuten neu
                # (gemessen: 9 in 45 Minuten).
                {"term": {"pbs_gast.keyword": str(gast)}},
                # Status egal - das Zeitfenster oben entscheidet.

                {"match_all": {}},
            ]}},
        })
        return r["hits"]["total"]["value"] > 0
    except Exception:
        # Ein unbekannter Index ist kein Grund, gar nichts zu melden -
        # aber auch kein Grund, doppelt zu melden. Hier: einmal melden.
        return False


# GEMESSEN - das Alarmdokument trug `rule_id`, `severity: "hoch"`

# und `source: "pbs"`. Die Alarmliste liest aber `rule`, `rule_short`,
# `severity: high|medium|low`, `status: "open"` und `domain`. Ergebnis:
# kein Regelname und kein Geraet in der Liste.
SCHWERE_EN = {"hoch": "high", "mittel": "medium", "niedrig": "low",
              "info": "info"}
RULE_SHORT = {
    "pbs_job_fehlgeschlagen": "Sicherung fehlgeschlagen",
    "pbs_job_haengt": "Aufgabe haengt",
    "pbs_prune_gc_fehler": "Prune/GC fehlgeschlagen",
    "pbs_verify_fehler": "Verifikation fehlgeschlagen",
    "pbs_datastore_voll": "Datastore voll",
    "pbs_kein_lauf": "Keine Sicherung",
    "pbs_verify_fehlt": "Nie verifiziert",
    "pbs_groesse_sprung": "Groessensprung",
    "pbs_verwaist": "Sicherung ohne Geraet",
}


def _schreibe(client, alarm, asset):
    rid = alarm["regel_id"]
    sev = SCHWERE_EN.get(alarm["schwere"], "low")
    gast = alarm.get("gast")
    # Name fuer die Anzeige. Das Asset, sonst der Gast selbst -

    # ein Alarm ohne Namen ist wertlos.
    anzeige = ""
    if asset:
        anzeige = str(asset.get("hostname") or asset.get("ip") or "")
    if not anzeige:
        anzeige = str(gast or "")
    doc = {
        "@timestamp": _jetzt().isoformat(),
        # Das bestehende Schema (alerts_from_risk, alarme aus Findings)
        "rule": rid,
        "rule_short": RULE_SHORT.get(rid, rid),
        "rule_ids": [rid],
        "severity": sev,
        "level": sev,
        "status": "open",
        "domain": gast,
        "asset_name": anzeige or None,
        "title": alarm["text"][:200],
        "text": alarm["text"][:500],
        "source": "pbs",
        "risk_score": 0,
        "role": None,
        # Eigenes Feld fuer den Doppelalarm-Filter (bleibt).
        "pbs_gast": gast,
        "pbs_zeit": _zeit_iso(alarm.get("zeit")),
        "hinweis": alarm["schwere"] == "info",
    }
    if _alarmstufen is not None:
        _st = _alarmstufen.stufe(rid)
        doc["alarm_stufe"] = _st
        doc["alarmrelevant"] = bool(_alarmstufen.alarmrelevant(_st))
    if asset:
        doc["asset_id"] = asset.get("asset_key") or asset.get("_id")
        doc["asset_ip"] = asset.get("ip")
        doc["asset_name"] = str(asset.get("hostname") or anzeige)
    # stabile Kennung. Vorher legte jeder Lauf ein neues Dokument

    # an - derselbe Hinweis erschien im Verlauf immer wieder.
    kennung = f"{rid}:{gast or 'sammel'}"
    # Ein Mensch hat entschieden - das ueberlebt den naechsten Lauf.

    # Vorher schrieb jeder Lauf `status: open` und machte damit jedes
    # Schliessen und jedes "Fehlalarm" nach spaetestens fuenf Minuten
    # wieder rueckgaengig.
    if menschlich_geschlossen(client, kennung):
        return False
    # Bestehendes Dokument lesen: "acknowledged" ist eine Entscheidung des
    # Menschen und darf nicht bei jedem Lauf auf "open" zurueckfallen.
    # occurrences zaehlt die Laeufe, die diesen Alarm gesehen haben.
    try:
        d = client.get(index=ALERT_INDEX, id=kennung)
        alt = d.get("_source") or {}
    except Exception as e:
        if not _nicht_gefunden(e):
            print(f"[pbs-alarme] Alarm {kennung} nicht lesbar: {str(e)[:100]}",
                  flush=True)
            return False
        alt = {}
    if alt:
        if alt.get("whitelisted_by"):
            return False
        alt_status = str(alt.get("status") or "open")
        if alt_status in ("open", "acknowledged"):
            doc["status"] = alt_status
            for feld in ("status_changed_at", "status_changed_by",
                         "status_note"):
                if alt.get(feld) is not None:
                    doc[feld] = alt[feld]
        doc["occurrences"] = int(alt.get("occurrences") or 0) + 1
        doc["first_seen"] = (alt.get("first_seen") or alt.get("@timestamp")
                             or doc.get("@timestamp"))
        doc["last_seen"] = doc.get("@timestamp")
    else:
        doc["occurrences"] = 1
        doc["first_seen"] = doc.get("@timestamp")
        doc["last_seen"] = doc.get("@timestamp")
    client.index(index=ALERT_INDEX, id=kennung, body=doc, refresh=False)
    return True


def menschlich_geschlossen(client, kennung, index="ndr-alerts"):
    """True, wenn dieser Alarm noch gesperrt ist (Schliessen/Fehlalarm).

    : Die Ruhezeit betraegt sieben Tage. Vorher blockierte ein

    geschlossener Alarm seine feste Kennung fuer immer - er konnte nie
    wieder aufgehen. Jetzt entscheidet der Zeitpunkt der menschlichen
    Entscheidung (`status_changed_at`, sonst `@timestamp`).
    """
    try:
        d = client.get(index=index, id=kennung)
        s = d.get("_source") or {}
    except Exception:
        return False
    if s.get("whitelisted_by"):
        return True
    # "acknowledged" heisst nur "gesehen" - der Alarm bleibt offen und darf
    # weiter hochgezaehlt werden. Nur ein Abschluss zaehlt hier.
    if str(s.get("status") or "open") in ("open", "acknowledged"):
        return False
    zeit = s.get("status_changed_at") or s.get("@timestamp")
    t = _ts(zeit)
    if t and (_jetzt() - t) >= timedelta(days=RUHE_TAGE):
        # Ruhezeit vorbei - der naechste Lauf darf den Alarm neu schreiben.
        return False
    return True


def assets_laden(client):
    """Alle Assets mit den Feldern, die die Zuordnung braucht."""
    aus = []
    nach = None
    while True:
        body = {"size": 1000, "sort": [{"_id": "asc"}],
                "query": {"match_all": {}},
                "_source": ["hostname", "ip", "asset_key", "proxmox_vmid",
                            "vmid"]}
        if nach:
            body["search_after"] = nach
        r = client.search(index=ASSET_INDEX, body=body)
        seite = r["hits"]["hits"]
        for h in seite:
            d = dict(h.get("_source") or {})
            d["_id"] = h["_id"]
            d.setdefault("asset_key", h["_id"])
            aus.append(d)
        if len(seite) < 1000:
            break
        nach = seite[-1].get("sort")
        if not nach:
            break
    return aus


def rohdaten(client):
    """Die drei PBS-Indizes lesen. (backups, jobs, stores).

    : GEMESSEN - hier stand fuer alle drei Indizes `sort: zeit`. Die

    Aufgaben (`ndr-backup-jobs`) haben aber `start`, nicht `zeit`; die
    Abfrage kam als "No mapping found for [zeit]" zurueck, wurde
    verschluckt und die Job-Liste war immer leer. Damit stand
    "fehlgeschlagen (24 h)" dauerhaft auf 0. Jetzt je Index das eigene
    Feld - und wenn auch das fehlt, ohne Sortierung statt ohne Daten.
    """
    def alle(index, sortfeld="zeit", groesse=2000):
        koerper = [{"size": groesse, "query": {"match_all": {}},
                    "sort": [{sortfeld: "desc"}]},
                   {"size": groesse, "query": {"match_all": {}}}]
        for koerper_ in koerper:
            try:
                r = client.search(index=index, body=koerper_)
                return [h.get("_source") or {} for h in r["hits"]["hits"]]
            except Exception:
                continue
        return []

    return (alle(BACKUP_INDEX, "zeit"), alle(JOB_INDEX, "start"),
            alle(STORE_INDEX, "zeit"))


def _schliesse_ausgenommene(client, ausgenommen):
    """: offene "kein Lauf"-Alarme fuer absichtlich ungesicherte Gaeste zu."""

    for g in ausgenommen:
        try:
            client.update_by_query(index=ALERT_INDEX, body={
                "query": {"bool": {"filter": [
                    {"match": {"rule": "pbs_kein_lauf"}},
                    {"match": {"status": "open"}},
                    {"term": {"pbs_gast.keyword": g}}]}},
                "script": {"source": ("ctx._source.status = 'closed'; "
                                     "ctx._source.status_note = 'automatisch: Gast ist von der Sicherung ausgenommen'; "
                                     "ctx._source.closed_reason = 'automatisch: Gast ist von der Sicherung ausgenommen'; "
                                     "ctx._source.status_changed_by = 'pbs';")}},
                conflicts="proceed", refresh=True)
        except Exception as e:
            print(f"[pbs-alarme] ausgenommen {g}: {type(e).__name__}: {str(e)[:80]}",
                  flush=True)


def _schliesse_verwaist_erledigt(client, jetzt=None):
    """Offene pbs_verwaist schliessen, wenn die frische Liste keinen nennt."""
    jetzt = jetzt or _jetzt()
    try:
        client.update_by_query(index=ALERT_INDEX, body={
            "query": {"bool": {"filter": [
                {"match": {"rule": "pbs_verwaist"}},
                {"match": {"status": "open"}}]}},
            "script": {"source": ("ctx._source.status = 'closed'; "
                                 "ctx._source.status_note = 'automatisch: kein verwaister Gast in Proxmox'; "
                                 "ctx._source.closed_reason = 'automatisch: kein verwaister Gast in Proxmox'; "
                                 "ctx._source.status_changed_by = 'pbs'; "
                                 "ctx._source.status_changed_at = params.t;"),
                       "params": {"t": jetzt.isoformat()}}},
            conflicts="proceed", refresh=True)
    except Exception as e:
        print(f"[pbs-alarme] verwaist schliessen: {type(e).__name__}: {str(e)[:90]}",
              flush=True)


def _schliesse_altlasten(client, stunden=RUHE_H + 1):
    """: offene pbs_verwaist-Alarme von vor mehr als einem Tag schliessen.


    Der Sammel-Hinweis wird taeglich neu geschrieben; alte Exemplare bleiben
    sonst fuer immer offen (auf .117 waren es 21.894).
    """
    seit = (_jetzt() - timedelta(hours=stunden)).isoformat()
    try:
        client.update_by_query(index=ALERT_INDEX, body={
            "query": {"bool": {"filter": [
                {"match": {"rule": "pbs_verwaist"}},
                {"match": {"status": "open"}},
                {"range": {"@timestamp": {"lt": seit}}}]}},
            "script": {"source": ("ctx._source.status = 'closed'; "
                                 "ctx._source.status_note = 'automatisch: verwaiste Sicherung, Alter ueberschritten'; "
                                 "ctx._source.closed_reason = 'automatisch: verwaiste Sicherung, Alter ueberschritten'; "
                                 "ctx._source.status_changed_by = 'pbs';")}},
            conflicts="proceed", refresh=True)
        # alte "kein Lauf"-Alarme tragen den Kommentar als Gast

        # ("OpenClaw"). Neu ist die VMID ("113"). Die alten werden geschlossen,
        # sonst stehen beide Versionen nebeneinander.
        client.update_by_query(index=ALERT_INDEX, body={
            "query": {"bool": {
                "filter": [{"match": {"rule": "pbs_kein_lauf"}},
                           {"match": {"status": "open"}}],
                "must_not": [{"regexp": {"pbs_gast.keyword": "[0-9]+"}}]}},
            "script": {"source": ("ctx._source.status = 'closed'; "
                                 "ctx._source.status_note = 'automatisch: Altlast ohne VMID'; "
                                 "ctx._source.closed_reason = 'automatisch: Altlast ohne VMID'; "
                                 "ctx._source.status_changed_by = 'pbs';")}},
            conflicts="proceed", refresh=True)
    except Exception as e:
        print(f"[pbs-alarme] Altlasten: {type(e).__name__}: {str(e)[:100]}",
              flush=True)


def lauf(client, jetzt=None, schreiben=True, zustand_pfad=None):
    """: alles einsammeln, Alarme ableiten, ohne Doppel schreiben.


    Rueckgabe: {"alarme", "hinweise", "doppelt", "kachel"}.
    Ein leerer Index ist kein Fehler - die Kachel ist dann None.
    """
    jetzt = jetzt or _jetzt()
    backups, jobs, stores = rohdaten(client)
    if not backups and not jobs and not stores:
        #, Pruefpunkt 4: leerer Index -> keine Alarme, kein Fehler.

        print("[pbs-alarme] keine Daten - keine Alarme", flush=True)
        return {"alarme": 0, "hinweise": 0, "doppelt": 0, "kachel": None}

    assets = assets_laden(client)
    # alle Kennungen, nicht nur der Asset-Key.

    kennungen = set()
    for a in assets:
        for feld in ("asset_key", "hostname", "ip"):
            wert = str(a.get(feld) or "").strip().lower()
            if wert:
                kennungen.add(wert)
    bekannt, namen = _proxmox_karte(client, assets)
    pstand = proxmox_stand(client, jetzt)
    if pstand.get("frisch"):
        bekannt = set(pstand.get("vmids") or set())
        namen = dict(pstand.get("namen") or {})
    geloescht = set()
    if pstand.get("frisch"):
        jetzt_fehlt = _fehlende_vmids(pstand, backups or [])
        vorher_fehlt = _gast_state_laden(zustand_pfad)
        # Erst zwei vollstaendige Laeufe nacheinander: erst dann ist ein
        # Gast wirklich aus Proxmox geloescht, nicht nur ein Lesefehler.
        geloescht = jetzt_fehlt & vorher_fehlt
        if schreiben:
            _gast_state_speichern(jetzt_fehlt, zustand_pfad)
    elif schreiben:
        _gast_state_speichern(set(), zustand_pfad)
    ausgenommen = _ausgenommen()
    alarme = alle_alarme(backups, jobs, stores, kennungen, jetzt,
                         bekannte_vmids=bekannt, proxmox_namen=namen,
                         ausgenommen=ausgenommen, geloescht=geloescht,
                         proxmox=pstand)
    if schreiben and ausgenommen:
        _schliesse_ausgenommene(client, ausgenommen)
    k = kachel(backups, jobs, stores, jetzt)

    # Zuordnung je Gast einmal - aus der juengsten Sicherung.
    je_gast = {}
    for b in sorted(backups, key=lambda x: str(x.get("zeit") or "")):
        je_gast[_gast(b)] = b

    geschrieben = hinweise = doppelt = 0
    for a in alarme:
        gast = a.get("gast")
        offen_id = None
        if a.get("regel_id") == "pbs_kein_lauf" and gast:
            try:
                d = client.get(index=ALERT_INDEX, id=f"pbs_kein_lauf:{gast}")
                if str((d.get("_source") or {}).get("status") or "open") in ("open", "acknowledged"):
                    offen_id = f"pbs_kein_lauf:{gast}"
            except Exception:
                offen_id = None
        if not offen_id and _bereits_gemeldet(client, a["regel_id"], gast):
            doppelt += 1
            continue
        if not schreiben:
            continue
        try:
            _schreibe(client, a, asset_fuer(je_gast.get(gast) or {}, assets))
            if a["schwere"] == "info":
                hinweise += 1
            else:
                geschrieben += 1
        except Exception as e:
            print(f"[pbs-alarme] {a['regel_id']}/{gast}: {str(e)[:70]}",
                  flush=True)
    if schreiben:
        if pstand.get("frisch"):
            _schliesse_geloeschte(client, geloescht, jetzt)
            if not any(a.get("regel_id") == "pbs_verwaist" for a in alarme):
                _schliesse_verwaist_erledigt(client, jetzt)
        _schliesse_altlasten(client)
    try:
        client.indices.refresh(index=ALERT_INDEX)
    except Exception:
        pass

    print(f"[pbs-alarme] {geschrieben} Alarm(e), {hinweise} Hinweis(e), "
          f"{doppelt} schon gemeldet", flush=True)
    return {"alarme": geschrieben, "hinweise": hinweise,
            "doppelt": doppelt, "kachel": k}
