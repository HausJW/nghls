"""
nghls - Regelseite `/rules`


Zeigt die Regeln aus `rules/*.yaml`, ihren Zustand und lässt sie einzeln
abschalten. Kein Regel-Editor, kein Sigma-Import - das ist Phase 4.

ordnet die Seite nach der **Datenquelle** einer Regel (dns, flow,

syslog, host, assets, schwachstellen, system). Das ist die Angabe, die sagt,
ob eine Regel überhaupt Daten hat. Die Regel-Familie (netz/agent/system/
extern) steht zusätzlich als Marke in der Zeile.

Die Regeln selbst gehören Harry (`rules.py`); diese Seite liest nur und schreibt
genau einen Wert je Regel: `RULE_<ID>_ENABLED` in `data/settings.json`.
"""
import os
import urllib.parse

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

import eigene_regeln
import i18n
import rules as rules_mod
import settings

router = APIRouter()

templates = None
TZ = None

# Datenquellen in fester Reihenfolge. Was dazukommt, wird hinten

# angehängt; so ist die Summe immer die Zahl der Regeln.
QUELLEN = ("dns", "flow", "syslog", "host", "assets", "schwachstellen", "system")
# Diese Quellen wertet `findings.py` im allgemeinen Lauf aus.
AUSGEWERTETE_QUELLEN = {"dns", "flow", "syslog", "host"}
# Diese Regeln bringen ihre eigene Logik mit und lesen assets/schwachstellen
# selbst (siehe findings.lauf()).
EIGENE_LOGIK = {"new_asset", "neuer_offener_port"}


def init(app_templates, tz):
    global templates, TZ
    templates, TZ = app_templates, tz


def _flag(rule_id):
    return f"RULE_{str(rule_id).upper().replace('-', '_')}_ENABLED"


def _state(rule_id, regel=None):
    """aktiv/aus plus Herkunft der Entscheidung (Datei, Umgebung, Standard)."""
    aktiv = rules_mod.ist_aktiv(rule_id, regel)
    herkunft = settings.source(_flag(rule_id)) or "default"
    return aktiv, herkunft


def _quelle(regel):
    """Datenquelle einer Regel; fehlt sie, heisst die Gruppe „ohne"."""
    q = str((regel or {}).get("source") or "").strip().lower()
    return q or "ohne"


def _ausgewertet(regel, quelle=None):
    """Kann diese Regel hier überhaupt Treffer liefern?

    Sigma-Regeln vom Typ `match` mit bekannter Quelle werden ausgewertet -
    vom Scheduler (`findings.lauf` ueber `findings._regel_match`) - der
    fruehere OpenSearch-Zweig (`sigma_auswerter.py`) ist abgeschaltet. Nur
    unbekannte Typen oder Quellen tragen die Marke „nicht ausgewertet".
    """
    rid = str((regel or {}).get("id") or "")
    q = quelle if quelle is not None else _quelle(regel)
    # Sigma-Regeln vom Typ match laufen seit im Auswerter und

    # werden auch von findings.lauf() ausgewertet - die alte Marke war falsch.
    if rid.startswith("sigma_"):
        return (str((regel or {}).get("type") or "") == "match"
                and q in AUSGEWERTETE_QUELLEN)
    return q in AUSGEWERTETE_QUELLEN or rid in EIGENE_LOGIK


def _haystack(row):
    teile = [row["id"], row["title"], row["quelle"], row["familie"],
             row["sigma_id"], row["type"]]
    teile += [str(m) for m in (row["mitre"] or [])]
    return " ".join(str(t) for t in teile if t).lower()


def _eigene_rows():
    """Regeln aus data/eigene-regeln.yaml als Zeilen der Regelseite.

    Der Bauer legt sie in der Datenablage ab; der Collector wertet

    sie ueber sofort.py aus. Ohne diese Zeilen standen sie nur als Zahl im
    Kopf und waren auf /rules nicht zu sehen.
    """
    rows = []
    try:
        eigene = eigene_regeln.eigene()
    except Exception:
        eigene = []
    for e in eigene:
        rid = str(e.get("id") or "").strip()
        if not rid:
            continue
        sev = str(e.get("severity") or "medium").lower()
        fw = e.get("fenster_s")
        try:
            sek = int(fw)
            fenster = (f"{sek // 60} min" if sek % 60 == 0
                       else f"{sek} s")
        except (TypeError, ValueError):
            fenster = str(fw or "")
        rows.append({
            "id": rid,
            "title": e.get("titel") or e.get("name") or rid,
            "level": sev,
            "level_de": {"critical": "kritisch", "high": "hoch",
                         "medium": "mittel", "low": "niedrig",
                         "info": "info"}.get(sev, sev),
            "weight": None,
            "type": "threshold",
            "window": fenster,
            "mitre": [],
            "status": "aktiv",
            "datei": "data/eigene-regeln.yaml",
            "aktiv": True,
            "herkunft": "custom",
            "familie": "netz",
            "quelle": "syslog",
            "ausgewertet": True,
            "author": "",
            "sigma_id": "",
            "license": "",
            "unterdrueckt": 0,
            "custom": True,
        })
    return rows


def build(sel_familie="", q=""):
    regeln, probleme = rules_mod.alle()
    # kein Roh-Dict in der Oberfläche.

    sauber = []
    for p in probleme or []:
        if isinstance(p, dict):
            meldungen = p.get("probleme") or p.get("meldung") or []
            if isinstance(meldungen, str):
                meldungen = [meldungen]
            sauber.append({
                "datei": p.get("datei") or "Regeldatei",
                "meldung": "; ".join(str(m) for m in meldungen) or "unbekannt",
            })
        else:
            sauber.append({"datei": "Regeldatei", "meldung": str(p)})
    probleme = sauber
    try:
        import findings
        letzter = findings.letzter_lauf()
    except Exception:
        letzter = {"unterdrueckt": 0, "pro_regel": {}, "ts": None}
    pro_regel = letzter.get("pro_regel") or {}
    rows = []
    for r in regeln:
        rid = r.get("id")
        aktiv, herkunft = _state(rid, r)
        quelle = _quelle(r)
        status = r.get("status")
        rows.append({
            "id": rid,
            "title": r.get("title") or rid,
            "level": r.get("level") or "",
            "level_de": {"critical": "kritisch", "high": "hoch",
                         "medium": "mittel", "low": "niedrig",
                         "info": "info"}.get(
                             str(r.get("level") or "").lower(),
                             str(r.get("level") or "")),
            "weight": r.get("weight"),
            "type": r.get("type") or "",
            "window": r.get("window"),
            "mitre": r.get("mitre") or [],
            "status": status,
            "datei": r.get("datei"),
            "aktiv": aktiv,
            "herkunft": herkunft,
            "familie": r.get("familie") or "unbekannt",
            # Datenquelle als Ordnung, Familie als Marke.

            "quelle": quelle,
            "ausgewertet": status != "kaputt" and _ausgewertet(r, quelle),
            # Herkunft importierter Regeln bleibt sichtbar.

            "author": r.get("author") or "",
            "sigma_id": r.get("sigma_id") or "",
            "license": r.get("license") or "",
            "unterdrueckt": (pro_regel.get(rid).get("unterdrueckt", 0)
                             if isinstance(pro_regel.get(rid), dict)
                             else int(pro_regel.get(rid) or 0)),
        })

    # eigene Regeln aus data/eigene-regeln.yaml erscheinen in der

    # Liste wie die mitgelieferten. Schalter haben sie nicht (der Motor
    # liest die Datei direkt).
    rows.extend(_eigene_rows())

    counts = {
        "gesamt": len(rows),
        "aktiv": sum(1 for r in rows if r["aktiv"] and r["status"] != "kaputt"),
        "aus": sum(1 for r in rows if not r["aktiv"] and r["status"] != "kaputt"),
        "kaputt": sum(1 for r in rows if r["status"] == "kaputt"),
        "ausgewertet": sum(1 for r in rows if r["ausgewertet"]),
        "nicht_ausgewertet": sum(1 for r in rows
                                 if not r["ausgewertet"]
                                 and r["status"] != "kaputt"),
    }

    # Erst filtern, dann gruppieren - die Kopfzahlen bleiben die Summe

    # aller Regeln, die Gruppen zeigen den gefilterten Ausschnitt.
    familien_count = {}
    for r in rows:
        familien_count[r["quelle"]] = familien_count.get(r["quelle"], 0) + 1
    familien = [k for k in QUELLEN if k in familien_count]
    familien += sorted(k for k in familien_count
                       if k not in QUELLEN and k != "ohne")
    if "ohne" in familien_count:
        familien.append("ohne")

    nq = str(q or "").strip().lower()
    if nq:
        rows = [r for r in rows if nq in _haystack(r)]
    if sel_familie:
        rows = [r for r in rows if r["quelle"] == sel_familie]

    # Nach Schwere sortiert, kaputte nach oben - die müssen auffallen.
    rang = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    rows.sort(key=lambda x: (x["status"] != "kaputt", rang.get(x["level"], 9),
                             str(x["title"])))

    gruppen = []
    for key in familien:
        if sel_familie and key != sel_familie:
            continue
        drin = [x for x in rows if x["quelle"] == key]
        gruppen.append({
            "key": key,
            "name": i18n.t(f"quelle.{key}", default=key),
            "rows": drin,
            "count": len(drin),
            "ausgewertet": sum(1 for x in drin if x["ausgewertet"]),
        })

    return {"rows": rows, "probleme": probleme, "counts": counts,
            "counts_gefiltert": len(rows), "gruppen": gruppen,
            "familien": familien, "familien_count": familien_count,
            "sel_familie": sel_familie or "", "q": str(q or ""),
            "unterdrueckt": letzter.get("unterdrueckt", 0),
            "letzter_lauf": letzter.get("ts")}


def _set(rule_id, aktiv):
    if rules_mod.finde(rule_id) is None:
        return False, "unbekannte Regel"
    settings.file_set(_flag(rule_id), "true" if aktiv else "false")
    return True, ""


@router.get("/rules", response_class=HTMLResponse)
def rules_page(request: Request, familie: str = "", q: str = ""):
    try:
        fam = str(familie or "").strip().lower()
        data = build(sel_familie=fam, q=q)
        return templates.TemplateResponse("rules.html",
                                          {"request": request, "r": data,
                                           "sel_familie": fam,
                                           # Bauer fuer eigene Regeln

                                           "eigene": eigene_regeln.eigene(),
                                           "opt": eigene_regeln.optionen()})
    except Exception as e:
        return HTMLResponse("<h1>Regeln nicht verfügbar</h1><p>"
                            + str(e)[:120] + "</p>", status_code=503)


def _ref(q):
    """YAML liest `- https://…` als Abbildung {https: //…} - wieder zur URL machen."""
    if isinstance(q, dict):
        for k, v in q.items():
            return f"{k}:{v}" if str(v).startswith("//") else f"{k}{v}"
        return ""
    return str(q)


def _detail(rule_id):
    """Eine Regel mit allem, was in der YAML steht - für die Detailseite."""
    regeln, _ = rules_mod.alle()
    treffer = next((r for r in regeln if str(r.get("id")) == rule_id), None)
    if not treffer:
        return None
    r = dict(treffer)
    aktiv, herkunft = _state(r.get("id"), r)
    quelle = _quelle(r)
    r.update({
        "aktiv": aktiv,
        "herkunft": herkunft,
        "quelle": quelle,
        "level_de": {"critical": "kritisch", "high": "hoch", "medium": "mittel",
                     "low": "niedrig", "info": "info"}.get(
                         str(r.get("level") or "").lower(), str(r.get("level") or "")),
        "ausgewertet": r.get("status") != "kaputt" and _ausgewertet(r, quelle),
        "mitre": r.get("mitre") or [],
        "references": [_ref(q) for q in (r.get("references") or [])],
    })
    # Die YAML selbst zeigen - hilfreich beim Prüfen einer Regel.
    try:
        pfad = os.path.join(rules_mod.RULES_DIR, str(r.get("datei") or ""))
        with open(pfad, encoding="utf-8") as f:
            r["datei_text"] = f.read(20000)
    except Exception:
        r["datei_text"] = ""
    return r


@router.get("/rules/{rule_id}", response_class=HTMLResponse)
def rule_detail(request: Request, rule_id: str):
    try:
        r = _detail(rule_id)
        if not r:
            return HTMLResponse("<h1>Regel nicht gefunden</h1>"
                                "<p><a href=\"/rules\">zurück</a></p>",
                                status_code=404)
        return templates.TemplateResponse("rule_detail.html",
                                          {"request": request, "r": r})
    except Exception as e:
        return HTMLResponse("<h1>Regel nicht verfügbar</h1><p>"
                            + str(e)[:120] + "</p>", status_code=503)


@router.get("/rules/optionen")
def rules_optionen():
    """: was im Formular zur Auswahl steht - aus dem echten Bestand."""

    try:
        return JSONResponse(eigene_regeln.optionen())
    except Exception as e:
        return JSONResponse({"fehler": str(e)[:120]}, status_code=503)


@router.post("/rules/trockenlauf")
def rules_trockenlauf(quelle: str = Form(""), feld: str = Form(""),
                      wert: str = Form(""), op: str = Form("gleich"),
                      gruppe: str = Form("client_mac"),
                      fenster_min: int = Form(10)):
    """: zaehlen, bevor gespeichert wird."""

    erg = eigene_regeln.trockenlauf(quelle, feld, wert, op, gruppe,
                                    max(fenster_min, 1) * 60)
    if not erg.get("ok"):
        return JSONResponse({"ok": False,
                             "fehler": erg.get("fehler") or "Abfrage fehlte"},
                            status_code=503)
    return JSONResponse(erg)


@router.post("/rules/neu")
def rules_neu(name: str = Form(...), quelle: str = Form(""),
              feld: str = Form(""), wert: str = Form(""),
              op: str = Form("gleich"), gruppe: str = Form("client_mac"),
              schwelle: int = Form(10), fenster_min: int = Form(10),
              ruhe_min: int = Form(60), severity: str = Form("medium")):
    ok, text = eigene_regeln.speichern(
        name, quelle, feld, wert, op, gruppe, schwelle, fenster_min,
        ruhe_min, severity)
    if not ok:
        return RedirectResponse(
            url=f"/rules?fehler={urllib.parse.quote(str(text))}",
            status_code=303)
    return RedirectResponse(url=f"/rules?neu={text}", status_code=303)


@router.post("/rules/toggle")
def rules_toggle(rule_id: str = Form(...), enabled: str = Form("0")):
    # Fehler aus _set nicht verschlucken.

    ok, grund = _set(rule_id, str(enabled).strip() in ("1", "true", "on",
                                                       "yes"))
    if not ok:
        return RedirectResponse(
            url=f"/rules?fehler={urllib.parse.quote(str(grund))}",
            status_code=303)
    return RedirectResponse(url=f"/rules?toggled={rule_id}", status_code=303)


@router.patch("/api/rules/{rule_id}")
async def api_rule_toggle(rule_id: str, request: Request):
    """Dieselbe Aktion wie der Schalter auf der Seite, für Skripte."""
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    ok, grund = _set(rule_id, bool(payload.get("enabled")))
    if not ok:
        return JSONResponse({"ok": False, "error": grund}, status_code=404)
    aktiv, herkunft = _state(rule_id)
    return {"ok": True, "rule_id": rule_id, "enabled": aktiv,
            "source": herkunft, "restart_required": False}
