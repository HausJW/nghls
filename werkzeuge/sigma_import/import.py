#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": SigmaHQ-Regeln in unser Regelformat übersetzen - offline.


Aufruf (auf dem Entwicklungsrechner, NICHT im Container):

    python3 werkzeuge/sigma_import/import.py \
        --sigma-pfad /pfad/zu/sigma --commit <hash> \
        --ziel ui/rules --dry-run

Ohne `--dry-run` werden die Regeln geschrieben. Mit `--messen http://localhost:9200`
wird jede Regel gegen die letzten sieben Tage `ndr-host` gezählt; das Ergebnis
landet als `gemessen:` in der Datei, und `enabled` folgt der Auftragsregel:

    <= 20 Treffer  -> enabled: true
    >  20 Treffer  -> enabled: false
    0 Treffer      -> enabled: true

Keine Netzwerkzugriffe im Werkzeug (außer der Messung gegen den angegebenen
OpenSearch). Keine Abhängigkeit zur Laufzeit.
"""
import argparse
import json
import os
import re
import sys
import urllib.request
import uuid

import yaml

HIER = os.path.dirname(os.path.abspath(__file__))
TERM = re.compile(r"(?P<feld>[a-z_]+):(?P<wert>\([^)]*\)|/[^/]+/)")

# MITRE-Technik aus den Sigma-Tags. Taktik-Tags (attack.execution)

# sind keine Technik und werden nicht uebernommen.
TECHNIK = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


def _techniken(regel):
    """Sortierte Technik-IDs einer Sigma-Regel (`T1059.001`)."""
    return sorted({
        m.group(1).upper()
        for tag in (regel.get("tags") or [])
        if (m := TECHNIK.match(str(tag)))
    })


def lade_pipeline(pfad=None):
    with open(pfad or os.path.join(HIER, "pipeline.yml"), encoding="utf-8") as fh:
        return yaml.safe_load(fh)


# ---------------------------------------------------------------- Ausdruck
def _split_top(expr, op):
    """Oberste Ebene nach ` op ` trennen (Klammern zählen)."""
    teile, tiefe, start = [], 0, 0
    i = 0
    while i < len(expr):
        c = expr[i]
        if c == "(":
            tiefe += 1
        elif c == ")":
            tiefe -= 1
        elif tiefe == 0 and expr.startswith(f" {op} ", i):
            teile.append(expr[start:i])
            start = i + len(op) + 2
            i = start
            continue
        i += 1
    teile.append(expr[start:])
    return teile


def _feld_token(feld, wert, mods):
    """Sigma-Feldwert -> unser Token `feld:(muster)` oder `feld:/regex/`."""
    if "re" in mods:
        # -3: GEMESSEN - ein `/` im Muster beendet `feld:/muster/`

        # vorzeitig. Das Muster wird darum als `\/` geschrieben; der
        # Auswerter liest es als Slash.
        return f"{feld}:/{str(wert).replace('/', chr(92) + '/')}/"
    if "contains" in mods:
        return f"{feld}:({wert})" if "*" in wert else f"{feld}:(*{wert}*)"
    if "startswith" in mods:
        return f"{feld}:({wert}*)"
    if "endswith" in mods:
        return f"{feld}:({wert})" if wert.startswith("*") else f"{feld}:(*{wert})"
    return f"{feld}:({wert})"


def _auswahl(auswahl, felder, mods):
    """Eine Sigma-Selection -> Ausdruck. None = nicht abbildbar."""
    if isinstance(auswahl, list):
        teile = []
        for teil in auswahl:
            e = _auswahl(teil, felder, mods)
            if e is None:
                return None
            teile.append(e)
        return "(" + " OR ".join(teile) + ")" if teile else None
    if not isinstance(auswahl, dict):
        return None
    und = []
    for schluessel, wert in auswahl.items():
        teile = str(schluessel).split("|")
        feld = teile[0].strip().lower()
        if feld not in felder:
            return None
        fmods = [t for t in teile[1:] if t != "all"]
        if any(m not in mods for m in fmods):
            return None
        if "all" in teile[1:] and not isinstance(wert, list):
            wert = [wert]
        werte = wert if isinstance(wert, list) else [wert]
        tokens = [_feld_token(felder[feld], str(w), fmods) for w in werte]
        if not tokens:
            return None
        if len(tokens) > 1:
            # -1: GEMESSEN - `CommandLine|contains|all: [powershell,

            # encodedcommand]` heisst "BEIDE muessen zutreffen". Hier stand
            # ein OR: eine Regel, die nur einen der Werte verlangt, faengt
            # jedes powershell und jedes encodedcommand.
            # `all` -> AND, eine Werteliste ohne `all` -> OR.
            if "all" in teile[1:]:
                und.append("(" + " AND ".join(tokens) + ")")
            else:
                und.append("(" + " OR ".join(tokens) + ")")
        else:
            und.append(tokens[0])
    return " AND ".join(und) if und else None


def _bedingung(cond, ausdruecke):
    """Sigma-Condition -> unser Ausdruck. None = nicht abbildbar.

    Unterstuetzt `A and B`, `A or B`, `A and not B`, `1 of sel*`, `all of sel*`
    - auch mitten in der Bedingung. Klammern werden mitgenommen.
    """
    cond = " ".join(str(cond or "").split())
    if not cond:
        return None
    worte = cond.split()
    out, i = [], 0
    while i < len(worte):
        w = worte[i]
        up = w.upper()
        if up in ("AND", "OR", "NOT"):
            out.append(up)
            i += 1
            continue
        if up in ("1", "ALL") and i + 2 < len(worte)                 and worte[i + 1].lower() == "of":
            art, muster = up, worte[i + 2]
            keys = [k for k in ausdruecke
                    if (k.startswith(muster[:-1]) if muster.endswith("*")
                        else k == muster)]
            if not keys:
                return None
            teile = [f"({ausdruecke[k]})" for k in keys]
            out.append("(" + (" OR " if art == "1" else " AND ").join(teile) + ")")
            i += 3
            continue
        if w in ausdruecke:
            out.append("(" + ausdruecke[w] + ")")
            i += 1
            continue
        # Klammern direkt am Namen
        if w.startswith("(") or w.endswith(")"):
            nackt = w.strip("()")
            if nackt in ausdruecke:
                out.append(("(" if w.startswith("(") else "") +
                           "(" + ausdruecke[nackt] + ")" +
                           (")" if w.endswith(")") else ""))
                i += 1
                continue
            if nackt.upper() in ("AND", "OR", "NOT"):
                out.append(("(" if w.startswith("(") else "") +
                           nackt.upper() +
                           (")" if w.endswith(")") else ""))
                i += 1
                continue
        return None
    return " ".join(out)


def _os_art(regel, unter=""):
    """: Sigma-Logsource -> Betriebssystem.


    Ohne diese Angabe liefen Linux-Regeln (ufw, systemd) gegen Windows-
    Ereignisse und umgekehrt - gemessen 11.12.: "UFW Disable Attempt" auf
    einem Windows-PC, "Suspicious PowerShell" auf /sbin/launchd.
    """
    ls = regel.get("logsource") or {}
    prod = str(ls.get("product") or "").strip().lower()
    if prod in ("windows", "linux", "macos"):
        return prod
    u = str(unter or "").lower()
    for k in ("windows", "linux", "macos", "darwin"):
        if k in u:
            return "macos" if k == "darwin" else k
    if "linux" in str(regel.get("title") or "").lower():
        return "linux"
    return None


def uebersetze(regel, pipe, unter=""):
    det = regel.get("detection") or {}
    if not isinstance(det, dict):
        return None, "keine detection"
    sigma_felder = {str(v).lower(): k for k, v in pipe["felder"].items()}
    ausdruecke = {}
    for name, auswahl in det.items():
        if name == "condition":
            continue
        ausdruck = _auswahl(auswahl, sigma_felder, pipe["modifikatoren"])
        if ausdruck is None:
            return None, f"Auswahl '{name}' braucht unbekannte Felder"
        ausdruecke[name] = ausdruck
    cond = det.get("condition")
    if isinstance(cond, list):
        cond = " OR ".join(f"({c})" for c in cond)
    query = _bedingung(cond, ausdruecke)
    if not query:
        return None, f"Bedingung nicht abbildbar: {cond!r}"

    stufe = pipe.get("schwere", {}).get(
        str(regel.get("level") or "medium").lower(),
        {"level": "medium", "weight": 12})
    sid = str(regel.get("id") or uuid.uuid4())
    text = " ".join(str(regel.get("description") or regel.get("title") or "").split())
    return {
        "id": "sigma_" + re.sub(r"[^a-z0-9_]", "_", sid.lower())[:40],
        "familie": "extern",
        "title": " ".join(str(regel.get("title") or sid).split())[:160],
        "level": stufe["level"],
        "weight": stufe["weight"],
        "type": "match",
        "mitre": _techniken(regel),
        "source": "host",
        "query": query,
        "aktion": "process_start",
        "group_by": ["asset_id"],
        "max_per_day": 1,
        "sigma_id": sid,
        "sigma_commit": None,
        "author": str(regel.get("author") or "unbekannt")[:160],
        "license": "DRL-1.1",
        "references": [str(r) for r in (regel.get("references") or [])][:5],
        "text": text[:400],
        "enabled": True,
        "os": _os_art(regel, unter),
    }, None


# ---------------------------------------------------------------- Schreiben
def _yaml_text(r):
    """-2: GEMESSEN - title, query, author und text standen roh hinter

    dem Doppelpunkt. Ein `:` im Titel, ein `#`, `{`, `[` oder ein
    Zeilenumbruch machte die Datei ungueltig oder veraenderte den Wert.

    Jetzt ueber yaml.safe_dump: der Schreiber setzt die Quotes richtig.
    Die Schluesselreihenfolge bleibt, weil sie beim Lesen nichts
    entscheidet - was zaehlt ist, dass der Wert unveraendert zurueckkommt.
    """
    doc = {
        "id": r["id"],
        "familie": r["familie"],
        "title": r["title"],
        "level": r["level"],
        "weight": r["weight"],
    }
    if r.get("mitre"):
        doc["mitre"] = list(r["mitre"])
    doc["type"] = "match"
    doc["source"] = "host"
    doc["query"] = r["query"]
    doc["when"] = {"action": r.get("aktion") or "process_start"}
    # Betriebssystem mitnehmen, sonst laufen Linux-Regeln gegen

    # Windows-Ereignisse (und umgekehrt).
    if r.get("os"):
        doc["os"] = r["os"]
    doc["group_by"] = list(r["group_by"])
    doc["max_per_day"] = r["max_per_day"]
    doc["sigma_id"] = r["sigma_id"]
    doc["sigma_commit"] = r["sigma_commit"]
    doc["author"] = r["author"]
    doc["license"] = "DRL-1.1"
    doc["enabled"] = bool(r["enabled"])
    doc["gemessen"] = r.get("gemessen", 0)
    doc["text"] = r["text"]
    if r.get("references"):
        doc["references"] = list(r["references"])
    return yaml.safe_dump(doc, allow_unicode=True, sort_keys=False,
                          default_flow_style=False, width=4096)


# ---------------------------------------------------------------- Messen
def _es_query(expr):
    expr = expr.strip()
    if expr.startswith("(") and expr.endswith(")"):
        return _es_query(expr[1:-1])
    ors = _split_top(expr, "OR")
    if len(ors) > 1:
        return {"bool": {"should": [_es_query(t) for t in ors],
                         "minimum_should_match": 1}}
    ands = _split_top(expr, "AND")
    if len(ands) > 1:
        return {"bool": {"must": [_es_query(t) for t in ands]}}
    if expr.upper().startswith("NOT "):
        return {"bool": {"must_not": [_es_query(expr[4:])]}}
    m = TERM.fullmatch(expr)
    if not m:
        return {"match_none": {}}
    feld, wert = m.group("feld"), m.group("wert")
    if wert.startswith("/"):
        return {"regexp": {feld + ".keyword": wert[1:-1]}}
    w = wert[1:-1]
    if not (w.startswith("*") or w.endswith("*")):
        w = "*" + w + "*"
    return {"wildcard": {feld + ".keyword": {"value": w,
                                             "case_insensitive": True}}}


def _os_count(url, index, query, tage):
    body = {"query": {"bool": {"filter": [
        {"range": {"@timestamp": {"gte": f"now-{tage}d"}}}, query]}}}
    req = urllib.request.Request(
        f"{url.rstrip('/')}/{index}/_count",
        data=json.dumps(body).encode(),
        headers={"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as fh:
        return json.load(fh)["count"]


# ---------------------------------------------------------------- Haupt
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sigma-pfad", required=True)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--ziel", default="ui/rules")
    ap.add_argument("--pipeline", default=None)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--messen", default="")
    ap.add_argument("--tage", type=int, default=7)
    ap.add_argument("--max-dateien", type=int, default=0)
    a = ap.parse_args()

    pipe = lade_pipeline(a.pipeline)
    ok, raus = [], []
    # -5: GEMESSEN - `--max-dateien` wurde erst beim Schreiben

    # geprueft. Gelesen und uebersetzt wurde alles: bei 1.265 Dateien die
    # ganze Arbeit, um dann drei zu schreiben.
    # Jetzt bricht die Leseschleife ab, sobald das Limit erreicht ist.
    gelesen = 0
    for unter in pipe["verzeichnisse"]:
        if a.max_dateien and gelesen >= a.max_dateien:
            break
        basis = os.path.join(a.sigma_pfad, unter)
        if not os.path.isdir(basis):
            continue
        for name in sorted(os.listdir(basis)):
            if a.max_dateien and gelesen >= a.max_dateien:
                break
            if not name.endswith((".yml", ".yaml")):
                continue
            gelesen += 1
            pfad = os.path.join(basis, name)
            try:
                with open(pfad, encoding="utf-8") as fh:
                    roh = yaml.safe_load(fh)
            except Exception as e:
                raus.append((name, f"YAML kaputt: {e}"))
                continue
            if not isinstance(roh, dict):
                continue
            regel, grund = uebersetze(roh, pipe, unter)
            if regel is not None:
                # Die Aktion folgt der Quelle, nicht einer

                # Zweiteilung. Gemessen 01.12.: `file_event` fiel auf
                # `process_start` - der Auswerter haette 250 Datei-Regeln
                # gegen Prozessstarts geprueft, wo sie nie greifen.
                kat = str((roh.get("logsource") or {}).get("category") or "")
                if kat == "network_connection" or "network_connection" in unter:
                    regel["aktion"] = "network_connect"
                elif kat in ("file_event", "file_change", "file_delete",
                             "file_rename", "file_access"):
                    regel["aktion"] = "file_create"
                else:
                    regel["aktion"] = "process_start"
            if regel is None:
                raus.append((name, grund))
                continue
            regel["sigma_commit"] = a.commit
            ok.append(regel)

    if a.messen:
        for r in ok:
            try:
                r["gemessen"] = _os_count(a.messen, "ndr-host",
                                          _es_query(r["query"]), a.tage)
            except Exception as e:
                r["gemessen"] = -1
                print(f"[messen] {r['id']}: {e}", file=sys.stderr)
            r["enabled"] = (0 <= r["gemessen"] <= 20)

    print(f"gelesen: {len(ok) + len(raus)} · nutzbar: {len(ok)} · "
          f"aussortiert: {len(raus)}")
    for name, grund in raus[:40]:
        print(f"  RAUS {name}: {grund}")
    if a.dry_run:
        for r in ok[:60]:
            print(f"  OK   {r['id']}  {r['query']}")
        return

    os.makedirs(a.ziel, exist_ok=True)
    n = 0
    for r in ok:
        if a.max_dateien and n >= a.max_dateien:
            break
        with open(os.path.join(a.ziel, r["id"] + ".yaml"), "w",
                  encoding="utf-8", newline="\n") as fh:
            fh.write(_yaml_text(r))
        n += 1
    print(f"geschrieben: {n} Regeln nach {a.ziel}")


if __name__ == "__main__":
    main()
