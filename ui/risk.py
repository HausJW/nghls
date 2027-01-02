# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Risikokonto je Asset - nach Datenmodell.md §2.


    risk(asset, t) = Σ  weight_i × 0.5 ^ ((t − ts_i) / H)

H = 72 h (konfigurierbar). Deckel je Regel und Asset je 24 h: hoechstens
3 × weight derselben Regel - eine lautstarke Regel darf das Konto nicht allein
fuellen.

Der Score, den ein Mensch sieht, ist `points`, keine Prozentzahl. "47 Punkte"
ist ehrlicher als "47 von 100".

Was dieses Modul NICHT macht: Alarme erzeugen. Alarme entstehen in.

"""
import math
import os
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from opensearchpy import OpenSearch

import settings
from schwachstellen import LIST_CLOSED

try:
    from kern import geraete as kern_geraete
except ImportError:  # Repo-Lauf: ui/ ist sys.path, kern/ liegt daneben
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from kern import geraete as kern_geraete

client: OpenSearch = None
RISK_INDEX = "ndr-risk"
FINDING_INDEX = "ndr-findings"
ASSET_INDEX = "ndr-assets"

# eine Tuer, die wirklich offen ist, wiegt schwerer als jeder Einzelbefund.

EXPOSITION_PUNKTE = 15.0

SCHWACHSTELLEN_INDEX = "ndr-schwachstellen"

# Masse muss zaehlen. 442 Befunde mit je 0,02 Punkten ergeben nichts,

# deshalb eine gesaettigte Kurve statt der Summe der Einzelgewichte -
# 10 offene CVEs -> 4,5; 50 -> 15,8; 442 -> knapp 25.
CVE_MAX_PUNKTE = 25.0
CVE_SAETTIGUNG_K = 50.0
# Ein KEV-Treffer heisst "wird ausgenutzt", nicht "koennte": fester Beitrag,
# einmal je Asset, nicht je CVE. Eigener Deckel, eigener Satz.
KEV_PUNKTE = 25.0

_CVE_SCHLUESSEL = ("schwachstellen_cve", "kev_ausgenutzt")

RISK_MAPPING = {
    "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
    "mappings": {"properties": {
        "asset_id": {"type": "keyword"},
        "ts": {"type": "date"},
        "points": {"type": "float"},
        "level": {"type": "keyword"},
        "finding_count": {"type": "integer"},
        "top_contributors": {"type": "object", "enabled": False},
        "profile_maturity_days": {"type": "float"},
    }},
}

# Schwellen je Rolle (Datenmodell §3), konfigurierbar
SCHWELLEN_DEFAULT = {
    "server": 40, "hypervisor": 40, "nas": 40, "firewall": 40,
    "client": 50, "workstation": 50, "laptop": 50, "mobile": 50, "phone": 50,
    "iot": 45, "speaker": 45, "appliance": 45, "camera": 45, "printer": 45,
    "wallbox": 45,
    "unknown": 60,
}


def halbwertszeit():
    return float(settings.get("RISK_HALF_LIFE_H") or 72)


def deckel_faktor():
    return float(settings.get("RISK_CAP_FACTOR") or 3)


# Rollen werden auf vier Klassen abgebildet, damit vier Einstellungen genügen.
# Die Werte der Klassen sind mit den bisherigen Rollen-Defaults identisch.
ROLLENKLASSE = {
    "server": "server", "hypervisor": "server", "nas": "server",
    "firewall": "server", "resolver": "server", "switch": "server",
    "client": "client", "workstation": "client", "laptop": "client",
    "mobile": "client", "phone": "client", "tablet": "client",
    "iot": "iot", "speaker": "iot", "appliance": "iot", "camera": "iot",
    "printer": "iot", "wallbox": "iot", "light": "iot", "sensor": "iot",
    "meter": "iot", "tv": "iot", "display": "iot", "scanner": "iot",
    "shutter": "iot", "heating": "iot", "solar": "iot",
    # die Gruppen selbst sind auch Rollen - wer sie von Hand setzt,

    # landet in derselben Klasse wie die Feinrollen dahinter.
    "netzwerk": "server", "kamera": "iot", "konsole": "iot",
}


def schwelle(role):
    """Schwelle je Rollenklasse (server/client/iot/unknown)."""
    r = (role or "").lower()
    klasse = ROLLENKLASSE.get(r, "unknown")
    wert = settings.get(f"RISK_THRESHOLD_{klasse.upper()}")
    if wert is not None:
        return float(wert)
    # Rückfall: rollengenauer Name, falls jemand RISK_THRESHOLD_HYPERVISOR setzt.
    if r:
        wert = settings.get(f"RISK_THRESHOLD_{r.upper().replace('-', '_')}")
        if wert is not None:
            return float(wert)
    return SCHWELLEN_DEFAULT.get(r, SCHWELLEN_DEFAULT["unknown"])


def level(points, role):
    """Stufe aus Punkten und Schwelle. Kein Prozentwert."""
    s = schwelle(role)
    if points >= s * 1.5:
        return "hoch"
    if points >= s:
        return "warn"
    if points >= s * 0.5:
        return "achtung"
    return "ruhig"


def _jetzt():
    return datetime.now(timezone.utc)


def _seiten(index, body, size=1000, max_seiten=200):
    """: alle Treffer über search_after, nicht die ersten N."""

    out = []
    after = None
    koerper = dict(body)
    koerper["size"] = size
    for _ in range(max_seiten):
        if after is not None:
            koerper["search_after"] = after
        r = client.search(index=index, body=koerper)
        hits = r["hits"]["hits"]
        out.extend(h["_source"] for h in hits)
        if len(hits) < size:
            break
        after = hits[-1].get("sort")
        if after is None:
            break
    return out


def _alle_docs(index, body, size=1000, max_docs=200000, c=None):
    """: Seiten über from/size, wenn es keinen Sortierschlüssel gibt."""

    c = c or client
    out = []
    start = 0
    while start < max_docs:
        koerper = dict(body)
        koerper["size"] = size
        koerper["from"] = start
        r = c.search(index=index, body=koerper)
        hits = r["hits"]["hits"]
        out.extend(h["_source"] for h in hits)
        if len(hits) < size:
            break
        start += size
    return out


def _parse(ts):
    if not ts:
        return None
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except Exception:
        return None


def gewicht_jetzt(weight, ts, jetzt, h):
    """Punkte zum Zeitpunkt `jetzt` mit Halbwertszeit h."""
    t = _parse(ts)
    if not t:
        return 0.0
    alter_h = max(0.0, (jetzt - t).total_seconds() / 3600)
    return float(weight) * (0.5 ** (alter_h / h))


def deckle(findings, jetzt, deckel=None):
    """Deckel je Regel und Asset: hoechstens deckel × weight insgesamt.

    : Der Deckel gilt fuer ALLE Funde, nicht nur die letzten 24 h.

    Vorher wurden aeltere Funde ungezaehlt durchgereicht - bei 202 alten
    Funden ergab das 7287 Punkte statt hoechstens 150.

    Die Reihenfolge entscheidet: die juengsten Findings zaehlen zuerst.
    Der Zeitabfall kommt aus der Halbwertszeit (gewicht_jetzt), nicht aus
    einer Ausnahme im Deckel.
    """
    if deckel is None:
        deckel = deckel_faktor()

    pro_regel = defaultdict(list)
    for f in findings:
        pro_regel[f.get("rule_id") or "?"].append(f)

    out = []
    info = {}
    for regel, gruppe in pro_regel.items():
        gruppe.sort(key=lambda x: x.get("ts") or "", reverse=True)
        # nur was in den letzten 24 h liegt, zaehlt gegen den Deckel
        grenze = jetzt - timedelta(hours=24)
        summe = 0.0
        w = float(gruppe[0].get("weight") or 0)
        maximum = deckel * w
        for f in gruppe:
            t = _parse(f.get("ts"))
            pw = float(f.get("weight") or 0)
            # AUCH alte Funde zaehlen gegen den Deckel.

            # Vorher stand hier `if not t or t < grenze: out.append(f);
            # continue` - Funde aelter 24 h gingen ungezaehlt durch. Bei
            # `firewall_out_blocked` am Gateway waren das 202 von 221;
            # score 7287 statt hoechstens 150 (3 x weight 50).
            #
            # Die Halbwertszeit (72 h) laesst alte Funde ohnehin kleiner
            # werden - dafuer braucht es keine Ausnahme.
            if summe + pw <= maximum:
                out.append(f)
                summe += pw
        if summe < maximum:
            info[regel] = {"gezaehlt": summe, "deckel": maximum}
        else:
            info[regel] = {"gezaehlt": summe, "deckel": maximum, "gekappt": True}
    return out, info


def exposition_bewertung(asset):
    """Exposition aus dem Asset-Dokument -> (punkte, text, lage).

    Nur ein Tunnel-Eintrag, der WIRKLICH erreichbar ist, zaehlt als offene Tuer.
    Ein Name ohne DNS ist eine Konfigurationszeile, kein Angriffspunkt.

    `anfragen_24h` ist kein Risikofaktor: Zugriffe belegen Nutzung, nicht Gefahr.
    """
    if not asset:
        return 0.0, "", "fehlt"
    teile = asset.get("exposition")
    if isinstance(teile, dict):
        teile = [teile]
    if not teile:
        return 0.0, "", "fehlt"

    treffer = []
    for teil in teile:
        if (teil or {}).get("quelle") != "cloudflare":
            continue
        for o in (teil.get("oeffentlich") or []):
            if o.get("erreichbar") is True:
                treffer.append(o)

    if not treffer:
        return 0.0, "", "vorhanden"

    saetze = []
    for o in treffer:
        name = o.get("hostname") or "?"
        port = o.get("port")
        saetze.append(f"{name} aus dem Internet erreichbar"
                      + (f" (Port {port})" if port else ""))
    return EXPOSITION_PUNKTE, "; ".join(saetze), "vorhanden"


def cve_bewertung(befund):
    """CVE-Teil des Kontos -> dict.


    `befund` kommt aus `lade_befunde()`: {"anzahl": offene CVEs, "kev": [IDs]}.

    - **Masse zaehlt**, nicht das Einzelgewicht: gesaettigte Kurve
      `max * (1 - exp(-anzahl/k))`. 442 Befunde ergeben so 25 Punkte,
      nicht 8,8 - der Fehler, an dem gemessen wird.

    - **KEV hart**: ein Treffer ist "wird ausgenutzt", nicht "koennte".
      Fester Beitrag 25, einmal je Asset, eigener Satz.
    - **Platzhalter ohne CVE-ID** stehen gar nicht erst in `befund`;
      `lade_befunde()` fragt nur nach `cve: CVE-*`.
    - **resolved** zaehlt nicht: was behoben ist, ist keine offene Luecke.
    """
    if not befund:
        return {"punkte": 0.0, "belege": [], "lage": "fehlt",
                "anzahl": 0, "kev": [], "text": ""}

    anzahl = int(befund.get("anzahl") or 0)
    kev = [k for k in (befund.get("kev") or []) if k]
    punkte = 0.0
    belege = []

    if anzahl:
        p = CVE_MAX_PUNKTE * (1.0 - math.exp(-anzahl / CVE_SAETTIGUNG_K))
        punkte += p
        belege.append({
            "schluessel": "schwachstellen_cve",
            "teil": "schwachstellen",
            "art": "cve",
            "anzahl": anzahl,
            "punkte": p,
            "text": ("1 offene CVE" if anzahl == 1 else f"{anzahl} offene CVEs"),
            "quelle": SCHWACHSTELLEN_INDEX,
        })

    if kev:
        punkte += KEV_PUNKTE
        if len(kev) == 1:
            text = f"1 Schwachstelle wird aktiv ausgenutzt ({kev[0]})"
        else:
            text = (f"{len(kev)} Schwachstellen werden aktiv ausgenutzt "
                    f"({', '.join(kev[:3])})")
        belege.append({
            "schluessel": "kev_ausgenutzt",
            "teil": "schwachstellen",
            "art": "kev",
            "anzahl": len(kev),
            "punkte": KEV_PUNKTE,
            "text": text,
            "quelle": SCHWACHSTELLEN_INDEX,
        })

    teile = [b["text"] for b in belege]
    return {"punkte": punkte, "belege": belege,
            "lage": "vorhanden", "anzahl": anzahl, "kev": kev,
            "text": "; ".join(teile)}


def _datenlage(asset, nutzbar, cve, exp_lage):
    """/: die Belegbarkeit neben dem Wert -> (lage, fehlt).


    vollstaendig   alle Teile belegt
    teilweise      mindestens ein Teil fehlt; `fehlt` nennt ihn
    unbekannt      weder Paketdaten noch Agent - der Wert ist dann eine
                   Untergrenze, keine Messung.

    nennt fuer "unbekannt" zusaetzlich "kein Name". Die Abnahme fuer

    `.52` (Home Assistant: Name vorhanden, aber keine Paketdaten und kein
    Agent) verlangt aber "unbekannt, nicht 0". Deshalb zaehlt fehlende
    Evidenz, nicht der Name - ein Name beweist keine verwundbare Version.
    """
    quellen = (asset or {}).get("quellen") or {}
    hat_pakete = bool(quellen.get("pakete")) or cve.get("lage") == "vorhanden"
    hat_agent = bool(quellen.get("agent"))
    hat_name = bool((asset or {}).get("hostname")
                    or (asset or {}).get("hostname_override"))

    fehlt = []
    if cve.get("lage") == "fehlt":
        fehlt.append("schwachstellen")
    if exp_lage == "fehlt":
        fehlt.append("exposition")
    if not nutzbar:
        fehlt.append("verhalten")
    if not hat_pakete:
        fehlt.append("pakete")
    if not hat_agent:
        fehlt.append("agent")
    if not hat_name:
        fehlt.append("name")
    if not (asset or {}).get("role"):
        fehlt.append("rolle")

    if not hat_pakete and not hat_agent:
        return "unbekannt", fehlt
    return ("vollstaendig" if not fehlt else "teilweise"), fehlt


def _summiere_belege(roh, punkte):
    """Belege runden und den Rundungsrest auf den groessten Posten legen.

    /: Die Belegliste muss sich exakt auf den angezeigten Wert

    summieren. Einzelne Belege und Summe getrennt zu runden wuerde je nach
    Anzahl um 0,1 bis 0,5 danebenliegen; der Rest gehoert sichtbar zu einem
    Posten und nicht in eine stille Differenz.
    """
    belege = []
    for b in roh:
        if (b.get("punkte") or 0) <= 0:
            continue
        belege.append({**b, "punkte": round(float(b["punkte"]), 1)})
    if not belege:
        return []
    ziel = round(float(punkte), 1)
    rest = round(ziel - sum(b["punkte"] for b in belege), 1)
    if rest:
        groesster = max(belege, key=lambda b: b["punkte"])
        groesster["punkte"] = round(groesster["punkte"] + rest, 1)
    return sorted(belege, key=lambda b: -b["punkte"])


def satz(risiko):
    """: der eine Satz, gebaut aus den drei staerksten Belegen.


    Deterministisch - kein Modell, kein Netz, keine Vorlage je Geraet. Die
    Belege sind die aus `rechne()` (nach Deckelung); ohne Belege gibt es
    keinen Satz, dann steht auf der Seite "Noch nicht bewertet".
    """
    belege = (risiko or {}).get("belege") or []
    if not belege:
        return ""

    # Verhalten wird zu einer Aussage gebuendelt: zehn Regeln mit je einem
    # Treffer sind "10 Auffaelligkeiten", nicht zehn Saetze.
    gruppen = {}
    einzel = []
    for b in belege:
        art = b.get("art") or ("verhalten" if b.get("teil") == "verhalten" else "")
        if art == "verhalten":
            g = gruppen.setdefault("verhalten", {"punkte": 0.0, "anzahl": 0})
            g["punkte"] += float(b.get("punkte") or 0)
            g["anzahl"] += int(b.get("anzahl") or 0)
        else:
            einzel.append(b)

    kandidaten = []
    for art, einzahl, mehrzahl in (("kev", "KEV-Treffer", "KEV-Treffer"),
                                   ("cve", "CVE", "CVEs")):
        passend = [b for b in einzel if (b.get("art") or "") == art]
        if not passend:
            continue
        anzahl = sum(int(b.get("anzahl") or 0) for b in passend)
        punkte = sum(float(b.get("punkte") or 0) for b in passend)
        if anzahl:
            kandidaten.append((punkte,
                               f"{anzahl} {einzahl if anzahl == 1 else mehrzahl}"))

    for b in einzel:
        if (b.get("art") or "") in ("kev", "cve"):
            continue
        text = (b.get("text") or "").strip().rstrip(".")
        if text:
            kandidaten.append((float(b.get("punkte") or 0), text))

    if gruppen.get("verhalten", {}).get("anzahl"):
        g = gruppen["verhalten"]
        n = g["anzahl"]
        kandidaten.append((g["punkte"],
                           f"{n} Auffälligkeit" if n == 1 else f"{n} Auffälligkeiten"))

    if not kandidaten:
        return ""
    kandidaten.sort(key=lambda x: -x[0])
    return ", ".join(t for _, t in kandidaten[:3]) + "."


def rechne(asset_id, findings, role=None, profile=None, jetzt=None, asset=None,
           befunde=None):
    """Risikokonto eines Assets aus Findings, Exposition und CVE-Befunden."""
    jetzt = jetzt or _jetzt()
    h = halbwertszeit()

    nutzbar, deckel_info = deckle(findings, jetzt)

    punkte = 0.0
    pro_regel = defaultdict(float)
    anzahl_regel = defaultdict(int)
    texte = {}
    for f in nutzbar:
        p = gewicht_jetzt(f.get("weight"), f.get("ts"), jetzt, h)
        punkte += p
        rid = f.get("rule_id") or "?"
        pro_regel[rid] += p
        anzahl_regel[rid] += 1
        if rid not in texte:
            texte[rid] = f.get("text") or ""

    exp_punkte, exp_text, exp_lage = exposition_bewertung(asset)
    if exp_punkte:
        punkte += exp_punkte
        pro_regel["exposition_oeffentlich"] += exp_punkte
        texte["exposition_oeffentlich"] = exp_text

    # die Befunde aus ndr-schwachstellen. Masse gesaettigt, KEV hart.

    cve = cve_bewertung(befunde)
    for b in cve["belege"]:
        pro_regel[b["schluessel"]] += b["punkte"]
        texte[b["schluessel"]] = b["text"]
    punkte += cve["punkte"]

    top = sorted(pro_regel.items(), key=lambda x: -x[1])[:5]
    contributors = [
        {"rule_id": rid, "points": round(p, 1), "text": texte.get(rid, "")}
        for rid, p in top
    ]

    # Vollstaendige Belegliste: jeder Punkt hat eine Herkunft,

    # und die Summe der Belege ist der angezeigte Wert. `top_contributors`
    # bleibt die kurze Liste fuer Alarme und Uebersicht.
    roh = [
        {"teil": "verhalten", "art": "verhalten", "punkte": p,
         "anzahl": anzahl_regel.get(rid, 0), "text": texte.get(rid) or rid,
         "quelle": FINDING_INDEX}
        for rid, p in pro_regel.items()
        if rid not in _CVE_SCHLUESSEL and rid != "exposition_oeffentlich"
    ]
    if exp_punkte:
        roh.append({"teil": "exposition", "art": "exposition",
                    "punkte": exp_punkte, "text": exp_text,
                    "quelle": ASSET_INDEX})
    roh.extend({k: v for k, v in b.items() if k != "schluessel"}
               for b in cve["belege"])
    belege = _summiere_belege(roh, punkte)

    lage, fehlt = _datenlage(asset, nutzbar, cve, exp_lage)

    # Gesamtdeckel. Der Regel-Deckel begrenzt jede Regel einzeln;

    # ein Windows-Rechner mit 90 verschiedenen Sigma-Regeln summierte sich
    # trotzdem auf 2658 Punkte und sprengte jede Skala.
    hoechstwert = float(settings.get("RISK_MAX_POINTS") or 100)
    roh_punkte = punkte
    gedeckelt = roh_punkte > hoechstwert
    punkte = min(roh_punkte, hoechstwert)

    history_days = (profile or {}).get("history_days", 0) or 0
    return {
        "asset_id": asset_id,
        "ts": jetzt.isoformat(),
        "points": round(punkte, 1),
        "points_raw": round(roh_punkte, 1),
        "gedeckelt": gedeckelt,
        "datenlage": lage,
        "fehlt": fehlt,
        "level": level(punkte, role),
        "threshold": schwelle(role),
        "finding_count": len(nutzbar),
        "top_contributors": contributors,
        "belege": belege,
        "profile_maturity_days": round(history_days, 1),
        "cap_info": deckel_info,
        "exposition": {"punkte": round(exp_punkte, 1), "lage": exp_lage,
                       "text": exp_text},
        "schwachstellen": {"punkte": round(cve["punkte"], 1),
                           "lage": cve["lage"], "text": cve["text"],
                           "anzahl": cve["anzahl"], "kev": len(cve["kev"])},
    }


def ensure_index():
    try:
        if not client.indices.exists(index=RISK_INDEX):
            client.indices.create(index=RISK_INDEX, body=RISK_MAPPING)
            print(f"[risk] {RISK_INDEX} angelegt", flush=True)
    except Exception as e:
        print(f"[risk] Index: {str(e)[:100]}", flush=True)


def lade_findings(asset_id=None, index=None):
    """Findings aus dem Index. Leerer Index -> leere Liste, kein Fehler."""
    idx = index or settings.get("FINDING_INDEX") or FINDING_INDEX
    # „neues Gerät" ist eine Meldung, kein Risikobeitrag.

    # Geschlossene oder als Fehlalarm markierte Findings duerfen nicht
    # wieder Alarme erzeugen; sonst holt der stündliche Lauf alte Befunde
    # nach jedem Schliessen erneut hoch.
    # Nur junge Findings: ein alter, nie geschlossener Befund ist keine
    # aktuelle Meldung und hat in der Alarmliste nichts zu suchen.
    _tage = int(os.environ.get("RISK_FINDING_TAGE") or 2)
    _seit = (datetime.now(timezone.utc) - timedelta(days=_tage)).isoformat()
    query = {"bool": {
        # WLAN-Zustaende sind keine Risikofunde.

        "must_not": [
            {"terms": {"rule_id": [
                "new_asset", "wlan_anmelde_sturm", "wlan_reconnect_schleife"]}},
            {"terms": {"status": ["closed", "false_positive"]}},
        ],
        "filter": [{"bool": {
            "should": [
                {"bool": {"must_not": {"exists": {"field": "status"}}}},
                {"term": {"status": "open"}},
            ],
            "minimum_should_match": 1,
        }}, {"range": {"ts": {"gte": _seit}}}],
    }}
    if asset_id:
        query["bool"]["must"] = [{"term": {"asset_id": asset_id}}]
    body = {"query": query,
            "sort": [{"ts": "desc"}, {"finding_id": "asc"}],
            "_source": ["rule_id", "asset_id", "ts", "weight", "indicator",
                        "text", "mitre", "finding_id"], }
    try:
        return _seiten(idx, body)
    except Exception as e:
        # Index existiert nicht -> kein Fehler, nur keine Daten (A-171)
        if "index_not_found" in str(e):
            return []
        # GEMESSEN - auf einer frischen Installation legte der

        # Collector `ndr-findings` dynamisch an, `finding_id` wurde `text`.
        # Sortieren darauf scheitert mit
        #     400 "Text fields are not optimised ..."
        # und die Risikoseite hatte stillschweigend 0 Konten. Ohne die
        # zweite Sortierung ist die Reihenfolge bei gleicher Zeit offen --
        # das ist besser als keine Daten.
        if "text fields are not optimised" in str(e).lower():
            try:
                body["sort"] = [{"ts": "desc"}]
                return _seiten(idx, body)
            except Exception as e2:
                print(f"[risk] Findings nicht lesbar: {str(e2)[:120]}",
                      flush=True)
                return []
        print(f"[risk] Findings nicht lesbar: {str(e)[:120]}", flush=True)
        return []


def lade_exposition(c=None):
    """asset_id -> Asset-Dokument mit `exposition` (fehlt bei den meisten)."""
    c = c or client
    idx = settings.get("ASSET_INDEX") or ASSET_INDEX
    try:
        hits = _alle_docs(idx, {
            "query": {"match_all": {}},
            # datenlage braucht Rolle, Name und Quellen mit.
            # Dazu die Kennungen, um IP/MAC/UUID auf den Asset-Schluessel
            # abzubilden.
            "_source": ["asset_id", "asset_key", "ip", "ip_alt", "mac",
                        "macs", "macs_kw", "uuid", "uuid_liste", "uuid_kw",
                        "asset_id_alt", "ips", "wan_ip", "exposition",
                        "role", "role_override", "hostname",
                        "hostname_override", "quellen"],
        }, c=c)
        aus = {}
        for s in hits:
            aid = kern_geraete.asset_schluessel(s)
            if aid:
                aus[str(aid)] = s
        return aus
    except Exception as e:
        if "index_not_found" not in str(e):
            print(f"[risk] Assets nicht lesbar: {str(e)[:120]}", flush=True)
        return {}


def lade_befunde(index=None):
    """asset_id -> {"anzahl": offene CVEs, "kev": [CVE-IDs]}.


    Zaehlt nur Dokumente mit CVE-ID: die `TEMP-*`-Platzhalter ohne CVE sind
    keine Schwachstelle und duerfen die Anzahl nicht aufblasen. Was
    `resolved` ist, zaehlt ebenfalls nicht - behoben ist keine offene Luecke.
    Aggregation statt Vollabzug: die Zahl darf wachsen, ohne dass die Abfrage
    an einer `size`-Grenze stillschweigend abschneidet.
    """
    idx = index or settings.get("SCHWACHSTELLEN_INDEX") or SCHWACHSTELLEN_INDEX
    body = {
        "size": 0,
        # Nur CVE-Dokumente. Was geschlossen ist (LIST_CLOSED: resolved,
        # false_positive, zurueckgezogen, gepatcht, entfernt), bleibt in der
        # Aggregation, damit ein Asset mit ausschliesslich erledigten Funden
        # als *gemessen* gilt ("vorhanden", 0 offen) und nicht als "fehlt".
        # `entfernt` zaehlt nicht mehr als offen.

        "query": {"prefix": {"cve": "CVE-"}},
        "aggs": {"assets": {
            # composite statt terms size 2000 - alle Assets.

            "composite": {"size": 500, "sources": [
                {"aid": {"terms": {"field": "asset_id"}}}]},
            "aggs": {"offen": {
                "filter": {"bool": {"must_not": [
                    {"terms": {"status": list(LIST_CLOSED) + ["behoben"]}}]}},
                "aggs": {"kev": {
                    "filter": {"term": {"kev": True}},
                    "aggs": {"namen": {"terms": {"field": "cve", "size": 20}}},
                }},
            }},
        }},
    }
    try:
        aus = {}
        after = None
        while True:
            if after:
                body["aggs"]["assets"]["composite"]["after"] = after
            r = client.search(index=idx, body=body)
            agg = r["aggregations"]["assets"]
            for b in agg["buckets"]:
                offen = b["offen"]
                aus[b["key"]["aid"]] = {
                    "anzahl": offen["doc_count"],
                    "gesamt": b["doc_count"],
                    "kev": [n["key"]
                            for n in offen["kev"]["namen"]["buckets"]],
                }
            after = agg.get("after_key")
            if len(agg["buckets"]) < 500 or not after:
                break
        return aus
    except Exception as e:
        if "index_not_found" not in str(e):
            print(f"[risk] Schwachstellen nicht lesbar: {str(e)[:120]}", flush=True)
        return {}


def _asset_alias_werte(a, feld):
    """Ein Feld ist Zeichenkette, Liste oder kommagetrennt - immer Liste."""
    return kern_geraete.alias_werte(a, feld)


def _alias_tabelle(assets=None):
    """(alias, kennungen) - eine Tabelle in beide Richtungen.

    `alias`: Kennung (klein) -> kanonischer Asset-Schluessel.
    `kennungen`: kanonischer Schluessel -> alle Kennungen, unter denen
    Profil, Findings, Schwachstellen und Alarme dieses Geraet fuehren.

    Kanonisch in `kern.geraete`: erst Schluessel und aktuelle Kennungen
    (`asset_id`, `ip`), zuletzt Altlasten (`ip_alt`, MACs, UUIDs).
    """
    if assets is None:
        assets = lade_exposition()
    return kern_geraete.alias_tabelle(assets)


def _asset_alias(assets):
    """Kennung -> kanonischer Asset-Schluessel (nur die Vorwaertsrichtung)."""
    return kern_geraete.asset_alias(assets)


def schluessel(kennung, c=None):
    """Kanonischer Asset-Schluessel zu einer Kennung (IP, MAC, UUID, ...)."""
    if not kennung:
        return kennung
    k = str(kennung).strip()
    alias = _asset_alias(lade_exposition(c))
    return kern_geraete.kanonisch(k, alias)


def kennungen(asset, c=None):
    """(Schluessel, [alle Kennungen]) - fuer Abfragen ueber IP/MAC hinweg.

    Reader (Asset-Seite, Alarmansicht, Alarmableitung) finden Konto,
    Profil und Findings nur, wenn sie alle Kennungen desselben Geraets
    fragen. Ein Geraet mit MAC-Schluessel steht im Konto unter der MAC,
    seine Findings aber unter der IP.
    """
    k = str(asset or "").strip()
    if not k:
        return k, []
    return kern_geraete.kennungen(k, lade_exposition(c))


def _profil_guete(p):
    """Mehr Historie, dann mehr Flows - ein altes Profil gewinnt nicht."""
    try:
        return (float((p or {}).get("history_days") or 0),
                int((p or {}).get("flow_count") or 0))
    except (TypeError, ValueError):
        return (0.0, 0)


def materialisiere(profile_by_asset=None):
    """Stuendlich: Konto je Asset berechnen und in ndr-risk schreiben (A-164)."""
    ensure_index()
    alle = lade_findings()
    assets = lade_exposition()
    alias = _asset_alias(assets)

    def kanonisch(kennung):
        if not kennung:
            return kennung
        return kern_geraete.kanonisch(str(kennung).strip(), alias)

    # CVEs auf denselben Schluessel wie die Assets ziehen. Mehrere
    # Kennungen (IP und MAC) koennen auf dasselbe Asset zeigen; dann
    # werden Anzahl und KEV zusammengefuehrt.
    befunde = {}
    for kennung, befund in lade_befunde().items():
        befund = befund or {}
        ziel = kanonisch(kennung)
        if ziel not in befunde:
            neu = dict(befund)
            neu["kev"] = list(befund.get("kev") or [])
            befunde[ziel] = neu
        else:
            alt = befunde[ziel]
            alt["anzahl"] = (int(alt.get("anzahl") or 0)
                             + int(befund.get("anzahl") or 0))
            alt["gesamt"] = (int(alt.get("gesamt") or 0)
                             + int(befund.get("gesamt") or 0))
            alt["kev"] = sorted(set(alt.get("kev") or [])
                                | set(befund.get("kev") or []))

    nach_asset = defaultdict(list)
    for f in alle:
        aid = kanonisch(f.get("asset_id"))
        if aid:
            nach_asset[aid].append(f)

    profile_by_asset = profile_by_asset or {}
    # Profile fuehrt der Profil-Lauf unter der IP, die Konten unter dem
    # Asset-Schluessel. Ohne Umrechnung blieb ein Geraet mit MAC-Schluessel
    # ohne `history_days` und damit fuer immer in der Lernphase.
    profile_map = {}
    for kennung, p in profile_by_asset.items():
        if not p:
            continue
        ziel = kanonisch(kennung)
        if not ziel:
            continue
        alt = profile_map.get(ziel)
        if alt is None or _profil_guete(p) > _profil_guete(alt):
            profile_map[ziel] = p

    geschrieben = 0
    jetzt = _jetzt()
    # ALLE Assets materialisieren - auch solche mit nur Exposition

    # oder offenen CVEs. Und solche ohne Findings bekommen einen Nullstand,
    # damit ein altes Konto nicht als jüngster Stand stehen bleibt.
    alle_ids = set(nach_asset) | set(assets) | set(befunde)
    for asset_id in alle_ids:
        findings = nach_asset.get(asset_id) or []
        prof = profile_map.get(asset_id) or {}
        a = assets.get(asset_id) or {}
        ergebnis = rechne(asset_id, findings,
                          role=prof.get("role") or a.get("role"),
                          profile=prof, jetzt=jetzt, asset=a,
                          befunde=befunde.get(asset_id))
        try:
            client.index(index=RISK_INDEX, body=ergebnis, refresh=False)
            geschrieben += 1
        except Exception as e:
            print(f"[risk] {asset_id}: {str(e)[:100]}", flush=True)

    try:
        client.indices.refresh(index=RISK_INDEX)
    except Exception:
        pass

    print(f"[risk] {geschrieben} Konten materialisiert "
          f"({len(alle)} Findings)", flush=True)
    return {"accounts": geschrieben, "findings": len(alle)}


def hole(asset_id):
    """Letztes Konto eines Assets."""
    try:
        r = client.search(index=RISK_INDEX, body={
            "size": 1,
            "query": {"term": {"asset_id": asset_id}},
            "sort": [{"ts": "desc"}],
        })
        hits = r["hits"]["hits"]
        return hits[0]["_source"] if hits else None
    except Exception:
        return None


def verlauf(asset_id, tage=7):
    """Zeitreihe des Kontos."""
    seit = (_jetzt() - timedelta(days=tage)).isoformat()
    try:
        # alle Punkte des Fensters, nicht die ersten 500.

        hits = _seiten(RISK_INDEX, {
            "query": {"bool": {"must": [
                {"term": {"asset_id": asset_id}},
                {"range": {"ts": {"gte": seit}}},
            ]}},
            "sort": [{"ts": "desc"}, {"level": "asc"}],
            "_source": ["ts", "points", "level"],
        })
        return list(reversed(hits))
    except Exception:
        return []


def ueber_schwelle():
    """Alle Assets, deren NEUESTES Konto die Schwelle erreicht."""
    try:
        # je Asset das neueste Konto (top_hits), nicht das erste

        # nach Punkten sortierte - sonst gewinnt ein alter Höchststand.
        body = {"size": 0, "aggs": {"a": {
            "composite": {"size": 500, "sources": [
                {"aid": {"terms": {"field": "asset_id"}}}]},
            "aggs": {"neu": {
                "top_hits": {"size": 1, "sort": [{"ts": "desc"}],
                             "_source": ["asset_id", "points", "level",
                                         "ts"]}}}}}}
        aus = []
        after = None
        while True:
            if after:
                body["aggs"]["a"]["composite"]["after"] = after
            r = client.search(index=RISK_INDEX, body=body)
            agg = r["aggregations"]["a"]
            for b in agg["buckets"]:
                hits = b["neu"]["hits"]["hits"]
                if hits and hits[0]["_source"].get("level") in (
                        "warn", "hoch"):
                    aus.append(hits[0]["_source"])
            after = agg.get("after_key")
            if len(agg["buckets"]) < 500 or not after:
                break
        return aus
    except Exception:
        return []
