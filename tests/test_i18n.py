# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Sprache: Katalog, Reihenfolge, Cookie, Rückfall.


Läuft ohne OpenSearch und ohne Server. Getestet wird die echte Middleware aus
`main.py`, nicht eine Kopie davon.
"""
import asyncio
import glob
import json
import os
import re
import sys
import types

HIER = os.path.dirname(os.path.abspath(__file__))
UI = os.path.abspath(os.path.join(HIER, "..", "ui"))
os.chdir(UI)
sys.path.insert(0, UI)

import jinja2                       # noqa: E402
from starlette.datastructures import URL, Headers, QueryParams  # noqa: E402
from starlette.responses import Response                         # noqa: E402

import i18n                         # noqa: E402
import main                         # noqa: E402

ok = True


def check(name, cond, info=""):
    global ok
    ok = ok and cond
    print(("OK   " if cond else "FEHL ") + name + (f"  [{info}]" if info else ""))


def request(pfad="/x", frage="", cookie=None, accept=""):
    return types.SimpleNamespace(
        query_params=QueryParams(frage),
        cookies={i18n.COOKIE: cookie} if cookie else {},
        headers=Headers({"accept-language": accept} if accept else {}),
        url=URL("http://test" + pfad + ("?" + frage if frage else "")),
    )


# ---------- 1. Katalog ----------
de = json.load(open("i18n/de.json", encoding="utf-8"))
en = json.load(open("i18n/en.json", encoding="utf-8"))
check("de und en haben dieselben Schlüssel", set(de) == set(en),
      f"{len(de)}/{len(en)}")
check("Katalog hat mehr als 500 Schlüssel", len(de) > 500, len(de))
check("kein leerer Wert", all(str(v).strip() for v in de.values())
      and all(str(v).strip() for v in en.values()))

# ---------- 2. t() und Rückfall ----------
t1 = i18n.setze("de")
check("Deutsch: nav.overview", i18n.t("nav.overview") == "Übersicht")
i18n.zuruecksetzen(t1)
t1 = i18n.setze("en")
check("Englisch: nav.overview", i18n.t("nav.overview") == "Overview")
fehlt = "nav.overview"
gerettet = i18n.EN.pop(fehlt, None)
try:
    check("fehlt in en -> Deutsch", i18n.t(fehlt) == "Übersicht")
finally:
    if gerettet is not None:
        i18n.EN[fehlt] = gerettet
check("t_daten: Rolle übersetzt",
      i18n.t_daten("rolle", "accesspoint") == "Access point")
check("t_daten: unbekannter Wert bleibt Wert",
      i18n.t_daten("rolle", "gibtsnicht") == "gibtsnicht")
check("t_daten: leer -> Strich", i18n.t_daten("rolle", "") == "-")
i18n.zuruecksetzen(t1)

# ---------- 3. Zahl ----------
t1 = i18n.setze("de")
check("Zahl deutsch", i18n.zahl(1234.5) == "1.234,5", i18n.zahl(1234.5))
i18n.zuruecksetzen(t1)
t1 = i18n.setze("en")
check("Zahl englisch", i18n.zahl(1234.5) == "1,234.5", i18n.zahl(1234.5))
i18n.zuruecksetzen(t1)

# ---------- 4. Reihenfolge ----------
check("?lang gewinnt", i18n.sprache(
    request(frage="lang=en", cookie="de", accept="de")) == "en")
check("Cookie gewinnt vor Browser", i18n.sprache(
    request(cookie="de", accept="en-US")) == "de")
check("Accept-Language en", i18n.sprache(
    request(accept="en-US,en;q=0.9")) == "en")
check("sonst Deutsch", i18n.sprache(request(accept="fr-FR")) == "de")
check("?lang=fr wird ignoriert", i18n.sprache(
    request(frage="lang=fr", cookie="en")) == "en")
check("?lang=de schaltet zurück", i18n.sprache(
    request(frage="lang=de", cookie="en")) == "de")

# ---------- 5. Echte Middleware ----------
def durch(req, unten):
    return asyncio.run(main._sprache(req, unten))


gesehen = {}


async def unten(req):
    gesehen["sprache"] = i18n.lang()
    return Response("ok")


antwort = durch(request(frage="lang=en"), unten)
cookie = antwort.headers.get("set-cookie", "")
check("Middleware setzt Cookie", "nghls_lang=en" in cookie, cookie[:80])
check("Cookie ein Jahr", "Max-Age=31536000" in cookie)
check("Cookie SameSite=Lax", "samesite=lax" in cookie.lower())
check("Sprache kommt unten an", gesehen.get("sprache") == "en")

gesehen.clear()
antwort = durch(request(cookie="en"), unten)
check("ohne ?lang kein neuer Cookie", "set-cookie" not in antwort.headers)
check("Cookie gilt in der Anfrage", gesehen.get("sprache") == "en")

gesehen.clear()
durch(request(frage="lang=fr", cookie="en"), unten)
check("?lang=fr ändert die Sprache nicht", gesehen.get("sprache") == "en")

# ---------- 6. Umschalter ----------
env = main.templates.env
t1 = i18n.setze("en")
try:
    html = env.get_template("_sprache.html").render(
        request=types.SimpleNamespace(url=URL("http://test/assets?q=nas")))
finally:
    i18n.zuruecksetzen(t1)
check("Umschalter: EN aktiv", 'class="active"' in html and ">EN</a>" in html)
check("Umschalter: Seite bleibt", "/assets?q=nas&amp;lang=de" in html)
check("Umschalter: relative Adresse", 'href="/assets' in html)

# ---------- 7. Vorlagen ----------
alle = glob.glob("templates/**/*.html", recursive=True)
kaputt = []
for datei in alle:
    try:
        env.parse(open(datei, encoding="utf-8").read())
    except Exception as e:
        kaputt.append(f"{datei}: {e}")
check("alle Vorlagen parsen", not kaputt, kaputt or len(alle))

statisch = set()
for datei in alle:
    quelle = open(datei, encoding="utf-8").read()
    statisch.update(m.group(1) for m in
                    re.finditer(r"\bt\(\s*['\"]([^'\"]+)['\"]", quelle))
fehlend = sorted(k for k in statisch - set(de) if not k.endswith("."))
check("kein statischer Schlüssel fehlt", not fehlend, fehlend)

uebersetzt = ["index.html", "assets.html", "alerts.html",
              "findings.html", "rules.html", "settings.html", "agent.html",
              "scan.html", "scan_uebersicht.html", "berichte.html",
              "login.html", "setup.html"]
ohne = [f for f in uebersetzt
        if 'lang="{{ sprache() }}"' not in open("templates/" + f,
                                                encoding="utf-8").read()]
check("übersetzte Seiten tragen die Sprache im <html>", not ohne, ohne)

print(("\n" if ok else "\nFEHLER\n") + f"-Test: {'OK' if ok else 'FEHL'} ({len(alle)} Vorlagen)")
sys.exit(0 if ok else 1)
