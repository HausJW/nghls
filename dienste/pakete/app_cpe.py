"""Installierte Apps gegen NVD pruefen - nur mit belastbaren Grenzen.

Grundregel nach der Messung vom 02.12.: Ein CPE ohne Endgrenze sagt
nichts. `google:chrome` liefert 5.834 Eintraege ohne Grenze; wer die als
Treffer zaehlt, meldet fuer Chrome 158 fuenf CVEs aus 2009. Deshalb:
ein Urteil gibt es nur, wenn eine Endgrenze existiert, sie numerisch ist
und die installierte Version darunter liegt.

NVD liefert aelteste zuerst. Fuer eine aktuelle Fassung sind die ersten
Seiten wertlos, also werden die letzten 2.000 Eintraege geholt (rund
1,5 Jahre) und lokal ausgewertet.
"""
import hashlib
import json
import os
import re
import time
import urllib.parse
import urllib.request

CACHE_DIR = "/app/data/nvd"
TTL = 24 * 3600
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
FENSTER = 2000

# Bundle-ID -> CPE. Bewusst klein und gepflegt: lieber wenige sichere
# Zuordnungen als 200 geratene.
KARTE = {
    "com.google.chrome": "cpe:2.3:a:google:chrome",
    "com.microsoft.onedrive": "cpe:2.3:a:microsoft:onedrive",
    "com.microsoft.m365copilot": "cpe:2.3:a:microsoft:365_copilot",
    "ru.keepcoder.telegram": "cpe:2.3:a:telegram:telegram",
    "net.whatsapp.whatsapp": "cpe:2.3:a:whatsapp:whatsapp",
    "com.electron.ollama": "cpe:2.3:a:ollama:ollama",
    "org.python.pythonlauncher": "cpe:2.3:a:python:python",
    "org.python.idle": "cpe:2.3:a:python:python",
}


def _teile(v):
    return [int(x) for x in re.findall(r"\d+", str(v))]


def _norm_version(v):
    """-13: eine Version auf vergleichbare Teile bringen.


    "1.2" und "1.2.0" sind dieselbe Fassung. Ohne Auffuellen vergleicht
    der Tupelvergleich sie als verschieden.
    """
    t = str(v or "").strip().split(".")[:4]
    while len(t) < 4:
        t.append("0")
    return ".".join(t)


def _kleiner(a, b):
    ta, tb = _teile(a), _teile(b)
    for x, y in zip(ta, tb):
        if x != y:
            return x < y
    return len(ta) < len(tb)


def cpe_fuer(bundle_id):
    return KARTE.get(str(bundle_id or "").lower())


# Windows-Programme stehen in der Registry nur mit Anzeigename und

# Version - kein Bundle, keine Kennung. Diese Tabelle bildet die haeufigen
# Programme auf ihren CPE-Namen ab; ohne sie blieb die Software-Liste eines
# Windows-Rechners ungenutzt, solange keine KB-Liste ankam.
WIN_KARTE = (
    ("google chrome", "cpe:2.3:a:google:chrome"),
    ("microsoft edge", "cpe:2.3:a:microsoft:edge"),
    ("mozilla firefox", "cpe:2.3:a:mozilla:firefox"),
    ("mozilla thunderbird", "cpe:2.3:a:mozilla:thunderbird"),
    ("7-zip", "cpe:2.3:a:7-zip:7-zip"),
    ("vlc media player", "cpe:2.3:a:videolan:vlc_media_player"),
    ("winscp", "cpe:2.3:a:winscp:winscp"),
    ("filezilla", "cpe:2.3:a:filezilla-project:filezilla_client"),
    ("wireshark", "cpe:2.3:a:wireshark:wireshark"),
    ("putty", "cpe:2.3:a:putty:putty"),
    ("keepass", "cpe:2.3:a:keepass:keepass"),
    ("libreoffice", "cpe:2.3:a:libreoffice:libreoffice"),
    ("openoffice", "cpe:2.3:a:apache:openoffice"),
    ("inkscape", "cpe:2.3:a:inkscape:inkscape"),
    ("gimp", "cpe:2.3:a:gimp:gimp"),
    ("adobe acrobat", "cpe:2.3:a:adobe:acrobat_reader"),
    ("adobe reader", "cpe:2.3:a:adobe:acrobat_reader"),
    ("docker desktop", "cpe:2.3:a:docker:docker_desktop"),
    ("teamviewer", "cpe:2.3:a:teamviewer:teamviewer"),
    ("anydesk", "cpe:2.3:a:anydesk:anydesk"),
    ("dropbox", "cpe:2.3:a:dropbox:dropbox"),
    ("node.js", "cpe:2.3:a:nodejs:node.js"),
    ("python", "cpe:2.3:a:python:python"),
    ("git", "cpe:2.3:a:git:git"),
    ("java(tm) se runtime", "cpe:2.3:a:oracle:jre"),
    ("java se development", "cpe:2.3:a:oracle:jdk"),
    ("microsoft office", "cpe:2.3:a:microsoft:office"),
    ("microsoft 365", "cpe:2.3:a:microsoft:365_apps"),
    ("zoom", "cpe:2.3:a:zoom:zoom"),
)


# Nur echte Programme. Ein Add-in heisst "... for Microsoft Office"

# und wurde ueber `in` zu einem Office-Befund - falsch. Erweiterungen,
# Updater und Helfer sind keine eigenstaendigen Produkte.
_WIN_KEIN_PRODUKT = ("add-in", "addin", "plugin", "plug-in", "erweiterung",
                     "extension", "updater", "update helper", "helper")


def cpe_fuer_windows(name):
    """Anzeigename aus der Windows-Registry -> CPE, oder None.

    Der Name muss MIT dem Produkt beginnen. "Microsoft Teams Meeting Add-in
    for Microsoft Office" faengt mit Microsoft Teams an und ist kein Office.
    """
    n = str(name or "").lower().strip()
    if not n:
        return None
    for wort in _WIN_KEIN_PRODUKT:
        if wort in n:
            return None
    for marke, cpe in WIN_KARTE:
        if n.startswith(marke):
            return cpe
    return None


def _cache_pfad(cpe):
    h = hashlib.sha1(cpe.encode()).hexdigest()[:12]
    return os.path.join(CACHE_DIR, h + ".json")


def _ruf(cpe, start, anzahl=200):
    q = urllib.parse.urlencode({"virtualMatchString": cpe,
                                "resultsPerPage": anzahl,
                                "startIndex": start})
    for _ in range(3):
        try:
            r = urllib.request.Request(NVD + "?" + q,
                                       headers={"User-Agent": "nghls/1.0"})
            return json.load(urllib.request.urlopen(r, timeout=60))
        except Exception:
            time.sleep(9)
    return {}


def _lade(cpe):
    pfad = _cache_pfad(cpe)
    if os.path.exists(pfad) and time.time() - os.path.getmtime(pfad) < TTL:
        with open(pfad, encoding="utf-8") as f:
            return json.load(f), "Cache"

    kopf = _ruf(cpe, 0, 1)
    # -11: GEMESSEN - `_ruf()` liefert nach drei Fehlern `{}`.

    # Daraus wurde `totalResults = 0`, also "keine Luecken", und das
    # Ergebnis 24 h gueltig gespeichert. Ein NVD-Ausfall hiess danach
    # "sauber".
    if not kopf or "totalResults" not in kopf:
        if os.path.exists(pfad):
            with open(pfad, encoding="utf-8") as f:
                return json.load(f), "Cache (NVD nicht erreichbar)"
        return [], "NVD nicht erreichbar - nicht gespeichert"
    gesamt = int(kopf.get("totalResults") or 0)
    start = max(0, gesamt - FENSTER)
    daten = []
    unvollstaendig = False
    while start < gesamt:
        antwort = _ruf(cpe, start)
        # -12: eine fehlgeschlagene Seite beendet den Lauf, und der

        # Rest wurde als VOLLSTAENDIGER Cache gespeichert.
        if not antwort or "vulnerabilities" not in antwort:
            unvollstaendig = True
            break
        seite = antwort.get("vulnerabilities") or []
        daten += seite
        start += 200
        time.sleep(7)      # NVD ohne Schluessel: 5 Anfragen je 30 s
        if len(seite) < 200:
            break
    if unvollstaendig:
        # -12: nur bei vollstaendigem Lauf ersetzen.

        if os.path.exists(pfad):
            with open(pfad, encoding="utf-8") as f:
                alt = json.load(f)
            return alt, (f"unvollstaendig ({len(daten)} von {gesamt}) - "
                         f"alter Cache bleibt")
        return daten, f"unvollstaendig ({len(daten)} von {gesamt})"
    os.makedirs(CACHE_DIR, exist_ok=True)
    with open(pfad, "w", encoding="utf-8") as f:
        json.dump(daten, f)
    return daten, f"NVD ({gesamt} gesamt, {len(daten)} geprueft)"


def _score(cve):
    m = cve.get("metrics") or {}
    for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for x in m.get(k) or []:
            d = x.get("cvssData") or {}
            return d.get("baseScore"), (d.get("baseSeverity") or "").upper()
    return None, ""


def _betroffen(version, cm):
    """None = keine Aussage. True/False = Urteil."""
    ende = cm.get("versionEndExcluding") or cm.get("versionEndIncluding")
    if not ende:
        return None
    # Endgrenzen wie "r50173" (Chrome-Revisionen) sind keine Versionen.
    # Wer sie numerisch vergleicht, meldet fuer Chrome 158 fuenf CVEs
    # aus 2009.
    if not re.match(r"^\d", str(ende)) or not re.match(r"^\d", str(version)):
        return None
    # WhatsApp fuehrt zwei Linien (App 26.x, Web 173.x). Ein

    # Vergleich 26 < 173 meldet eine Luecke von 2020 als offen. Wenn die
    # Hauptnummer mehr als das Doppelte abweicht, ist es ein anderes
    # Produkt - keine Aussage.
    try:
        a = int(re.findall(r"\d+", str(version))[0])
        b = int(re.findall(r"\d+", str(ende))[0])
        if b > a * 2 or a > b * 2:
            return None
    except Exception:
        pass
    if cm.get("versionStartIncluding") and _kleiner(version, cm["versionStartIncluding"]):
        return False
    if cm.get("versionStartExcluding") and not _kleiner(cm["versionStartExcluding"], version):
        return False
    if cm.get("versionEndExcluding"):
        return _kleiner(version, cm["versionEndExcluding"])
    # -13: GEMESSEN - `1.2` und `1.2.0` wurden unterschiedlich

    # bewertet: die Endgrenze "1.2" schloss "1.2.0" aus, obwohl es
    # dieselbe Fassung ist. Jetzt beide auf gleiche Laenge
    # auffuellen, dann vergleichen.
    return not _kleiner(_norm_version(cm["versionEndIncluding"]),
                        _norm_version(version))


def pruefe_app(cpe, version):
    daten, herkunft = _lade(cpe)
    treffer, ohne = [], 0
    for v in daten:
        cve = v.get("cve") or {}
        for conf in cve.get("configurations") or []:
            for node in conf.get("nodes") or []:
                for cm in node.get("cpeMatch") or []:
                    if not cm.get("vulnerable"):
                        continue
                    # Ein CVE nennt oft mehrere Produkte (expat,

                    # python, chrome). Ohne diese Pruefung erbte Python die
                    # Fix-Versionen von Chrome - gemessen: CVE-2016-0718
                    # (expat) landete als Python-Befund mit Fix 48.0.
                    if not str(cm.get("criteria") or "").startswith(cpe + ":"):
                        continue
                    r = _betroffen(version, cm)
                    if r is None:
                        ohne += 1
                        continue
                    if r:
                        punkte, stufe = _score(cve)
                        treffer.append({
                            "cve": cve.get("id"), "score": punkte,
                            "stufe": stufe,
                            "text": ((cve.get("descriptions") or [{}])[0]
                                     .get("value") or "")[:300],
                            "fix": cm.get("versionEndExcluding")
                                   or cm.get("versionEndIncluding") or ""})
                        break
                else:
                    continue
                break
    return {"cpe": cpe, "version": version, "treffer": treffer,
            "ohne_grenze": ohne, "herkunft": herkunft}


def als_befunde(ergebnis, asset_id, app_name):
    aus = []
    for t in ergebnis.get("treffer") or []:
        aus.append({
            "asset_id": asset_id,
            "paket": f"{app_name} {ergebnis.get('version')}",
            "version": ergebnis.get("version") or "",
            "cve": t["cve"],
            "ist_cve": True,
            "quelle": "nvd",
            "belegt_durch": f"NVD {t['cve']} (CPE {ergebnis.get('cpe')})",
            "status": "open",
            "fix": t.get("fix") or "",
            "scope": "local",
            "urgency": ("critical" if (t.get("score") or 0) >= 9
                        else "high" if (t.get("score") or 0) >= 7
                        else "medium"),
            "beschreibung": t.get("text") or "",
        })
    return aus
