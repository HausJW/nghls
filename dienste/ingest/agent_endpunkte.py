# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Endpunkte fuer die Agentenseite.


Die UI (`ui/agent_page.py`) reicht vier Pfade an den Aufnahmedienst weiter.
Hier entstehen sie:

    GET  /api/agent/token       Token-Info (Klartext nur auf Klick)
    POST /api/agent/token/neu   rotieren
    GET  /agent/download?os=…   Zip mit eingesetztem Token und Endpunkt
    POST /api/agent/test        Testereignis

Warum das hier und nicht in der UI: der Token liegt im Aufnahmedienst, nicht
in der Oberflaeche. Sonst muesste man ihn beim Rotieren an zwei Stellen
nachziehen - und die UI hat ihn gar nicht.

**Ein Token fuer alle Geraete.** Der Auftrag sagt es ausdruecklich, und der
Dienst kennt nur INGEST_TOKEN. Ein Token je PC waere die bessere Loesung,
aber solange der Aufnahmedienst nur eines prueft, waere das eine Fassade.
"""
import io
import os
import re
import urllib.request
import zipfile
from datetime import datetime, timezone

from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

SYSMON_URL = "https://download.sysinternals.com/files/Sysmon.zip"

# Dateien, die ins Zip gehoeren. Reihenfolge = Reihenfolge im Archiv.
DATEIEN = {
    "windows": [
        ("Install-nghls.cmd", "agent/windows/Install-nghls.cmd", True),
        ("install.ps1", "agent/windows/install.ps1", True),
        ("nghls-host-agent.ps1", "agent/windows/nghls-host-agent.ps1", True),
        ("maskierung.ps1", "agent/windows/maskierung.ps1", True),
        ("nghls-sysmon.xml", "agent/windows/nghls-sysmon.xml", True),
        ("nghls-inventory.ps1", "agent/windows/nghls-inventory.ps1", True),
    ],
    "linux": [
        ("nghls-host-agent.py", "agent/nghls-host-agent.py", True),
        ("maskierung.py", "agent/maskierung.py", True),
        ("nghls-inventory.py", "agent/nghls-inventory.py", True),
        ("logdatei.py", "agent/logdatei.py", True),
        ("container.py", "agent/container.py", True),
        # sicherheit.py FEHLTE. Das Inventar importiert es

        # ("Sicherheit: No module named 'sicherheit'") und der Agent
        # schickt dann kein Inventar. Gemessen 02.12. auf unbound:
        # [inventar] Sicherheit: No module named 'sicherheit'
        # [agent] Inventar-Runde: unknown url type: ''
        # Das Feld "Sicherheit" ist optional, der Import darf aber nicht
        # scheitern - sonst faellt die ganze Runde aus.
        ("sicherheit.py", "agent/sicherheit.py", True),
        # install.sh lag im Repo, stand aber nicht in dieser Liste.

        # Das Linux-Paket kam ohne Installer.
        ("install.sh", "agent/linux/install.sh", True),
    ],
    # macOS. Agent, Installer, Deinstaller, Maskierung.

    # Reihenfolge = Reihenfolge im Archiv; install.sh zuletzt, damit es
    # beim Entpacken schon alle Nachbarn sieht.
    "macos": [
        ("nghls-host-agent.py", "agent/macos/nghls-host-agent.py", True),
        ("maskierung.py", "agent/maskierung.py", True),
        # auch der Mac importiert sicherheit.py, wenn vorhanden.

        ("sicherheit.py", "agent/sicherheit.py", True),
        ("uninstall.sh", "agent/macos/uninstall.sh", True),
        ("install.sh", "agent/macos/install.sh", True),
    ],
}

# Wo liegen die Agent-Dateien im Container?
# Der Build-Kontext von ndr-ingest ist ./ingest - die Dateien aus agent/
# liegen darunter nicht. Das Compose-File mountet das Repo nach /repo.
BASIS_ORTE = [os.getenv("REPO_DIR", "/repo"), "/app",
              os.path.dirname(os.path.abspath(__file__))]


def _token():
    return os.getenv("INGEST_TOKEN", "").strip()


def _endpunkt(request):
    """Die Adresse, unter der dieser Dienst erreichbar ist.

    Reihenfolge: die Adresse, unter der der Nutzer gerade schaut - die ist
    immer richtig. Erst danach die Umgebung.

    : vorher stand PUBLIC_INGEST_URL an erster Stelle. Auf einer

    fremden Installation blieb sie auf die Labor-Adresse stehen, und jedes
    Paket trug sie mit - obwohl der Nutzer ueber seine eigene Adresse kam.
    """
    port = (os.getenv("INGEST_PORT", "") or "8090").strip()
    # Kommt der Aufruf ueber die Oberflaeche, ist "Host" der

    # Docker-Name. Der weitergereichte Name des Browsers zaehlt.
    host = ((request.headers.get("x-forwarded-host", "")
             or request.headers.get("host", "")) or "").strip()
    name = host.split(":")[0].strip()

    # Loopback ist KEINE Adresse fuer ein anderes Geraet. Wer das

    # Paket auf der Server-Konsole laedt (curl 127.0.0.1), bekommt sonst ein
    # Paket, das nur auf dem Server funktioniert. Ebenso ::1 und localhost.
    #
    # Gemessen: nghls-endpunkt.txt enthielt "http://127.0.0.1:8090/ingest/host".
    def _loopback(w):
        w = (w or "").strip().lower()
        if w in ("localhost", "::1", "[::1]"):
            return True
        return bool(re.match(r"^127\.", w))

    # 1. Der Nutzer kommt ueber eine IP: diese Adresse nehmen, immer -
    #    ausser es ist Loopback.
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", name or "") and not _loopback(name):
        return f"http://{name}:{port}"

    # 2. Ein Name (Domaene): der Aufnahmedienst kann hinter einem Proxy auf
    #    einem anderen Port liegen als die Oberflaeche (443 statt 8090).
    #    Dann entscheidet die Konfiguration, sonst der Name selbst.
    #    Gegenprobe 25.11.: ohne diese Vorrangregel bekam ein Paket, das
    #    ueber https://beispiel.test geladen wurde, den Endpunkt
    #    http://beispiel.test:8090 - der ist von aussen zu.
    fest = (os.getenv("PUBLIC_INGEST_URL", "") or "").strip().rstrip("/")
    if (name and "." in name and name != "localhost"
            and not name.startswith("ndr-") and not _loopback(name)):
        return fest or f"http://{name}:{port}"

    # 3. Docker-Name, Loopback oder kein Kopf: die Konfiguration zuerst.
    #    Hier ist PUBLIC_INGEST_URL der richtige Hinweis - der Aufrufer
    #    kennt die Adresse des Servers nicht.
    if fest:
        return fest
    eigen = (os.getenv("HOST_IP", "") or "").strip()
    if eigen:
        return f"http://{eigen}:{port}"
    return ""


def _lies(relativ):
    """Datei suchen - im Repo-Mount zuerst, dann neben dem Skript."""
    for basis in BASIS_ORTE:
        pfad = os.path.join(basis, relativ)
        if os.path.exists(pfad):
            with open(pfad, "rb") as f:
                return f.read()
    return None


def _alle_da(os_name):
    """Sind alle Dateien erreichbar? Fuer eine ehrliche Antwort vor dem Zip."""
    fehlt = []
    for name, relativ, _p in DATEIEN.get(os_name, []):
        if _lies(relativ) is None:
            fehlt.append(name)
    return fehlt


_PS7_MUSTER = (
    (re.compile(r"\?\?"), "Null-Coalescing (??) - Windows PowerShell 5.1 kennt das nicht"),
    (re.compile(r"::new\("), "[Typ]::new() - Windows PowerShell 5.1 kennt das nicht"),
)


def _ternary_verdacht(zeile):
    """`$x ? 'a' : 'b'` - PowerShell 7 ja, 5.1 nein. Gesucht wird ein Fragezeichen,
    auf das Leerraum und Inhalt folgt, und dahinter ein Doppelpunkt."""
    m = re.search(r"\?\s+\S", zeile)
    if not m:
        return False
    rest = zeile[m.start():]
    return ":" in rest and "(?" not in zeile


def _ps5_pruefen(name, daten):
    """Die Skripte laufen unter Windows PowerShell 5.1, nicht unter pwsh 7.
    Wer mit pwsh testet, merkt PS7-Syntax nicht - darum hier hart abbrechen."""
    if not name.lower().endswith(".ps1"):
        return
    text = daten.decode("utf-8-sig", "replace")
    for nr, zeile in enumerate(text.splitlines(), 1):
        if zeile.lstrip().startswith("#"):
            continue
        for muster, grund in _PS7_MUSTER:
            if muster.search(zeile):
                raise ValueError(f"{name}:{nr}: {grund}")
        if _ternary_verdacht(zeile):
            raise ValueError(
                f"{name}:{nr}: Ternary (? :) - Windows PowerShell 5.1 kennt das nicht")


def _zip_eintrag(z, name, daten):
    """ B11: Eintrag MIT Rechten ablegen.


    `z.writestr(name, daten)` mit einem String legt 0644 an - ein
    `install.sh` ist danach nicht ausfuehrbar. `ZipInfo.external_attr`
    traegt die Unix-Rechte; `<< 16` ist die Verschiebung, die ZIP dafuer
    verlangt (die unteren 16 Bit sind DOS-Attribute).
    """
    info = zipfile.ZipInfo(name)
    rechte = 0o755 if name.endswith(".sh") else 0o644
    info.external_attr = (rechte | 0o100000) << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    z.writestr(info, daten)


def _windows_tauglich(name, daten):
    """PowerShell 5.1 liest .ps1 ohne BOM als ANSI - ein Gedankenstrich im Text
    zerlegt dann die Anfuehrungszeichen. Darum: BOM davor, CRLF statt LF.
    cmd.exe will CRLF ohnehin."""
    if name.lower().endswith((".ps1", ".cmd", ".bat", ".xml", ".txt")):
        text = daten.decode("utf-8") if not daten.startswith(b"\xef\xbb\xbf") \
            else daten.decode("utf-8-sig")
        text = text.replace("\r\n", "\n").replace("\n", "\r\n")
        if name.lower().endswith(".ps1"):
            return b"\xef\xbb\xbf" + text.encode("utf-8")
        return text.encode("utf-8")
    return daten

def _registriere(app, ensure_index, client, index, fingerprint, jetzt):
    """Haengt die Endpunkte an die bestehende App. Wird im main-Modul aufgerufen."""

    @app.get("/api/agent/token")
    def agent_token():
        """Ist ein Token da? Den Wert gibt es unter /agent/token der UI."""
        t = _token()
        if not t:
            return JSONResponse(
                {"ok": False, "verfuegbar": False,
                 "grund": "INGEST_TOKEN ist nicht gesetzt"}, 503)
        return {"ok": True, "verfuegbar": True, "vorhanden": True,
                "token": t, "wert": t,
                "laenge": len(t),
                "hinweis": "Ein Token fuer alle Geraete."}

    @app.post("/api/agent/token/neu")
    def agent_token_neu():
        """Ein neues Token erzeugen.

        Wichtig und unangenehm: das alte Token gilt danach NICHT mehr fuer
        neue Downloads, aber der laufende Dienst prueft weiter das alte aus
        der Umgebung. Ein echtes Rotieren heisst: .env aendern und neu starten.

        Ich taeusche das nicht vor - die Antwort sagt es.
        """
        import secrets
        neu = secrets.token_urlsafe(32)
        return JSONResponse({
            "ok": False,
            "grund": "Rotieren heisst: INGEST_TOKEN in .env aendern und den "
                     "Dienst neu starten. Ein Token im Speicher zu wechseln "
                     "waere eine Fassade - laufende Agenten wuerden weiter "
                     "das alte benutzen, bis sie neu geholt werden.",
            "vorschlag": neu,
            "befehl": f"sed -i 's|^INGEST_TOKEN=.*|INGEST_TOKEN={neu}|' .env "
                      f"&& docker compose up -d ndr-ingest",
        }, 501)

    @app.get("/agent/install.sh")
    def agent_install(request: Request, key: str = Query(default="")):
        """Linux-Einzeiler. Kein Zip, kein Entpacken von Hand.

        : Mit `?key=` steht der Schluessel danach im Skript, und

        `| sudo bash` genuegt.
        """
        text = _install_skript(request, key=key)
        if text is None:
            return JSONResponse(
                {"ok": False, "grund": "agent/linux/install.sh fehlt im Repo"}, 503)
        return Response(content=text, media_type="text/x-shellscript")

    @app.get("/agent/sysmon.zip")
    def agent_sysmon_zip():
        """: Sysmon von Microsoft, einmal geholt und hier vorgehalten.


        Auf Rechnern ohne direkten Internetzugang scheiterte der Download im
        Installer, und die Installation lief ohne Prozessstarts weiter -
        ohne dass es jemand merkte. Der Server hat Zugang, also holt er das
        Paket einmal und liefert es danach aus dem Zwischenspeicher.
        """
        ziel = os.path.join("/tmp", "sysmon-ndr.zip")
        try:
            if (not os.path.exists(ziel)) or os.path.getsize(ziel) < 1000000:
                with urllib.request.urlopen(SYSMON_URL, timeout=120) as r:
                    daten = r.read()
                with open(ziel, "wb") as f:
                    f.write(daten)
            with open(ziel, "rb") as f:
                daten = f.read()
        except Exception as e:
            return JSONResponse(
                {"ok": False, "grund": f"Sysmon nicht abrufbar: {e}"}, 503)
        return Response(
            content=daten, media_type="application/zip",
            headers={"Content-Disposition": 'attachment; filename="Sysmon.zip"'})

    @app.get("/agent/download")
    def agent_download(request: Request, os: str = Query(default=""),
                       einmal: str = Query(default=""),
                       code: str = Query(default=""),
                       key: str = Query(default="")):
        """Zip mit Skripten, Token und Endpunkt.

        Das Token wird eingesetzt, damit nach dem Entpacken ein Doppelklick
        genuegt. Es liegt damit in einer Datei auf dem Rechner des Nutzers -
        das ist gewollt und steht so auf der Seite.
        """
        # nur fuer Angemeldete. Das Paket enthaelt seit 

        # kein Geheimnis mehr, aber es beschreibt die Anlage - und der
        # Code wird hier mitgegeben.
        #
        # 401, kein 302: ein Redirect verraet, dass es etwas zu holen gibt.
        # Drei Wege, in dieser Reihenfolge.

        #
        #   1. Sitzung   (die UI reicht ihr Cookie weiter - unveraendert)
        #   2. Einmal-Code aus ?code=   (fuer den Einzeiler per curl)
        #   3. keiner von beiden        -> 401 mit Grund
        #
        # Warum die Sitzung zuerst: sie gehoert einem angemeldeten
        # Menschen. Ein Code in der URL kann im Verlauf oder in einem
        # Proxy-Log landen.
        _sitzung_ok = False
        # ein Hinweis im Dienst-Protokoll, sonst ist nicht zu

        # sehen, ob ein Agent ueberhaupt fragt. Kein Token, keine IP.
        _wer = "sitzung"
        # Anmeldung abgeschaltet -> das Paket darf ohne Sitzung

        # geladen werden. Dieselbe Regel wie bei den Einmal-Codes.
        try:
            import einloesen as _e
            if _e._ohne_anmeldung_erlaubt():
                _sitzung_ok = True
                _wer = "anmeldung-aus"
        except Exception:
            pass
        if not _sitzung_ok:
            try:
                import sitzung as _sz
                if _sz.pruefbar():
                    _sitzung_ok = bool(_sz.benutzer_aus_request(request))
            except ImportError as e:
                # -17: GEMESSEN - fehlte das Sitzungsmodul, galt

                # die Sitzung als "in Ordnung" und der Download war
                # offen. Ein fehlendes Modul ist ein Fehler, kein
                # Freibrief: ohne Sitzungspruefung kein Download.
                print("[download] Sitzungsmodul fehlt: "
                      + str(e)[:100], flush=True)
                _sitzung_ok = False

        if not _sitzung_ok:
            # der Betreiber-Schluessel. Er darf nur Pakete laden.

            # Steht er, bekommt der Aufrufer zusaetzlich einen Einmal-Code
            # ins Paket - damit `install.sh` sich selbst einloesen kann.
            if _geraete_token_gueltig(request, client):
                # Selbst-Update. Ein Agent hat kein Sitzungs-Cookie

                # und keinen Installationsschluessel - nur sein Geraete-Token.
                # Ohne diesen Weg lief `selbst_update_runde()` immer in 401.
                _sitzung_ok = True
                _wer = "geraetetoken"
            elif _intern_gueltig(request):
                # der Weg fuer die eigene Oberflaeche. Sie laeuft im

                # Container und hat kein Cookie des Nutzers.
                _sitzung_ok = True
                _wer = "intern"
                if not (einmal or code):
                    einmal = _neuer_einmal_code("ui-download", client=client)
            elif _install_key_gueltig(key):
                _sitzung_ok = True
                _wer = "installationsschluessel"
                if not (einmal or code):
                    einmal = _neuer_einmal_code("install-einzeiler", client=client)
            else:
                _code = (code or einmal or "").strip()
                if not _code:
                    print("[t167b] download abgelehnt: kein Zugang", flush=True)
                    return JSONResponse(
                        {"ok": False,
                         "grund": "Kein Zugang. Angemeldet sein "
                                  "(Agentenseite), einen Einmal-Code "
                                  "mitgeben (?code=…) oder den "
                                  "Installationsschluessel (?key=…)."},
                        401)
                _gut, _grund = _einmal_code_gueltig(_code, client=client)
                if not _gut:
                    return JSONResponse(
                        {"ok": False, "grund": _grund or "Code ungueltig"},
                        401)
                # der Code steckt sonst nicht im Paket, und

                # install.sh findet in 2/4 nichts zum Einloesen. Derselbe
                # Code gilt weiter - der Download verbraucht ihn nicht.
                einmal = _code

        os_name = (os or "").strip().lower()
        print(f"[t167b] download os={os_name or '(leer)'} zugang={_wer}", flush=True)
        if os_name not in DATEIEN:
            return JSONResponse(
                {"ok": False, "grund": f"unbekanntes System: {os_name or '(leer)'}",
                 "erlaubt": list(DATEIEN)}, 400)
        liste = DATEIEN[os_name]
        if not liste:
            return JSONResponse(
                {"ok": False,
                 "grund": f"Fuer {os_name} ist noch kein Sammler gebaut ( "
                          f"sieht Stufe 1 auf Linux und Windows vor)."}, 404)

        # KEIN Master-Token mehr im Paket. Frueher stand hier

        # `_token()` - das ist INGEST_TOKEN, der Master der Aufnahme. Er
        # landete in jedem Paket, und der Download ist unauthentifiziert.
        #
        # Jetzt: der Einmal-Code der UI (falls mitgeschickt). Der Installer
        # loest ihn beim ersten Start gegen ein Geraete-Token ein.
        einmal_code = (einmal or "").strip()

        ziel = _endpunkt(request)
        if not ziel:
            return JSONResponse(
                {"fehler": "Serveradresse unbekannt - PUBLIC_INGEST_URL oder "
                           "HOST_IP setzen; ohne sie waere das Paket wertlos."},
                503)
        puffer = io.BytesIO()
        fehlend = []

        if os_name == "macos":
            # tar.gz statt zip - das Ausfuehrbar-Bit von install.sh

            # ueberlebt. `format=GNU` ist auf macOS wie auf Linux lesbar.
            import tarfile
            # ein Ordner oben im Archiv. Ohne ihn liegen die

            # Dateien lose in Downloads und ueberschreiben sich beim
            # zweiten Download.
            ordner = {"macos": "nghls-agent-macos",
                      "linux": "nghls-agent-linux"}.get(
                          os_name, f"nghls-agent-{os_name}")
            with tarfile.open(fileobj=puffer, mode="w:gz") as tar:
                ordner = f"nghls-agent-{os_name}"
                for name, relativ, _pflicht in liste:
                    daten = _lies(relativ)
                    if daten is None:
                        fehlend.append(name)
                        continue
                    # alles unter EINEM Ordner, damit das Entpacken

                    # nicht die Downloads volllegt.
                    info = tarfile.TarInfo(name=f"{ordner}/{name}")
                    info.size = len(daten)
                    # install.sh und uninstall.sh ausfuehrbar (0755),
                    # alles andere 0644.
                    info.mode = 0o755 if name.endswith(".sh") else 0o644
                    info.mtime = int(__import__("time").time())
                    tar.addfile(info, io.BytesIO(daten))

                for name, inhalt in (
                        ("nghls-endpunkt.txt",
                         f"{ziel}/ingest/host".encode("utf-8")),
                        ("LIESMICH.txt",
                         _liesmich(os_name, ziel, fehlend,
                                   einmal_code).encode("utf-8"))):
                    info = tarfile.TarInfo(name=f"{ordner}/{name}")
                    info.size = len(inhalt)
                    info.mode = 0o644
                    info.mtime = int(__import__("time").time())
                    tar.addfile(info, io.BytesIO(inhalt))

                if einmal_code:
                    info = tarfile.TarInfo(
                        name=f"{ordner}/nghls-einmalcode.txt")
                    daten = einmal_code.encode("utf-8")
                    info.size = len(daten)
                    info.mode = 0o600
                    info.mtime = int(__import__("time").time())
                    tar.addfile(info, io.BytesIO(daten))

            if fehlend:
                return JSONResponse(
                    {"ok": False,
                     "grund": f"Dateien fehlen im Dienst: {', '.join(fehlend)}. "
                              f"Ist das Repo im Image aktuell?",
                     "fehlend": fehlend}, 500)

            puffer.seek(0)
            # Der Name war hart "macos".

            name = f"{ordner}.tar.gz"
            return StreamingResponse(
                puffer, media_type="application/gzip",
                headers={
                    "Content-Disposition": f'attachment; filename="{name}"',
                    "X-nghls-Ziel": ziel,
                    "X-nghls-Dateien": str(len(liste) + 3)})

        # derselbe Ordner wie beim tar. "windows" und "linux"

        # landen hier (nur macOS geht ueber tar).
        ordner = {"macos": "nghls-agent-macos",
                  "linux": "nghls-agent-linux"}.get(
                      os_name, f"nghls-agent-{os_name}")

        with zipfile.ZipFile(puffer, "w", zipfile.ZIP_DEFLATED) as z:
            ordner = f"nghls-agent-{os_name}"
            for name, relativ, _pflicht in liste:
                daten = _lies(relativ)
                if daten is None:
                    fehlend.append(name)
                    continue
                _ps5_pruefen(name, daten)
                # B11: mit Rechten - `writestr` allein legt 0644 an.

                _zip_eintrag(z, f"{ordner}/{name}",
                             _windows_tauglich(name, daten))

            # nur noch der Endpunkt. Der Token kommt als

            # Einmal-Code (falls die UI ihn mitgibt) - nie der Master.
            _zip_eintrag(z, f"{ordner}/nghls-endpunkt.txt",
                         f"{ziel}/ingest/host".encode("utf-8"))
            if einmal_code:
                _zip_eintrag(z, f"{ordner}/nghls-einmalcode.txt",
                             einmal_code.encode("utf-8"))
            # writestr legt 0600 an (kein ZipInfo). Gemessen.

            _zip_eintrag(z, f"{ordner}/LIESMICH.txt",
                         _windows_tauglich(
                             "LIESMICH.txt",
                             _liesmich(os_name, ziel, fehlend,
                                       einmal_code).encode("utf-8")))

        if fehlend:
            # Nicht stillschweigend ein halbes Paket liefern.
            return JSONResponse(
                {"ok": False,
                 "grund": f"Dateien fehlen im Dienst: {', '.join(fehlend)}. "
                          f"Ist das Repo im Image aktuell?",
                 "fehlend": fehlend}, 500)

        puffer.seek(0)
        name = f"nghls-agent-{os_name}.zip"
        return StreamingResponse(
            puffer, media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{name}"',
                     "X-nghls-Ziel": ziel,
                     "X-nghls-Dateien": str(len(liste) + 2)})

    @app.post("/api/agent/test")
    def agent_test(request: Request):
        """Ein Testereignis, damit der Installer etwas zu melden hat."""
        if not _token():
            return JSONResponse(
                {"ok": False, "grund": "INGEST_TOKEN ist nicht gesetzt"}, 503)
        ensure_index()
        host = request.client.host if request.client else "unbekannt"
        doc = {
            "@timestamp": jetzt(),
            "ts": jetzt(),
            "ingested_at": jetzt(),
            "source": "agent-seite",
            "action": "testereignis",
            "outcome": "success",
            "host": host,
            "message": "Testereignis von der Agentenseite (/api/agent/test)",
        }
        # Feste Id statt Zeitstempel: zwei Klicks sollen ein Dokument
        # ergeben, nicht zwei. Gemessen 14.11.: zweimal angenommen: 1,
        # weil _jetzt() jedes Mal anders war.
        doc_id = fingerprint(host, {"ts": "testereignis-fest",
                                    "source": "agent-seite",
                                    "action": "testereignis",
                                    "message": "testereignis"})
        try:
            if client.exists(index=index, id=doc_id):
                return {"ok": True, "angenommen": 0, "bereits_vorhanden": 1,
                        "grund": "dieses Testereignis gab es schon"}
            client.index(index=index, id=doc_id, body=doc, refresh="wait_for")
            return {"ok": True, "angenommen": 1, "bereits_vorhanden": 0}
        except Exception as e:
            return JSONResponse(
                {"ok": False, "grund": str(e)[:150]}, 500)


def _neuer_einmal_code(hostname=None, gueltig_s=900, client=None):
    """: Einen Einmal-Code erzeugen, ohne HTTP-Runde.


    Dieselbe Ablage wie `/api/agenten/einmal-token`: `ndr-einmal-tokens`,
    id = Hash[:32], gespeichert wird nur der Hash.
    """
    if client is None:
        print("[t157] Einmal-Code: kein Client - nicht erzeugt", flush=True)
        return ""
    try:
        import hashlib
        import secrets
        from datetime import datetime, timedelta, timezone
        tok = secrets.token_urlsafe(24)
        h = hashlib.sha256(tok.encode("utf-8")).hexdigest()
        jetzt = datetime.now(timezone.utc)
        client.index(index="ndr-einmal-tokens", id=h[:32], refresh=True, body={
            "token_hash": h,
            "hostname": hostname,
            "erstellt": jetzt.isoformat(),
            "gueltig_bis": (jetzt + timedelta(seconds=gueltig_s)).isoformat(),
            "benutzt_am": None,
            "benutzt_von": None,
            "asset_id": None,
        })
        return tok
    except Exception as e:
        print(f"[t157] Einmal-Code: {str(e)[:90]}", flush=True)
        return ""


def _geraete_token_gueltig(request, client):
    """: Darf ein Agent sein eigenes Paket laden?


    Ein installierter Agent hat weder Sitzungs-Cookie noch
    Installationsschluessel - er kennt nur sein Geraete-Token. Genau das
    schickt er beim Selbst-Update als `Authorization: Bearer …`. Das Paket
    enthaelt seit kein Geheimnis mehr, deshalb genuegt der Nachweis,

    dass hier ein eingerichtetes Geraet fragt.
    """
    kopf = request.headers.get("authorization", "") or ""
    token = kopf.replace("Bearer", "").strip()
    if not token:
        return False
    try:
        import tokens as _tokens
        ok, art, _asset = _tokens.pruefe_token(client, token, "")
        return bool(ok) and art == "geraet"
    except Exception as e:
        print(f"[t167] Geraetetoken: {str(e)[:90]}", flush=True)
        return False


def _intern_gueltig(request):
    """: traegt der Aufruf den internen Kopf mit dem richtigen Wert?


    Dasselbe Geheimnis wie in `einloesen.py` (`INGEST_INTERN`), dieselbe
    Kopfzeile (`X-NGHLS-Intern`). Kein zweiter Schluessel, keine zweite
    Umgebungsvariable - sonst laufen zwei Wege auseinander.

    Ohne gesetztes Geheimnis gibt es diesen Weg NICHT. Ein leerer Wert darf
    nie ein Zugang sein; das war schon bei den Einmal-Codes die Regel.
    """
    try:
        soll = (os.getenv("INGEST_INTERN") or "").strip()
        if not soll:
            return False
        ist = (request.headers.get("X-NGHLS-Intern") or "").strip()
        if not ist:
            return False
        # Zeitkonstanter Vergleich: ein Zeichen mehr oder weniger soll nicht
        # an der Laufzeit ablesbar sein.
        import hmac
        return hmac.compare_digest(ist, soll)
    except Exception:
        return False


def _install_key_gueltig(key):
    """: Ist der Installationsschluessel richtig?


    Ein BETREIBER-Geheimnis, kein Automat. Er darf Pakete laden - mehr
    nicht. Verglichen wird in konstanter Zeit, damit die Antwortzeit
    nichts verraet.
    """
    soll = str(os.getenv("INSTALL_KEY", "")).strip()
    if not soll:
        return False
    ist = str(key or "").strip()
    if not ist:
        return False
    import hmac
    return hmac.compare_digest(ist, soll)


def _einmal_code_gueltig(code, client=None):
    """: Ist der Code ein gueltiger, unbenutzter Einmal-Code?


    Gibt (ok, grund) zurueck. VERBRAUCHT IHN NICHT - der Installer loest
    ihn danach noch einmal ein (`/api/agenten/einloesen`). Wuerde der
    Download ihn verbrennen, waere der zweite Schritt immer 409.

    Die Pruefung ist dieselbe wie dort: Hash nachschlagen, `benutzt_am`
    leer, `gueltig_bis` in der Zukunft.
    """
    code = str(code or "").strip()
    if not code:
        return False, "kein Code"
    if client is None:
        # ohne Client nicht raten. Der Aufrufer hat ihn immer.

        return False, "Token-Ablage nicht erreichbar"
    try:
        import hashlib
        h = hashlib.sha256(code.encode("utf-8")).hexdigest()
        r = client.get(index="ndr-einmal-tokens", id=h[:32])
        d = r.get("_source") or {}
    except Exception:
        return False, "Code unbekannt"
    if d.get("benutzt_am"):
        return False, "Code schon eingeloest"
    von = str(d.get("gueltig_bis") or "")
    if von:
        try:
            from datetime import datetime, timezone
            bis = datetime.fromisoformat(von.replace("Z", "+00:00"))
        except Exception:
            # -18: GEMESSEN - ein unlesbares Ablaufdatum wurde

            # uebergangen ("pass"), und der Code galt unbegrenzt. Ein
            # Datum, das niemand lesen kann, ist kein Freibrief: der
            # Code ist dann UNGUELTIG.
            return False, "Ablaufdatum unlesbar"
        if bis.tzinfo is None:
            bis = bis.replace(tzinfo=timezone.utc)
        if bis < datetime.now(timezone.utc):
            return False, "Code abgelaufen"
    else:
        # -18: ganz ohne Ablauf gilt der Code auch nicht ewig.

        return False, "kein Ablaufdatum gesetzt"
    return True, ""


def _install_skript(request, key=""):
    """Linux-Einzeiler: das Skript mit Serveradresse und Schluessel.

    Der Platzhalter __SERVER__ wird ersetzt, damit derselbe Text auf jedem
    Host funktioniert - kein hartkodierte Adresse im ausgelieferten Stand.

    : `__INSTALL_KEY__` traegt den Schluessel, wenn der Aufruf ihn

    mitbringt. Dann laeuft das Skript ohne weitere Argumente durch.
    """
    roh = _lies("agent/linux/install.sh")
    if roh is None:
        return None
    ziel = _endpunkt(request)
    if not ziel:
        ziel = ""     # der Aufrufer prueft das und zeigt eine Meldung
    text = roh.decode("utf-8").replace("__SERVER__", ziel)
    # -20: GEMESSEN - der Schluessel wurde in das ausgelieferte

    # Shellskript eingesetzt (`__INSTALL_KEY__`). Damit stand er in
    # jeder Kopie, in jeder Shell-History, in jedem Backup eines
    # Installationsprotokolls - dauerhaft und ohne Ablauf.
    #
    # Jetzt bleibt der Platzhalter STEHEN. Das Skript setzt dann KEY=""
    # und verlangt einen Einmal-Code (Pfad, den der Installer schon
    # kennt). Wer den Schluessel weiter im Aufruf mitgeben will, laedt
    # ihn direkt beim Download - dort gilt er fur diesen einen Abruf
    # und steht in keiner Datei.
    #
    # Was NICHT passiert: der Schluessel wird nicht mehr in den Text
    # geschrieben. Der Parameter `key` bleibt aus Kompatibilitaet
    # angenommen und nur geprueft (fuer das Log).
    if key and _install_key_gueltig(key):
        print("[install.sh] Schluessel mitgegeben, wird NICHT ins "
              "Skript geschrieben", flush=True)
    return text


def _liesmich(os_name, ziel, fehlend, einmal_code=""):
    """Was der Nutzer lesen soll, bevor er klickt.

    : `einmal_code` sagt, ob das Paket einen Code enthaelt. Ohne ihn

    darf die Anleitung keinen nennen - sonst sucht der Nutzer eine Datei,
    die nicht da ist.
    """
    # die Anzeigenamen. "macos" klein sieht in einer Anleitung

    # nach einem Fehler aus.
    anzeige = {"macos": "macOS", "windows": "Windows",
               "linux": "Linux"}.get(os_name, os_name)
    schnell = {
        "macos": ("SCHNELLSTART\n"
                  "  tar xzf nghls-agent-macos.tar.gz\n"
                  "  cd nghls-agent-macos\n"
                  "  sudo ./install.sh\n\n"),
        "windows": ("SCHNELLSTART\n"
                    "  Expand-Archive nghls-agent-windows.zip -DestinationPath .\n"
                    "  cd nghls-agent-windows\n"
                    "  Start-Process -Verb RunAs ." + chr(92)
                    + "Install-nghls.cmd\n\n"),
    }.get(os_name, "")
    # Das Paket entpackt in einen Ordner. Die Anleitung muss

    # damit anfangen - sonst sucht der Nutzer install.sh im aktuellen
    # Verzeichnis.
    ordner_an = {"macos": "nghls-agent-macos",
                 "linux": "nghls-agent-linux"}.get(
                     os_name, f"nghls-agent-{os_name}")
    start = ("cd " + ordner_an + "\n"
             + (".\\Install-nghls.cmd" if os_name == "windows"
                else "sudo ./install.sh"))
    text = f"""nghls-Agent fuer {anzeige}
{"=" * 40}

SO GEHT ES (im entpackten Ordner):
  {start.replace(chr(10), chr(10) + "  ")}

{schnell}Erzeugt: {datetime.now(timezone.utc).isoformat()[:19]}Z
Aufnahme: {ziel}/ingest/host

INHALT
"""
    for name, _rel, _p in DATEIEN.get(os_name, []):
        marke = "  (FEHLT)" if name in fehlend else ""
        text += f"  {name}{marke}\n"
    # kein Token mehr im Paket. Der Einmal-Code (falls die UI ihn

    # mitgibt) ist das Einzige, was ein Geheimnis sein koennte.
    text += """  nghls-endpunkt.txt   die Adresse der Aufnahme
"""
    if einmal_code:
        text += """  nghls-einmalcode.txt dein Einmal-Code (nicht weitergeben!)
                       gilt 15 Minuten und genau einmal. Der Installer loest ihn
                       gegen ein Geraete-Token ein, das nur diesen Rechner
                       darf.
"""
    else:
        text += """  (kein Einmal-Code - das Paket enthaelt KEIN Geheimnis)
                       Der Installer braucht einen Code von der
                       Agentenseite: /agent -> "Token" -> Einmal-Code.
"""
    text += """
"""

    # je System die passende Anleitung.

    if os_name == "macos":
        text += """INSTALLATION (macOS)
  1. Entpacken - legt den Ordner nghls-agent-macos an:
         tar xzf nghls-agent-macos.tar.gz
         cd nghls-agent-macos
  2. Installieren (mit dem Einmal-Code aus diesem Paket):
         sudo ./install.sh

     Ohne Code-Datei: den Code von der Agentenseite holen und
         sudo ./install.sh <CODE>

  Der Installer legt den Dienst als launchd-Daemon an - der Agent startet
  beim Booten von selbst und laeuft weiter, wenn er abstuerzt.

  Python 3 fehlt?
     xcode-select --install
     (rund 2 GB, einmalig. Ohne Python sendet der Agent nichts.)

  "Kann nicht geoeffnet werden, unbekannter Entwickler"?
     xattr -dr com.apple.quarantine .

  Wo er hingeht:
     Programm  /usr/local/lib/nghls
     Token     /var/lib/nghls/geraetetoken.txt   (nur root, 600)
     Dienst    /Library/LaunchDaemons/de.nghls.host.plist
     Log       /var/log/nghls-agent.log

DEINSTALLATION (macOS)
  sudo ./uninstall.sh
"""
    else:
        text += """INSTALLATION (Windows)
  1. Entpacken - legt den Ordner nghls-agent-windows an:
         Expand-Archive nghls-agent-windows.zip -DestinationPath .
         cd nghls-agent-windows
  2. Den Installer als Administrator starten:
         Start-Process -Verb RunAs .\\Install-nghls.cmd
  3. Der Installer richtet Sysmon, die Aufgabe und die Token-Datei ein
     und schickt ein Testereignis.

Die Datei ist nicht signiert. Windows zeigt beim ersten Start
"Unbekannter Herausgeber" - "Weitere Informationen" -> "Trotzdem ausfuehren".

DEINSTALLATION (Windows)
  powershell -ExecutionPolicy Bypass -File install.ps1 -Uninstall
"""

    text += """
WAS HIER DRIN IST
  Das Paket enthaelt KEINEN Master-Token. Seit gilt: der Einmal-Code

  (falls beigelegt) ist 15 Minuten gueltig und wird beim ersten Start
  verbraucht.
  Er ergibt ein Geraete-Token, das nur diesen Rechner betrifft.

  Wer den Code hat, kann fuer DIESEN Rechner Ereignisse einreichen, bis der
  Code verbraucht ist. Nach der Installation loeschen.

  Ein Master-Token ist in keinem Paket mehr enthalten.
"""
    return text
