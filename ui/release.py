# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

""" - Release aus dem Dashboard: Version, Tag, beide Remotes.


WAS HIER STEHT
    Ein Knopf „Release veröffentlichen" auf Einstellungen › System.
    Ablauf: Patch-Version erhöhen, Commit `[release] 0.11.x`, Tag
    `v0.11.x` - und dann STOPP. Gepusht wird von Hand (Freigabe).
    Der Lauf liefert die Befehle dafür.

DIE REGELN
    Vor dem ersten Schreibvorgang wird geprüft:
      Arbeitsbaum sauber, HEAD auf `main`, Tests grün (falls vorhanden).
    Bricht eines ab, passiert NICHTS. Kein halber Release.

    Jeder Schritt ist umkehrbar dokumentiert: die Sicherung liegt unter
    `sicherung/release-<zeit>`, der alte Stand als `ALT_REF`.

WAS HIER BEWUSST NICHT PASSIERT
    Kein `git push`. Nicht nach Gitea, nicht nach GitHub. Der Agent
    bereitet vor und nennt die Befehle; die Ausfuehrung bleibt beim
    Menschen.
"""
import os
import re
import subprocess
import sys
import uuid
from datetime import datetime, timezone

# /: /app haengt hinten. Das Repo (/src) muss gewinnen, sonst

# laufen Aenderungen in die Image-Kopie (gemessen: sources_page aus /app).
if "/app" not in sys.path:
    sys.path.append("/app")

SYSTEM = "ndr-system"
LAEUFE = "ndr-update-laeufe"

_REPO_ORTE = ("/repo", "/app", os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

client = None
TZ = None


def init(os_client, tz):
    global client, TZ
    client, TZ = os_client, tz


def _jetzt():
    return datetime.now(timezone.utc)


def _repo():
    for ort in _REPO_ORTE:
        if ort and os.path.isfile(os.path.join(ort, "ui", "VERSION")):
            return ort
    return None


def _git(ort, *args):
    r = subprocess.run(["git", "-C", ort, *args], capture_output=True,
                       text=True, timeout=60)
    return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()


def _remotes(ort):
    """Welche Remotes gibt es? Namen, nicht URLs."""
    rc, aus, _ = _git(ort, "remote")
    return [z.strip() for z in aus.splitlines() if z.strip()] if rc == 0 else []


def pruefe():
    """Kann ein Release gebaut werden? Gibt (ok, gruende)."""
    ort = _repo()
    if not ort:
        return False, ["Repo nicht gefunden"]

    gruende = []

    rc, schmutz, _ = _git(ort, "status", "--porcelain")
    if rc != 0:
        gruende.append("git status nicht lesbar")
    elif schmutz:
        gruende.append("Arbeitsbaum nicht sauber: "
                       + ", ".join(schmutz.splitlines()[:3]))

    rc, zweig, _ = _git(ort, "rev-parse", "--abbrev-ref", "HEAD")
    if zweig != "main":
        gruende.append(f"HEAD steht auf '{zweig}', nicht auf 'main'")

    rc, version, _ = _git(ort, "describe", "--tags", "--abbrev=0")
    roh = ""
    try:
        with open(os.path.join(ort, "ui", "VERSION"), encoding="utf-8") as f:
            roh = f.read().strip()
    except Exception:
        gruende.append("ui/VERSION nicht lesbar")

    # Die angekündigte Testprüfung wird wirklich ausgeführt, wenn

    # das Repo eine Testsuite mitbringt. Fehlt sie (Produktions-Image),
    # bleibt es beim bisherigen Verhalten.
    tests_ok, tests_grund = _tests_ok(ort)
    if tests_ok is False:
        gruende.append("Tests: " + tests_grund)

    return (not gruende), gruende


def _tests_ok(ort):
    """Prüfstand ausführen. (True|False|None, Text) - None: keine Suite da."""
    skript = os.path.join(ort, "werkzeuge", "release_pruefung.sh")
    if not os.path.isfile(skript):
        return None, "keine Testsuite im Repo"
    try:
        p = subprocess.run(["bash", skript], cwd=ort, capture_output=True,
                           text=True, timeout=1800)
    except Exception as e:
        return False, f"nicht ausführbar ({type(e).__name__})"
    if p.returncode != 0:
        zeile = (p.stdout or "").strip().splitlines()[-1:] or ["rot"]
        return False, "Prüfstand rot: " + zeile[0][:120]
    return True, "grün"


def _rollback(ort, alt_ver, alt_ref):
    """: halben Release zurücknehmen (Version, Commit, Tag)."""

    try:
        with open(os.path.join(ort, "ui", "VERSION"), "w",
                  encoding="utf-8") as f:
            f.write(str(alt_ver) + "\n")
    except Exception:
        pass
    if alt_ref:
        _git(ort, "reset", "--hard", alt_ref)


def _naechste_version(ort):
    """Patch um eins hoch. 0.11.53 -> 0.11.54."""
    try:
        with open(os.path.join(ort, "ui", "VERSION"), encoding="utf-8") as f:
            alt = f.read().strip()
    except Exception:
        return None, None
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)$", alt or "")
    if not m:
        return None, None
    haupt, neben, patch = (int(x) for x in m.groups())
    return alt, f"{haupt}.{neben}.{patch + 1}"


def veroeffentlichen(wer, nach_github=True):
    """Release bauen. Gibt (id, fehler)."""
    ort = _repo()
    if not ort:
        return None, "Repo nicht gefunden"
    if client is None:
        return None, "kein Index"

    ok, gruende = pruefe()
    if not ok:
        return None, "; ".join(gruende)

    alt_ver, neu_ver = _naechste_version(ort)
    if not neu_ver:
        return None, "ui/VERSION ist keine Zahl in der Form x.y.z"

    lid = f"release-{uuid.uuid4().hex[:10]}"
    doc = {
        "id": lid, "art": "release", "wer": str(wer)[:60],
        "gestartet": _jetzt().isoformat(), "fertig": False,
        "von_version": alt_ver, "nach_version": neu_ver,
        "log": [], "ergebnis": None, "fehler": None,
    }
    try:
        client.index(index=LAEUFE, id=lid, body=doc, refresh=True)
    except Exception as e:
        return None, str(e)[:100]

    # ALT_REF und Sicherung, bevor irgendetwas geschrieben wird.

    _, alt_ref, _ = _git(ort, "rev-parse", "HEAD")
    try:
        with open(os.path.join(ort, "ui", "VERSION"), encoding="utf-8") as f:
            alt_inhalt = f.read()
    except Exception:
        alt_inhalt = str(alt_ver) + "\n"
    sicherung = os.path.join(
        ort, "sicherung", "release-" + _jetzt().strftime("%Y%m%d-%H%M%S"))
    try:
        os.makedirs(os.path.join(sicherung, "ui"), exist_ok=True)
        with open(os.path.join(sicherung, "ui", "VERSION"), "w",
                  encoding="utf-8") as f:
            f.write(alt_inhalt)
    except Exception as e:
        _ende(lid, fehler=f"Sicherung: {e}")
        return None, f"Sicherung nicht anlegbar: {str(e)[:80]}"

    remotes = _remotes(ort)
    ergebnis = {"version": neu_ver, "tag": f"v{neu_ver}",
                "alt_ref": alt_ref, "sicherung": sicherung,
                "pushes": {}, "hinweise": []}
    _stand = {"commit": False, "tag": False}

    def _abbrechen(msg):
        if _stand["tag"]:
            _git(ort, "tag", "-d", f"v{neu_ver}")
        _rollback(ort, alt_ver, alt_ref)
        _ende(lid, fehler=msg)
        _audit(wer, {"art": "release_fehlgeschlagen", "lauf": lid,
                     "fehler": msg, "von_version": alt_ver,
                     "nach_version": neu_ver})
        return None, msg

    def _log(z):
        try:
            client.update(index=LAEUFE, id=lid, body={
                "script": {"source": ("if (ctx._source.log == null) "
                                      "{ ctx._source.log = new ArrayList(); } "
                                      "ctx._source.log.add(params.z);"),
                           "params": {"z": str(z)[:300]}}})
        except Exception:
            pass

    # 1. Version schreiben
    try:
        with open(os.path.join(ort, "ui", "VERSION"), "w",
                  encoding="utf-8") as f:
            f.write(neu_ver + "\n")
        _log(f"ui/VERSION: {alt_ver} -> {neu_ver}")
    except Exception as e:
        _log(f"ui/VERSION nicht schreibbar: {e}")
        return _abbrechen("ui/VERSION nicht schreibbar")

    # 2. Commit
    rc, _, err = _git(ort, "add", "ui/VERSION")
    if rc != 0:
        _log(f"git add: {err[:120]}")
        return _abbrechen("git add gescheitert")

    rc, _, err = _git(ort, "-c", "user.name=harry",
                      "-c", "user.email=harry@example.invalid",
                      "commit", "-q", "-m", f"[release] {neu_ver}")
    if rc != 0:
        _log(f"git commit: {err[:120]}")
        return _abbrechen("git commit gescheitert")
    _stand["commit"] = True
    rc, commit, _ = _git(ort, "rev-parse", "--short", "HEAD")
    ergebnis["commit"] = commit
    _log(f"Commit {commit}")

    # 3. Tag - : kein -f. Ein vorhandener Tag wird nicht verschoben.

    rc, _, err = _git(ort, "tag", f"v{neu_ver}")
    if rc != 0:
        _log(f"git tag: {err[:120]}")
        return _abbrechen("git tag gescheitert (Tag existiert?)")
    _stand["tag"] = True
    _log(f"Tag v{neu_ver}")

    # 4. : KEIN Push. Der Agent bereitet den Release vor; gepusht

    # wird von Hand (Freigabe). Ein Agent, der selbst nach aussen
    # schreibt, ist eine Entscheidung, die nicht hierher gehoert.
    #
    # Was der Lauf liefert: Version, Commit, Tag - und die Befehle, die
    # jemand ausfuehren muss.
    ergebnis["vorbereitet"] = True
    ergebnis["pushes"] = {}
    ergebnis["befehle"] = []
    for r in remotes:
        ergebnis["befehle"].append(f"git push {r} main")
        ergebnis["befehle"].append(f"git push {r} v{neu_ver}")
    if "github" not in remotes:
        ergebnis["hinweise"].append(
            "Kein 'github'-Remote. Wenn nach GitHub soll: "
            "git remote add github git@github.com:<owner>/<repo>.git "
            "und einen Deploy-Key mit Schreibrecht hinterlegen.")
    ergebnis["hinweise"].append(
        "Der Agent hat NICHTS gepusht. Die Befehle stehen unter 'befehle'.")
    _log("Release vorbereitet - kein Push durch den Agenten")
    for b in ergebnis["befehle"]:
        _log(f"  {b}")

    _ende(lid, ergebnis=ergebnis)

    _audit(wer, {**ergebnis, "lauf": lid})
    return lid, None


def _ende(lid, fehler=None, ergebnis=None):
    if client is None:
        return
    try:
        client.update(index=LAEUFE, id=lid, body={"doc": {
            "fertig": True, "beendet": _jetzt().isoformat(),
            "fehler": fehler, "ergebnis": ergebnis}}, refresh=True)
    except Exception:
        pass


def _audit(wer, daten):
    if client is None:
        return
    try:
        daten = dict(daten)
        art = daten.pop("art", "release_veroeffentlicht")
        client.index(index=SYSTEM, refresh=True, body={
            "art": art, "wer": str(wer)[:60],
            "zeit": _jetzt().isoformat(), **daten})
    except Exception:
        pass


def registriere(app):
    from fastapi import Request
    from fastapi.responses import JSONResponse

    def _wer(request):
        try:
            b = getattr(request.state, "benutzer", None)
            if b:
                return str(b)
        except Exception:
            pass
        return None

    @app.post("/api/release/pruefen")
    async def api_release_pruefen(request: Request):
        if not _wer(request):
            return JSONResponse({"fehler": "nicht angemeldet"}, status_code=401)
        ok, gruende = pruefe()
        ort = _repo()
        ver = None
        if ort:
            try:
                with open(os.path.join(ort, "ui", "VERSION"),
                          encoding="utf-8") as f:
                    ver = f.read().strip()
            except Exception:
                pass
        return {"moeglich": ok, "gruende": gruende, "version": ver,
                "remotes": _remotes(ort) if ort else []}

    @app.post("/api/release/veroeffentlichen")
    async def api_release_veroeffentlichen(request: Request):
        wenn = _wer(request)
        if not wenn:
            return JSONResponse({"fehler": "nicht angemeldet"}, status_code=401)
        if os.getenv("NGHLS_ENTWICKLUNG", "").strip() != "1":
            return JSONResponse(
                {"fehler": "Nur auf dem Entwicklungsrechner verfügbar "
                           "(NGHLS_ENTWICKLUNG=1). Auf einer Installation "
                           "gibt es dafür 'Update einspielen'."},
                status_code=403)
        lid, fehler = veroeffentlichen(wenn)
        if fehler:
            return JSONResponse({"fehler": fehler}, status_code=409)
        return {"gestartet": True, "lauf": lid}
