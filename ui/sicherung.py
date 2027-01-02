""": Sicherung herunterladen und wieder einspielen.


Bisher sicherte nur `aktualisieren.sh` nach `sicherung/<datum>/` - und zwar
.env, config und override. Zurueck kam davon nichts: wer sich eine Quelle
zerlegte oder eine Installation neu aufsetzte, trug alles von Hand ein.

Was hier gesichert wird, ist genau das, was NICHT im Repo und NICHT in
Docker-Volumes liegt:

    .env            Zugangsdaten der Quellen (0640, Besitzer 10001)
    config/         quellen.env, ziele.yaml, Regeln
    data/           kleine Zustandsdateien (JSON/YAML/TXT), keine Logs

Der OpenSearch-Bestand steckt im Volume und ist bewusst NICHT Teil der
Sicherung: er ist aus den Quellen reproduzierbar, waere aber zig GB gross.

Wiederherstellen ist absichtlich streng:
  * nur .tar.gz/.tgz, max 50 MB
  * kein absoluter Pfad, kein "..", nur .env, config/ und data/
  * der aktuelle Stand wird vorher nach data/sicherung-vorher-<zeit>/
    kopiert - ein Fehlgriff soll nicht der letzte sein
"""
import io
import os
import shutil
import tarfile
from datetime import datetime, timezone

from fastapi import APIRouter, File, UploadFile
from fastapi.responses import JSONResponse, StreamingResponse

import einrichtung

router = APIRouter()

BASIS = "/app"                     # im Container
ERLAUBT = (".env", "config/", "data/")
MAX_BYTE = 50 * 1024 * 1024
KLEIN_MAX = 10 * 1024 * 1024       # data/: nur kleine Dateien
DATA_ENDUNGEN = (".json", ".yaml", ".yml", ".txt", ".env")


def _zeit():
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")


def _mitnehmen(name, groesse):
    """Was gehoert in die Sicherung?"""
    if name == ".env":
        return True
    if name.startswith("config/"):
        return True
    if name.startswith("data/"):
        return (name.count("/") == 1 or name.count("/") == 2) \
            and name.lower().endswith(DATA_ENDUNGEN) and groesse <= KLEIN_MAX
    return False


def _archiv():
    """Baut das tar.gz im Speicher. Klein genug (ohne Bestand)."""
    puffer = io.BytesIO()
    anzahl = 0
    with tarfile.open(fileobj=puffer, mode="w:gz") as tar:
        for ordner in (".env", "config", "data"):
            pfad = os.path.join(BASIS, ordner)
            if os.path.isfile(pfad):
                tar.add(pfad, arcname=ordner)
                anzahl += 1
                continue
            if not os.path.isdir(pfad):
                continue
            for wurzel, _d, dateien in os.walk(pfad):
                for d in dateien:
                    voll = os.path.join(wurzel, d)
                    rel = os.path.relpath(voll, BASIS).replace(os.sep, "/")
                    try:
                        groesse = os.path.getsize(voll)
                    except OSError:
                        continue
                    if groesse > KLEIN_MAX or not _mitnehmen(rel, groesse):
                        continue
                    tar.add(voll, arcname=rel)
                    anzahl += 1
    puffer.seek(0)
    return puffer, anzahl


@router.get("/api/sicherung/erstellen")
def erstellen():
    puffer, anzahl = _archiv()
    if not anzahl:
        return JSONResponse({"fehler": "nichts zu sichern gefunden"},
                            status_code=500)
    name = f"nghls-sicherung-{_zeit()}.tar.gz"
    return StreamingResponse(
        puffer, media_type="application/gzip",
        headers={"Content-Disposition": f'attachment; filename="{name}"'})


def _pruefe(name):
    """Tar-Mitglied sicher? Rueckgabe (ok, grund)."""
    if not name or name.startswith("/") or ".." in name.split("/"):
        return False, f"unsicherer Pfad: {name[:60]}"
    if not name.startswith(ERLAUBT):
        return False, f"nicht erlaubt: {name[:60]}"
    return True, ""


@router.post("/api/sicherung/einspielen")
async def einspielen(datei: UploadFile = File(...)):
    roh = await datei.read()
    if len(roh) > MAX_BYTE:
        return JSONResponse({"fehler": "Datei groesser als 50 MB"},
                            status_code=413)
    if not tarfile.is_tarfile(io.BytesIO(roh)):
        return JSONResponse(
            {"fehler": "kein tar.gz - erwartet wird eine NGHLS-Sicherung"},
            status_code=400)

    ziel = os.path.join(BASIS, "data", ".wiederherstellen-" + _zeit())
    os.makedirs(ziel, exist_ok=True)
    wieder = []
    try:
        with tarfile.open(fileobj=io.BytesIO(roh), mode="r:gz") as tar:
            for m in tar.getmembers():
                if not m.isfile():
                    continue
                ok, grund = _pruefe(m.name)
                if not ok:
                    shutil.rmtree(ziel, ignore_errors=True)
                    return JSONResponse({"fehler": grund}, status_code=400)
                # filter="data": keine Geraetedateien, keine absoluten
                # Pfade, keine Links - auch wenn das Archiv manipuliert ist.
                tar.extract(m, path=ziel, filter="data")
                wieder.append(m.name)
        if not wieder:
            shutil.rmtree(ziel, ignore_errors=True)
            return JSONResponse({"fehler": "Sicherung ist leer"},
                                status_code=400)

        # 1. aktuellen Stand wegsichern - der Fehlgriff darf nicht der letzte sein
        vorher = os.path.join(BASIS, "data", "sicherung-vorher-" + _zeit())
        os.makedirs(vorher, exist_ok=True)
        for teil in (".env", "config", "data"):
            quelle = os.path.join(BASIS, teil)
            if not os.path.exists(quelle):
                continue
            zielp = os.path.join(vorher, teil)
            if not os.path.isdir(quelle):
                shutil.copy2(quelle, zielp)
                continue
            if teil != "data":
                shutil.copytree(quelle, zielp, dirs_exist_ok=True)
                continue
            # data/ enthaelt den Sicherungsordner selbst und grosse Caches
            # (nvd, *.db) - nur die kleinen Zustandsdateien wie im Archiv.
            for wurzel, ordner, dateien in os.walk(quelle):
                ordner[:] = [d for d in ordner
                             if not d.startswith("sicherung-vorher-")
                             and not d.startswith(".wiederherstellen-")]
                for d in dateien:
                    voll = os.path.join(wurzel, d)
                    rel = os.path.relpath(voll, BASIS).replace(os.sep, "/")
                    try:
                        groesse = os.path.getsize(voll)
                    except OSError:
                        continue
                    if not _mitnehmen(rel, groesse):
                        continue
                    zp = os.path.join(vorher, rel)
                    os.makedirs(os.path.dirname(zp), exist_ok=True)
                    shutil.copy2(voll, zp)

        # 2. einspielen
        for name in wieder:
            quelle = os.path.join(ziel, name)
            if not os.path.exists(quelle):
                continue
            zielp = os.path.join(BASIS, name)
            os.makedirs(os.path.dirname(zielp) or BASIS, exist_ok=True)
            if os.path.isdir(zielp):          # z.B. config/ existiert schon
                shutil.copy2(quelle, zielp)
            else:
                shutil.copy2(quelle, zielp)
        # Rechte wie bei 

        envp = os.path.join(BASIS, ".env")
        if os.path.isfile(envp):
            try:
                os.chmod(envp, 0o640)
            except OSError:
                pass
    finally:
        shutil.rmtree(ziel, ignore_errors=True)

    # 3. Sammler wecken, damit die neue Konfiguration sofort greift
    angestossen = einrichtung.anstossen("sicherung")

    return JSONResponse({
        "ok": True,
        "dateien": len(wieder),
        "beispiele": wieder[:8],
        "vorher": os.path.relpath(vorher, BASIS),
        "angestossen": bool(angestossen),
        "hinweis": ("Sicherung eingespielt. Die Quellen-Konfiguration gilt "
                    "ab dem naechsten Lauf; der Sammler wurde geweckt. Der "
                    "Geraete-Token steht in .env auf dem Host und ist nicht "
                    "Teil der Sicherung - er bleibt unveraendert."),
    })
