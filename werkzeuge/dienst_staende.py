#!/usr/bin/env python3
"""Laeuft jeder Dienst mit dem Stand seiner Dateien?

Vergleicht je Dienst das Erstellungsdatum seines Images mit dem neuesten
Commit, der seinen Bauordner beruehrt. Ein Dienst, dessen Ordner sich seit
dem Bau geaendert hat, laeuft mit altem Code - auch wenn der Container
"up" ist.

    ./werkzeuge/dienst_staende.py            # Tabelle
    ./werkzeuge/dienst_staende.py --streng   # Exit 1, wenn etwas alt ist
"""
from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import subprocess
import sys

HIER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# -34: Dateien, die mehrere Dienste teilen. Eine Aenderung daran

# kann einen Dienst veralten lassen, ohne dass sein Bauordner beruehrt
# wurde.
KONTEXT_DATEIEN = ["docker-compose.yml", "requirements.txt"]


def sh(*befehl):
    try:
        return subprocess.run(befehl, cwd=HIER, capture_output=True,
                              text=True, timeout=60).stdout.strip()
    except Exception:
        return ""


def _compose():
    """-35: GEMESSEN - `bauordner` kannte nur die kurze Form

    `build: ./ui`. Die Langform
        build:
          context: ./ui
    wurde still uebersprungen - der Dienst galt als "kein Bauordner" und
    fiel aus jeder Pruefung.
    Jetzt YAML lesen statt Muster raten.
    """
    import yaml
    with open(os.path.join(HIER, "docker-compose.yml"), encoding="utf-8") as f:
        d = yaml.safe_load(f) or {}
    return d.get("services") or {}


def bauordner(dienst, dienste=None):
    """build: ./dns  oder  build: {context: ./dns}  ->  dns"""
    dienste = dienste if dienste is not None else _compose()
    eintrag = dienste.get(dienst) or {}
    build = eintrag.get("build")
    if isinstance(build, str):
        pfad = build
    elif isinstance(build, dict):
        pfad = build.get("context") or ""
    else:
        return ""
    return str(pfad).lstrip("./") if pfad != "." else ""


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--streng", action="store_true",
                   help="Exit 1, wenn ein Dienst aelter ist als seine Dateien")
    a = p.parse_args()

    dienste = [z.split()[0] for z in sh("docker", "compose", "config",
                                        "--services").splitlines() if z.strip()]
    if not dienste:
        print("Kein Compose-Verbund gefunden.")
        return 2

    alt = []
    # -36: GEMESSEN - Dienste ohne erkannten Bauordner (und solche

    # ohne Container) fielen aus jeder Zeile und aus der Schlussmeldung.
    # Die konnte dann "Alle Dienste laufen mit dem Stand ihrer Dateien"
    # sagen, obwohl die Haelfte nie geprueft wurde.
    ungeprueft = []
    dienste_yaml = _compose()
    print(f"{'Dienst':<18} {'Bild gebaut':<18} {'letzte Aenderung':<18} Stand")
    for d in dienste:
        ordner = bauordner(d, dienste_yaml)
        if not ordner:
            print(f"{d:<18} {'-':<18} {'-':<18} UNGEPRUEFT (kein Bauordner)")
            ungeprueft.append(d)
            continue
        cids = sh("docker", "compose", "ps", "-q", d).splitlines()
        if not cids:
            print(f"{d:<18} {'-':<18} {'-':<18} kein Container")
            alt.append(d)
            continue
        # -33: GEMESSEN - hier stand `State.StartedAt`. Ein Container

        # ist aber nicht frisch, nur weil er vor einer Minute gestartet
        # wurde: geprueft werden muss das IMAGE. Ein altes Image mit einem
        # Neustart sah aus wie aktueller Code.
        # Jetzt: Bauzeit des Images (.Created), ueber .Image des Containers.
        bild_id = sh("docker", "inspect", "-f", "{{.Image}}", cids[0])
        if not bild_id:
            print(f"{d:<18} {'-':<18} {'-':<18} kein Image")
            alt.append(d)
            continue
        gebaut = sh("docker", "inspect", "-f", "{{.Created}}", bild_id)
        if not gebaut:
            print(f"{d:<18} {'-':<18} {'-':<18} kein Startzeitpunkt")
            alt.append(d)
            continue
        try:
            g = dt.datetime.fromisoformat(gebaut.replace("Z", "+00:00"))
            g_ts = g.timestamp()
            g_txt = g.strftime("%d.%m. %H:%M")
        except ValueError:
            g_ts, g_txt = 0, "?"
        # -34: GEMESSEN - geprueft wurde nur der Bauordner. Eine

        # Aenderung an einer GEMEINSAM genutzten Datei (Dockerfile-Basis,
        # gemeinsame Module, compose) erreicht den Dienst genauso.
        # Jetzt zusaetzlich der letzte Commit ueber die Kontextdateien.
        pfade = [ordner] if ordner else []
        pfade += KONTEXT_DATEIEN
        c_ts = int(sh("git", "log", "-1", "--format=%ct", "--",
                      *[x for x in pfade if x]) or 0)
        c_hash = sh("git", "log", "-1", "--format=%h", "--",
                    *[x for x in pfade if x]) or "-"
        try:
            c_txt = dt.datetime.fromtimestamp(c_ts).strftime("%d.%m. %H:%M")
        except (ValueError, OSError):
            c_txt = "?"
        if c_ts > g_ts + 5:
            print(f"{d:<18} {g_txt:<18} {c_txt:<18} ALT ({c_hash})")
            alt.append(d)
        else:
            print(f"{d:<18} {g_txt:<18} {c_txt:<18} ok")

    geprueft = len(dienste) - len(ungeprueft)
    if alt:
        print()
        print("Aelter als ihre Dateien: " + ", ".join(alt))
        # -37: GEMESSEN - der Vorschlag `up -d` ohne Namen startete den

        # GANZEN Verbund neu, obwohl nur einige Dienste alt waren.
        print("  docker compose build " + " ".join(alt) +
              " && docker compose up -d " + " ".join(alt))
    print()
    # -36b: immer beide Zahlen nennen, nie "alle aktuell" behaupten,

    # wenn etwas ungeprueft blieb.
    print(f"Geprueft: {geprueft} von {len(dienste)} Diensten.")
    if ungeprueft:
        print("Ungeprueft: " + ", ".join(ungeprueft))
    if not alt and not ungeprueft:
        print("Alle Dienste laufen mit dem Stand ihrer Dateien.")
    elif not alt:
        print("Keiner der geprueften Dienste ist aelter als seine Dateien.")
    if alt:
        return 1 if a.streng else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
