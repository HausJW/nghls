#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": MITRE-Techniken aus SigmaHQ als Karte (sigma_id -> [T...]).


Die importierten Regeln tragen die Technik nicht in jeder YAML, und 1.265
Einzeldateien nachzupflegen kann niemand nachvollziehen. Dieses Werkzeug legt
eine Karte daneben, die `rules.py` beim Laden dazunimmt:

    python3 werkzeuge/sigma_import/mitre_karte.py --sigma-pfad /tmp/sigmahq \
        --ziel ui/rules/sigma_mitre.json

Nur `attack.tNNNN` und `attack.tNNNN.NNN` zaehlen. Taktik-Tags wie
`attack.execution` sind keine Technik und bleiben weg.
"""
import argparse
import json
import os
import re
import sys

import yaml

TECHNIK = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


def karte(pfad):
    """Alle Sigma-Regeln unter `pfad` lesen und Techniken je Regel-ID sammeln.

    -13: GEMESSEN - `out[sid] = techniken` liess die zuletzt gelesene

    Datei gewinnen, ohne Meldung. Zwei Regeln mit derselben Sigma-ID (ein
    kopierter YAML-Block, ein Upstream-Fehler) ergaben stillschweigend eine
    der beiden Techniklisten.
    Jetzt: Kollision wird als Fehler gemeldet, mit beiden Dateinamen.
    """
    out = {}
    quelle = {}
    for wurzel, _, dateien in os.walk(pfad):
        for name in dateien:
            if not name.endswith((".yml", ".yaml")):
                continue
            try:
                with open(os.path.join(wurzel, name), encoding="utf-8") as f:
                    regel = yaml.safe_load(f)
            except Exception:
                continue
            if not isinstance(regel, dict):
                continue
            sid = str(regel.get("id") or "").strip().lower()
            if not sid:
                continue
            techniken = sorted({
                m.group(1).upper()
                for tag in (regel.get("tags") or [])
                if (m := TECHNIK.match(str(tag)))
            })
            if techniken:
                if sid in out:
                    raise DoppelteId(sid, quelle[sid], os.path.join(wurzel, name))
                out[sid] = techniken
                quelle[sid] = os.path.join(wurzel, name)
    return out


class DoppelteId(Exception):
    """Zwei Sigma-Regeln mit derselben ID in zwei Dateien."""

    def __init__(self, sid, datei_a, datei_b):
        self.sid = sid
        self.datei_a = datei_a
        self.datei_b = datei_b
        super().__init__(
            f"Doppelte Sigma-ID {sid}:\n  {datei_a}\n  {datei_b}")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--sigma-pfad", required=True)
    p.add_argument("--ziel", required=True)
    a = p.parse_args(argv)
    if not os.path.isdir(a.sigma_pfad):
        print(f"Sigma-Pfad fehlt: {a.sigma_pfad}", file=sys.stderr)
        return 2
    try:
        daten = karte(a.sigma_pfad)
    except DoppelteId as e:
        print(str(e), file=sys.stderr)
        print("Zwei Regeln mit derselben ID: die Karte haette eine der beiden "
              "still verloren.", file=sys.stderr)
        return 1
    os.makedirs(os.path.dirname(os.path.abspath(a.ziel)), exist_ok=True)
    with open(a.ziel, "w", encoding="utf-8") as f:
        json.dump(daten, f, ensure_ascii=False, indent=1, sort_keys=True)
        f.write("\n")
    print(f"{len(daten)} Regeln mit Technik -> {a.ziel}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
