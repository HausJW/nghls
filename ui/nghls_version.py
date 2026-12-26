# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""Eine Version fuer alle Seiten.

Die Zahl stand hier als Literal und blieb bei "0.9" stehen, waehrend
`/api/version` schon 0.11.9 meldete - die Fusszeile log also. Jetzt lesen
beide dieselbe Datei `VERSION`, die `aktualisieren.sh` beim Bauen schreibt.
"""
import os

_BASIS = os.path.dirname(os.path.abspath(__file__))


def _lies() -> str:
    try:
        with open(os.path.join(_BASIS, "VERSION"), encoding="utf-8") as f:
            return f.read().strip() or "unbekannt"
    except Exception:
        return "unbekannt"


VERSION = _lies()

# Waehrend der Arbeit steht der Commit daneben (die Nummer bleibt

# stehen). Bei einer Auslieferung setzt der Update-Weg die Variable nicht -
# dann steht nur die Nummer. Die Zahl kommt aus der Umgebung, nicht aus
# einer Datei: `ui/COMMIT` schreibt weiterhin `aktualisieren.sh` und bleibt
# die Spur fuer /api/version.
_COMMIT = os.getenv("NGHLS_COMMIT", "").strip()
FASSUNG = f"{VERSION} · {_COMMIT[:7]}" if _COMMIT else VERSION


def _lies_pfad(pfad):
    try:
        with open(pfad, encoding="utf-8") as f:
            return f.read().strip()
    except Exception:
        return ""


def staende(laufend_pfad=None, repo_pfad=None):
    """: Repo-Stand gegen das laufende Image.


    Das Image traegt seine VERSION beim Bau ein. Wird der Code aktualisiert
    und der Bau vergessen, zeigt die Seite sonst weiter die alte Zahl und
    niemand merkt es. Der Repo-Stand kommt aus dem eingebundenen
    Repo-Verzeichnis (`/repo-ui`, siehe docker-compose) oder aus
    NGHLS_REPO_VERSION.
    """
    laufend = (_lies_pfad(laufend_pfad
                          or os.path.join(_BASIS, "VERSION")) or VERSION)
    repo = _lies_pfad(repo_pfad
                      or os.getenv("NGHLS_REPO_VERSION_DATEI",
                                   "/repo-ui/VERSION"))
    repo = repo or os.getenv("NGHLS_REPO_VERSION", "").strip()
    # Ohne lesbares Repo ist der Repo-Stand UNBEKANNT, nicht

    # "gleich der laufenden Fassung". Vorher stand dort dieselbe Zahl und
    # behauptete damit etwas, das niemand geprueft hatte.
    if not repo:
        return {"laufend": laufend, "repo": "", "repo_bekannt": False,
                "abweichung": False, "text": ""}
    if repo == laufend:
        return {"laufend": laufend, "repo": repo, "repo_bekannt": True,
                "abweichung": False, "text": ""}
    return {"laufend": laufend, "repo": repo, "repo_bekannt": True,
            "abweichung": True,
            "text": (f"Repo {repo} · laufend {laufend} - der "
                     f"Container ist älter als der Code")}
