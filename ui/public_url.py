# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Zugang ueber einen Namen, fuer jede Installation.


NGHLS kann hinter einem Reverse Proxy mit eigenem Namen und Zertifikat
laufen. Das ist eine Moeglichkeit, nicht die Vorgabe. Wer NGHLS von GitHub
installiert, hat oft keinen Namen, keinen Proxy und kein Zertifikat.

Diese Datei macht den Namen zu einer EINSTELLUNG:
    PUBLIC_URL=https://nghls.example.com     (oder leer)

Drei Regeln, die hier durchgesetzt werden:
  1. Schema Pflicht (`http://` oder `https://`). Ohne Schema ist der Wert
     mehrdeutig - `nghls.example.com` ohne `https` waere eine stille
     Annahme ueber TLS.
  2. Kein Pfad. NGHLS kennt seine Basis nicht und wuerde `/nghls/agent`
     falsch bauen.
  3. Kein Schraegstrich am Ende. Wird abgeschnitten, nicht abgelehnt -
     ein `/` zu viel ist ein Tippfehler, kein Fehlverhalten.

WAS NICHT GEPRUEFT WIRD: ob der Name erreichbar ist. Ein Installer, der
beim Setzen eine DNS-Abfrage macht, blockiert bei einem Tippfehler, den
man spaeter korrigiert.
"""
import os
import re

_SCHEMA = re.compile(r"^https?://", re.I)
_RE_SCHRAEG = re.compile(r"/+$")


def pruefe(wert):
    """(ok, fehler, sauber). `fehler` ist ein Satz, kein Stacktrace.

    Leer ist gueltig: "nur IP und Port" ist ein bewusster Zustand.
    """
    roh = str(wert or "").strip()
    if not roh:
        return True, None, ""

    if not _SCHEMA.match(roh):
        return (False,
                "PUBLIC_URL braucht ein Schema: 'http://...' oder "
                "'https://...' - ohne ist unklar, ob TLS gemeint ist.",
                None)

    # Zuerst das Schema abtrennen, dann den Rest pruefen. Andersherum
    # frisst ein "Schraegstrich am Ende"-Ausdruck die "//" des Schemas und
    # aus "https://" wird "https:" - was dann als gueltig durchginge.
    ohne_schema = _SCHEMA.sub("", roh)
    # Schraegstrich am Ende weg - ein "/" zu viel ist ein Tippfehler.
    ohne_schema = _RE_SCHRAEG.sub("", ohne_schema)
    if "/" in ohne_schema:
        # Nach dem Schema darf kein Pfad kommen. Ein "/" nach dem Host
        # heisst: die Installation liegt unter einem Unterpfad - das
        # unterstuetzt NGHLS nicht.
        return (False,
                "PUBLIC_URL darf keinen Pfad enthalten (nur Schema und "
                "Rechnername, z.B. 'https://nghls.example.com').",
                None)

    if not ohne_schema:
        return (False, "PUBLIC_URL hat keinen Rechnernamen.", None)

    # Query, Fragment und Benutzerangaben sind keine Basis-URL.

    if any(z in ohne_schema for z in "?#@") or " " in ohne_schema:
        return (False,
                "PUBLIC_URL darf keine Benutzerangaben, Query oder Fragment "
                "enthalten (nur Schema und Rechnername).", None)

    schema = roh[:len(roh) - len(_SCHEMA.sub("", roh))]
    return True, None, schema + ohne_schema


def _ingest_ok(wert):
    """: PUBLIC_INGEST_URL pruefen - Schema, Host, optionaler Pfad."""

    roh = str(wert or "").strip()
    if not roh or not _SCHEMA.match(roh):
        return False
    rest = _SCHEMA.sub("", roh).rstrip("/")
    if not rest or any(z in rest for z in "?#@") or " " in rest:
        return False
    return True


def hole(env=None):
    """Der gesetzte Wert, oder "" wenn leer/ungueltig.

    Ein ungueltiger Wert wird NICHT stillschweigend benutzt: `pruefe` hat
    ihn abgelehnt, hier gibt es dann "" - lieber "nicht gesetzt" als eine
    kaputte Adresse in der Agenten-Anleitung.
    """
    env = env if env is not None else os.environ
    ok, _fehler, sauber = pruefe(env.get("PUBLIC_URL", ""))
    return sauber if ok else ""


def ingest_url(env=None, request=None):
    """Wohin Agenten sich melden.

    Reihenfolge:
      1. PUBLIC_INGEST_URL - der genaueste Wert, gewinnt immer
      2. PUBLIC_URL + /ingest/host
      3. derselbe Host wie die Anfrage, mit dem Ingest-Port
    """
    env = env if env is not None else os.environ
    fest = str(env.get("PUBLIC_INGEST_URL", "") or "").strip()
    if fest and _ingest_ok(fest):
        return fest.rstrip("/")
    # ungueltig -> wie nicht gesetzt behandeln (naechste Quelle)

    oeffentlich = hole(env)
    if oeffentlich:
        # Basis, NICHT der fertige Pfad: die Templates haengen
        # "/ingest/host" selbst an (agent_token.html, agent.html) und
        # agent_endpunkte schreibt ihn ins Zip. Mit Pfad hier entstuende
        # ".../ingest/host/ingest/host".
        return oeffentlich

    host = "127.0.0.1"
    try:
        host = request.url.hostname or host
    except Exception:
        pass
    port = str(env.get("INGEST_PORT", "8090") or "8090")
    return f"http://{host}:{port}"



def _mit_pfad(basis):
    """Die Adresse, die im Agenten-Zip landet - mit /ingest/host.

    `ingest_url` liefert die Basis; das Zip und die Anleitungen haengen den
    Pfad an. Auf /settings soll stehen, was der Agent wirklich aufruft,
    nicht die Basis.
    """
    b = str(basis or "").rstrip("/")
    if b.endswith("/ingest/host"):
        return b
    return b + "/ingest/host"


def unverschluesselt(env=None, request_schema=None):
    """Warnung: PUBLIC_URL ist http, die Oberflaeche laeuft ueber https.

    Kein Blocker - eine Auskunft. Wer im LAN ohne TLS arbeitet, soll das
    duerfen.
    """
    env = env if env is not None else os.environ
    wert = hole(env)
    if not wert:
        return False
    if not wert.lower().startswith("http://"):
        return False
    return str(request_schema or "").lower() == "https"


def stand(env=None, request=None):
    """Die drei Zeilen fuer /settings → Erreichbarkeit.

    Reine Auskunft, keine Bewertung: "nicht gesetzt" ist kein Fehler.
    """
    env = env if env is not None else os.environ
    jetzt = ""
    schema = ""
    if request is not None:
        try:
            # Hinter einem Proxy sieht uvicorn "http" - der Browser aber
            # "https". Fuer die Anzeige zaehlt, wie der Aufruf wirklich
            # ankam, sonst steht dort "http://name", waehrend oben ein
            # Schloss ist.
            jetzt = str(request.base_url).rstrip("/")
            schema = (request.headers.get("x-forwarded-proto")
                      or request.url.scheme)
            if schema and jetzt.startswith("http://") and schema == "https":
                jetzt = "https://" + jetzt[len("http://"):]
        except Exception:
            pass

    oeffentlich = hole(env)
    return {
        "jetzt": jetzt or None,
        "public_url": oeffentlich or None,
        "ingest": _mit_pfad(ingest_url(env, request)),
        "unverschluesselt": unverschluesselt(env, schema),
        "hinweis": (None if oeffentlich else
                    "nicht gesetzt - Agenten nutzen die Adresse aus ihrem "
                    "eigenen Aufruf"),
    }
