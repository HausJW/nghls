# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Berichte verschicken - SMTP und Telegram.


Der Bericht bleibt eine HTML-Datei. SMTP traegt sie als Anhang, Telegram als
Dokument; eine Testnachricht ist eine Zeile, keine Datei.

Zugangsdaten kommen aus der Umgebung (settings.get liest env, dann Datei).
Sie tauchen weder in Antworten noch in Fehlermeldungen noch im Log auf: jede
Fehlerzeile wird vor der Rueckgabe von Passwort und Token befreit.

Kein Wiederholen. Ein Kanal, der beim ersten Versuch nicht erreichbar ist,
bleibt es bis zum naechsten Klick - der Knopf ist die Wiederholung.
"""
import smtplib
import ssl
from datetime import datetime
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

import requests

import settings

TIMEOUT = 15


def _kanal():
    return str(settings.get("BERICHT_KANAL") or "kein").strip().lower()


def status():
    """Was ist eingerichtet? Grundlage fuer die Knoepfe auf /berichte."""
    kanal = _kanal()
    smtp = bool(settings.get("SMTP_HOST") and settings.get("SMTP_TO"))
    telegram = bool(settings.get("TELEGRAM_TOKEN")
                    and settings.get("TELEGRAM_CHAT_ID"))
    return {"kanal": kanal, "smtp": smtp, "telegram": telegram,
            "bereit": (kanal == "smtp" and smtp)
                      or (kanal == "telegram" and telegram)}


def _tls_an():
    return str(settings.get("SMTP_TLS") or "true").strip().lower() in (
        "true", "1", "ja")


def _empfaenger():
    roh = str(settings.get("SMTP_TO") or "")
    return [t.strip() for t in roh.split(",") if t.strip()]


def _sauber(text, *geheim):
    """Nichts, was ein Passwort oder Token enthaelt, verlaesst diese Datei."""
    s = str(text or "")
    for g in geheim:
        if g:
            s = s.replace(str(g), "***")
    return s[:300]


def _smtp_senden(nachricht):
    host = str(settings.get("SMTP_HOST") or "").strip()
    port = int(settings.get("SMTP_PORT") or 587)
    user = str(settings.get("SMTP_USER") or "").strip()
    passwort = str(settings.get("SMTP_PASS") or "")
    empfaenger = _empfaenger()
    if not host:
        return False, "", "SMTP_HOST ist nicht gesetzt"
    if not empfaenger:
        return False, "", "SMTP_TO ist nicht gesetzt"

    nachricht["From"] = str(settings.get("SMTP_FROM") or user or "nghls@localhost")
    nachricht["To"] = ", ".join(empfaenger)
    nachricht["Date"] = formatdate(localtime=True)
    nachricht["Message-ID"] = make_msgid(domain="nghls")

    try:
        if _tls_an() and port == 465:
            verbindung = smtplib.SMTP_SSL(host, port, timeout=TIMEOUT,
                                          context=ssl.create_default_context())
        else:
            verbindung = smtplib.SMTP(host, port, timeout=TIMEOUT)
        with verbindung:
            verbindung.ehlo()
            if _tls_an() and port != 465:
                verbindung.starttls(context=ssl.create_default_context())
                verbindung.ehlo()
            if user:
                verbindung.login(user, passwort)
            verbindung.send_message(nachricht)
    except Exception as e:
        return False, "", _sauber(e, passwort)
    return True, ", ".join(empfaenger), ""


def _telegram_senden(inhalt, dateiname, untertitel):
    token = str(settings.get("TELEGRAM_TOKEN") or "").strip()
    chat = str(settings.get("TELEGRAM_CHAT_ID") or "").strip()
    if not token:
        return False, "", "TELEGRAM_TOKEN ist nicht gesetzt"
    if not chat:
        return False, "", "TELEGRAM_CHAT_ID ist nicht gesetzt"
    url = f"https://api.telegram.org/bot{token}/sendDocument"
    try:
        r = requests.post(
            url, timeout=TIMEOUT,
            data={"chat_id": chat, "caption": untertitel[:1000]},
            files={"document": (dateiname, inhalt.encode("utf-8"),
                                "text/html")})
        antwort = r.json() if r.content else {}
    except Exception as e:
        return False, "", _sauber(e, token)
    if r.status_code == 200 and antwort.get("ok"):
        return True, chat, ""
    beschreibung = str((antwort.get("description") if isinstance(antwort, dict)
                        else "") or f"HTTP {r.status_code}")
    return False, "", _sauber(beschreibung, token)


def senden(kanal, bericht_id, inhalt, datenlage=""):
    """Verschickt den Bericht. Gibt (ok, an, grund) zurueck - nie eine Exception."""
    kanal = str(kanal or "").strip().lower()
    if kanal == "smtp":
        nachricht = EmailMessage()
        nachricht["Subject"] = f"nghls Bericht {bericht_id}"
        nachricht.set_content(
            f"Der Bericht {bericht_id} liegt dieser Nachricht als HTML-Datei bei.\n"
            f"Erzeugt am {datetime.now().strftime('%d.%m.%Y %H:%M')}.\n"
            f"Datenlage: {datenlage or 'unbekannt'}\n")
        nachricht.add_attachment(inhalt.encode("utf-8"), maintype="text",
                                 subtype="html", filename=f"{bericht_id}.html")
        return _smtp_senden(nachricht)
    if kanal == "telegram":
        untertitel = f"nghls Bericht {bericht_id}"
        if datenlage:
            untertitel += f" · {datenlage}"
        return _telegram_senden(inhalt, f"{bericht_id}.html", untertitel)
    return False, "", f"unbekannter Kanal {kanal or '(leer)'}"


def test(kanal):
    """Eine Zeile, keine Datei. Gibt (ok, an, grund) zurueck."""
    kanal = str(kanal or "").strip().lower()
    text = ("nghls Testnachricht - der Kanal steht. "
            f"Gesendet {datetime.now().strftime('%d.%m.%Y %H:%M')}.")
    if kanal == "smtp":
        nachricht = EmailMessage()
        nachricht["Subject"] = "nghls Testnachricht"
        nachricht.set_content(text + "\n")
        return _smtp_senden(nachricht)
    if kanal == "telegram":
        token = str(settings.get("TELEGRAM_TOKEN") or "").strip()
        chat = str(settings.get("TELEGRAM_CHAT_ID") or "").strip()
        if not token:
            return False, "", "TELEGRAM_TOKEN ist nicht gesetzt"
        if not chat:
            return False, "", "TELEGRAM_CHAT_ID ist nicht gesetzt"
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        try:
            r = requests.post(url, timeout=TIMEOUT,
                              data={"chat_id": chat, "text": text})
            antwort = r.json() if r.content else {}
        except Exception as e:
            return False, "", _sauber(e, token)
        if r.status_code == 200 and antwort.get("ok"):
            return True, chat, ""
        return False, "", _sauber(
            (antwort.get("description") if isinstance(antwort, dict) else "")
            or f"HTTP {r.status_code}", token)
    if kanal in ("", "kein"):
        return False, "", "kein Kanal eingerichtet - siehe /settings, Gruppe Berichte"
    return False, "", f"unbekannter Kanal {kanal}"
