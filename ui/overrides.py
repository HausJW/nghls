# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""Rollen-Override - der erste Schreibzugriff im Produkt.

Problem, das dieses Modul löst:
Der Discovery-Dienst läuft alle 5 Minuten und schreibt `role` in `ndr-assets`.
Eine manuelle Korrektur dort würde beim nächsten Lauf überschrieben - stiller
Datenverlust, den man erst nach Wochen bemerkt.

Lösung: eine separate SQLite-Tabelle, die den Discovery-Lauf überlebt.
Die UI liest den Override und überschreibt die Rolle in der Anzeige.

Regeln (aus UI_Plan_Schritt3.md):
  - Nur `role_override`, nie `ndr-assets`
  - Nur bekannte Rollen
  - Nur für existierende IPs
  - `changed_at` mitschreiben
  - Kein Löschen - Override entfernen = Rolle wieder automatisch
"""
import os
import sqlite3

import settings
from contextlib import contextmanager
from datetime import datetime, timezone

DB_PATH = settings.get("OVERRIDE_DB")

# Erlaubte Rollen. Tippfehler werden abgelehnt, nicht gespeichert.
# Die Liste muss alles enthalten, was die Discovery selbst vergibt -

# sonst lässt sich ein falscher Sensor nicht auf „sensor" korrigieren.
KNOWN_ROLES = [
    "hypervisor", "nas", "server", "workstation", "mobile", "iot",
    "speaker", "appliance", "printer", "camera", "switch", "accesspoint",
    "router", "firewall", "scanner", "wallbox", "display", "unknown",
    # von der Discovery vergeben, fehlten hier

    "sensor", "light", "phone", "tablet", "tv", "meter", "solar", "shutter",
    "heating", "resolver", "laptop", "ot",
    # die sechs Gruppen sind ebenfalls waehlbar. Wer eine Gruppe

    # setzt, bekommt sie als Rolle gespeichert - ausser sie ist schon die
    # Gruppe der aktuellen Feinrolle, dann bleibt die Feinrolle stehen
    # (siehe rollen.aufloesen).
    "netzwerk", "kamera", "konsole",
]


@contextmanager
def _conn():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=5)
    c.row_factory = sqlite3.Row
    try:
        yield c
        c.commit()
    finally:
        c.close()


def ensure_table():
    with _conn() as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS role_override (
                ip         TEXT PRIMARY KEY,
                role       TEXT NOT NULL,
                note       TEXT,
                changed_at TEXT NOT NULL
            )
        """)
    return True


def get_all():
    """Alle Overrides als {ip: {"role", "note", "changed_at"}}."""
    try:
        ensure_table()
        with _conn() as c:
            rows = c.execute("SELECT ip, role, note, changed_at FROM role_override").fetchall()
        return {r["ip"]: {"role": r["role"], "note": r["note"],
                          "changed_at": r["changed_at"]} for r in rows}
    except Exception as e:
        print(f"[override] get_all fehlgeschlagen: {e}", flush=True)
        return {}


def get(ip):
    try:
        ensure_table()
        with _conn() as c:
            r = c.execute(
                "SELECT ip, role, note, changed_at FROM role_override WHERE ip = ?",
                (ip,)).fetchone()
        if not r:
            return None
        return {"role": r["role"], "note": r["note"], "changed_at": r["changed_at"]}
    except Exception:
        return None


class OverrideError(ValueError):
    """Ungueltige Eingabe - wird dem Nutzer angezeigt, nicht gespeichert."""


def set_role(ip, role, note=None, asset_exists=None):
    """Setzt eine Rolle. Wirft OverrideError bei ungueltiger Eingabe.

    asset_exists: optionale Callable(ip) -> bool. Wenn gesetzt und False,
    wird abgelehnt (kein Anlegen von Phantom-Assets).
    """
    if not ip or not isinstance(ip, str):
        raise OverrideError("IP fehlt")

    role = (role or "").strip().lower()
    if not role:
        raise OverrideError("Rolle fehlt")
    if role not in KNOWN_ROLES:
        raise OverrideError(
            f"Unbekannte Rolle '{role}'. Erlaubt: {', '.join(KNOWN_ROLES)}")

    if asset_exists is not None and not asset_exists(ip):
        raise OverrideError(f"Asset {ip} existiert nicht")

    note = (note or "").strip()[:500] or None
    now = datetime.now(timezone.utc).isoformat()

    ensure_table()
    with _conn() as c:
        c.execute("""
            INSERT INTO role_override (ip, role, note, changed_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
                role = excluded.role,
                note = COALESCE(excluded.note, role_override.note),
                changed_at = excluded.changed_at
        """, (ip, role, note, now))

    return {"ip": ip, "role": role, "note": note, "changed_at": now}


def clear(ip):
    """Override entfernen - Rolle faellt auf den Discovery-Wert zurueck."""
    ensure_table()
    with _conn() as c:
        cur = c.execute("DELETE FROM role_override WHERE ip = ?", (ip,))
    return cur.rowcount > 0


def apply_to(assets):
    """Ueberschreibt `role` in einer Liste von Asset-Dicts mit den Overrides."""
    ov = get_all()
    for a in assets:
        ip = a.get("ip")
        if ip and ip in ov:
            a["role_auto"] = a.get("role")
            a["role"] = ov[ip]["role"]
            a["role_overridden"] = True
            a["role_changed_at"] = ov[ip]["changed_at"]
    return assets
