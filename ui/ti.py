# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS

"""
nghls - Threat-Intelligence-Anreicherung

- OTX per API (aktuell), VT per API nur ab Score-Schwelle (Rate-Limit: 4/min free)
- Ergebnis landet unter evidence.ti im Alarm
- Cache in SQLite, damit dieselbe IP nicht doppelt abgefragt wird
"""
import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone, timedelta

import requests
import urllib3

import settings

urllib3.disable_warnings()

OTX_KEY = settings.get("OTX_API_KEY") or ""
VT_KEY = settings.get("VT_API_KEY") or ""
VT_MIN_SCORE = settings.get("VT_MIN_SCORE")
CACHE_DB = settings.get("TI_CACHE_DB")
OTX_TTL_H = settings.get("OTX_TTL_HOURS")
VT_TTL_H = settings.get("VT_TTL_HOURS")

_lock = threading.Lock()
_last_vt_call = 0.0
VT_MIN_INTERVAL = 15.0     # 4 Requests/Minute -> 15 s Abstand


def _conn():
    os.makedirs(os.path.dirname(CACHE_DB), exist_ok=True)
    c = sqlite3.connect(CACHE_DB, check_same_thread=False)
    c.execute("""CREATE TABLE IF NOT EXISTS cache (
        key TEXT PRIMARY KEY, value TEXT, fetched_at REAL)""")
    return c


def _cache_get(key, ttl_hours):
    try:
        c = _conn()
        row = c.execute("SELECT value, fetched_at FROM cache WHERE key=?",
                        (key,)).fetchone()
        c.close()
        if not row:
            return None
        if (time.time() - row[1]) > ttl_hours * 3600:
            return None
        return json.loads(row[0])
    except Exception:
        return None


def _cache_put(key, value):
    try:
        c = _conn()
        c.execute("INSERT OR REPLACE INTO cache VALUES (?,?,?)",
                  (key, json.dumps(value), time.time()))
        c.commit()
        c.close()
    except Exception:
        pass


def lookup_otx(ip):
    """OTX-Puls-Treffer fuer eine IP. Cache 24 h."""
    if not OTX_KEY:
        return None
    key = "otx:" + ip
    cached = _cache_get(key, OTX_TTL_H)
    if cached is not None:
        return cached
    try:
        r = requests.get(
            f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
            headers={"X-OTX-API-KEY": OTX_KEY}, timeout=15)
        if r.status_code != 200:
            return None
        d = r.json()
        pulses = d.get("pulse_info", {}).get("pulses", []) or []
        families = []

        def _flatten_family(fam):
            """OTX liefert malware_families mal als String, mal als Objekt.

            Alt:  "Emotet"
            Neu:  {"id": "Emotet", "display_name": "Emotet", "target": null}
            """
            if isinstance(fam, str):
                return fam
            if isinstance(fam, dict):
                return fam.get("display_name") or fam.get("id") or fam.get("name")
            return None

        for p in pulses[:10]:
            for fam in (p.get("malware_families") or []):
                name = _flatten_family(fam)
                if name and name not in families:
                    families.append(name)
            for tag in (p.get("tags") or [])[:3]:
                if isinstance(tag, str) and tag not in families:
                    families.append(tag)
        out = {
            "pulses": len(pulses),
            "families": families[:8],
            "pulse_names": [p.get("name") for p in pulses[:3]],
        }
        _cache_put(key, out)
        return out
    except Exception:
        return None


def lookup_virustotal(ip):
    """VT-Reputation. Nur aufrufen, wenn der Alarm den Schwellenwert erreicht."""
    global _last_vt_call
    if not VT_KEY:
        return None
    key = "vt:" + ip
    cached = _cache_get(key, VT_TTL_H)
    if cached is not None:
        return cached

    # Rate-Limit: 4 Requests/Minute
    with _lock:
        wait = VT_MIN_INTERVAL - (time.time() - _last_vt_call)
        if wait > 0:
            time.sleep(wait)
        _last_vt_call = time.time()

    try:
        r = requests.get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                         headers={"x-apikey": VT_KEY}, timeout=20)
        if r.status_code != 200:
            return None
        attrs = (r.json().get("data", {}) or {}).get("attributes", {}) or {}
        stats = attrs.get("last_analysis_stats", {}) or {}
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        total = malicious + suspicious + harmless + int(stats.get("undetected", 0) or 0)
        out = {
            "detections": malicious + suspicious,
            "malicious": malicious,
            "total_engines": total,
            "reputation": attrs.get("reputation"),
            "as_owner": attrs.get("as_owner"),
            "country": attrs.get("country"),
        }
        _cache_put(key, out)
        return out
    except Exception:
        return None


def enrich(ip, score, vt_allowed=True):
    """TI fuer eine IP. Gibt (ti_dict, score_delta) zurueck."""
    ti = {}
    delta = 0

    otx = lookup_otx(ip)
    if otx and otx.get("pulses", 0) > 0:
        ti["otx"] = otx
        delta += 30                          # OTX-Treffer +30

    if vt_allowed and score >= VT_MIN_SCORE:
        vt = lookup_virustotal(ip)
        if vt and vt.get("detections", 0) > 0:
            ti["virustotal"] = vt
            if vt["detections"] >= 5:
                delta += 30                  # mehrere Engines = starkes Signal
            else:
                delta += 15

    return ti, delta
