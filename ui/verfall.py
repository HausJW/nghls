# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""Alarme, die niemand angefasst hat, verfallen.

Ein Zustand, der seit Tagen offen steht, ist keine Meldung mehr, sondern
Altlast: er zaehlt in jeder Zahl mit und macht die Liste unlesbar. Nach
`ALERT_VERFALL_TAGE` Tagen ohne Bestaetigung wird geschlossen - nachvollziehbar
mit `closed_reason: verfallen`, nicht geloescht.

Hohe Alarme bleiben stehen: die will ein Mensch gesehen haben, bevor sie
verschwinden.
"""
import os
from datetime import datetime, timedelta, timezone

from opensearchpy import OpenSearch

ALERT_INDEX = os.environ.get("ALERT_INDEX", "ndr-alerts")
TAGE = int(os.environ.get("ALERT_VERFALL_TAGE") or 3)
BLEIBT = ("critical",)

client: OpenSearch = None


def schliesse_alte(tage=None, trocken=False):
    """Schliesst offene Alarme aelter als `tage` - ausser hohe."""
    if client is None:
        return {"closed": 0, "failed": 0, "hinweis": "kein Client"}
    tage = int(tage or TAGE)
    jetzt = datetime.now(timezone.utc)
    grenze = (jetzt - timedelta(days=tage)).isoformat()

    query = {"bool": {"must": [
        {"term": {"status": "open"}},
        {"range": {"@timestamp": {"lt": grenze}}},
    ], "must_not": [{"terms": {"severity": list(BLEIBT)}}]}}

    if trocken:
        try:
            r = client.count(index=ALERT_INDEX, body={"query": query})
            return {"closed": 0, "wuerde": r["count"], "failed": 0}
        except Exception as e:
            return {"closed": 0, "wuerde": 0, "failed": 1,
                    "hinweis": str(e)[:120]}

    body = {
        "query": query,
        "script": {
            "source": ("ctx._source.status = 'closed';"
                       "ctx._source.closed_reason = 'automatisch: verfallen';"
                       "ctx._source.closed_at = params.jetzt"),
            "params": {"jetzt": jetzt.isoformat()},
        },
    }
    try:
        r = client.update_by_query(index=ALERT_INDEX, body=body,
                                   conflicts="proceed", refresh=True)
        # "Neues Geraet" ist eine Meldung fuer 24 h, kein Dauerzustand.
        try:
            r2 = client.update_by_query(index=ALERT_INDEX, body={
                "query": {"bool": {"must": [
                    {"term": {"status": "open"}},
                    {"term": {"rule": "new_asset"}},
                    {"range": {"@timestamp": {"lt": (jetzt - timedelta(days=1)).isoformat()}}},
                ]}},
                "script": {
                    "source": ("ctx._source.status = 'closed';"
                               "ctx._source.closed_reason = 'automatisch: Meldung abgelaufen';"
                               "ctx._source.closed_at = params.jetzt"),
                    "params": {"jetzt": jetzt.isoformat()},
                },
            }, conflicts="proceed", refresh=True)
        except Exception:
            r2 = {}
        return {"closed": int(r.get("updated") or 0) + int(r2.get("updated") or 0),
                "failed": len(r.get("failures") or []) + len(r2.get("failures") or [])}
    except Exception as e:
        return {"closed": 0, "failed": 1, "hinweis": str(e)[:120]}
