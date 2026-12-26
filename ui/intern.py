# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
"""Gemeinsamer Schluessel zur Aufnahme."""

import os


def kopf():
    wert = os.getenv("INGEST_INTERN", "")
    return {"X-NGHLS-Intern": wert} if wert else {}
