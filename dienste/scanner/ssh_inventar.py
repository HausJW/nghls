# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": SSH-Abruf je Scan-Ziel - OS, Pakete, Kernel, Mitigations -> Inventar.


Der Scan-Auftrag traegt je Ziel einen `ssh`-Block:
    {"user": "root", "port": 22, "key": "/app/data/ssh/id_ed25519",
     "pass": "...", "root_ok": true}
Der Scanner holt damit per ssh_quelle (feste Befehle, known_hosts,
ein Kennwort-Versuch je Lauf) OS/Pakete/Mitigations und schreibt ein
Inventar-Dokument nach ndr-inventory - mit derselben asset_id, die der
Scanner fuer das Ziel kennt (oder unknown-<ip>).

Der Paketabgleich (ndr-pakete) liest dieses Inventar und erzeugt die
Paketfunde - der SSH-Weg ersetzt also nur den Agenten, nicht die Kette.
"""
import hashlib
import os
from datetime import datetime, timezone

INVENTAR = "ndr-inventory"
ASSETS = "ndr-assets"


def _asset_id(client, ip, hostname=""):
    """Asset-Kennung zum Ziel: erst Asset per IP, sonst unknown-<ip>."""
    try:
        r = client.search(index=ASSETS, size=1, body={
            "query": {"term": {"ip": str(ip)}}, "_source": False})
        hits = r["hits"]["hits"]
        if hits:
            return hits[0]["_id"]
    except Exception:
        pass
    return f"unknown-{ip}"


def hole_inventar(client, ip, ssh_cfg):
    """Fuehrt den SSH-Abruf fuer EIN Ziel aus. Gibt (doc, meldung) zurueck.

    doc ist None, wenn nichts geholt wurde. Die Meldung nennt die Zahl
    der Pakete oder den Grund.
    """
    try:
        import ssh_quelle as sq
    except Exception as e:
        return None, f"ssh_quelle nicht ladbar: {str(e)[:60]}"
    if not ssh_cfg or not ssh_cfg.get("user"):
        return None, "kein SSH-Benutzer"
    user = str(ssh_cfg.get("user"))
    port = int(ssh_cfg.get("port") or 22)
    schluessel = ssh_cfg.get("key") or None
    kennwort = ssh_cfg.get("pass") or None
    if not (schluessel or kennwort):
        return None, "weder Schlüssel noch Kennwort"

    ok, roh_os = sq.hole(ip, port, user, schluessel, kennwort=kennwort,
                         befehl="os_release")
    if not ok:
        # den Grund nennen (Host-Schluessel / Zugang / Zeit) statt

        # immer "SSH nicht erreichbar".
        try:
            grund = sq.letzter_fehler(ip) or ""
        except Exception:
            grund = ""
        return None, ("SSH: " + grund) if grund else "SSH nicht erreichbar"
    os_name, os_ver = sq.os_aus(roh_os)

    ok_p, roh_p = sq.hole(ip, port, user, schluessel, kennwort=kennwort,
                          befehl="dpkg")
    pakete = sq.pakete_aus(roh_p) if ok_p else []
    if not pakete:
        ok_r, roh_r = sq.hole(ip, port, user, schluessel, kennwort=kennwort,
                              befehl="rpm")
        pakete = sq.pakete_aus(roh_r) if ok_r else []
    if not pakete:
        return None, f"keine Pakete per SSH ({os_name})"

    mitigations = {}
    if ssh_cfg.get("root_ok"):
        try:
            argv, grund = sq.mitigations_aufruf(ip, port, schluessel, user)
            if argv:
                import subprocess
                env = dict(os.environ)
                if kennwort and not schluessel:
                    env["SSHPASS"] = str(kennwort)
                    argv = ["sshpass", "-e"] + argv
                r = subprocess.run(argv, capture_output=True, text=True,
                                   timeout=30, env=env)
                if r.returncode == 0:
                    mitigations = sq.mitigations_aus(r.stdout or "")
        except Exception as e:
            print(f"[ssh] {ip}: Mitigations: {str(e)[:60]}", flush=True)

    ok_k, roh_k = sq.hole(ip, port, user, schluessel, kennwort=kennwort,
                          befehl="kernel")
    kernel = (roh_k or "").strip()[:120] if ok_k else ""

    jetzt = datetime.now(timezone.utc)
    tag = jetzt.strftime("%Y-%m-%d")
    aid = _asset_id(client, ip)
    host = ""
    try:
        r = client.search(index=ASSETS, size=1, body={
            "query": {"term": {"ip": str(ip)}},
            "_source": ["hostname"]})
        h = r["hits"]["hits"]
        if h:
            host = (h[0]["_source"] or {}).get("hostname") or ""
    except Exception:
        pass
    doc = {
        "asset_id": aid,
        "hostname": host or ip,
        "ip": ip,
        "tag": tag,
        "ts": jetzt.isoformat(),
        "erfasst_am": jetzt.isoformat(),
        "os": " ".join(x for x in (os_name, os_ver) if x).strip(),
        "kernel": kernel,
        "agent_version": "",
        "paket_count": len(pakete),
        "port_count": 0,
        "port_offen_count": 0,
        "port_ephemer_count": 0,
        "pakete": pakete,
        "ports": [],
        "container": [],
        "container_count": 0,
        "container_laufend": 0,
        "mitigations": mitigations or None,
        "quelle": "ssh",
        "empfangen_von": "ssh",
    }
    doc_id = hashlib.sha1(f"{aid}|{tag}".encode("utf-8")).hexdigest()
    try:
        client.index(index=INVENTAR, id=doc_id, body=doc, refresh=True)
    except Exception as e:
        return None, f"Inventar nicht geschrieben: {str(e)[:60]}"
    print(f"[ssh] {ip}: {len(pakete)} Pakete ueber SSH ({os_name} {os_ver}), "
          f"Mitigations {len(mitigations)}", flush=True)
    return doc, f"{len(pakete)} Pakete ueber SSH"
