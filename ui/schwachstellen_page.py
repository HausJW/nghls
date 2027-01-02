# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""" : Schwachstellen - die Funde, nach CVE gruppiert.


Die Liste in `ui/schwachstellen.py` beantwortet „was hat dieses Gerät".
Diese Seite beantwortet „was ist im Netz los": ein Thema je CVE, mit
betroffenen Geräten, Ausnutzung und der Version, die es behebt.

Alles wird aus `ndr-schwachstellen` gerechnet. Kein Datenumbau, keine
zweite Ablage, keine erfundene Empfehlung: der Fix steht nur dann in der
Zeile, wenn der `versionsbezug` eine Zielversion nennt.
"""
import ipaddress
import math
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, quote, urlencode

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from opensearchpy.exceptions import NotFoundError

import i18n
from schwachstellen import LIST_CLOSED, kennung, kennungen as _asset_kennungen

router = APIRouter()

client = None
templates = None
TZ = None

INDEX = "ndr-schwachstellen"
ASSET_INDEX = "ndr-assets"
PRO_SEITE = 25
MAX_CVES = 2000

QUELLEN = {"paket", "scan"}


def init(app_client, app_templates, tz):
    global client, templates, TZ
    client, templates, TZ = app_client, app_templates, tz


def _zeit(iso, kurz=False):
    if not iso:
        return "-"
    try:
        d = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        d = d.astimezone(TZ)
        return d.strftime("%d.%m.%Y" if kurz else "%d.%m.%Y, %H:%M")
    except Exception:
        return str(iso)[:16]


def _kurz(iso):
    """KEV-Datum: '2026-11-09' -> '09.11.'."""
    if not iso:
        return "-"
    try:
        d = datetime.fromisoformat(str(iso)[:10])
        return d.strftime("%d.%m.")
    except Exception:
        return str(iso)[:10]


def _komma(zahl, stellen=1):
    try:
        return i18n.zahl(float(zahl), stellen)
    except (TypeError, ValueError):
        return "-"


def _ausnutzung(kev, ssvc_active, ssvc_poc, epss):
    """Eine Stufe, nicht zwei. KEV ist der staerkere Beleg."""
    if kev:
        return "kev"
    if ssvc_active:
        return "active"
    if ssvc_poc:
        return "poc"
    if epss and float(epss) >= 0.5:
        return "epss"
    return ""


def _cvss_quelle(wert, quelle):
    """NVD, CISA oder nichts. CISA setzt das Feld; fehlt es, ist es NVD."""
    q = str(quelle or "").lower()
    if q == "cisa":
        return "CISA"
    if q == "nvd":
        return "NVD"
    if q:
        return ""  # unbekannte Herkunft: lieber kein Etikett als ein falsches
    return "NVD" if wert is not None else ""


def _ssvc_worte(ssvc):
    if not isinstance(ssvc, dict):
        return {}
    exp = str(ssvc.get("exploitation") or "").lower()
    return {
        "exploitation": exp,
        "exploitation_text": {
            "active": i18n.t("cve.exploitation.active"),
            "poc": i18n.t("cve.exploitation.poc"),
            "none": i18n.t("cve.exploitation.none"),
        }.get(exp, exp or "-"),
        "automatable_text": {
            "yes": i18n.t("cve.auto.yes"),
            "no": i18n.t("cve.auto.no"),
        }.get(str(ssvc.get("automatable") or "").lower(), "-"),
        "impact_text": {
            "total": i18n.t("cve.impact.total"),
            "partial": i18n.t("cve.impact.partial"),
        }.get(str(ssvc.get("technical_impact") or "").lower(),
              str(ssvc.get("technical_impact") or "-")),
    }


def _produkt(d):
    wert = d.get("produkt") or d.get("product")
    if wert:
        return str(wert)
    cpe = str(d.get("cpe") or "")
    teile = cpe.replace("cpe:/", "cpe:2.3:").split(":")
    if len(teile) >= 5 and teile[4]:
        return teile[4].replace("_", " ")
    return i18n.t("vuln.unknown_product")


# ---------------------------------------------------------------- Fix
_RE_ZIEL = (
    re.compile(r"liegt\s+vor\s+([0-9][0-9A-Za-z._+\-]*)", re.I),
    re.compile(r"<=\s*([0-9][0-9A-Za-z._+\-]*)", re.I),
    re.compile(r"Bereich\s+\S+\s*[--]\s*([0-9][0-9A-Za-z._+\-]*)", re.I),
    re.compile(r"\b(?:before|fixed\s+in)\s+v?([0-9][0-9A-Za-z._+\-]*)",
               re.I),
)


def _zielversion(text, status=None):
    """Nur wenn der Text eine Zielversion nennt. Sonst None."""
    if not text:
        return None
    text = str(text)
    if "liegt nicht vor" in text.lower():
        return None
    if str(status or "") == "nicht_betroffen":
        return None
    for muster in _RE_ZIEL:
        m = muster.search(text)
        if m:
            return m.group(1).rstrip(".,;)")
    return None


_UNGUELTIG = ("0", "unfixed", "n/a", "not-affected",
              "<not-affected>", "not affected", "keine")


DEBIAN_RELEASES = {"trixie": "13", "bookworm": "12", "bullseye": "11",
                   "buster": "10", "sid": "unstable"}
UBUNTU_RELEASES = {"noble": "24.04", "jammy": "22.04", "focal": "20.04",
                   "bionic": "18.04", "mantic": "23.10", "lunar": "23.04",
                   "oracular": "24.10", "plucky": "25.04"}


def _os_name(os_, release):
    os_ = str(os_ or "").strip().lower()
    release = str(release or "").strip()
    if os_ == "debian":
        nummer = DEBIAN_RELEASES.get(release.lower(), release)
        if nummer and nummer != release:
            return f"Debian {nummer} ({release})"
        return f"Debian {release}".strip()
    if os_ == "ubuntu":
        nummer = UBUNTU_RELEASES.get(release.lower(), release)
        if nummer and nummer != release:
            return f"Ubuntu {nummer} ({release})"
        return f"Ubuntu {release}".strip()
    if os_ == "windows":
        return f"Windows {release}".strip()
    return (os_.capitalize() + (f" {release}" if release else "")).strip()


def _asset_info(ips):
    """IP -> Name und Betriebssystem aus ndr-assets."""
    ips = [ip for ip in ips if ip and _ist_ip(ip)]
    if not ips:
        return {}
    try:
        r = client.search(index=ASSET_INDEX, body={
            "size": 1000, "query": {"terms": {"ip": ips}},
            "_source": ["ip", "hostname", "hostname_override", "os", "inventar"]})
        return {h["_source"].get("ip"): {
            "name": (h["_source"].get("hostname_override")
                     or h["_source"].get("hostname")
                     or h["_source"].get("ip")),
            # -Audit: das OS steht im Inventarblock, nicht oben im Asset.

            "os": ((h["_source"].get("inventar") or {}).get("os")
                   or h["_source"].get("os") or ""),
        } for h in r["hits"]["hits"] if h["_source"].get("ip")}
    except Exception:
        return {}


def _release_passt(os_text, l):
    """Passt ein Lösungs-Eintrag zum Betriebssystem dieses Geräts?"""
    text = str(os_text or "").lower()
    os_ = str(l.get("os") or "").strip().lower()
    rel = str(l.get("release") or "").strip().lower()
    if os_ == "debian":
        if "debian" not in text:
            return False
        num = DEBIAN_RELEASES.get(rel, rel)
        return bool(rel and rel in text) or bool(num and num in text)
    if os_ == "ubuntu":
        if "ubuntu" not in text:
            return False
        num = UBUNTU_RELEASES.get(rel, rel)
        return bool(rel and rel in text) or bool(num and num in text)
    if os_ == "windows":
        return "windows" in text or "microsoft" in text
    return bool(os_) and os_ in text


def _version_gleich(a, b):
    def norm(v):
        return re.sub(r"^\d+:", "", str(v or "")).strip().lower()
    return bool(norm(a)) and norm(a) == norm(b)


# ---------------------------------------------------------------- 

# Kernel-ABI steckt im Paketnamen: linux-headers-6.12.57+deb13-amd64 ist
# kein Vorlaeufer von linux-headers-6.12.85+deb13-amd64. Ein --only-upgrade
# auf den alten Namen findet nie einen Kandidaten; richtig ist das
# Metapaket (linux-image-amd64 / linux-headers-amd64) und danach das alte
# ABI purgen.
_KERNEL_ABI_RE = re.compile(
    r"^(linux-(?:headers|kbuild|image|modules)-)"
    r"(\d+\.\d+(?:\.\d+)*)(.*)$")
_KERNEL_HEADER_RE = re.compile(r"^linux-(?:headers|kbuild)-")


def _kernel_abi(name):
    """ABI-Kennung aus Kernel-Paket oder laufendem Kernel (6.8.0-151)."""
    s = str(name or "").strip().lower().split(":", 1)[0]
    for pref in ("linux-image-", "linux-headers-", "linux-modules-",
                 "linux-tools-", "linux-kbuild-", "linux-cloud-tools-",
                 "linux-doc", "linux-libc-dev"):
        if s.startswith(pref):
            s = s[len(pref):]
            break
    m = re.match(r"^(\d+\.\d+(?:\.\d+)*(?:-\d+)?(?:\+[a-z0-9.]+)?)", s)
    return m.group(1) if m else ""


def _ist_kernel_paket(name):
    s = str(name or "").strip().lower().split(":", 1)[0]
    return bool(s.startswith(("linux-image-", "linux-modules-", "linux-headers-",
                              "linux-tools-", "linux-kbuild-", "linux-cloud-tools-",
                              "linux-doc", "linux-libc-dev")))


def _ist_kernel_verboten(name):
    s = str(name or "").strip().lower().split(":", 1)[0]
    return bool(s.startswith(("linux-headers-", "linux-tools-", "linux-libc-dev",
                              "linux-doc", "linux-kbuild-")))


def _ist_lxc(inventar, info=None):
    for quelle in (inventar or {}, info or {}):
        if not isinstance(quelle, dict):
            continue
        for k in ("lxc", "is_lxc", "container_lxc"):
            if quelle.get(k):
                return True
        for k in ("container_typ", "virtualisierung", "virt", "typ", "art"):
            if str(quelle.get(k) or "").strip().lower() == "lxc":
                return True
        c = quelle.get("container")
        if isinstance(c, dict) and str(c.get("typ") or c.get("art") or "").lower() == "lxc":
            return True
        if isinstance(c, list):
            if any(isinstance(x, dict) and str(x.get("typ") or x.get("art") or "").lower() == "lxc"
                   for x in c):
                return True
    return False


def _kernel_neustart_noetig(pakete, inventar):
    """Laeuft ein alter Kernel, ist aber schon ein neuerer installiert?"""
    inv = (inventar or {}).get("pakete") or {}
    laufend = _kernel_abi((inventar or {}).get("kernel") or
                          (inventar or {}).get("running_kernel") or
                          (inventar or {}).get("kernel_version") or "")
    if not laufend:
        return False
    kern = [p for p in (pakete or []) if _ist_kernel_paket(p)]
    if not kern or not any(_kernel_abi(p) == laufend for p in kern):
        return False
    for name in inv:
        if not isinstance(name, str) or not _ist_kernel_paket(name):
            continue
        abi = _kernel_abi(name)
        if abi and _version_vergleich(abi, laufend) > 0:
            return True
    return False


def _kernel_teile(name):
    """linux-headers-6.12.57+deb13-amd64 -> (praefix, upstream, rest)."""
    s = str(name or "").strip().lower().split(":", 1)[0]
    m = _KERNEL_ABI_RE.match(s)
    if not m:
        return None
    return {"praefix": m.group(1), "version": m.group(2),
            "rest": m.group(3)}


def _kernel_ist_header(name):
    s = str(name or "").strip().lower().split(":", 1)[0]
    return bool(_KERNEL_HEADER_RE.match(s) and _kernel_teile(s))


def _kernel_fix_upstream(ziel):
    m = re.match(r"^(?:\d+:)?(\d+(?:\.\d+)+)", str(ziel or "").strip())
    return m.group(1) if m else ""


def _kernel_neu_name(name, ziel):
    teile = _kernel_teile(name)
    fix = _kernel_fix_upstream(ziel)
    if not teile or not fix:
        return ""
    return teile["praefix"] + fix + teile["rest"]


def _kernel_altlast_info(d, inventar):
    """: neueres Header-/Kbuild-Paket derselben Quelle installiert?"""

    inv = (inventar or {}).get("pakete") or {}
    if not inv:
        return None
    alt = []
    for feld in ("paket", "pakete"):
        w = (d or {}).get(feld)
        if isinstance(w, (list, tuple)):
            namen = [str(x).strip() for x in w]
        else:
            namen = [x.strip() for x in str(w or "").split(",")]
        for n in namen:
            if n and _kernel_ist_header(n) and n not in alt:
                alt.append(n)
    if not alt:
        return None
    alt_ver = ""
    for n in alt:
        e = inv.get(n)
        if isinstance(e, dict) and e.get("version"):
            alt_ver = str(e["version"])
            break
    if not alt_ver:
        alt_ver = str((d or {}).get("version") or "").strip()
    alt_up = (_kernel_teile(alt[0]) or {}).get("version") or ""
    neuer = []
    for name, eintrag in inv.items():
        if name in alt or not _kernel_ist_header(name):
            continue
        teile = _kernel_teile(name)
        if not teile:
            continue
        ver = (eintrag or {}).get("version") if isinstance(eintrag, dict) else ""
        ver = str(ver or teile["version"])
        neu = False
        if alt_ver:
            try:
                neu = _version_vergleich(ver, alt_ver) > 0
            except Exception:
                neu = False
        if not neu and alt_up:
            try:
                neu = _version_vergleich(teile["version"], alt_up) > 0
            except Exception:
                neu = False
        if neu:
            neuer.append((name, ver))
    if not neuer:
        return None
    pivot = neuer[0][1]
    neuer.sort(key=lambda x: _version_vergleich(x[1], pivot))
    neu_name, neu_ver = neuer[-1]
    return {"alt": alt, "neu": neu_name, "neu_version": neu_ver}


def _apt_pakete(*werte):
    """Paketnamen aus Liste oder kommagetrenntem Text - ohne Kommas."""
    namen = []
    for wert in werte:
        if isinstance(wert, (list, tuple)):
            teile = wert
        else:
            teile = str(wert or "").split(",")
        for teil in teile:
            name = str(teil or "").strip()
            if name.endswith(")"):
                name = name.rsplit("(", 1)[0].strip()
            if name and name not in namen:
                namen.append(name)
    return namen


def _kernel_arch(name):
    """Architektur aus dem Kernel-Paketnamen: amd64, arm64, armmp, rpi-v8."""
    s = str(name or "").strip().lower().split(":", 1)[0]
    for variante in ("rpi-2712", "rpi-v8", "rpi-v7l", "rpi-v7"):
        if variante in s:
            return variante
    if "rpi" in s or "raspi" in s:
        return "rpi-v8" if "v8" in s else "rpi"
    for arch in ("amd64", "arm64", "armmp", "armhf", "armel", "i386",
                 "riscv64", "ppc64el", "s390x", "loong64"):
        if re.search(r"(?:^|[-+])" + re.escape(arch) + r"(?:$|[-+])", s):
            return arch
    return "amd64"


def _kernel_meta(name, inventar=None):
    """(linux-image-<arch>, linux-headers-<arch>) zum installierten Paket."""
    if not name and isinstance(inventar, dict):
        for k in (inventar.get("pakete") or {}):
            if _kernel_teile(k) and ("image" in str(k) or "headers" in str(k)):
                name = k
                break
    arch = _kernel_arch(name)
    return f"linux-image-{arch}", f"linux-headers-{arch}"


def _ist_proxmox_kernel(*werte):
    text = " ".join(str(w or "").lower() for w in werte if w)
    return bool(re.search(r"(?:pve|proxmox)-(?:kernel|headers)"
                          r"|linux-(?:image|headers)-[^,\s]*pve", text))


def _ist_firefox(*werte):
    return any("firefox" in str(w or "").lower() for w in werte if w)


def _inventar_eintrag(inventar, pakete=None, produkt=""):
    """(Name, Eintrag) aus der Inventarliste - exakt, ohne :arch, oder Produkt."""
    inv = (inventar or {}).get("pakete") or {}
    if not isinstance(inv, dict) or not inv:
        return None, None
    norm = {}
    for k, v in inv.items():
        norm.setdefault(str(k).split(":", 1)[0].lower(), str(k))
        norm.setdefault(str(k).lower(), str(k))
    for p in pakete or []:
        key = str(p).strip()
        if key in inv:
            return key, inv[key]
        for kk in (key.lower(), key.split(":", 1)[0].lower()):
            if kk in norm:
                echt = norm[kk]
                return echt, inv.get(echt, inv.get(kk))
    ist_win = "windows" in str((inventar or {}).get("os") or "").lower()
    for name in [produkt] + list(pakete or []):
        n = str(name or "").strip().lower()
        if not n:
            continue
        for kk, echt in sorted(
                norm.items(),
                key=lambda kv: (0 if "server" in kv[0] else 1,
                                len(kv[0]), kv[0])):
            if kk == n or kk.startswith(n + "-"):
                return echt, inv.get(echt)
            if ist_win and re.match(r"^" + re.escape(n) + r"\b", kk):
                return echt, inv.get(echt)
    return None, None


def _scan_quelle(d):
    """Kommt der Fund aus dem Netzscan?"""
    if not isinstance(d, dict):
        return False
    namen = [str(x).lower() for x in (d.get("quellen") or
                                      [d.get("quelle")]) if x]
    return "scan" in namen or str(d.get("quelle") or "").lower() == "scan"


def _scan_tracker_ziel(d, os_text=""):
    """Ziel-Fassung nur aus dem Debian-Tracker, passend zum Release."""
    for l in (d.get("loesungen") or []):
        if not isinstance(l, dict):
            continue
        if str(l.get("os") or "").lower() != "debian" or not l.get("version"):
            continue
        if not _release_passt(os_text, l):
            continue
        return str(l.get("version")).strip()
    return ""


def _apt_listen_ok(inventar):
    """Duerfen wir auf `dpkg-status` als Altlast schliessen?

    Der Agent meldet `apt_paketlisten`. Fehlen sie oder sind ueber 80 % der
    Pakete nur `dpkg-status`, ist die Abfrage wertlos - dann keine Entfernung.
    """
    if not isinstance(inventar, dict):
        return False
    if inventar.get("apt_paketlisten") is not True:
        return False
    pakete = inventar.get("pakete") or {}
    eintraege = [e for e in pakete.values() if isinstance(e, dict)]
    if not eintraege:
        return False
    dpkg = sum(1 for e in eintraege
               if str(e.get("kandidat_quelle") or "").strip().lower()
               == "dpkg-status")
    return (dpkg / len(eintraege)) <= 0.8


def _darf_entfernen(eintrag):
    """Essential- und required-Pakete werden nie zum Entfernen vorgeschlagen."""
    if not isinstance(eintrag, dict):
        return False
    if eintrag.get("essentiell") is True:
        return False
    if str(eintrag.get("prioritaet") or "").strip().lower() in (
            "required", "essential"):
        return False
    return True


def _kandidat_fall(inventar, pakete, installiert, ziel, produkt=""):
    """Kandidaten-Entscheidung: fix / newer_no_fix / no_update / altlast / missing.

    Altlast ist NUR `kandidat_quelle == "dpkg-status"`. Fehlende, leere oder
    unlesbare Felder sind `missing` - dafuer gibt es keinen Befehl.
    """
    _name, eintrag = _inventar_eintrag(inventar, pakete, produkt)
    if not isinstance(eintrag, dict):
        return "missing", None
    if "kandidat" not in eintrag or "kandidat_quelle" not in eintrag:
        return "missing", eintrag
    k = str(eintrag.get("kandidat") or "").strip()
    q = str(eintrag.get("kandidat_quelle") or "").strip().lower()
    if not q:
        return "missing", eintrag
    if q == "dpkg-status":
        if not _apt_listen_ok(inventar):
            return "keine_listen", eintrag
        if not _darf_entfernen(eintrag):
            return "geschuetzt", eintrag
        return "altlast", eintrag
    if not k:
        return "missing", eintrag
    if ziel and _version_vergleich(k, ziel) >= 0:
        return "fix", eintrag
    if installiert and _version_vergleich(k, installiert) > 0:
        return "newer_no_fix", eintrag
    if installiert and _version_vergleich(k, installiert) == 0:
        return "no_update", eintrag
    return "no_update", eintrag


def _kandidat_faelle(inventar, pakete, installiert, ziel, produkt=""):
    """Jedes Paket einzeln bewerten: [(paket, fall), ...]."""
    liste = list(pakete or [])
    if not liste:
        liste = [""]
    aus = []
    for p in liste:
        _name, eintrag = _inventar_eintrag(inventar, [p] if p else [], produkt)
        if not isinstance(eintrag, dict):
            aus.append((p, "missing"))
            continue
        inst = str(eintrag.get("version") or "").strip() or installiert
        fall, _e = _kandidat_fall(inventar, [p] if p else [], inst,
                                  ziel, produkt)
        aus.append((p, fall))
    return aus


def _kandidat_hinweis(faelle, produkt="", fallback=""):
    """Kurzer Text fuer einen Fall, der keinen Befehl bekommt."""
    for _p, fall in faelle:
        if fall == "keine_listen":
            return i18n.t("fix.candidate.no_lists")
        if fall == "geschuetzt":
            return i18n.t("fix.candidate.essential")
        if fall == "missing":
            return i18n.t("fix.candidate.missing")
        if fall == "newer_no_fix":
            return i18n.t("fix.candidate.newer_no_fix")
        if fall == "no_update":
            return i18n.t("fix.candidate.no_update")
    return fallback


def _inventar_version(inventar, pakete=None, produkt=""):
    _name, eintrag = _inventar_eintrag(inventar, pakete, produkt)
    if isinstance(eintrag, dict) and eintrag.get("version"):
        return str(eintrag["version"])
    return ""


def _kernel_rebooted(inventar, ziel="", altlast=None):
    """Laeuft der neue Kernel schon? Sonst darf nichts entfernt werden."""
    if not isinstance(inventar, dict):
        return False
    laufend = str(inventar.get("kernel") or inventar.get("running_kernel")
                  or inventar.get("kernel_version") or "").strip().lower()
    if not laufend:
        return False
    ziel_up = _kernel_fix_upstream(ziel)
    if altlast:
        teile = _kernel_teile(altlast.get("neu") or "") or {}
        ziel_up = (teile.get("version") or _kernel_fix_upstream(
            altlast.get("neu_version") or "") or ziel_up)
    return bool(ziel_up and ziel_up in laufend)


def _befehl(l, d, inventar=None):
    os_ = str(l.get("os") or "").strip().lower()
    if inventar is None:
        try:
            aid = str(d.get("asset_id") or "")
            if client is not None and aid:
                inventar = _inventar(aid)
        except Exception:
            inventar = None
    if l.get("paket"):
        pakete = _apt_pakete(l.get("paket"))
    else:
        pakete = _apt_pakete(d.get("paket"), d.get("pakete"))
    paket = pakete[0] if pakete else str(
        l.get("produkt") or d.get("produkt") or d.get("product") or "").strip()
    paket_text = " ".join(pakete)
    version = str(l.get("version") or "").strip()
    kb = str(l.get("kb") or "").strip().upper()
    if os_ in ("debian", "ubuntu"):
        quelle = (str(l.get("quelle") or l.get("source") or "")
                  or ("Debian Security Tracker" if os_ == "debian"
                      else "Ubuntu Security Notices"))
        if os_ == "ubuntu" and l.get("usn"):
            quelle = str(l.get("usn"))
        ziel_k = str(version or d.get("fix") or "").strip()
        # Proxmox-Kernel: vollstaendiges Upgrade, danach Neustart.
        if _ist_proxmox_kernel(l.get("paket"), l.get("produkt"),
                               d.get("paket"), d.get("pakete"),
                               d.get("quelle_paket")):
            return {"befehl": "sudo apt update && sudo apt full-upgrade",
                    "hinweis": i18n.t("fix.proxmox_kernel_reboot"),
                    "quelle": quelle}
        # Kernel-ABI im Namen -- kein --only-upgrade auf den alten Namen.
        fix_up = _kernel_fix_upstream(ziel_k)
        kandidaten = []
        for feld_wert in (l.get("paket"), d.get("paket"), d.get("pakete")):
            for p in _apt_pakete(feld_wert):
                if p and _kernel_teile(p) and p not in kandidaten:
                    kandidaten.append(p)
        if fix_up and kandidaten and any(
                (_kernel_teile(p) or {}).get("version") != fix_up
                for p in kandidaten):
            alt = " ".join(kandidaten)
            neu = _kernel_neu_name(kandidaten[0], ziel_k)
            if neu:
                img, hdr = _kernel_meta(kandidaten[0], inventar)
                return {"befehl": f"sudo apt-get install {img} {hdr}",
                        "hinweis": i18n.t("fix.kernel_new_abi", neu=neu,
                                          alt=alt),
                        "quelle": quelle}
        quelle_src = str(d.get("quelle_paket") or "").strip().lower()
        if fix_up and not kandidaten and quelle_src.startswith("linux"):
            rel = str(l.get("release") or "").lower()
            deb = DEBIAN_RELEASES.get(rel, "13")
            img, hdr = _kernel_meta("", inventar)
            arch = _kernel_arch(hdr)
            neu = f"linux-headers-{fix_up}+deb{deb}-{arch}"
            return {"befehl": f"sudo apt-get install {img} {hdr}",
                    "hinweis": i18n.t("fix.kernel_new_abi", neu=neu,
                                      alt="alte linux-headers-Pakete"),
                    "quelle": quelle}
        # Kandidat aus dem Inventar entscheidet, ob ein Update etwas behebt.
        installiert = _inventar_version(
            inventar, pakete, d.get("produkt") or d.get("product") or "")
        if not installiert:
            installiert = str(l.get("installiert") or d.get("version") or "")
        produkt = d.get("produkt") or d.get("product") or ""
        faelle = _kandidat_faelle(inventar, pakete, installiert, ziel_k,
                                  produkt)
        fix_p = [p for p, f in faelle if f == "fix"]
        alt_p = [p for p, f in faelle if f == "altlast"]
        if alt_p and not fix_p:
            probes = [f"sudo apt-get -s remove --purge {p}" for p in alt_p]
            return {"befehl": " && ".join(probes),
                    "hinweis": i18n.t("fix.candidate.altlast",
                                      pakete=" ".join(alt_p)),
                    "quelle": quelle}
        if not fix_p:
            return {"befehl": "",
                    "hinweis": _kandidat_hinweis(faelle, produkt),
                    "quelle": quelle}
        befehl = ("sudo apt-get update && sudo apt-get install "
                  "--only-upgrade " + " ".join(fix_p))
        if alt_p:
            hinweis = ("Altlast getrennt mit apt-get -s pruefen: "
                       + " ".join(alt_p))
        else:
            hinweis = ""
        if befehl and version and not alt_p:
            hinweis = ("Ziel-Fassung laut Tracker: " + str(version)
                       + " - die installierte Fassung und ob der Fix schon "
                         "greift, steht auf der Geräteseite.")
        return {"befehl": befehl, "hinweis": hinweis, "quelle": quelle}
    if os_ == "windows":
        if _ist_firefox(l.get("paket"), l.get("produkt"), d.get("paket"),
                        d.get("produkt"), d.get("product"), d.get("cpe")):
            return {"befehl": "winget upgrade --id Mozilla.Firefox",
                    "hinweis": i18n.t("fix.windows.firefox_hint"),
                    "quelle": str(l.get("quelle") or l.get("source")
                                  or "winget")}
        if _ist_nvd_quelle(d):
            name = _winget_name(_produkt(d))
            ziel = _winget_ziel(d)
            if (name and name not in ("-", "unbekanntes Produkt")
                    and _winget_sicher(name) and ziel):
                return {"befehl": f'winget upgrade --name "{name}" --version {ziel}',
                        "hinweis": i18n.t("fix.windows.vendor_hint"),
                        "quelle": "nvd"}
            return {"befehl": "",
                    "hinweis": i18n.t("fix.windows.no_vendor_fix"),
                    "quelle": "nvd"}
        return {"befehl": kb,
                "hinweis": i18n.t("cve.hint.update_reboot") if kb else "",
                "quelle": str(l.get("quelle") or l.get("source") or "MSRC")}
    if os_.startswith(("macos", "darwin")):
        quelle = str(l.get("quelle") or l.get("source") or "").strip()
        q = quelle.lower()
        if q in ("pkgutil", "app", "apps"):
            return {"befehl": "",
                    "hinweis": i18n.t("cve.hint.vendor_update"),
                    "quelle": quelle or "macOS"}
        if q in ("brew-cask", "homebrew-cask", "cask"):
            befehl = f"brew upgrade --cask {paket_text}" if paket_text else ""
        else:
            befehl = f"brew upgrade {paket_text}" if paket_text else ""
        return {"befehl": befehl,
                "hinweis": i18n.t("cve.hint.brew_check") if befehl else "",
                "quelle": "Homebrew"}
    return {"befehl": " ".join(x for x in (paket_text, version) if x),
            "hinweis": "",
            "quelle": str(l.get("quelle") or l.get("source") or "-")}


def _release_aus_version(version, loesungen, os_text):
    """: Release aus OS-Text oder aus der installierten Fassung.


    Beispiele: 1:9.2p1-2+deb12u10 -> bookworm, 1:10.0p1-7+deb13u4 -> trixie.
    """
    passend = [l for l in loesungen if _release_passt(os_text, l)]
    if passend:
        return passend
    passend = [l for l in loesungen if _version_gleich(version, l.get("version"))]
    if passend:
        return passend
    m = re.search(r"\+deb(\d+)u", str(version or ""), re.I)
    if m:
        nummer = m.group(1)
        return [l for l in loesungen
                if str(l.get("os") or "").lower() == "debian"
                and DEBIAN_RELEASES.get(str(l.get("release") or "").lower())
                == nummer]
    return []


def _loesungen_je_geraet(docs, infos):
    """: ein Block je Gerät, eine Fassung, Release aus Gerät/Daten."""

    zeilen = {}
    ohne = {}
    # Die festen Fassungen stehen oft nur an den Befund-Dokumenten,

    # die den Paketvergleich gesehen haben. Ein Gerät mit derselben
    # installierten Fassung hat selbst keine `loesungen` - deshalb gilt die
    # Vereinigung über das ganze CVE.
    alle_loes = [l for d in docs for l in (d.get("loesungen") or [])
                 if isinstance(l, dict)]
    inventare = {}
    for d in docs:
        ip = str(d.get("asset_id") or "")
        info = infos.get(ip) or {}
        name = info.get("name") or ip or "-"
        os_text = str(info.get("os") or "")
        version = str(d.get("version") or "").strip()
        loes = [l for l in (d.get("loesungen") or [])
                if isinstance(l, dict)]
        eigene = loes or alle_loes
        passend = _release_aus_version(version, eigene, os_text)
        fest = any(_version_gleich(version, l.get("version")) for l in alle_loes)
        unbestaetigt = (fest or str(d.get("versionsbezug_status") or "")
                        == "nicht_betroffen")
        if not passend:
            o = ohne.setdefault(ip, {"name": name, "ip": ip,
                                     "os": os_text, "version": version,
                                     "nicht_bestaetigt": False})
            if unbestaetigt:
                o["nicht_bestaetigt"] = True
            if version and not o.get("version"):
                o["version"] = version
            continue
        # Ein Gerät, eine Zeile: ein anwendbarer Befehl gewinnt gegen einen
        # festen/abgelaufenen Fund.
        prio = 0 if unbestaetigt else 1
        z = zeilen.get(ip)
        if z is not None and z.get("_prio", 0) > prio:
            continue
        if z is None or z.get("_prio", 0) < prio:
            l0 = passend[0]
            os_name = _os_name(l0.get("os"), l0.get("release"))
            if (str(l0.get("os") or "").lower() == "windows"
                    and not l0.get("release") and os_text):
                os_name = os_text
            z = {"name": name, "ip": ip,
                 "os_name": os_name or os_text or "-",
                 "version": version or "-", "befehle": {},
                 "nicht_bestaetigt": unbestaetigt, "_prio": prio}
            zeilen[ip] = z
        else:
            if version and z.get("version") in ("", "-"):
                z["version"] = version
        if not unbestaetigt:
            if ip not in inventare:
                try:
                    inventare[ip] = _inventar(ip)
                except Exception:
                    inventare[ip] = None
            for l in passend:
                b = _befehl(l, d, inventare.get(ip))
                if b["befehl"] or b["hinweis"]:
                    z["befehle"][(b["befehl"], b["hinweis"], b["quelle"])] = b
    liste = []
    for z in zeilen.values():
        z["installiert"] = z.get("version") or "-"
        z["befehle"] = list(z["befehle"].values())
        z.pop("_prio", None)
        liste.append(z)
    liste.sort(key=lambda z: str(z["name"]).lower())
    for o in ohne.values():
        o["installiert"] = o.get("version") or "-"
    ohne_liste = sorted(ohne.values(), key=lambda o: str(o["name"]).lower())
    return liste, ohne_liste


def _fix_kurz(d):
    """Die Zielversion für die Spalte „Fix“ - `fix` vor `versionsbezug`."""
    fix = str(d.get("fix") or "").strip()
    if fix and fix.lower() not in _UNGUELTIG:
        return fix.upper() if fix.upper().startswith("KB") else fix
    return _zielversion(d.get("versionsbezug"), d.get("versionsbezug_status"))


def _winget_name(name):
    s = str(name or "").strip()
    s = re.sub(r"\s+v?\d+(?:[.\-_]\w+)*$", "", s).strip()
    return s


def _winget_sicher(name):
    return not re.search(r'[&|<>^%`$"\r\n]', str(name or ""))


def _winget_ziel(d):
    d = d or {}
    os_ver = str(d.get("os_version") or d.get("release") or "").strip().lower()
    for l in d.get("loesungen") or []:
        if not isinstance(l, dict) or str(l.get("os") or "").lower() != "windows":
            continue
        rel = str(l.get("release") or "").strip().lower()
        if os_ver and rel and rel != os_ver:
            continue
        wert = str(l.get("version") or "").strip()
        if wert and not wert.upper().startswith("KB"):
            return wert
    z = _zielversion(d.get("versionsbezug"), d.get("versionsbezug_status"))
    if z and not str(z).upper().startswith("KB"):
        return z
    return ""


def _ist_nvd_quelle(d):
    return str((d or {}).get("quelle") or "").strip().lower() == "nvd"


def _ist_windows_fund(d):
    os_ = str((d or {}).get("os") or "").lower()
    if "windows" in os_:
        return True
    q = str((d or {}).get("quelle") or "").lower()
    if q in ("msrc", "windows-update", "windows"):
        return True
    return str((d or {}).get("fix") or "").upper().startswith("KB")


def _loesung(d):
    """Ein Satz, den man abarbeiten kann - nur aus vorhandenen Daten."""
    fix = str(d.get("fix") or "").strip()
    paket = str(d.get("paket") or "").strip()
    if _ist_nvd_quelle(d) and _ist_windows_fund(d):
        name = _winget_name(_produkt(d) or paket or "Programm")
        ziel = _winget_ziel(d)
        if ziel and _winget_sicher(name):
            return f"{name} auf {ziel} aktualisieren (Hersteller-Update oder winget)"
        return f"{name}: kein Fix in diesem Zweig - Hersteller-Update prüfen"
    if _ist_firefox(paket, d.get("produkt"), d.get("product")):
        if _ist_windows_fund(d):
            return "Firefox über winget aktualisieren (winget upgrade --id Mozilla.Firefox)"
        name = paket or _produkt(d)
        return f"{name or 'Firefox'} aktualisieren".strip()
    if fix and fix.lower() not in _UNGUELTIG:
        if fix.upper().startswith("KB") or "windows-update" in paket.lower():
            return f"{paket or 'Windows-Update'} {fix} installieren".strip()
        name = paket or _produkt(d)
        if name and name not in ("-", "unbekanntes Produkt"):
            return f"{name} auf {fix} aktualisieren"
        return f"Auf Version {fix} aktualisieren"
    ziel = _zielversion(d.get("versionsbezug"), d.get("versionsbezug_status"))
    if ziel:
        name = _produkt(d)
        version = str(d.get("version") or "").strip()
        if name and name not in ("-", "unbekanntes Produkt"):
            if version and version != ziel:
                return f"{name} {version} → {ziel}"
            return f"{name} auf {ziel} aktualisieren"
        return f"Auf Version {ziel} aktualisieren"
    return None


# ---------------------------------------------------------------- 

def _system_aus_daten(d, info):
    """(system, os_text, herkunft) - nur aus Daten, nie geraten.

    Reihenfolge: Inventar des Geraets, dann die CPE-Angabe des Funds, dann
    das Paket. Ein Anwendungs-CPE (cpe:/a:…) ist KEIN Betriebssystem - eine
    OpenSSH-CPE sagt nichts ueber Debian.
    """
    os_text = str((info or {}).get("os") or "")
    low = os_text.lower()
    if "windows" in low or "microsoft" in low:
        return "windows", os_text, "inventar"
    if "proxmox" in low or re.search(r"\bpve\b", low):
        return "debian", os_text, "inventar"
    if "debian" in low:
        return "debian", os_text, "inventar"
    if "ubuntu" in low:
        return "ubuntu", os_text, "inventar"
    if "macos" in low or "mac os" in low or "darwin" in low:
        return "macos", os_text, "inventar"
    cpe = str(d.get("cpe") or "").strip().lower()
    if cpe.startswith("cpe:/o:debian"):
        return "debian", os_text, "cpe"
    if cpe.startswith("cpe:/o:ubuntu"):
        return "ubuntu", os_text, "cpe"
    if cpe.startswith("cpe:/o:microsoft:windows"):
        return "windows", os_text, "cpe"
    if (cpe.startswith("cpe:/o:redhat")
            or cpe.startswith("cpe:/o:fedoraproject")):
        return "rhel", os_text, "cpe"
    if (cpe.startswith("cpe:/o:apple:mac_os_x")
            or cpe.startswith("cpe:/o:apple:macos")):
        return "macos", os_text, "cpe"
    if "windows-update" in str(d.get("paket") or "").lower():
        return "windows", os_text, "paket"
    return "", os_text, ""


def _vergleich_teil(a, b):
    """Debian-Vergleich fuer einen Abschnitt (Upstream oder Revision).

    Reihenfolge wie dpkg: '~' ist kleiner als nichts, Ziffern werden
    numerisch verglichen, Buchstaben vor allen anderen Zeichen.
    """
    i = j = 0
    while i < len(a) or j < len(b):
        xa = ""
        while i < len(a) and not a[i].isdigit():
            xa += a[i]
            i += 1
        xb = ""
        while j < len(b) and not b[j].isdigit():
            xb += b[j]
            j += 1

        def rang(c):
            if c == "~":
                return -1
            if c == "":
                return 0
            return ord(c) if c.isalpha() else ord(c) + 256

        for k in range(max(len(xa), len(xb))):
            ca = xa[k] if k < len(xa) else ""
            cb = xb[k] if k < len(xb) else ""
            ra, rb = rang(ca), rang(cb)
            if ra != rb:
                return -1 if ra < rb else 1

        da, db = "", ""
        while i < len(a) and a[i].isdigit():
            da += a[i]
            i += 1
        while j < len(b) and b[j].isdigit():
            db += b[j]
            j += 1
        na, nb = int(da or 0), int(db or 0)
        if na != nb:
            return -1 if na < nb else 1
    return 0


def _version_vergleich(a, b):
    """-1/0/1 - ist a aelter, gleich oder neuer als b? (dpkg-Regeln)."""
    def teile(v):
        v = str(v or "").strip()
        epoche = 0
        if ":" in v:
            e, _, rest = v.partition(":")
            if e.isdigit():
                epoche, v = int(e), rest
        if "-" in v:
            up, _, rev = v.rpartition("-")
        else:
            up, rev = v, ""
        return epoche, up, rev

    ea, ua, ra = teile(a)
    eb, ub, rb = teile(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _vergleich_teil(ua, ub)
    return c if c else _vergleich_teil(ra, rb)


def _release_kennung(version):
    """'+deb12u1' -> '12'. Leer, wenn die Fassung nichts sagt."""
    m = re.search(r"\+deb(\d+)u", str(version or ""), re.I)
    return m.group(1) if m else ""


def _release_aus_os(os_text):
    """'Debian GNU/Linux 13 (trixie)' -> 'trixie'; sonst ueber die Nummer."""
    low = str(os_text or "").lower()
    m = re.search(r"\(([a-z][a-z0-9._-]+)\)", low)
    if m:
        return m.group(1)
    for name, nummer in list(DEBIAN_RELEASES.items()) + list(UBUNTU_RELEASES.items()):
        if nummer and re.search(r"\b" + re.escape(nummer) + r"\b", low):
            return name
    return ""


def _ziel(d, os_text):
    """Zielfassung: `fix`, sonst die zum Release passende Loesung, sonst
    die Zielversion aus `versionsbezug`. Gibt (wert, herkunft)."""
    fix = _fix_kurz(d)
    if fix:
        return fix, "fix"
    for l in d.get("loesungen") or []:
        if not isinstance(l, dict) or not _release_passt(os_text, l):
            continue
        wert = str(l.get("version") or l.get("kb") or "").strip()
        if wert:
            return wert, "loesung"
    ziel = _zielversion(d.get("versionsbezug"), d.get("versionsbezug_status"))
    return (ziel, "versionsbezug") if ziel else ("", "")


def _paketnamen(d):
    """Paketnamen eines Funds - `paket` ist oft eine Liste."""
    namen = []
    for feld in ("paket", "pakete"):
        w = d.get(feld)
        if isinstance(w, list):
            namen += [str(x).strip() for x in w]
        elif w:
            namen += [x.strip() for x in str(w).split(",")]
    out = []
    for n in namen:
        if n and n not in out:
            out.append(n)
    return out


def _inventar(ip):
    """: die neueste Inventarliste - was JETZT installiert ist."""

    leer = {"pakete": {}, "erfasst": "", "erfasst_text": "",
            "vorhanden": False}
    if client is None or not ip:
        return leer
    try:
        r = client.search(index="ndr-inventory", body={
            "size": 1, "sort": [{"erfasst_am": "desc"}],
            "query": {"terms": {"asset_id": _asset_kennungen(ip)}},
            "_source": ["pakete", "erfasst_am", "kernel",
                        "apt_paketlisten"]})
        hits = r["hits"]["hits"]
        if not hits:
            return leer
        s = hits[0]["_source"]
        pakete = {}
        for p in (s.get("pakete") or []):
            if isinstance(p, dict) and p.get("name"):
                eintrag = {
                    "version": str(p.get("version") or ""),
                    "quelle": str(p.get("quelle") or "")}
                for feld in ("kandidat", "kandidat_quelle", "quelle_paket",
                             "prioritaet", "essentiell"):
                    if feld in p:
                        eintrag[feld] = p.get(feld)
                pakete[str(p["name"])] = eintrag
        return {"pakete": pakete, "erfasst": s.get("erfasst_am") or "",
                "kernel": str(s.get("kernel") or ""),
                "apt_paketlisten": s.get("apt_paketlisten"),
                "erfasst_text": _zeit_lang(s.get("erfasst_am")),
                "vorhanden": True}
    except Exception:
        return leer


def _live_status(installiert, ziel, inventar_da=True, gefunden=True,
                 scan=False, tracker=False):
    """: behoben / offen / nicht installiert / nicht bestaetigt.

    Ein Netzscan liefert Dienst-Fassungen (9.2p1), keine Debian-Paket-
    fassungen (1:9.2p1-2). Sie duerfen nie gegen einen NVD-Fix verglichen
    werden. Beim Scan zaehlt nur der Debian-Tracker; ohne ihn bleibt der
    Fund `nicht_bestaetigt`.
    """
    if scan and not tracker:
        return "nicht_bestaetigt"
    if inventar_da and not gefunden:
        return "nicht_installiert"
    if not installiert:
        return ""
    if not ziel:
        return "offen"
    return ("behoben" if _version_vergleich(installiert, ziel) >= 0
            else "offen")


def _fremdes_paket(version, os_text, paketname="", paketliste=None,
                   fassungen=None, ziel=""):
    """: Stammt dieses Paket aus einer anderen Suite?


    Zwei Wege:
      1. Die Fassung sagt es: '+deb12u1' auf Debian 13.
      2. Der NAME sagt es: trixie hat den t64-Umbau gemacht, bookworm
         nicht. 'libapt-pkg6.0' auf trixie ist ein Rest ohne t64.

    Fassung zuerst (genauer), dann der Name. Ohne Suite keine Aussage.
    """
    release = _release_aus_os(os_text)
    if not release:
        return ""
    os_nummer = DEBIAN_RELEASES.get(release, "")
    if not os_nummer:
        return ""

    # 1. Fassung
    paket_nummer = _release_kennung(version)
    if paket_nummer and paket_nummer != os_nummer:
        return paket_nummer

    # 2. Name: t64-Umbau. : Der Rest ist NACHWEISBAR - das Geraet

    #    meldet beide Namen in derselben Paketliste:
    #        libapt-pkg6.0:amd64  UND  libapt-pkg6.0t64:amd64
    #    Damit ist es ein Fakt, keine Namensregel. firefox-esr hat kein
    #    firefox-esrt64 -> kein Rest.
    name = str(paketname or "").split(":")[0].strip()
    if not name:
        return ""
    ist_trixie = os_nummer.isdigit() and int(os_nummer) >= 13
    hat_t64 = name.endswith("t64")
    if ist_trixie and not hat_t64 and paketliste:
        # Steht der t64-Bruder in der Liste?
        bruder = name + "t64"
        vorhanden = set()
        for p in paketliste:
            vorhanden.add(str(p).split(":")[0].strip())
        if bruder in vorhanden:
            return f"{os_nummer}(t64)"
    if not ist_trixie and hat_t64:
        return os_nummer

    # 2b. Nachfolger mit anderer Nummer. Der t64-Umbau ist nur ein Fall von
    #     "das Binary heisst in der neuen Suite anders". apt 3.0 hat
    #     libapt-pkg6.0 durch libapt-pkg7.0 ersetzt (kein t64, andere Zahl).
    #     Gemessen auf trixie: libapt-pkg6.0 2.6.1 liegt als Rest daneben,
    #     apt/libapt-pkg7.0 stehen auf 3.0.4 - `--only-upgrade libapt-pkg6.0`
    #     findet keinen Kandidaten und tut nichts.
    #     Nur wenn der Nachfolger wirklich die Zielfassung erreicht, ist der
    #     Rest nachweislich Altlast.
    if paketliste and fassungen:
        treffer = re.match(r"^(.*?)(\d+(?:\.\d+)*)(t64)?$", name)
        if treffer:
            stamm, nummer = treffer.group(1), treffer.group(2)
            try:
                eigene = tuple(int(x) for x in nummer.split("."))
            except ValueError:
                eigene = ()
            if eigene:
                for p in paketliste:
                    pname = str(p).split(":")[0].strip()
                    if pname == name:
                        continue
                    t2 = re.match(r"^(.*?)(\d+(?:\.\d+)*)(t64)?$", pname)
                    if not t2 or t2.group(1) != stamm:
                        continue
                    try:
                        andere = tuple(int(x) for x in t2.group(2).split("."))
                    except ValueError:
                        continue
                    if andere <= eigene:
                        continue
                    fassung = str((fassungen or {}).get(pname) or "")
                    if ziel and fassung and _version_vergleich(fassung, ziel) >= 0:
                        return f"{os_nummer}(nachfolger)"
    # 2c. SONAME-Wechsel: das alte Binary heisst libldap-2.5-0, in trixie
    #     liegt der Nachfolger libldap2 daneben. --only-upgrade auf den alten
    #     Namen findet dort keinen Kandidaten (gemessen auf nginxproxymanager).
    m_alt = re.match(r"^(lib.+?)-\d+(?:\.\d+)*-\d+$", name)
    if m_alt and paketliste and fassungen:
        stamm = m_alt.group(1)
        for p in paketliste:
            pname = str(p).split(":")[0].strip()
            if pname == name:
                continue
            if not re.match(r"^" + re.escape(stamm)
                            + r"\d+(?:\.\d+)*(?:t64)?$", pname):
                continue
            fassung = str((fassungen or {}).get(pname) or "")
            if ziel and fassung and _version_vergleich(fassung, ziel) >= 0:
                return f"{os_nummer}(nachfolger)"
    return ""


def _beheben(d, info=None, inventar=None):
    """: alles fuer den Block „So beheben“ - aus Daten, nicht geraten.


    Kein Befehl, wo das System fehlt; kein Befehl, wo die Zielfassung fehlt;
    kein Befehl, wenn die installierte Fassung schon die Zielfassung ist.
    In allen drei Faellen steht stattdessen ein Satz, der sagt, warum.
    """
    info = info or {}
    system, os_text, herkunft = _system_aus_daten(d, info)
    paket = str(d.get("paket") or d.get("pakete") or "").strip()
    # `paket` ist im Datensatz oft eine Liste ("libegl1:amd64,
    # libgl1:amd64, …"). Ein Befehl mit dem ganzen String waere Unsinn.
    if isinstance(d.get("paket"), (list, tuple)):
        pakete = _apt_pakete(d.get("paket"), d.get("pakete"))
    else:
        pakete = _apt_pakete(d.get("paket"), d.get("pakete"))
    paket_text = " ".join(pakete)
    weitere_pakete = 0
    produkt = str(d.get("produkt") or "").strip()
    if not produkt:
        # cpe:/a:openbsd:openssh:10.0p2 -> openssh. Steht im Datensatz,
        # ist also keine Vermutung - nur ein anderer Ort.
        teile = str(d.get("cpe") or "").split(":")
        if len(teile) >= 4 and teile[1] == "/a" and teile[3]:
            produkt = teile[3].replace("_", " ")
    # die Fassung aus dem Inventar ist der Ist-Zustand; die im

    # Fund ist der Stand der Erfassung. Ohne Inventar gilt der Fund.
    inv = (inventar or {}).get("pakete") or {}
    inv_da = bool((inventar or {}).get("vorhanden"))
    gefunden = bool(pakete) and any(p in inv for p in pakete)
    installiert = ""
    for p in pakete:
        if p in inv and isinstance(inv[p], dict) and inv[p].get("version"):
            installiert = inv[p]["version"]
            break
    if not installiert:
        # Netz-Scan: der Paketname fehlt, aber das Inventar kennt ihn
        # (OpenSSH -> openssh-server). Die Scanner-Fassung (z.B. 10.3)
        # ist nicht die Paketfassung des Systems.
        inv_ver = _inventar_version(inventar, pakete, produkt)
        if inv_ver:
            installiert = inv_ver
            if pakete:
                gefunden = True
    if not installiert:
        installiert = str(d.get("version") or "").strip()
    ziel, ziel_aus = _ziel(d, os_text)
    quelle = str(d.get("quelle") or "").strip()
    release = _release_aus_os(os_text)
    # Meldet das Gerät Debian 13, das installierte Paket kommt aber

    # aus '+deb12u1', widersprechen sich Inventar und Paketstand. Dann gibt
    # es nur den sicheren Befehl ohne feste Fassung - eine feste Fassung
    # aus dem falschen Release wuerde scheitern.
    os_nummer = DEBIAN_RELEASES.get(release, "") if system == "debian" else ""
    paket_nummer = _release_kennung(installiert) if system == "debian" else ""
    # Der Widerspruch kann auch im Namen stecken (t64-Umbau).

    # die ganze Paketliste des Geraets - darin steht der t64-Bruder.

    _fremd = _fremdes_paket(
        installiert, os_text,
        pakete[0] if pakete else "",
        list(inv.keys()) if inv else None,
        fassungen={str(k).split(":")[0]: (v or {}).get("version")
                   for k, v in (inv or {}).items()},
        ziel=ziel)
    release_widerspruch = bool(os_nummer and paket_nummer
                               and os_nummer != paket_nummer) or bool(_fremd)

    def _zu_alt():
        """Ist die Zielfassung ueberhaupt neuer als die installierte?

        : Der Tracker nennt teils die Fassung des Quellpakets, und die

        kann aelter sein als das installierte Binary (gemessen: grub
        2.12-9+deb13u4 gegen 2.12~rc1-11, libgl 1.7.0-1+b2 gegen 1.7.0-1).
        Ein Befehl darauf waere ein Downgrade - also keiner.
        """
        if not (ziel and installiert):
            return False
        return _version_vergleich(ziel, installiert) <= 0

    kernel_altlast = _kernel_altlast_info(d, inventar)
    kernel_pakete = [p for p in pakete if _kernel_teile(p)]
    kernel_fix_up = _kernel_fix_upstream(ziel)
    kernel_mismatch = bool(ziel and kernel_fix_up and kernel_pakete
                           and any((_kernel_teile(p) or {}).get("version")
                                   != kernel_fix_up for p in kernel_pakete))
    proxmox_kernel = _ist_proxmox_kernel(
        d.get("paket"), d.get("pakete"), d.get("quelle_paket"),
        d.get("produkt"), d.get("product"))
    befehle, hinweis, kopie = [], "", ""
    cpu_hinweis = _ist_cpu_haertung(d)
    if cpu_hinweis:
        hinweis = i18n.t("fix.proxmox_cpu_hint")
    elif _kernel_neustart_noetig(pakete, inventar):
        befehle = [{"art": "reboot", "text": "sudo reboot"}]
        hinweis = i18n.t("fund.kernel.reboot_required")
    elif not system:
        hinweis = i18n.t("fix.no_system")
    elif system == "windows":
        if _ist_firefox(d.get("paket"), d.get("produkt"),
                        d.get("product"), d.get("cpe")):
            befehle = [{"art": "update",
                        "text": "winget upgrade --id Mozilla.Firefox",
                        "hinweis": i18n.t("fix.windows.firefox_hint")}]
            hinweis = i18n.t("fix.windows.firefox_hint")
        elif _ist_nvd_quelle(d):
            name = _produkt(d)
            if name and name not in ("-", "unbekanntes Produkt"):
                befehle = [{"art": "update",
                            "text": f'winget upgrade --name "{name}"',
                            "hinweis": i18n.t("fix.windows.vendor_hint")}]
                hinweis = i18n.t("fix.windows.vendor_hint")
            else:
                hinweis = i18n.t("fix.windows.no_vendor_fix")
        else:
            kopie = ziel if str(ziel).upper().startswith("KB") else ""
            hinweis = (i18n.t("fix.windows.kb", kb=kopie) if kopie
                       else i18n.t("fix.windows.update"))
    elif system in ("debian", "ubuntu"):
        if not pakete:
            hinweis = i18n.t("fix.no_package")
        elif not ziel:
            hinweis = i18n.t("fix.no_target")
        elif proxmox_kernel:
            # Proxmox-Kernel: apt full-upgrade hebt den Kernel, danach
            # Neustart. --only-upgrade auf pve-kernel-... findet nichts.
            befehle = [
                {"art": "update",
                 "text": "sudo apt update && sudo apt full-upgrade"},
                {"art": "reboot", "text": "sudo reboot",
                 "hinweis": i18n.t("fix.proxmox_kernel_reboot")},
            ]
            hinweis = i18n.t("fix.proxmox_kernel_reboot")
        elif kernel_altlast:
            # neues Header-/Kbuild-ABI ist installiert. Das alte Paket ist
            # Altlast. Entfernt wird erst nach dem Neustart, per autoremove.
            alt = " ".join(kernel_altlast.get("alt") or pakete)
            neu = kernel_altlast.get("neu") or ""
            hinweis = i18n.t("fix.kernel_altlast", alt=alt, neu=neu)
            if _kernel_rebooted(inventar, ziel, kernel_altlast):
                befehle = [{"art": "entfernen",
                            "text": "sudo apt autoremove --purge",
                            "hinweis": i18n.t("fix.kernel_old_remove_hint")}]
            else:
                hinweis = (hinweis + " "
                           + i18n.t("fix.kernel_reboot_hint"))
        elif _zu_alt():
            hinweis = i18n.t("fix.not_newer", ziel=ziel,
                             installiert=installiert)
        elif d.get("altlast"):
            # Binary liegt hinter seiner eigenen Quelle zurueck

            # (libapt-pkg6.0 2.6.1 neben apt 3.0.4). Kein Kandidat fuer ein
            # Upgrade - die Quelle ist laengst gepatcht, das Binary ist Rest.
            hinweis = i18n.t("fix.leftover", paket=pakete[0],
                             quelle=d.get("quelle_version") or "")
            alt_p = [p for p, f in _kandidat_faelle(
                inventar, pakete, installiert, ziel, produkt)
                if f == "altlast"]
            if alt_p:
                befehle = [{"art": "probe",
                            "text": f"sudo apt-get -s remove --purge {p}",
                            "hinweis": i18n.t("fix.leftover_probe")}
                           for p in alt_p]
        elif kernel_mismatch:
            # Kernel-ABI im Namen. --only-upgrade auf den alten Namen

            # findet nie einen Kandidaten; Metapaket installieren. Das alte
            # ABI wird erst nach dem Neustart mit autoremove entfernt.
            neu_name = _kernel_neu_name(kernel_pakete[0], ziel)
            alt = " ".join(kernel_pakete)
            img, hdr = _kernel_meta(kernel_pakete[0], inventar)
            hinweis = i18n.t("fix.kernel_new_abi", neu=neu_name, alt=alt)
            befehle = [
                {"art": "kernel_abi",
                 "text": f"sudo apt-get install {img} {hdr}",
                 "hinweis": i18n.t("fix.kernel_new_abi_hint", neu=neu_name)},
            ]
            if _kernel_rebooted(inventar, ziel):
                befehle.append(
                    {"art": "entfernen",
                     "text": "sudo apt autoremove --purge",
                     "hinweis": i18n.t("fix.kernel_old_remove_hint")})
            else:
                hinweis = (hinweis + " "
                           + i18n.t("fix.kernel_reboot_hint"))
        elif release_widerspruch:
            # Punkt 3: Das Paket stammt aus einer anderen Suite.

            # `--only-upgrade` findet dort keinen Kandidaten (libglib2.0-0
            # heisst auf trixie libglib2.0-0t64) - der Befehl liefe durch
            # und aenderte nichts. Gemessen auf pihole: 19 Treffer.
            #
            # Kein Patchbefehl. Stattdessen sagen, was Sache ist: das Paket
            # gehoert nicht zur Suite, und `apt remove` ist der einzige
            # ehrliche Weg - ob es weg darf, entscheidet der Betreiber.
            if str(_fremd or "").endswith("(nachfolger)"):
                # Das Binary heisst in der neuen Suite anders (apt 3.0:
                # libapt-pkg6.0 -> libapt-pkg7.0). Ein Upgrade findet keinen
                # Kandidaten; die alte Bibliothek ist ein Rest.
                hinweis = i18n.t("fix.successor", paket=pakete[0])
                alt_p = [p for p, f in _kandidat_faelle(
                    inventar, pakete, installiert, ziel, produkt)
                    if f == "altlast"]
                befehle = [{"art": "probe",
                            "text": (f"sudo apt-get -s remove --purge {p}"),
                            "hinweis": i18n.t("fix.successor_hint")}
                           for p in alt_p]
            else:
                hinweis = i18n.t("fix.release_mismatch",
                                 installiert=installiert,
                                 a=paket_nummer, b=os_nummer)
                befehle = [{"art": "fremd",
                            "text": f"apt list --installed {pakete[0]}",
                            "hinweis": ("fremdes Paket - stammt aus einer "
                                        "anderen Suite, kein Patch moeglich")}]
        else:
            # Kandidat aus dem Inventar: enthaelt er den Fix? Sonst kein
            # falscher Update-Befehl (konservativ, wenn das Feld fehlt).
            faelle = _kandidat_faelle(inventar, pakete, installiert,
                                      ziel, produkt)
            fix_p = [p for p, f in faelle if f == "fix"]
            alt_p = [p for p, f in faelle if f == "altlast"]
            if fix_p:
                befehle = [
                    {"art": "update",
                     "text": ("sudo apt-get update && sudo apt-get install "
                              "--only-upgrade " + " ".join(fix_p))},
                ]
            if alt_p:
                # Nur bestaetigte Altlasten, jede einzeln und zuerst als
                # Trockenlauf. Andere Pakete des Fundes bleiben unberuehrt.
                for p in alt_p:
                    befehle.append({
                        "art": "probe",
                        "text": f"sudo apt-get -s remove --purge {p}",
                        "hinweis": i18n.t("fix.candidate.altlast_hint")})
                if not fix_p:
                    hinweis = i18n.t("fix.candidate.altlast",
                                     pakete=" ".join(alt_p))
            if not fix_p and not alt_p:
                hinweis = _kandidat_hinweis(faelle, produkt)
    elif system in ("rhel", "fedora"):
        if not pakete:
            hinweis = i18n.t("fix.no_package")
        elif not ziel:
            hinweis = i18n.t("fix.no_target")
        elif _zu_alt():
            hinweis = i18n.t("fix.not_newer", ziel=ziel,
                             installiert=installiert)
        else:
            befehle = [{"art": "update",
                        "text": f"sudo dnf upgrade {paket_text}"}]
    elif system == "macos":
        ist_brew = quelle.lower() in ("brew", "homebrew", "brew-cask",
                                      "homebrew-cask", "cask")
        if not pakete:
            hinweis = i18n.t("fix.no_package")
        elif ist_brew and not _zu_alt():
            befehle = [{"art": "update",
                        "text": f"brew upgrade {paket_text}"}]
        elif _zu_alt():
            hinweis = i18n.t("fix.not_newer", ziel=ziel,
                             installiert=installiert)
        else:
            hinweis = i18n.t("fix.macos.vendor")

    if quelle == "scan" and not befehle and not cpu_hinweis:
        # Dienst, kein Paket: der Paketname steht nirgends im Datensatz.
        if not (produkt or installiert or ziel):
            hinweis = i18n.t("fix.no_data")
        else:
            hinweis = i18n.t("fix.scan_hint",
                             produkt=produkt or "-",
                             version=installiert or "-",
                             ziel=ziel or "-")

    belege = []
    cve = str(d.get("cve") or "").strip()
    if cve:
        belege.append({"label": "NVD",
                       "url": "https://nvd.nist.gov/vuln/detail/"
                              + quote(cve, safe="")})
        belege.append({"label": "CVE.org",
                       "url": "https://www.cve.org/CVERecord?id="
                              + quote(cve, safe="")})

    return {
        "cve": cve,
        "system": system,
        "system_name": ((os_text or _os_name(system, release)) if system
                        else i18n.t("fix.unknown")),
        "system_os": os_text,
        "system_quelle": herkunft,
        "paket": paket,
        "pakete": pakete,
        "weitere_pakete": weitere_pakete,
        "hat_anleitung": bool(befehle or kopie or cpu_hinweis),
        "cpu_hinweis": cpu_hinweis,
        "produkt": produkt,
        "installiert": installiert,
        # live nur, wenn ein Inventar vorliegt. Sonst leer - dann

        # zeigt die Seite den Fund-Stand ohne Behauptung.
        # GEMESSEN - der Auswerter setzt `status: behoben`, die

        # Seite rechnete den Zustand aber neu aus Fassung und Fix-Fassung.
        # Bei fehlender Fix-Fassung kam dabei "offen" heraus, und ein
        # laengst geschlossener Fund (Firefox 161 nach Update auf 162)
        # stand weiter in der Liste. Der gespeicherte Stand geht vor.
        "live_status": ("behoben"
                        if str(d.get("status") or "") == "behoben"
                        else (
                            _live_status(
                                installiert if (gefunden or not pakete)
                                else "", _scan_tracker_ziel(d, os_text),
                                inv_da, gefunden or not pakete, scan=True,
                                tracker=bool(_scan_tracker_ziel(d, os_text)))
                            if _scan_quelle(d) else
                            (_live_status(installiert
                                          if (gefunden or not pakete) else "",
                                          ziel, inv_da,
                                          gefunden or not pakete)
                             if inv_da else ""))),
        "quelle_paket": str(d.get("quelle_paket") or "").strip(),
        "ziel": ziel,
        "ziel_aus": ziel_aus,
        "befehle": befehle,
        "kopie": kopie,
        "hinweis": hinweis,
        "altlast": bool(kernel_altlast),
        "quelle": quelle,
        "belege": belege,
        "danach": i18n.t("fix.after_scan" if quelle == "scan" else "fix.after"),
    }


def _plan_fuer_geraet(ip, info=None):
    """: eine Zeile je (Paket, Zielfassung) statt je Fund.


    Auf einem Geraet mit 600 Funden sind 600 Knoepfe unbrauchbar. Ein
    Befehl schliesst hier alle Funde desselben Pakets auf dieselbe Fassung.
    Sortiert: Gruppen mit Befehl zuerst, dann nach Zahl der Funde.
    """
    if client is None or not ip:
        return {"gruppen": [], "abgeschnitten": False}
    info = info or _geraet_info(ip)
    inventar = _inventar(ip)
    try:
        r = client.search(index=INDEX, body={
            "size": 1000,
            "query": {"bool": {
                "must": [_geraet_match(ip)],
                "must_not": [{"terms": {"status": list(FUND_CLOSED)}}]}},
            "_source": ["cve", "paket", "produkt", "version", "fix",
                        "versionsbezug", "versionsbezug_status", "quelle",
                        "loesungen", "cpe"],
        })
    except Exception:
        return {"gruppen": [], "abgeschnitten": False}
    hits = r["hits"]["hits"]
    gruppen = {}
    for h in hits:
        b = _beheben(h["_source"], info, inventar)
        # was laut Inventar schon behoben ist, gehört nicht in den Plan.

        if b.get("live_status") == "behoben":
            continue
        # Eine Zeile je Paket. Nur Windows trennt nach KB, weil

        # dort verschiedene KBs verschiedene Updates sind - bei apt/dnf
        # ist die hoechste Zielfassung die richtige fuer alle Funde.
        ziel_key = (b["ziel"] if b["system"] == "windows"
                    and not _ist_nvd_quelle(b) else "")
        # Schluessel ist das erste Paket: 'imagemagick-6-common' und
        # 'imagemagick-6-common, imagemagick-7-common' sind dasselbe Thema.
        erste = (b["pakete"][0] if b.get("pakete")
                 else (b["produkt"] or "")).lower()
        key = (b["system"], erste, ziel_key)
        g = gruppen.get(key)
        if g is None:
            g = dict(b, anzahl=0, cves=[])
            gruppen[key] = g
        g["anzahl"] += 1
        if b["cve"] and b["cve"] not in g["cves"]:
            g["cves"].append(b["cve"])
        # Neuere Zielfassung gewinnt - ein Befehl bedient alle.
        if (not ziel_key and b["ziel"]
                and _version_vergleich(b["ziel"], g.get("ziel")) > 0):
            gruppen[key] = dict(b, anzahl=g["anzahl"], cves=g["cves"])
    liste = sorted(gruppen.values(),
                   key=lambda g: (0 if g["befehle"] else 1, -g["anzahl"],
                                  str(g["paket"] or g["produkt"]).lower()))
    # Zahlen fuer die Kopfzeile. „die ersten 10" ist die Vorgabe

    # der Ansicht, nicht die Zahl der Zeilen.
    mit = [g for g in liste if g["befehle"]]
    ohne = [g for g in liste if not g["befehle"]]
    summe = sum(g["anzahl"] for g in liste)
    top10 = sum(g["anzahl"] for g in mit[:10])
    return {"gruppen": liste,
            "mit": mit,
            "ohne_gruppen": ohne,
            "abgeschnitten": r["hits"]["total"]["value"] > len(hits),
            "summe": summe,
            "summe_mit": sum(g["anzahl"] for g in mit),
            "summe_ohne": sum(g["anzahl"] for g in ohne),
            "top10": top10,
            "prozent": round(top10 * 100 / summe) if summe else 0,
            "ohne": len(ohne),
            "gesamt": len(liste)}


# ---------------------------------------------------------------- Abfrage
def _quellen_filter(quelle):
    if quelle == "paket":
        return {"bool": {
            "should": [{"terms": {"quelle": ["debian-tracker", "msrc",
                                             "paket"]}},
                       {"terms": {"quellen": ["debian-tracker", "msrc",
                                              "paket"]}}],
            "minimum_should_match": 1}}
    if quelle == "scan":
        return {"bool": {
            "should": [{"term": {"quelle": "scan"}},
                       {"terms": {"quellen": ["scan"]}}],
            "minimum_should_match": 1}}
    return None


def _offen(d):
    """: zurückgezogene CVEs sind kein offener Fund mehr.

    : `entfernt` ebenso - das Paket ist nicht mehr da."""

    return str(d.get("status") or "").lower() not in (
        "resolved", "false_positive", "zurueckgezogen",
                              "gepatcht", "entfernt")


# /: Eine Quelle für "steht nicht in der Sichtliste" -

# `schwachstellen.LIST_CLOSED` (oben importiert). `behoben` gehoert NICHT
# dazu, der Erfolgsfall bleibt sichtbar.



# ---------------------------------------------------------------- 

# Härtungsfunde (CPU-Mitigations, SSH/TLS) sind eine eigene Klasse. Sie
# stehen auf der Geräteseite in einem eigenen Abschnitt und werden aus den
# Paketlücken-Zählungen herausgehalten.
HAERTUNG_CVES = ("SSH-SCHWACH", "TLS-ALT")


def _ist_haertung(d):
    """Erkennt Härtungsfunde an Quelle, Art oder Kennung."""
    if str(d.get("cve_art") or "").strip().lower() == "haertung":
        return True
    if str(d.get("quelle") or "").strip().lower() == "haertung":
        return True
    cve = str(d.get("cve") or "").strip().upper()
    return cve.startswith("HAERTUNG-") or cve in HAERTUNG_CVES


def _haertung_match():
    """OR-Klausel: alle Dokumente der Art Härtung."""
    return {"bool": {"should": [
        {"term": {"cve_art": "haertung"}},
        {"term": {"quelle": "haertung"}},
        {"prefix": {"cve": "HAERTUNG-"}},
        {"terms": {"cve": list(HAERTUNG_CVES)}},
    ], "minimum_should_match": 1}}


def _ohne_haertung():
    """Ausschlussklausel für Paketlücken-Abfragen."""
    return {"bool": {"must_not": [
        {"term": {"cve_art": "haertung"}},
        {"term": {"quelle": "haertung"}},
        {"prefix": {"cve": "HAERTUNG-"}},
        {"terms": {"cve": list(HAERTUNG_CVES)}},
    ]}}


def _ohne_erkannte_dienste():
    """Service-Banner ohne CVE sind keine offene Luecke."""
    return {"bool": {"must_not": [{"term": {"ist_cve": False}}]}}


def _ist_cpu_haertung(d):
    """CPU-Mitigation-Fund (MDS/SSB/…): am Proxmox-Host zu beheben."""
    if not _ist_haertung(d):
        return False
    cve = str(d.get("cve") or "").strip().upper()
    paket = str(d.get("paket") or d.get("produkt") or "").lower()
    besch = str(d.get("beschreibung") or "").lower()
    return (cve.startswith("HAERTUNG-")
            or "cpu-mitigation" in paket or "cpu mitigation" in paket
            or "microcode" in besch)


def _sicherheit(d):
    """Wie sicher ist der Härtungsbefund? Wort aus dem Auftrag."""

    cve = str(d.get("cve") or "").strip().upper()
    belegt = str(d.get("belegt_durch") or "").strip().lower()
    quelle = str(d.get("quelle") or "").strip().lower()
    if cve.startswith("HAERTUNG-") or quelle == "agent" \
            or belegt in ("agent", "sys", "/sys", "inventar"):
        return "gemessen"
    if cve in HAERTUNG_CVES or "nmap" in belegt \
            or quelle in ("scan", "haertung_scan"):
        return "von außen festgestellt"
    return "Konfiguration"


def _haertung_funde(ip):
    """: offene Härtungsfunde eines Geräts, getrennt von Paketlücken."""

    if client is None or not ip:
        return []
    query = {"bool": {
        "filter": [
            _geraet_match(ip),
            {"bool": {"must_not": [
                {"terms": {"status": list(LIST_CLOSED) + ["behoben"]}}]}},
            _haertung_match(),
        ]}}
    try:
        r = client.search(index=INDEX, body={
            "size": 200, "query": query,
            "_source": ["cve", "cve_art", "quelle", "paket", "produkt",
                        "beschreibung", "cvss", "schwere", "status",
                        "belegt_durch", "fix", "version"]})
    except Exception as e:
        print(f"[schwachstellen] Härtung {ip}: {str(e)[:100]}", flush=True)
        return []
    zeilen = []
    for h in r.get("hits", {}).get("hits", []):
        d = h.get("_source") or {}
        if not _ist_haertung(d):
            continue
        cvss = d.get("cvss")
        if cvss is None:
            cvss = d.get("schwere")
        try:
            cvss = float(cvss) if cvss is not None else None
        except (TypeError, ValueError):
            cvss = None
        cve = str(d.get("cve") or "").strip()
        if cve.upper().startswith("HAERTUNG-"):
            titel = str(d.get("paket") or "").strip() or \
                "CPU-Mitigation " + cve.split("-", 1)[1].title()
            art = "CPU-Mitigation"
        elif cve.upper() == "SSH-SCHWACH":
            titel = str(d.get("paket") or "").strip() or \
                "SSH schwache Algorithmen"
            art = "SSH"
        elif cve.upper() == "TLS-ALT":
            titel = str(d.get("paket") or "").strip() or "TLS veraltet"
            art = "TLS"
        else:
            titel = str(d.get("paket") or d.get("produkt") or cve or "-")
            art = "Härtung"
        zeilen.append({
            "cve": cve or "-",
            "art": art,
            "titel": titel,
            "beschreibung": str(d.get("beschreibung") or "").strip(),
            "cvss": cvss,
            "cvss_text": _komma(cvss, 1),
            "stufe": _stufe(cvss),
            "sicherheit": _sicherheit(d),
            "status": str(d.get("status") or "offen"),
        })
    zeilen.sort(key=lambda z: (-(z["cvss"] or 0), z["art"], z["titel"]))
    return zeilen


# ---------------------------------------------------------------- 

def _paketname_aus_doc(d):
    """Quellpaket eines Fundes; ohne quelle_paket der erste Paketname."""
    qp = str(d.get("quelle_paket") or "").strip()
    if qp:
        return qp
    namen = _paketnamen(d)
    if namen:
        name = namen[0].split(":")[0].strip()
        if name:
            return name
    return str(d.get("produkt") or d.get("product") or "unbekannt").strip()


def _erkannte_dienste(ip, limit=100):
    """Erkannte Dienste ohne CVE - getrennt anzeigen, nicht zaehlen."""
    if client is None or not ip:
        return []
    try:
        r = client.search(index=INDEX, body={
            "size": limit,
            "query": {"bool": {"filter": [
                _geraet_match(ip),
                {"term": {"ist_cve": False}},
                {"bool": {"must_not": [
                    {"terms": {"status": list(LIST_CLOSED) + ["behoben"]}}]}},
            ]}},
            "_source": ["produkt", "product", "version", "port", "proto",
                        "cpe", "quelle", "stand", "last_seen", "geprueft_am",
                        "asset_id"]})
        hits = (r.get("hits") or {}).get("hits") or []
    except Exception:
        return []
    aus, gesehen = [], set()
    for h in hits:
        s = h.get("_source") or {}
        if s.get("ist_cve") is not False:
            continue
        name = s.get("produkt") or s.get("product") or "-"
        version = s.get("version") or "-"
        port = s.get("port")
        key = (str(name), str(version), port, str(s.get("proto") or ""))
        if key in gesehen:
            continue
        gesehen.add(key)
        aus.append({"produkt": name, "version": version, "port": port,
                    "proto": s.get("proto") or "", "cpe": s.get("cpe") or "",
                    "quelle": s.get("quelle") or "scan"})
    return aus


def _paket_gruppen(ip, info=None, inventar=None, os_text=None):
    """: offene Befunde eines Geräts, eine Zeile je Quellpaket.


    Summe der Zeilen (cves) = offene Paketlücken. Härtungsfunde bleiben
    draußen. Sortiert nach Handlung: mit Fix, KEV, EPSS >= 0,5, kein Fix.
    """
    leer = {"zeilen": [], "pakete": 0, "offen": 0, "kev": 0, "fehler": ""}
    if client is None or not ip:
        return leer
    query = {"bool": {
        "filter": [
            _geraet_match(ip),
            {"bool": {"must_not": [
                {"terms": {"status": list(LIST_CLOSED) + ["behoben"]}}]}},
            _ohne_haertung(),
            _ohne_erkannte_dienste(),
        ]}}
    body = {
        "size": 10000, "track_total_hits": True, "query": query,
        "_source": ["cve", "quelle_paket", "paket", "pakete", "version",
                    "fix", "fix_stand", "versionsbezug", "versionsbezug_status",
                    "kev", "epss", "cvss", "punkte", "status", "quelle",
                    "quellen", "produkt", "product", "cve_art", "loesungen",
                    "cpe", "cvss_vektor"],
    }
    try:
        r = client.search(index=INDEX, body=body)
    except NotFoundError:
        return leer
    except Exception as e:
        print(f"[schwachstellen] Paketgruppen {ip}: {str(e)[:100]}",
              flush=True)
        return dict(leer, fehler=str(e)[:80])
    hits = r.get("hits", {}).get("hits", [])
    total = (r.get("hits", {}).get("total") or {}).get("value", len(hits))
    if isinstance(total, dict):
        total = total.get("value", len(hits))
    inv = (inventar or {}).get("pakete") or {}
    info = info or {}
    if os_text is None:
        os_text = str(info.get("os") or "")
    laufend_abi = _kernel_abi((inventar or {}).get("kernel") or
                              (inventar or {}).get("running_kernel") or
                              info.get("kernel") or "")
    lxc = _ist_lxc(inventar, info)
    gruppen = {}
    gesehen = 0
    for h in hits:
        d = h.get("_source") or {}
        if _ist_haertung(d):
            continue
        if d.get("ist_cve") is False:
            continue
        _namen_doc = _paketnamen(d)
        _kern = [n for n in _namen_doc if _ist_kernel_paket(n)]
        if _kern and laufend_abi:
            if lxc:
                continue
            if any(_ist_kernel_verboten(n) for n in _kern):
                continue
            if all(_kernel_abi(n) != laufend_abi for n in _kern):
                continue
        gesehen += 1
        name = _paketname_aus_doc(d)
        g = gruppen.get(name)
        if g is None:
            g = gruppen[name] = {
                "paket": name, "cves": set(), "kev": 0, "epss": None,
                "cvss": None, "punkte": None, "fix": "",
                "fix_stand": "",
                "version_haeufig": {}, "installiert": "",
                "dokumente": [], "top_doc": None, "top_key": None,
            }
        cve = str(d.get("cve") or "ohne CVE")
        if cve not in g["cves"]:
            g["cves"].add(cve)
        _fs = str(d.get("fix_stand") or "").strip().lower()
        if _fs == "kein_fix" or not g.get("fix_stand"):
            g["fix_stand"] = _fs
        # Installiert: das Inventar ist der Ist-Zustand.
        if not g["installiert"] and inv:
            for pn in _paketnamen(d):
                if pn in inv and inv[pn].get("version"):
                    g["installiert"] = str(inv[pn]["version"])
                    break
        ver = str(d.get("version") or "").strip()
        if ver:
            g["version_haeufig"][ver] = g["version_haeufig"].get(ver, 0) + 1
        fix = _fix_kurz(d)
        if fix and (not g["fix"]
                    or _version_vergleich(fix, g["fix"]) > 0):
            g["fix"] = fix
        kev = bool(d.get("kev"))
        if kev:
            g["kev"] += 1
        try:
            epss = float(d["epss"]) if d.get("epss") is not None else None
        except (TypeError, ValueError):
            epss = None
        if epss is not None and (g["epss"] is None or epss > g["epss"]):
            g["epss"] = epss
        cvss = d.get("cvss")
        if cvss is None:
            cvss = d.get("schwere")
        try:
            cvss = float(cvss) if cvss is not None else None
        except (TypeError, ValueError):
            cvss = None
        if cvss is not None and (g["cvss"] is None or cvss > g["cvss"]):
            g["cvss"] = cvss
        try:
            pu = int(d.get("punkte") or 0)
        except (TypeError, ValueError):
            pu = 0
        if g["punkte"] is None or pu > g["punkte"]:
            g["punkte"] = pu
        # Ein Vertreter fuer Handlung/Befehl: hoechstes Risiko zuerst.
        schluessel = (1 if kev else 0, epss or 0, cvss or 0, pu)
        if g["top_key"] is None or schluessel > g["top_key"]:
            g["top_key"] = schluessel
            g["top_doc"] = d
        g["dokumente"].append({
            "cve": cve, "kev": kev, "epss": epss, "cvss": cvss,
            "epss_text": _komma(epss, 2),
            "ist_cve": bool(d.get("ist_cve",
                                  str(cve).upper().startswith("CVE-"))),
        })

    zeilen = []
    for g in gruppen.values():
        if not g["installiert"] and g["version_haeufig"]:
            g["installiert"] = max(g["version_haeufig"].items(),
                                   key=lambda kv: kv[1])[0]
        rep = g.get("top_doc") or {}
        befehle, hinweis = [], ""
        ist_altlast = False
        try:
            b = _beheben(rep, info, inventar)
            befehle = b.get("befehle") or []
            hinweis = b.get("hinweis") or ""
            ist_altlast = bool(b.get("altlast"))
        except Exception:
            pass
        handlung = befehle[0]["text"] if befehle else ""
        if not handlung and g["fix"] and not hinweis:
            # Ohne erkanntes System bleibt der kurze apt-Hinweis.
            handlung = f"apt upgrade {(_paketnamen(rep) or [g['paket']])[0]}"
        if not handlung:
            handlung = ""
        hat_fix = bool(g["fix"])
        doku = sorted(g["dokumente"],
                      key=lambda x: (not x["kev"], -(x["epss"] or 0),
                                     -(x["cvss"] or 0), str(x["cve"])))
        no_fix = bool(g.get("fix_stand") == "kein_fix" and not ist_altlast)
        if no_fix:
            hinweis = i18n.t("geraet.kein_fix_entfernen")
            if not handlung:
                handlung = f"apt-cache rdepends --installed {g['paket']}"
        zeilen.append({
            "paket": g["paket"],
            "installiert": g["installiert"] or "",
            "fix": g["fix"] or "",
            "hat_fix": hat_fix,
            "no_fix": no_fix,
            "fix_stand": g.get("fix_stand") or "",
            "cves": len(g["cves"]),
            "kev": g["kev"],
            "epss": g["epss"],
            "epss_text": _komma(g["epss"], 2),
            "cvss": g["cvss"],
            "cvss_text": _komma(g["cvss"], 1),
            "schwere": _stufe(g["cvss"]),
            "handlung": handlung,
            "hinweis": hinweis,
            "cve_liste": doku[:50],
            "cve_gesamt": len(g["cves"]),
            "weitere": max(0, len(g["cves"]) - 50),
            "paket_namen": _paketnamen(rep),
            "altlast": ist_altlast,
        })

    def rang(z):
        if z.get("altlast"):
            r = 4
        elif z["hat_fix"]:
            r = 0
        elif z["kev"]:
            r = 1
        elif (z["epss"] or 0) >= 0.5:
            r = 2
        else:
            r = 3
        return (r, -z["kev"], -(z["epss"] or 0), -(z["cvss"] or 0),
                -z["cves"], str(z["paket"]).lower())

    # Alte Kernel/Header nur als eine Altlast-Zeile, ohne CVE-Zahl.
    _alt_pkgs = []
    _neu_pkgs = []
    if laufend_abi:
        for _n, _e in inv.items():
            if not isinstance(_n, str) or not _ist_kernel_paket(_n):
                continue
            _abi = _kernel_abi(_n)
            if not _abi or _abi == laufend_abi:
                continue
            _cmp = _version_vergleich(_abi, laufend_abi)
            if _cmp < 0:
                if _n not in _alt_pkgs:
                    _alt_pkgs.append(_n)
            elif _cmp > 0:
                if _n not in _neu_pkgs:
                    _neu_pkgs.append(_n)
    _kernel_hinweis = ""
    if _neu_pkgs and not lxc:
        _kernel_hinweis = i18n.t("fund.kernel.reboot_required")
    if _alt_pkgs and not lxc and not any(z.get("altlast") for z in zeilen):
        _alt_pkgs.sort()
        zeilen.append({
            "paket": "Kernel-Altlast", "installiert": "", "fix": "",
            "hat_fix": False, "no_fix": False, "cves": 0, "kev": 0,
            "epss": None, "epss_text": "", "cvss": None, "cvss_text": "",
            "schwere": "-",
            "handlung": "sudo apt-get -s remove --purge " + " ".join(_alt_pkgs[:3]),
            "hinweis": i18n.t("fund.kernel.altlast"),
            "cve_liste": [], "cve_gesamt": 0, "weitere": 0,
            "paket_namen": _alt_pkgs, "altlast": True,
        })
    zeilen.sort(key=rang)
    offene_zeilen = [z for z in zeilen if not z.get("altlast")]
    alle_cves = sorted({str(c) for g in gruppen.values()
                        for c in (g.get("cves") or set())})
    return {
        "zeilen": zeilen,
        "pakete": len(offene_zeilen),
        "offen": sum(z["cves"] for z in offene_zeilen),
        "altlasten": len(zeilen) - len(offene_zeilen),
        "ohne_fix": sum(z["cves"] for z in offene_zeilen
                        if z.get("no_fix")),
        "kev": sum(z["kev"] for z in offene_zeilen
                   if not z.get("no_fix")),
        "gesamt_docs": total,
        "fehler": "",
        "kernel_hinweis": _kernel_hinweis,
        "alle_cves": alle_cves,
    }


def _deckel_text(wert, grenze=50):
    """Zaehler in der Uebersicht: echte Zahl, kein '50+'."""
    try:
        n = int(wert or 0)
    except (TypeError, ValueError):
        return "-"
    return str(n)


def _filter(quelle, geraet, produkt, nur_kev, nur_epss=False,
            nur_aktiv=False, paket="", version="", mit_behoben=False,
            nur_ausnutzbar=False):
    # "entfernt" heisst: das Paket ist nicht da. Solche Funde

    # gehoeren nicht in die Liste der offenen Punkte.
    must = [{"bool": {"must_not": [
        {"terms": {"status": list(LIST_CLOSED)}}]}}]
    # Härtungsfunde sind keine Paketlücken.

    must.append(_ohne_haertung())
    # GEMESSEN - `behoben` stand bewusst nicht in LIST_CLOSED

    # (Erfolgsfall sichtbar). Damit listete die Geraeteseite aber
    # geschlossene Funde wie offene: 29 Zeilen, davon 23 behoben.
    # Vorgabe ist jetzt "nur was offen ist"; der Schalter holt sie zurueck.
    if not mit_behoben:
        must.append({"bool": {"must_not": [{"term": {"status": "behoben"}}]}})
    must.append(_ohne_erkannte_dienste())
    q = _quellen_filter(quelle)
    if q:
        must.append(q)
    if geraet:
        must.append(_geraet_match(geraet))
    if produkt:
        must.append({"bool": {
            "should": [{"match_phrase": {"product": produkt}},
                       {"match_phrase": {"produkt": produkt}},
                       {"match_phrase": {"cpe": produkt}}],
            "minimum_should_match": 1}})
    # Link aus dem Software-Tab - Paket UND Fassung. `paket` ist ein

    # keyword-Feld, das mehrere Namen tragen kann („a, b (+2)"); die exakte
    # Zugehoerigkeit filtert `_gruppen` nach dem Laden.
    if paket:
        must.append({"wildcard": {"paket": {"value": f"*{paket}*"}}})
    if version:
        must.append({"term": {"version": version}})
    if nur_kev:
        must.append({"term": {"kev": True}})
    if nur_ausnutzbar:
        # Dieselbe Definition wie in der Uebersicht - KEV oder

        # (EPSS >= 0.1 und Angriff ueber das Netz). Alles andere ist
        # Bestand, nicht Handlungsbedarf.
        must.append({"bool": {
            "should": [{"term": {"kev": True}},
                       {"bool": {"must": [
                           {"range": {"epss": {"gte": 0.1}}},
                           {"prefix": {"cvss_vektor.keyword": "CVSS:3.1/AV:N"}}]}}],
            "minimum_should_match": 1}})
    if nur_aktiv:
        # KEV oder SSVC active - PoC gehört ausdrücklich nicht dazu.
        must.append({"bool": {
            "should": [{"term": {"kev": True}},
                       {"term": {"ssvc.exploitation": "active"}},
                       {"term": {"ssvc.exploitation.keyword": "active"}}],
            "minimum_should_match": 1}})
    if nur_epss:
        must.append({"range": {"epss": {"gte": 0.5}}})
    return {"bool": {"filter": must}} if must else {"match_all": {}}


def _geraet_aliase(kennung):
    """Alle Schluessel, unter denen die Funde eines Geraets liegen koennen.

    Scan-Funde stehen je nach Lauf unter der IP, der MAC oder (Altbestand)
    unter unknown-<ip>; asset_id_alt nennt dabei eine andere Kennung.
    """
    k = str(kennung or "").strip()
    if not k or client is None:
        return [k] if k else []
    aus = [k]
    basis = k[8:] if k.startswith("unknown-") else k
    doc = None
    try:
        if _ist_ip(basis):
            r = client.search(index=ASSET_INDEX, body={
                "size": 1, "query": {"term": {"ip": basis}},
                "_source": ["ip", "mac", "asset_key"]})
            h = (r.get("hits") or {}).get("hits") or []
            doc = h[0] if h else None
        else:
            try:
                doc = client.get(index=ASSET_INDEX, id=k)
            except Exception:
                doc = None
            if doc is None:
                r = client.search(index=ASSET_INDEX, body={
                    "size": 1, "query": {"bool": {"should": [
                        {"term": {"mac": basis}},
                        {"term": {"asset_key": basis}},
                        {"term": {"hostname": k}},
                        {"term": {"hostname": k.lower()}}],
                        "minimum_should_match": 1}},
                    "_source": ["ip", "mac", "asset_key"]})
                h = (r.get("hits") or {}).get("hits") or []
                doc = h[0] if h else None
        if doc:
            q = doc.get("_source") or {}
            for v in (doc.get("_id"), q.get("ip"), q.get("mac"),
                      q.get("asset_key"), q.get("uuid")):
                if v and str(v) not in aus:
                    aus.append(str(v))
        if doc:
            q = doc.get("_source") or {}
            for feld in ("ip_alt", "asset_id_alt", "uuid", "uuid_liste", "ips"):
                w = q.get(feld)
                if isinstance(w, (list, tuple, set)):
                    for x in w:
                        if x and str(x) not in aus:
                            aus.append(str(x))
                elif w and str(w) not in aus:
                    aus.append(str(w))
    except Exception:
        pass
    for x in list(aus):
        if _ist_ip(x):
            u = "unknown-" + x
            if u not in aus:
                aus.append(u)
    return aus


def _geraet_match(kennung):
    """Funde eines Geraets: asset_id oder asset_id_alt, ueber alle Aliase."""
    if isinstance(kennung, (list, tuple, set)):
        roh = [str(k) for k in kennung if k]
    else:
        roh = [str(kennung)] if kennung else []
    werte = []
    for k in roh:
        for a in _geraet_aliase(k):
            if a and a not in werte:
                werte.append(a)
    if not werte:
        return {"match_all": {}}
    return {"bool": {"should": [
        {"terms": {"asset_id": werte}},
        {"terms": {"asset_id_alt.keyword": werte}}],
        "minimum_should_match": 1}}


def _geraet_ip(wert):
    """IP bleibt IP; ein Name wird über ndr-assets zur aktuellen IP."""
    wert = (wert or "").strip()
    if not wert:
        return ""
    try:
        ipaddress.ip_address(wert)
        return wert
    except ValueError:
        pass
    try:
        r = client.search(index=ASSET_INDEX, body={
            "size": 1,
            "query": {"bool": {
                "should": [{"term": {"hostname": wert}},
                           {"term": {"hostname": wert.lower()}}],
                "minimum_should_match": 1}},
            "_source": ["ip"]})
        hits = r["hits"]["hits"]
        return hits[0]["_source"].get("ip") if hits else wert
    except Exception:
        return wert


def _kopf():
    """Die Zahlen aus der ganzen Ablage, unabhängig vom Filter.

    : Die Kopfzahlen muessen dieselbe Statusliste benutzen wie die

    Liste darunter. Vorher stand hier eine eigene Vierzahl ohne `entfernt`
    - die Kopfzeile zaehlte 2684 offene Funde, die Liste zeigte 2472.
    `behoben` zaehlt mit: der Erfolgsfall bleibt in der Liste sichtbar.
    """
    leer = {"funde": 0, "cves": 0, "geraete": 0, "kev": 0, "kev_cves": 0,
            "behebbar": 0, "ohne_fix": 0, "backport": 0,
            "ausnutzbar": 0, "pakete": 0}
    if client is None:
        return leer
    try:
        r = client.search(index=INDEX, body={
            "size": 0, "track_total_hits": True,
            # `behoben` zaehlt hier nicht als offen (Inventar hat die
            # Fix-Fassung); es bleibt nur in der Fundliste sichtbar.
            "query": {"bool": {"must_not": [
                {"terms": {"status": list(LIST_CLOSED) + ["behoben"]}}]}},
            "aggs": {
                "cves": {"cardinality": {"field": "cve",
                                         "precision_threshold": 40000}},
                "geraete": {"cardinality": {"field": "asset_id",
                                            "precision_threshold": 40000}},
                "kev": {"filter": {"term": {"kev": True}},
                        "aggs": {"cves": {"cardinality": {
                            "field": "cve", "precision_threshold": 40000}}}},
                # Die Kopfzahl mischt drei verschiedene Lagen.

                # "behebbar" ist die einzige, die Handeln bedeutet.
                "fixstand": {"terms": {"field": "fix_stand.keyword",
                                       "size": 8}},
                # Die Kopfzahl ist, was ausnutzbar ist - nicht der

                # Bestand. 8851 Tracker-CVEs sind keine 8851 Aufgaben.
                "ausnutzbar": {"filter": {"bool": {
                    "should": [
                        {"term": {"kev": True}},
                        {"bool": {"must": [
                            {"range": {"epss": {"gte": 0.1}}},
                            {"prefix": {"cvss_vektor.keyword": "CVSS:3.1/AV:N"}}]}}],
                    "minimum_should_match": 1,
                    "must_not": [{"term": {"fix_stand.keyword": "kein_fix"}}]}}},
                "pakete": {"cardinality": {"field": "quelle_paket.keyword",
                                           "precision_threshold": 40000}},
            }})
    except Exception:
        return leer
    a = r["aggregations"]
    stand = {b["key"]: b["doc_count"]
             for b in (a.get("fixstand") or {}).get("buckets", [])}
    # gilt fuer JEDE Quelle, nicht nur dpkg. Was keinen belegten

    # Fix hat (fehlendes fix_stand, Prosa-Version, Fremdscanner), ist
    # unbestimmt - nicht behebbar und nicht "kein Fix von Debian".
    gesamt = int(r["hits"]["total"]["value"])
    behebbar = int(stand.get("fix_bekannt", 0))
    ohne_fix = int(stand.get("kein_fix", 0))
    bpo = int(stand.get("backport", 0))
    return {
        "funde": int(r["hits"]["total"]["value"]),
        "behebbar": behebbar,
        "ohne_fix": ohne_fix,
        "backport": bpo,
        "unbestaetigt": max(0, gesamt - behebbar - ohne_fix - bpo),
        "cves": int(a["cves"]["value"] or 0),
        "geraete": int(a["geraete"]["value"] or 0),
        "kev": int(a["kev"]["doc_count"] or 0),
        "kev_cves": int((a["kev"].get("cves") or {}).get("value") or 0),
        "ausnutzbar": int((a.get("ausnutzbar") or {}).get("doc_count") or 0),
        "pakete": int((a.get("pakete") or {}).get("value") or 0),
    }


# "entfernt" gehoert dazu. Ein Paket, das nur noch als

# Konfigurationsrest existiert, ist kein offener Punkt - es stand sonst
# weiter im Plan und in jeder Zaehlung.
FUND_CLOSED = ("behoben", "resolved", "false_positive",
               "zurueckgezogen", "gepatcht", "entfernt")


def _zeit_lang(iso):
    """22.11.2026 09:14 - ohne Komma, wie im Auftrag."""
    if not iso:
        return "-"
    try:
        d = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(TZ).strftime("%d.%m.%Y %H:%M")
    except Exception:
        return str(iso)[:16]


def _stufe(cvss):
    try:
        v = float(cvss)
    except (TypeError, ValueError):
        return "-"
    if v >= 9:
        return "kritisch"
    if v >= 7:
        return "hoch"
    if v >= 4:
        return "mittel"
    return "niedrig"


def _lauf(scan_id):
    """Kurzform fuer die Zeile, vollstaendig fuer den Tooltip."""
    s = str(scan_id or "").strip()
    if not s:
        return None
    return {"voll": s, "kurz": s[-4:] if len(s) > 4 else s}


def _geraet_info(ip):
    """Name, IP und Betriebssystem fuer den Geräteblock."""

    info = {"ip": ip or "", "name": "", "os": "", "plausibilitaet": False}
    if not ip:
        info["name"] = "-"
        return info
    name = ""
    try:
        r = client.search(index=ASSET_INDEX, body={
            "size": 1, "query": {"term": {"ip": ip}},
            "_source": ["ip", "hostname", "hostname_override",
                        "schwachstellen"]})
        hits = r["hits"]["hits"]
        if hits:
            s = hits[0]["_source"]
            name = _name_ausser_unknown(s.get("hostname_override")
                                        or s.get("hostname"))
            info["plausibilitaet"] = bool((s.get("schwachstellen") or {}).get(
                "plausibilitaet"))
    except Exception:
        pass
    if not name:
        try:
            r = client.search(index=ASSET_INDEX, body={
                "size": 1, "query": {"ids": {"values": [ip]}},
                "_source": ["ip", "hostname", "hostname_override",
                            "schwachstellen"]})
            hits = r.get("hits", {}).get("hits", [])
            if hits:
                s = hits[0].get("_source") or {}
                name = _name_ausser_unknown(s.get("hostname_override")
                                            or s.get("hostname"))
                info["plausibilitaet"] = bool((s.get("schwachstellen") or {}).get(
                    "plausibilitaet"))
        except Exception:
            pass
    if not name:
        # kein Asset (oder es traegt nur unknown-...): juengster

        # hostname aus Inventar/Schwachstellen.
        name = _hostname_fallback([ip]).get(ip, "")
    info["name"] = name or _fallback_kennung(ip)
    info["anzeige_ip"] = _fallback_kennung(ip)
    try:
        # Letzter Inventarstand des Agenten; der Index gehoert zur Aufnahme.
        r = client.search(index="ndr-inventory", body={
            "size": 1, "query": {"term": {"asset_id": ip}},
            "sort": [{"ts": {"order": "desc", "unmapped_type": "date"}}],
            "_source": ["os"]})
        hits = r["hits"]["hits"]
        if hits:
            info["os"] = hits[0]["_source"].get("os") or ""
    except Exception:
        pass
    return info


def _fund_zeile(d, fid):
    status = str(d.get("status") or "offen").lower()
    behoben = status == "behoben"
    erkannt = (d.get("erkannt_am") or d.get("first_seen")
               or d.get("geprueft_am") or d.get("stand"))
    zuletzt = d.get("zuletzt_gesehen_am") or d.get("last_seen")
    return {
        "id": fid,
        "cve": d.get("cve") or "",
        "asset_id": d.get("asset_id") or "-",
        "produkt": d.get("produkt") or d.get("product") or "",
        "version": d.get("version") or "",
        "punkte": d.get("punkte"),
        "cvss": d.get("cvss"),
        "stufe": _stufe(d.get("cvss")),
        "status": status,
        "behoben": behoben,
        "status_text": i18n.t("fund.status.resolved" if behoben
                              else "fund.status.open"),
        "behoben_grund": d.get("behoben_grund") or "",
        "erkannt": _zeit_lang(erkannt),
        "lauf": _lauf(d.get("scan_id")),
        "zuletzt": _zeit_lang(zuletzt),
        "behoben_am": _zeit_lang(d.get("behoben_am")),
        "behoben_lauf": _lauf(d.get("behoben_durch")),
        "wieder_offen": _zeit_lang(d.get("wieder_offen_am")),
        "quelle": d.get("quelle") or "",
        # wie wird man den Fund los - Update oder Ausnahme.

        "fix": _fix_kurz(d),
        "loesung": _loesung(d),
    }


def _liste_kanonisch(key):
    """Rohen Fund-Schluessel (IP, MAC, unknown-IP) auf ein Asset abbilden.

    Scan-Funde stehen je nach Lauf unter der IP oder der MAC. Die Liste
    fuehrt sie ueber das Asset-Dokument zu einer Zeile zusammen.
    """
    roh = str(key or "").strip()
    if not roh:
        return roh, {}
    basis = roh[8:] if roh.startswith("unknown-") else roh
    if client is None:
        return (basis if _ist_ip(basis) else roh), {}
    try:
        if _ist_ip(basis):
            r = client.search(index=ASSET_INDEX, body={
                "size": 1, "query": {"term": {"ip": basis}},
                "_source": ["ip", "mac", "asset_key", "hostname",
                            "hostname_override"]})
        else:
            r = client.search(index=ASSET_INDEX, body={
                "size": 1, "query": {"bool": {"should": [
                    {"term": {"mac": basis}},
                    {"term": {"asset_key": basis}}],
                    "minimum_should_match": 1}},
                "_source": ["ip", "mac", "asset_key", "hostname",
                            "hostname_override"]})
        hits = (r.get("hits") or {}).get("hits") or []
        if hits:
            return str(hits[0]["_id"]), (hits[0].get("_source") or {})
    except Exception:
        pass
    return (basis if _ist_ip(basis) else roh), {}


def _pruef_dt(wert):
    if not wert:
        return None
    try:
        d = datetime.fromisoformat(str(wert).replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d
    except Exception:
        return None


def _pruef_status(src, jetzt=None, fund_zuletzt=None):
    """Pruefstatus: stand/letzter_scan (neueres), sonst Datum der Funde."""
    src = src or {}
    sch = src.get("schwachstellen") or {}
    qn = src.get("quellen") or {}
    agent = bool(qn.get("agent") or src.get("agent")
                 or "agent" in (src.get("sources") or []))
    roh_unv = sch.get("unvollstaendig")
    if isinstance(roh_unv, str):
        unv = [roh_unv] if roh_unv.strip() else []
    elif isinstance(roh_unv, (list, tuple)):
        unv = [str(x) for x in roh_unv if x]
    else:
        unv = []
    kandidaten = []
    for feld in ("stand", "letzter_scan"):
        d = _pruef_dt(sch.get(feld))
        if d is not None:
            kandidaten.append((d, str(sch.get(feld)), feld))
    if kandidaten:
        dt, stand_raw, quelle = max(kandidaten, key=lambda x: x[0])
    else:
        dt = _pruef_dt(fund_zuletzt)
        stand_raw = str(fund_zuletzt or "")
        quelle = "funde" if dt is not None else ""
    now = jetzt or datetime.now(timezone.utc)
    zuletzt = _zeit_lang(stand_raw) if dt else i18n.t("fund.device.never_checked")
    # Die erste Paketliste setzt den Anfang: vorher laeuft die erste Pruefung,
    # erst danach greift "seit ueber 2 Stunden nicht geprueft".
    erste_dt = _pruef_dt((src.get("inventar") or {}).get("stand"))
    alter_erste = ((now - erste_dt).total_seconds()
                   if erste_dt is not None else None)
    if dt is None:
        if agent and erste_dt is not None:
            if alter_erste is not None and alter_erste <= 2 * 3600:
                return {"status": "unvollstaendig",
                        "status_text": i18n.t("fund.device.first_check"),
                        "status_grund": i18n.t("fund.device.reason_first_check"),
                        "kategorie": "unvollstaendig", "zuletzt": zuletzt,
                        "zuletzt_iso": "", "stand_quelle": "", "agent": agent,
                        "plausibilitaet": False}
            return {"status": "unvollstaendig",
                    "status_text": i18n.t("fund.device.incomplete"),
                    "status_grund": i18n.t("fund.device.reason_agent_old"),
                    "kategorie": "unvollstaendig", "zuletzt": zuletzt,
                    "zuletzt_iso": "", "stand_quelle": "", "agent": agent,
                    "plausibilitaet": False}
        return {"status": "nie_geprueft",
                "status_text": i18n.t("fund.device.never_checked"),
                "status_grund": i18n.t("fund.device.reason_no_check"),
                "kategorie": "nie_geprueft", "zuletzt": zuletzt,
                "zuletzt_iso": "", "stand_quelle": "", "agent": agent,
                "plausibilitaet": False}
    alter = (now - dt).total_seconds()
    plaus = sch.get("plausibilitaet")
    if plaus:
        st = "unvollstaendig"
        text = i18n.t("fund.device.incomplete")
        grund = i18n.t("fund.device.reason_plausibilitaet")
    elif unv:
        st = "unvollstaendig"
        text = i18n.t("fund.device.incomplete")
        grund = i18n.t("fund.device.reason_incomplete",
                       quellen=", ".join(unv))
    elif agent and alter > 2 * 3600:
        if alter_erste is not None and alter_erste <= 2 * 3600:
            st = "unvollstaendig"
            text = i18n.t("fund.device.first_check")
            grund = i18n.t("fund.device.reason_first_check")
        else:
            st = "unvollstaendig"
            text = i18n.t("fund.device.incomplete")
            grund = i18n.t("fund.device.reason_agent_old")
    elif alter > 7 * 86400:
        st = "unvollstaendig"
        text = i18n.t("fund.device.incomplete")
        grund = i18n.t("fund.device.reason_old", datum=zuletzt)
    else:
        st = "geprueft_ok"
        text = i18n.t("fund.device.checked_ok")
        grund = i18n.t("fund.device.reason_checked")
    return {"status": st, "status_text": text, "status_grund": grund,
            "kategorie": "unvollstaendig" if st == "unvollstaendig" else "",
            "zuletzt": zuletzt, "zuletzt_iso": str(stand_raw),
            "stand_quelle": quelle, "agent": agent,
            "plausibilitaet": bool(plaus)}


def _aktive_assets():
    """Nicht archivierte Assets; None bedeutet Lesefehler, nicht leer."""
    if client is None:
        return None
    try:
        r = client.search(index=ASSET_INDEX, body={
            "size": 5000,
            "query": {"bool": {"must_not": [
                {"term": {"archiviert": True}}]}},
            "_source": ["ip", "mac", "asset_key", "hostname",
                        "hostname_override", "sources", "quellen", "agent",
                        "schwachstellen", "inventar", "praesenz", "archiviert",
                        "vmid", "proxmox_vmid", "role"]})
        return [(str(h.get("_id") or ""), h.get("_source") or {})
                for h in (r.get("hits") or {}).get("hits") or []
                if h.get("_id")]
    except Exception as e:
        print(f"[schwachstellen] Pruefstand nicht lesbar: {str(e)[:100]}",
              flush=True)
        return None


def _geraete_liste():
    import cache
    return cache.hole(f"schwachstellen_geraete:{i18n.lang()}", 60,
                      _geraete_liste_berechnen)


def _geraete_liste_berechnen():
    """: eine Zeile je Gerät, nicht je Fund.


    Grundlage ist eine Terms-Aggregation ueber `asset_id`; die Rohschluessel
    werden ueber ndr-assets auf das Asset abgebildet, damit IP- und
    MAC-Schluessel desselben Geraets nicht zwei Zeilen ergeben. Die
    fuehrende Zahl sind offene Schwachstellen (Paket- bzw. Produktgruppen,
    wie auf der Geraeteseite), darunter steht die Zahl der CVEs.
    """
    leer = {"zeilen": [], "geraete": 0, "offen": 0, "schwachstellen": 0,
            "ausnutzbar": 0, "kev": 0, "haertung": 0, "abgeschnitten": False,
            "fehler": "",
            "gruppen": {"luecken": 0, "haertung": 0, "unvollstaendig": 0,
                        "nie_geprueft": 0, "sauber": 0, "alle": 0},
            "aktiv": 0}
    if client is None:
        return leer
    # nur offene Paketluecken; Härtungsfunde sind keine Schwachstelle
    # im Sinne dieser Liste.
    q = {"bool": {
        "filter": [_ohne_haertung(), _ohne_erkannte_dienste()],
        "must_not": [{"terms": {"status": list(FUND_CLOSED)}}],
    }}
    # "mit Fix": dieselbe Bedingung wie _fix_kurz/_loesung, als Filter.
    # Leere Werte stehen als "" im Keyword-Feld und zaehlen nicht.
    ungueltig = list(_UNGUELTIG) + [""]
    mit_fix = {"bool": {"should": [
        {"bool": {"must": [{"exists": {"field": "fix.keyword"}}],
                  "must_not": [{"terms": {"fix.keyword": ungueltig}}]}},
        {"bool": {"must": [{"exists": {"field": "versionsbezug.keyword"}}],
                  "must_not": [
                      {"terms": {"versionsbezug.keyword": [""]}},
                      {"match_phrase": {"versionsbezug": "liegt nicht vor"}},
                      {"term": {"versionsbezug_status.keyword":
                                "nicht_betroffen"}}]}},
    ], "minimum_should_match": 1}}
    body = {
        "size": 0, "track_total_hits": True, "query": q,
        "aggs": {"geraete": {
            "terms": {"field": "asset_id", "size": 1000},
            "aggs": {
                "kev": {"filter": {"term": {"kev": True}}},
                "ausnutzbar": {"filter": {"bool": {
                    "should": [
                        {"term": {"kev": True}},
                        {"bool": {"must": [
                            {"range": {"epss": {"gte": 0.1}}},
                            {"prefix": {"cvss_vektor.keyword": "CVSS:3.1/AV:N"}}]}}],
                    "minimum_should_match": 1,
                    "must_not": [{"term": {"fix_stand.keyword": "kein_fix"}}]}}},
                "ohne_fix": {"filter": {"term": {"fix_stand.keyword": "kein_fix"}}},
                # Schluessel ist `paket` (wie _paket_gruppen auf der
                # Geraeteseite), nicht das auf .117 fehlende quelle_paket.
                "schwachstellen": {"terms": {"field": "paket", "size": 1000}},
                # Funde ohne Paket (CVE-Funde aus Scans, OpenVAS) gruppieren
                # wie die Geraeteseite nach `produkt`; die fruehere Summe
                # aller Dokumente zeigte dort 10 statt 5 Gruppen.
                "ohne_paket": {
                    "filter": {"bool": {"should": [
                        {"bool": {"must_not": [{"exists": {"field": "paket"}}]}},
                        {"term": {"paket": ""}}], "minimum_should_match": 1}},
                    "aggs": {"produkte": {"terms": {
                        "field": "produkt.keyword", "size": 200,
                        "missing": "unbekannt"}}}},
                # Echte CVE-Nummern, nicht Service-Banner (ist_cve false).
                "cve_liste": {"terms": {"field": "cve", "size": 5000}},
                "fix": {"filter": mit_fix},
                "stufe": {"max": {"field": "cvss"}},
                # Patch-Funde haben oft kein CVSS; dann zaehlt die
                # Dringlichkeit, sonst steht in der Liste nur "-".
                "dringlichkeit": {"terms": {"field": "urgency", "size": 4}},
                "zuletzt_a": {"max": {"field": "zuletzt_gesehen_am"}},
                "zuletzt_b": {"max": {"field": "last_seen"}},
                # Docs ohne "gesehen"-Feld (z. B. reine Pruefstands-
                # Funde) hatten hier „-“ stehen, obwohl ein Datum da ist.
                "zuletzt_c": {"max": {"field": "stand"}},
            }}},
    }
    try:
        r = client.search(index=INDEX, body=body)
    except Exception:
        return leer
    agg = r["aggregations"]["geraete"]
    buckets = agg["buckets"]
    roh_keys = [str(b.get("key")) for b in buckets if b.get("key")]
    kanonisch = {k: _liste_kanonisch(k) for k in roh_keys}
    namen_keys = set(roh_keys)
    for kan, src in kanonisch.values():
        namen_keys.add(kan)
        if src.get("ip"):
            namen_keys.add(str(src["ip"]))
        if src.get("mac"):
            namen_keys.add(str(src["mac"]))
    # Härtungsfunde getrennt je Asset zaehlen: Geraete mit 0 Paketluecken,
    # aber offenen Härtungsfunden, bleiben in der Uebersicht sichtbar.
    haertung_buckets = []
    try:
        hr = client.search(index=INDEX, body={
            "size": 0,
            "query": {"bool": {
                "filter": [_haertung_match()],
                "must_not": [{"terms": {"status": list(FUND_CLOSED)}}]}},
            "aggs": {"haertung": {"terms": {"field": "asset_id",
                                            "size": 1000}}}})
        haertung_buckets = (
            (hr.get("aggregations") or {}).get("haertung") or {}
        ).get("buckets") or []
        for b in haertung_buckets:
            rk = str(b.get("key") or "")
            if rk and rk not in kanonisch:
                kanonisch[rk] = _liste_kanonisch(rk)
            if rk:
                kan2, src2 = kanonisch[rk]
                namen_keys.add(rk)
                namen_keys.add(kan2)
                if src2.get("ip"):
                    namen_keys.add(str(src2["ip"]))
                if src2.get("mac"):
                    namen_keys.add(str(src2["mac"]))
    except Exception:
        haertung_buckets = []
    namen = _namen(namen_keys)

    gruppen = {}
    for b in buckets:
        roh = str(b.get("key") or "")
        if not roh:
            continue
        kan, src = kanonisch.get(roh, (roh, {}))
        g = gruppen.get(kan)
        if g is None:
            g = gruppen[kan] = {
                "kan": kan, "src": src, "dokumente": 0, "kev": 0,
                "ausnutzbar": 0, "ohne_fix": 0, "fix": 0, "stufe": None,
                "dringlichkeit": {}, "zuletzt": None, "zuletzt_quelle": "",
                "paket_keys": set(), "produkt_keys": set(),
                "produkte_vorhanden": False, "ohne_paket_summe": 0,
                "cve_set": set(), "cve_liste_vorhanden": False,
                "haertung": 0,
            }
        g["dokumente"] += int(b.get("doc_count") or 0)
        g["kev"] += int((b.get("kev") or {}).get("doc_count") or 0)
        g["ausnutzbar"] += int((b.get("ausnutzbar") or {}).get("doc_count") or 0)
        g["ohne_fix"] += int((b.get("ohne_fix") or {}).get("doc_count") or 0)
        g["fix"] += int((b.get("fix") or {}).get("doc_count") or 0)
        wert = (b.get("stufe") or {}).get("value")
        if wert is not None:
            try:
                wert = float(wert)
                if g["stufe"] is None or wert > g["stufe"]:
                    g["stufe"] = wert
            except (TypeError, ValueError):
                pass
        for x in (b.get("dringlichkeit") or {}).get("buckets") or []:
            k = str(x.get("key") or "").lower()
            if k:
                g["dringlichkeit"][k] = (g["dringlichkeit"].get(k, 0)
                                         + int(x.get("doc_count") or 0))
        for feld, quelle in (("zuletzt_a", "gesehen"),
                             ("zuletzt_b", "gesehen"),
                             ("zuletzt_c", "stand")):
            w = (b.get(feld) or {}).get("value")
            if w is not None and (g["zuletzt"] is None or w > g["zuletzt"]):
                g["zuletzt"] = w
                g["zuletzt_quelle"] = quelle
        for x in (b.get("schwachstellen") or {}).get("buckets") or []:
            if x.get("key"):
                g["paket_keys"].add(str(x["key"]))
        op = b.get("ohne_paket") or {}
        g["ohne_paket_summe"] += int(op.get("doc_count") or 0)
        prod_b = (op.get("produkte") or {}).get("buckets")
        if prod_b is not None:
            g["produkte_vorhanden"] = True
            for x in prod_b:
                if x.get("key"):
                    g["produkt_keys"].add(str(x["key"]))
        cve_b = (b.get("cve_liste") or {}).get("buckets")
        if cve_b is not None:
            g["cve_liste_vorhanden"] = True
            for x in cve_b:
                if x.get("key"):
                    g["cve_set"].add(str(x["key"]))

    # Härtungs-Zaehler in die Asset-Gruppen einarbeiten. Ein Asset mit
    # ausschliesslich Härtungsfunden bekommt so eine eigene Zeile.
    for b in haertung_buckets:
        rk = str(b.get("key") or "")
        if not rk:
            continue
        kan2, src2 = kanonisch.get(rk, _liste_kanonisch(rk))
        g2 = gruppen.get(kan2)
        if g2 is None:
            g2 = gruppen[kan2] = {
                "kan": kan2, "src": src2, "dokumente": 0, "kev": 0,
                "ausnutzbar": 0, "ohne_fix": 0, "fix": 0, "stufe": None,
                "dringlichkeit": {}, "zuletzt": None, "zuletzt_quelle": "",
                "paket_keys": set(), "produkt_keys": set(),
                "produkte_vorhanden": False, "ohne_paket_summe": 0,
                "cve_set": set(), "cve_liste_vorhanden": False,
                "haertung": 0,
            }
        g2["haertung"] += int(b.get("doc_count") or 0)
        if src2 and not g2.get("src"):
            g2["src"] = src2

    aktive = _aktive_assets()
    if aktive is None:
        return dict(leer, fehler=i18n.t("fund.device.stand_unreadable"),
                    _nicht_cachen=True)
    akt_map = {aid: src for aid, src in aktive if aid}
    if akt_map:
        alias = {}
        for aid, src in aktive:
            if not aid:
                continue
            alias[aid] = aid
            for f in ("asset_key", "ip", "mac"):
                v = src.get(f)
                if v:
                    alias.setdefault(str(v), aid)
        for aid, src in aktive:
            if not aid:
                continue
            g = gruppen.get(aid)
            if g is None:
                g = gruppen[aid] = {
                    "kan": aid, "src": src, "dokumente": 0, "kev": 0,
                    "ausnutzbar": 0, "ohne_fix": 0, "fix": 0, "stufe": None,
                    "dringlichkeit": {}, "zuletzt": None, "zuletzt_quelle": "",
                    "paket_keys": set(), "produkt_keys": set(),
                    "produkte_vorhanden": False, "ohne_paket_summe": 0,
                    "cve_set": set(), "cve_liste_vorhanden": False,
                    "haertung": 0,
                }
            g["asset"] = src
            if not g.get("src"):
                g["src"] = src
        for k, g in list(gruppen.items()):
            if g.get("asset") is None:
                aid = alias.get(k)
                if aid is None:
                    sr = g.get("src") or {}
                    aid = (alias.get(str(sr.get("ip") or ""))
                           or alias.get(str(sr.get("mac") or ""))
                           or alias.get(str(sr.get("asset_key") or "")))
                if aid and aid in akt_map:
                    g["asset"] = akt_map[aid]
        # Nur aktive Geraete in der Uebersicht; die Zahlen der Gruppen
        # addieren sich zur Zahl der aktiven Geraete.
        gruppen = {k: g for k, g in gruppen.items()
                   if g.get("asset") is not None}

    zeilen = []
    for g in gruppen.values():
        kan = g["kan"]
        stufe = _stufe(g["stufe"])
        if stufe == "-":
            rang_u = {"critical": ("kritisch", 3), "high": ("hoch", 2),
                      "medium": ("mittel", 1), "low": ("niedrig", 0)}
            treffer_u = [rang_u[k] for k in g["dringlichkeit"] if k in rang_u]
            if treffer_u:
                stufe = max(treffer_u, key=lambda q: q[1])[0]
        zuletzt = ""
        if g["zuletzt"] is not None:
            zuletzt = datetime.fromtimestamp(
                g["zuletzt"] / 1000, tz=timezone.utc).isoformat()
        kev_zahl = g["kev"]
        ausn_zahl = g["ausnutzbar"]
        if g["produkte_vorhanden"]:
            # Dieselbe Gruppierung wie die Geraeteseite (Paket- bzw.
            # Produktgruppen), nicht rohe Dokumente.
            pd = _paket_gruppen(kan)
            gruppen_anzahl = pd["pakete"]
            kev_zahl = pd["kev"]
            try:
                cr = client.search(index=INDEX, body={
                    "size": 0,
                    "query": _filter("", kan, "", False, mit_behoben=False),
                    "aggs": {"c": {"cardinality": {"field": "cve"}}}})
                cves = int(cr["aggregations"]["c"]["value"])
            except Exception:
                cves = len(g["cve_set"])
        else:
            gruppen_anzahl = len(g["paket_keys"]) + g["ohne_paket_summe"]
            cves = len(g["cve_set"]) if g["cve_liste_vorhanden"] else g["dokumente"]
        ip_anzeige = str((g["src"] or {}).get("ip") or "").strip()
        if not ip_anzeige:
            ip_anzeige = _fallback_kennung(kan)
        adoc = g.get("asset") or {}
        pd = _pruef_status(adoc, fund_zuletzt=(zuletzt or None))
        luecken = bool(gruppen_anzahl or cves)
        if luecken:
            kategorie = "luecken"
            status = "luecken"
            status_text = i18n.t("fund.device.status_gap_one" if (gruppen_anzahl or cves) == 1
                                 else "fund.device.status_gaps",
                                 n=gruppen_anzahl or cves)
            status_grund = (pd.get("status_grund") if pd.get("status") != "geprueft_ok"
                            else i18n.t("fund.device.reason_gaps_one" if cves == 1
                                        else "fund.device.reason_gaps", n=cves))
        elif pd.get("status") == "nie_geprueft":
            kategorie = "nie_geprueft"
            status = pd.get("status")
            status_text = pd.get("status_text")
            status_grund = pd.get("status_grund")
        elif pd.get("status") == "unvollstaendig":
            kategorie = "unvollstaendig"
            status = pd.get("status")
            status_text = pd.get("status_text")
            status_grund = pd.get("status_grund")
        elif g.get("haertung", 0) > 0:
            kategorie = "haertung"
            status = pd.get("status")
            status_text = pd.get("status_text")
            status_grund = i18n.t("fund.device.reason_hardening",
                                  n=g.get("haertung", 0))
        else:
            kategorie = "sauber"
            status = pd.get("status")
            status_text = pd.get("status_text")
            status_grund = pd.get("status_grund")
        cve_text = i18n.t("fund.device.cve_one" if cves == 1
                          else "fund.device.cves", n=cves)
        # Handy-Zeile 2 und 3 (drei Zeilen insgesamt, Nullen weg).
        m2 = []
        if luecken:
            m2.append(status_text)
            if cves:
                m2.append(cve_text)
        elif status == "geprueft_ok":
            m2.append(i18n.t("fund.device.no_gaps"))
        if ausn_zahl:
            m2.append(i18n.t("fund.device.mobile_exploitable", n=ausn_zahl))
        if kev_zahl:
            m2.append(i18n.t("fund.device.mobile_kev", n=kev_zahl))
        if g.get("haertung", 0):
            m2.append(i18n.t("fund.device.mobile_hardening",
                             n=g.get("haertung", 0)))
        if status in ("unvollstaendig", "nie_geprueft") or (
                luecken and pd.get("status") != "geprueft_ok"):
            m3 = pd.get("status_text") or ""
            if pd.get("status_grund"):
                m3 += (" · " if m3 else "") + str(pd.get("status_grund"))
        elif pd.get("zuletzt_iso"):
            m3 = i18n.t("fund.device.checked_at", datum=pd.get("zuletzt"))
        else:
            m3 = i18n.t("fund.device.never_checked")
        schlaeft = str((adoc.get("praesenz") or {}).get("zustand") or "") == "schlaeft"
        if schlaeft:
            m3 += (" · " if m3 else "") + i18n.t("fund.device.schlaeft")
        name = (namen.get(kan) or namen.get(ip_anzeige)
                or adoc.get("hostname_override") or adoc.get("hostname")
                or _fallback_kennung(kan))
        zeilen.append({
            "ip": kan,
            "ip_anzeige": ip_anzeige,
            "name": name,
            # führende Zahl = offene Schwachstellen (Paket-/Produktgruppen),
            # darunter klein die Zahl der CVEs.
            "schwachstellen": gruppen_anzahl,
            "cves": cves,
            "offen": g["dokumente"],
            # In der Geraeteliste zaehlt, was ausnutzbar ist -
            # nicht 8851 Zeilen Bestand.
            "ausnutzbar": ausn_zahl,
            "ohne_fix": g.get("ohne_fix", 0),
            "kev": kev_zahl,
            "haertung": g.get("haertung", 0),
            "stufe": stufe,
            "fix": g["fix"],
            "zuletzt": pd.get("zuletzt") or i18n.t("fund.device.never_checked"),
            "zuletzt_quelle": pd.get("stand_quelle") or "",
            "status": status,
            "status_text": status_text,
            "status_grund": status_grund,
            "cve_text": cve_text,
            "schlaeft": schlaeft,
            "kategorie": kategorie,
            "mobil_mitte": " · ".join(m2),
            "mobil_unten": m3,
        })
    rang = {"kritisch": 3, "hoch": 2, "mittel": 1, "niedrig": 0}
    # erst ausnutzbar/KEV, dann nach Zahl der Schwachstellen.
    zeilen.sort(key=lambda z: (-z["ausnutzbar"], -z["kev"],
                               -z["schwachstellen"], -z["haertung"],
                               -rang.get(z["stufe"], -1),
                               str(z["name"]).lower()))
    gruppen_z = {"luecken": 0, "haertung": 0, "unvollstaendig": 0,
                 "nie_geprueft": 0, "sauber": 0, "alle": len(zeilen)}
    for z in zeilen:
        k = z.get("kategorie") or "sauber"
        if k in gruppen_z:
            gruppen_z[k] += 1
    return {
        "zeilen": zeilen,
        "geraete": len(zeilen),
        "aktiv": len(zeilen),
        "gruppen": gruppen_z,
        "schwachstellen": sum(z["schwachstellen"] for z in zeilen),
        "offen": sum(z["cves"] for z in zeilen),
        "ausnutzbar": sum(z["ausnutzbar"] for z in zeilen),
        "kev": sum(z["kev"] for z in zeilen),
        "haertung": sum(z["haertung"] for z in zeilen),
        "abgeschnitten": (agg.get("sum_other_doc_count") or 0) > 0
                         or any((b.get("schwachstellen") or {}).get(
                             "sum_other_doc_count") for b in buckets),
    }


def _fund_zaehlung():
    """Offen und behoben aus dem Index, nicht aus der Seite."""
    if client is None:
        return {"offen": 0, "behoben": 0}
    try:
        offen = client.count(index=INDEX, body={"query": {"bool": {
            "must_not": [{"terms": {"status": list(FUND_CLOSED)}}]}}})["count"]
        behoben = client.count(index=INDEX, body={"query": {
            "term": {"status": "behoben"}}})["count"]
        return {"offen": offen, "behoben": behoben}
    except Exception:
        return {"offen": 0, "behoben": 0}


def _gruppen(quelle="", geraet="", produkt="", nur_kev=False,
             nur_epss=False, nur_aktiv=False, inventar=None, os_text="",
             paket="", version="", mit_behoben=True, nur_ausnutzbar=False):
    """Gruppen aus Dokumenten bauen, nicht aus 2.000 Top-Hits.

    : Die alte Terms-Aggregation mit top_hits je CVE hat den

    Circuit-Breaker gerissen (429). 2.800 Dokumente passen dagegen bequem
    in eine Antwort - gruppiert wird in Python.
    """
    query = _filter(quelle, geraet, produkt, nur_kev, nur_epss, nur_aktiv,
                    nur_ausnutzbar=nur_ausnutzbar,
                    paket=paket, version=version, mit_behoben=mit_behoben)
    body = {
        "size": 10000, "track_total_hits": True, "query": query,
        "_source": ["cve", "asset_id", "kev", "ssvc", "epss", "cvss",
                    "cvss_quelle", "produkt", "product", "version",
                    "versionsbezug", "versionsbezug_status",
                    "quelle", "quellen", "kev_detail", "fix", "paket",
                    "quelle_paket", "punkte", "fix_stand"],
    }
    try:
        r = client.search(index=INDEX, body=body)
    except NotFoundError:
        return {"gruppen": [], "funde": 0, "cves": 0, "geraete": 0,
                "truncated": False, "hinweis": i18n.t("vuln.none_yet")}
    except Exception as e:
        return {"gruppen": [], "funde": 0, "cves": 0, "geraete": 0,
                "truncated": False,
                "hinweis": i18n.t("vuln.unreadable", error=str(e)[:80])}

    hits = r["hits"]["hits"]
    total = r["hits"]["total"]["value"]
    # exakte Zugehoerigkeit bei zusammengesetzten Paketnamen -

    # `binutils` darf nicht `libbinutils` mitnehmen.
    if paket:
        import schwachstellen as _schw
        hits = [h for h in hits
                if paket in _schw.paket_namen(h["_source"].get("paket"))]
    zusammen = {}
    for h in hits:
        d = h["_source"]
        key = d.get("cve") or "ohne CVE"
        g = zusammen.get(key)
        if g is None:
            g = zusammen[key] = {
                "cve": key, "funde": 0, "geraete": set(), "kev": False,
                "ssvc_active": False, "ssvc_poc": False, "epss": None,
                "cvss": None, "top": None, "fix": None, "quellen": set(),
                "fix_stand": "", "kev_detail": {}}
        g["funde"] += 1
        if d.get("asset_id"):
            g["geraete"].add(d["asset_id"])
        if d.get("kev"):
            g["kev"] = True
        exp = str(((d.get("ssvc") or {}).get("exploitation") or "")).lower()
        if exp == "active":
            g["ssvc_active"] = True
        elif exp == "poc":
            g["ssvc_poc"] = True
        for feld in ("epss", "cvss"):
            wert = d.get(feld)
            if wert is None:
                continue
            try:
                wert = float(wert)
            except (TypeError, ValueError):
                continue
            g[feld] = wert if g[feld] is None else max(g[feld], wert)
        if g["top"] is None or (not _produkt(g["top"]) and _produkt(d)):
            g["top"] = d
        if g["fix"] is None:
            fix = _fix_kurz(d)
            if fix:
                g["fix"] = fix
        _fs = str(d.get("fix_stand") or "").strip().lower()
        if _fs == "kein_fix" or not g.get("fix_stand"):
            g["fix_stand"] = _fs
        for q in (d.get("quellen") or [d.get("quelle")]):
            if q:
                g["quellen"].add(str(q))
        if not g["kev_detail"] and isinstance(d.get("kev_detail"), dict):
            g["kev_detail"] = d["kev_detail"]

    gruppen = []
    alle_geraete = set()
    for g in zusammen.values():
        top = g["top"] or {}
        kd = g["kev_detail"] or {}
        epss, cvss = g["epss"], g["cvss"]
        alle_geraete |= g["geraete"]
        zeile = {
            "cve": g["cve"],
            "funde": g["funde"],
            "geraete": len(g["geraete"]),
            "kev": g["kev"],
            "ssvc_active": g["ssvc_active"],
            "ssvc_poc": g["ssvc_poc"],
            "ausnutzung": _ausnutzung(g["kev"], g["ssvc_active"],
                                      g["ssvc_poc"], epss),
            "epss": epss,
            "cvss": cvss,
            "epss_text": _komma(epss, 2),
            "cvss_text": _komma(cvss, 1),
            "cvss_quelle": _cvss_quelle(cvss, top.get("cvss_quelle")),
            "ausnutzbar": bool(epss and epss >= 0.5),
            "produkt": _produkt(top),
            "version": top.get("version") or "",
            "fix": g["fix"],
            "fix_stand": g.get("fix_stand") or "",
            "ohne_fix": bool(g.get("fix_stand") == "kein_fix"),
            "loesung": _loesung(top),
            "beschreibung": "",
            "kev_detail": kd,
            "kev_seit": _kurz(kd.get("hinzugefuegt")),
            "kev_faellig": _kurz(kd.get("faellig")),
            "kev_ransomware": str(kd.get("ransomware") or "").lower() == "known",
            "quellen": sorted(g["quellen"]),
        }
        # GEMESSEN - hier wurde der Zustand neu aus Fassung und

        # Fix-Fassung gerechnet. Fehlt die Fix-Fassung, kommt "offen"
        # heraus, und ein vom Auswerter geschlossener Fund (Firefox 161
        # nach dem Update auf 162) steht weiter in der Liste. Der
        # gespeicherte Stand geht vor.
        zeile["quelle_paket"] = str(top.get("quelle_paket") or "").strip()
        # nur was nachweislich ausnutzbar ist - KEV oder EPSS>=10% bei

        # Netzvektor. Der Rest ist Bestand, keine Aufgabe.
        zeile["av_netz"] = "AV:N" in str(top.get("cvss_vektor") or "")
        if str(top.get("status") or "") == "behoben":
            zeile["live_status"] = "behoben"
        elif inventar is not None:
            namen = _paketnamen(top)
            inv = inventar.get("pakete") or {}
            inv_da = bool(inventar.get("vorhanden"))
            inst = []
            for n in namen:
                _echt, _e = _inventar_eintrag({"pakete": inv}, [n], n)
                if isinstance(_e, dict):
                    inst.append((_echt or n, _e))
            zeile["quelle_paket"] = str(top.get("quelle_paket") or "").strip()
            if inst:
                name, eintrag = inst[0]
                zeile["produkt"] = name
                zeile["version"] = eintrag.get("version") or ""
                zeile["inst_quelle"] = eintrag.get("quelle") or ""
                zeile["weitere"] = len(inst) - 1
                if _scan_quelle(top):
                    tz = _scan_tracker_ziel(top, os_text)
                    zeile["live_status"] = _live_status(
                        zeile["version"], tz, True, True, scan=True,
                        tracker=bool(tz))
                else:
                    zeile["live_status"] = _live_status(
                        zeile["version"], zeile["fix"], True, True)
                zeile["fremd"] = _fremdes_paket(zeile["version"], os_text)
            elif namen:
                zeile["produkt"] = namen[0] + (
                    f" +{len(namen) - 1}" if len(namen) > 1 else "")
                zeile["version"] = ""
                zeile["live_status"] = _live_status("", "", inv_da, False)
                zeile["fremd"] = False
            else:
                zeile["live_status"] = ""
                zeile["fremd"] = False
        gruppen.append(zeile)

    rang = {"kev": 0, "active": 1, "poc": 2}
    gruppen.sort(key=lambda g: (
        rang.get(g["ausnutzung"], 3),
        -(g["epss"] or 0),
        -(g["cvss"] or 0),
        -g["geraete"],
        -g["funde"],
        str(g["cve"])))

    # eine Zeile je Quellpaket. Auf dem Pi-hole haengen 8851 Funde

    # an zwei Paketen (linux, samba) - je CVE eine Zeile ist keine Liste,
    # aus der man handelt.
    pakete = {}
    for z in gruppen:
        if z.get("live_status") == "behoben":
            continue
        name = (z.get("quelle_paket") or z.get("produkt") or "unbekannt").strip()
        pk = pakete.get(name)
        if pk is None:
            pk = pakete[name] = {"paket": name, "cves": 0, "funde": 0,
                                 "cvss": None, "fix": "", "top": ""}
        pk["cves"] += 1
        pk["funde"] += z.get("funde") or 0
        if z.get("cvss") and (pk["cvss"] or 0) < z["cvss"]:
            pk["cvss"] = z["cvss"]
            pk["top"] = z.get("cve") or ""
        if not pk["fix"] and z.get("fix"):
            pk["fix"] = z["fix"]
    paketliste = []
    for pk in pakete.values():
        pk["cvss_text"] = _komma(pk["cvss"], 1)
        paketliste.append(pk)
    paketliste.sort(key=lambda x: (-(x["cvss"] or 0), -x["funde"], x["paket"]))

    ausnutzbar = [z for z in gruppen
                  if z.get("live_status") != "behoben"
                  and z.get("fix_stand") != "kein_fix"
                  and (z.get("ausnutzung") == "kev"
                       or ((z.get("epss") or 0) >= 0.1 and z.get("av_netz")))]
    ausnutzbar.sort(key=lambda z: (-(z.get("epss") or 0), -(z.get("cvss") or 0)))

    return {
        "gruppen": gruppen,
        "pakete": paketliste,
        "ausnutzbar": ausnutzbar,
        "funde": len(hits),
        "cves": len(gruppen),
        "geraete": len(alle_geraete),
        "truncated": total > len(hits),
        "hinweis": None,
    }


def _seitenzahl(gesamt):
    return max(1, math.ceil(gesamt / PRO_SEITE))


def _qs(werte):
    paare = [(k, v) for k, v in werte.items() if v]
    return urlencode(paare)


def _liste(quelle="", geraet="", produkt="", nur_kev=False,
           nur_epss=False, nur_aktiv=False, seite=1, inventar=None,
           os_text="", mit_behoben=False, paket="", version="",
           nur_ausnutzbar=False):
    if client is None:
        return {"gruppen": [], "zeilen": [], "funde": 0, "cves": 0,
                "geraete": 0, "seite": 1, "seiten": 1, "von": 0, "bis": 0,
                "hinweis": "keine Verbindung", "qs": "", "truncated": False,
                "cves_echt": 0, "ohne_cve": 0, "ohne_cve_funde": 0,
                "filter": {"quelle": "", "geraet": "", "produkt": "",
                           "nur_kev": False, "nur_epss": False,
                           "nur_aktiv": False,
                           "paket": "", "version": ""}}
    daten = _gruppen(quelle=quelle, geraet=geraet, produkt=produkt,
                     nur_kev=nur_kev, nur_epss=nur_epss,
                     nur_aktiv=nur_aktiv, inventar=inventar,
                     os_text=os_text, paket=paket, version=version,
                     mit_behoben=mit_behoben, nur_ausnutzbar=nur_ausnutzbar)
    echte_alle = [g for g in daten["gruppen"] if g["cve"] != "ohne CVE"]
    behoben_alle = [g for g in echte_alle if g.get("live_status") == "behoben"]
    if not mit_behoben:
        echte_alle = [g for g in echte_alle if g.get("live_status") != "behoben"]
    gesamt = len(echte_alle)
    seiten = _seitenzahl(gesamt)
    seite = max(1, min(int(seite or 1), seiten))
    start = (seite - 1) * PRO_SEITE
    von = start + 1 if gesamt else 0
    bis = min(start + PRO_SEITE, gesamt)
    # Die eine Sammelzeile ist der fehlende CVE-Wert; alle echten

    # Schlüssel (auch TEMP-…) zählen wie in der Karte als Themen.
    echte = [g for g in daten["gruppen"] if g["cve"] != "ohne CVE"]
    ohne = [g for g in daten["gruppen"] if g["cve"] == "ohne CVE"]
    # laut Inventar Behobenes ist standardmässig aus, bleibt zählbar.

    behoben_live = [g for g in echte if g.get("live_status") == "behoben"]
    if not mit_behoben:
        echte = [g for g in echte if g.get("live_status") != "behoben"]
    daten.update({
        "cves_echt": len(echte),
        "ohne_cve": len(ohne),
        "ohne_cve_funde": sum(g["funde"] for g in ohne),
        "ohne_cve_zeilen": ohne,
        "cves": len(echte),
        "zeilen": echte[start:bis],
        "seite": seite, "seiten": seiten, "von": von, "bis": bis,
        "behoben_live": len(behoben_alle),
        "gesamt": gesamt,
        "qs": _qs({"quelle": quelle, "geraet": geraet,
                   "produkt": produkt,
                   "nur_kev": 1 if nur_kev else "",
                   "nur_epss": 1 if nur_epss else "",
                   "nur_aktiv": 1 if nur_aktiv else "",
                   "mit_behoben": 1 if mit_behoben else "",
                   "paket": paket, "version": version}),
        "filter": {"quelle": quelle, "geraet": geraet, "produkt": produkt,
                   "nur_kev": bool(nur_kev), "nur_epss": bool(nur_epss),
                   "nur_aktiv": bool(nur_aktiv),
                   "mit_behoben": bool(mit_behoben),
                   "paket": paket, "version": version},
    })
    return daten


# ---------------------------------------------------------------- Detail
def _docs_fuer_cve(cve):
    try:
        r = client.search(index=INDEX, body={
            "size": 1000, "track_total_hits": True,
            "query": {"bool": {
                "must": [{"term": {"cve": cve}}],
                "must_not": [{"terms": {"status": [
                    "resolved", "false_positive", "zurueckgezogen",
                    "gepatcht", "entfernt"]}}]}},
            "sort": [
                {"kev": {"order": "desc", "unmapped_type": "boolean"}},
                {"epss": {"order": "desc", "unmapped_type": "float"}},
                {"cvss": {"order": "desc", "unmapped_type": "float"}},
                {"asset_id": "asc"}],
        })
        return [h["_source"] for h in r["hits"]["hits"]]
    except NotFoundError:
        return []
    except Exception:
        return []


def _ist_ip(wert):
    import ipaddress
    try:
        ipaddress.ip_address(str(wert))
        return True
    except ValueError:
        return False


_UNKNOWN_IP_RE = re.compile(r"^unknown-(\d{1,3}(?:\.\d{1,3}){3})$", re.I)


def _name_ausser_unknown(wert):
    """: `unknown-<ip>` ist eine Kennung, kein Name."""

    s = str(wert or "").strip()
    if not s or _UNKNOWN_IP_RE.match(s):
        return ""
    return s


def _fallback_kennung(asset_id):
    """Wenn kein Name da ist: bei unknown-<ip> die IP, sonst die Kennung."""
    s = str(asset_id or "").strip()
    m = _UNKNOWN_IP_RE.match(s)
    return m.group(1) if m else s


def _ts_wert(wert):
    if not wert:
        return -1.0
    try:
        d = datetime.fromisoformat(str(wert).replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.timestamp()
    except Exception:
        return -1.0


def _hostname_fallback(ids):
    """: juengster hostname aus ndr-inventory/ndr-schwachstellen."""

    ids = [str(x) for x in dict.fromkeys(ids or []) if x]
    if client is None or not ids:
        return {}
    ziel = set(ids)
    aus = {}

    def nimm(aid, hostname, ts):
        aid = str(aid or "").strip()
        hn = _name_ausser_unknown(hostname)
        if aid not in ziel or not hn:
            return
        alt = aus.get(aid)
        if alt is None or ts > alt[0]:
            aus[aid] = (ts, hn)

    try:
        r = client.search(index="ndr-inventory", body={
            "size": min(5000, max(100, len(ids) * 20)),
            "query": {"terms": {"asset_id": ids}},
            "sort": [{"erfasst_am": {"order": "desc",
                                     "unmapped_type": "date"}}],
            "_source": ["asset_id", "hostname", "erfasst_am", "ts"]})
        for h in r.get("hits", {}).get("hits", []):
            s = h.get("_source") or {}
            ts = max(_ts_wert(s.get("erfasst_am")), _ts_wert(s.get("ts")))
            nimm(s.get("asset_id"), s.get("hostname"), ts)
    except Exception:
        pass
    try:
        r = client.search(index=INDEX, body={
            "size": min(10000, max(200, len(ids) * 100)),
            "query": {"terms": {"asset_id": ids}},
            "sort": [{"stand": {"order": "desc", "unmapped_type": "date"}},
                     {"zuletzt_gesehen_am": {"order": "desc",
                                             "unmapped_type": "date"}}],
            "_source": ["asset_id", "hostname", "stand",
                        "zuletzt_gesehen_am", "last_seen", "geprueft_am",
                        "erkannt_am"]})
        for h in r.get("hits", {}).get("hits", []):
            s = h.get("_source") or {}
            ts = max([_ts_wert(s.get(k)) for k in
                      ("zuletzt_gesehen_am", "stand", "last_seen",
                       "geprueft_am", "erkannt_am")] or [-1.0])
            nimm(s.get("asset_id"), s.get("hostname"), ts)
    except Exception:
        pass
    return {aid: hn for aid, (_ts, hn) in aus.items()}


def _namen(ips):
    """: GEMESSEN auf.117 - die Geraeteliste zeigte nur Adressen.


    Ursache: `asset_id` ist nicht immer eine IP; es stehen auch MACs darin
    (bc:24:11:...). Ein `terms`-Filter ueber das Feld `ip` mit einer MAC
    darin laesst OpenSearch mit 400 abbrechen - die Ausnahme wurde
    verschluckt, und damit war die ganze Namensliste leer. Jetzt getrennt:
    IPs gegen `ip`, MACs gegen `mac`.

    : Fehlt ein Asset, liefert der juengste hostname aus Inventar

    oder Schwachstellen den Namen; danach erst die Kennung (bei
    unknown-<ip> die IP, nie die unknown-Kennung als Name).
    """
    werte = [str(x) for x in ips if x]
    echte_ips = [x for x in werte if _ist_ip(x)]
    macs = [x for x in werte if not _ist_ip(x)]
    namen = {}
    if echte_ips:
        try:
            r = client.search(index=ASSET_INDEX, body={
                "size": 1000, "query": {"terms": {"ip": echte_ips}},
                "_source": ["ip", "hostname", "hostname_override"]})
            for h in r["hits"]["hits"]:
                q = h["_source"]
                if q.get("ip"):
                    namen[q["ip"]] = (q.get("hostname_override")
                                      or q.get("hostname"))
        except Exception:
            pass
    if macs:
        try:
            r = client.search(index=ASSET_INDEX, body={
                "size": 1000, "query": {"terms": {"mac": macs}},
                "_source": ["mac", "hostname", "hostname_override"]})
            for h in r["hits"]["hits"]:
                q = h["_source"]
                if q.get("mac"):
                    namen[q["mac"]] = (q.get("hostname_override")
                                       or q.get("hostname"))
        except Exception:
            pass
    fehlend = [x for x in werte if not namen.get(x)]
    if fehlend:
        # Assets, die unter einer Kennung (z. B. unknown-<ip>) liegen,

        # sind ueber ip/mac nicht zu finden - ueber _id/asset_key schon.
        try:
            r = client.search(index=ASSET_INDEX, body={
                "size": 1000,
                "query": {"ids": {"values": fehlend}},
                "_source": ["ip", "mac", "asset_key", "hostname",
                            "hostname_override"]})
            for h in r["hits"]["hits"]:
                q = h.get("_source") or {}
                hn = (q.get("hostname_override") or q.get("hostname"))
                if not _name_ausser_unknown(hn):
                    continue
                for k in (h.get("_id"), q.get("ip"), q.get("mac"),
                          q.get("asset_key")):
                    if k in fehlend:
                        namen[k] = hn
        except Exception:
            pass
    for x in list(namen):
        hn = _name_ausser_unknown(namen.get(x))
        if hn:
            namen[x] = hn
        else:
            namen.pop(x, None)
    fehlend = [x for x in werte if x not in namen]
    if fehlend:
        for aid, hn in _hostname_fallback(fehlend).items():
            namen[aid] = hn
    for x in werte:
        if not namen.get(x):
            namen[x] = _fallback_kennung(x)
    return namen


def _quelle_passt(d, quelle):
    if not quelle:
        return True
    labels = [str(x).lower() for x in (d.get("quellen") or
                                       [d.get("quelle")]) if x]
    if quelle == "paket":
        return any(x in ("paket", "debian-tracker", "msrc") for x in labels)
    if quelle == "scan":
        return "scan" in labels
    return True


def _produkt_passt(d, produkt):
    if not produkt:
        return True
    p = str(produkt).lower()
    return any(p in str(d.get(feld) or "").lower()
               for feld in ("product", "produkt", "cpe"))


def _cpu_haertung_uebersicht():
    """Gleiche CPU-Härtungsfunde ueber Geraete einmal zusammenfassen.

    Rückgabe: [{"cve": "...", "titel": "...", "anzahl": n, "gaeste": [...]}]
    """
    if client is None:
        return []
    try:
        r = client.search(index=INDEX, size=2000, body={
            "query": {"bool": {
                "filter": [_haertung_match()],
                "must_not": [{"terms": {"status": list(FUND_CLOSED)}}]}},
            "_source": ["cve", "cve_art", "quelle", "paket", "produkt",
                        "beschreibung", "asset_id", "status"]})
    except Exception:
        return []
    gruppen = {}
    for h in (r.get("hits") or {}).get("hits") or []:
        d = h.get("_source") or {}
        if not _ist_cpu_haertung(d):
            continue
        cve = str(d.get("cve") or "CPU-Mitigation").strip()
        g = gruppen.setdefault(cve, {"cve": cve, "titel": str(
            d.get("paket") or d.get("produkt") or "CPU-Mitigation").strip(),
            "assets": set()})
        aid = str(d.get("asset_id") or "").strip()
        if aid:
            g["assets"].add(aid)
    out = []
    for g in gruppen.values():
        out.append({
            "cve": g["cve"], "titel": g["titel"],
            "anzahl": len(g["assets"]),
            "gaeste": sorted(g["assets"]),
        })
    out.sort(key=lambda x: (-x["anzahl"], x["titel"]))
    return out


def _detail(cve, quelle="", geraet="", produkt=""):
    docs = _docs_fuer_cve(cve)
    if not docs:
        return None
    if quelle or geraet or produkt:
        docs = [d for d in docs
                if _quelle_passt(d, quelle)
                and (not geraet or str(d.get("asset_id")) == str(geraet))
                and _produkt_passt(d, produkt)]
    if not docs:
        return None
    # Geloeste Funde (status behoben) sind keine betroffenen Geraete.
    # Die Uebersicht filtert sie ueber live_status; die Detailseite muss
    # dieselbe Menge zeigen, sonst steht ein Geraet nur hier.
    offen = [d for d in docs
             if str(d.get("status") or "").strip().lower() != "behoben"]
    namen = _namen({d.get("asset_id") for d in docs})
    erste = (offen or docs)[0]
    kev_doc = next((d for d in docs if d.get("kev")), None) or erste
    beschreibung = next((d.get("beschreibung") for d in docs
                         if d.get("beschreibung")), "")

    zeilen = []
    for d in offen:
        ip = d.get("asset_id") or ""
        zeilen.append({
            "ip": ip or "-",
            "name": namen.get(ip) or ip or "-",
            "version": d.get("version") or "-",
            "port": d.get("port"),
            "match": d.get("match") or d.get("belegt_durch") or "-",
            "versionsbezug": d.get("versionsbezug") or "-",
            "last_seen": _zeit(d.get("last_seen") or d.get("first_seen")),
        })

    # Betroffene Geräte: ein Gerät einmal. Die einzelnen Funde bleiben in
    # `zeilen` - dort steht dasselbe Gerät absichtlich mehrfach, wenn zwei
    # Pakete/Versionen betroffen sind.
    pro_geraet = {}
    for d in offen:
        ip = d.get("asset_id") or ""
        key = ip or "-"
        g = pro_geraet.get(key)
        if g is None:
            g = {"ip": ip or "-", "name": namen.get(ip) or ip or "-",
                 "funde": 0, "versionen": [], "ports": [], "last": None}
            pro_geraet[key] = g
        g["funde"] += 1
        v = str(d.get("version") or "").strip()
        if v and v not in g["versionen"]:
            g["versionen"].append(v)
        p = d.get("port")
        if p not in (None, 0) and p not in g["ports"]:
            g["ports"].append(p)
        ts = d.get("last_seen") or d.get("first_seen")
        if ts and (g["last"] is None or str(ts) > str(g["last"])):
            g["last"] = ts
    geraete_zeilen = []
    for g in pro_geraet.values():
        g["versionen_text"] = (", ".join(g["versionen"][:3])
                               + (" …" if len(g["versionen"]) > 3 else "")
                               or "-")
        g["ports_text"] = (", ".join(str(p) for p in
                                     sorted(g["ports"], key=str)) or "-")
        g["last_seen"] = _zeit(g["last"])
        g.pop("last", None)
        geraete_zeilen.append(g)
    geraete_zeilen.sort(key=lambda g: (-g["funde"], str(g["name"]).lower()))

    # ein Block je Gerät, Release aus dem Gerät. `ohne_stand`

    # sammelt Geräte, deren Betriebssystem keine passende Lösung hat.
    infos = _asset_info({d.get("asset_id") for d in docs})
    loesung_bloecke, ohne_stand = _loesungen_je_geraet(docs, infos)
    # Ein Gerät mit der festen Fassung ist nicht mehr „betroffen".

    # Es bleibt im Reiter „Lösung" als Erfolg sichtbar, aber nicht in der
    # Geräteliste und nicht in der Gerätezahl.
    fixed_ips = {z["ip"] for z in loesung_bloecke if z.get("nicht_bestaetigt")}
    # Hat dasselbe Gerät noch eine Fassung ohne festen Stand (z. B. zwei
    # Pakete), bleibt es betroffen. Nur ein Gerät, dessen Funde ALLE auf der
    # festen Fassung sitzen, verschwindet aus der Liste.
    fixed_ips -= {o["ip"] for o in ohne_stand}
    geraete_zeilen = [g for g in geraete_zeilen if g["ip"] not in fixed_ips]
    quellen = []
    for d in docs:
        q = str(d.get("loesung_quelle") or "").strip()
        if q and q not in quellen:
            quellen.append(q)
    upstream = None
    for d in docs:
        upstream = _zielversion(d.get("versionsbezug"),
                                d.get("versionsbezug_status"))
        if not upstream:
            fix = str(d.get("fix") or "").strip()
            if fix and fix.lower() not in _UNGUELTIG:
                upstream = fix
        if upstream:
            break

    # Ohne Paketbefehl stand auf der Lösungsseite nur "Paketquelle

    # pruefen" - kein Schritt, den man gehen kann. Also den Schritt aus
    # Paket und Zielversion bilden.
    schritt = None
    if upstream and ohne_stand:
        pakete = [str(d.get("paket") or "") for d in docs]
        namen = next((x for x in pakete if x), None) or \
            " / ".join(o["name"] for o in ohne_stand[:2])
        if any("python" in x.lower() for x in pakete):
            schritt = i18n.t("cve.step_python", v=upstream, n=namen)
        elif any(str(o.get("os") or "").lower().startswith("microsoft windows")
                 for o in ohne_stand):
            schritt = i18n.t("cve.step_windows", v=upstream, n=namen)
        else:
            schritt = i18n.t("cve.step_generic", v=upstream, n=namen)

    cvss = max([d.get("cvss") or 0 for d in docs] or [0]) or None
    epss = max([d.get("epss") or 0 for d in docs] or [0]) or None
    cvss_doc = max(docs, key=lambda d: float(d.get("cvss") or 0))
    cvss_quelle = _cvss_quelle(cvss, cvss_doc.get("cvss_quelle"))
    kev = any(d.get("kev") for d in docs)
    ssvc = (next((d.get("ssvc") for d in docs
                  if isinstance(d.get("ssvc"), dict)
                  and str(d["ssvc"].get("exploitation")).lower() == "active"),
                 None)
            or next((d.get("ssvc") for d in docs
                     if isinstance(d.get("ssvc"), dict)
                     and str(d["ssvc"].get("exploitation")).lower() == "poc"),
                    None)
            or next((d.get("ssvc") for d in docs
                     if isinstance(d.get("ssvc"), dict)), {}))
    ssvc_text = _ssvc_worte(ssvc)
    cwe = sorted({str(c) for d in docs for c in (d.get("cwe") or []) if c})
    cpe_cisa = sorted({str(c) for d in docs
                       for c in (d.get("cpe_cisa") or []) if c})
    nvd_cpe = any(d.get("cpe") for d in docs)
    # Nur zeigen, wenn NVD keins hat - sonst wäre der Block ohne Inhalt.
    cpe_cisa = cpe_cisa if not nvd_cpe else []
    kd = kev_doc.get("kev_detail") or {}
    if not isinstance(kd, dict):
        kd = {}
    cisa_da = bool(ssvc or cwe or cpe_cisa or cvss_quelle == "CISA")
    exploit_doc = _cve_exploit_doku(cve)
    exploits = []
    for e in exploit_doc.get("exploits") or []:
        if not isinstance(e, dict):
            continue
        exploits.append({
            "name": str(e.get("name") or "-"),
            "quelle": str(e.get("quelle") or "").strip().lower(),
            "url": str(e.get("url") or ""),
            "beschreibung": _erster_satz(e.get("beschreibung") or ""),
            "typ": str(e.get("typ") or ""),
            "plattform": str(e.get("plattform") or ""),
        })
    metasploit = bool(exploit_doc.get("metasploit") or any(
        x["quelle"] == "metasploit" for x in exploits))
    metasploit_modul = next((x["name"] for x in exploits
                             if x["quelle"] == "metasploit"), "")
    exploitdb = any(x["quelle"] == "exploitdb" for x in exploits)
    quellen = []
    for d in docs:
        for q in (d.get("quellen") or [d.get("quelle")]):
            if q and str(q) not in quellen:
                quellen.append(str(q))
    stand_roh = max([str(d.get(k)) for d in docs
                     for k in ("stand", "zuletzt_gesehen_am", "last_seen")
                     if d.get(k)], default="")
    stand_text = _zeit(stand_roh) if stand_roh else ""
    return {
        "cve": cve,
        "titel": str(erste.get("titel") or erste.get("cve_titel") or "").strip(),
        "stufe": _stufe(cvss),
        "exploits": exploits,
        "quelle_stand": _stand_text(exploit_doc.get("quelle_stand")),
        "metasploit": metasploit,
        "metasploit_modul": metasploit_modul,
        "exploitdb": exploitdb,
        "quellen": quellen,
        "stand": stand_text,
        "cvss": cvss,
        "epss": epss,
        "cvss_text": _komma(cvss, 1),
        "cvss_quelle": cvss_quelle,
        "epss_text": _komma(epss, 2),
        "ausnutzbar": bool(epss and float(epss) >= 0.5),
        "ausnutzung": _ausnutzung(kev, bool(ssvc and
                                            ssvc_text.get("exploitation")
                                            == "active"),
                                  bool(ssvc and
                                       ssvc_text.get("exploitation") == "poc"),
                                  epss),
        "kev": kev,
        "ssvc": ({**ssvc, **ssvc_text} if ssvc else {}),
        "cwe": cwe,
        "cpe_cisa": cpe_cisa,
        "cisa_da": cisa_da,
        "kev_detail": kd,
        "kev_seit": _kurz(kd.get("hinzugefuegt")),
        "kev_faellig": _kurz(kd.get("faellig")),
        "kev_ransomware": str(kd.get("ransomware") or "").lower() == "known",
        "produkt": _produkt(erste),
        "beschreibung": beschreibung,
        "funde": len(offen),
        "geraete": len({d.get("asset_id") for d in offen
                        if d.get("asset_id")
                        and str(d.get("asset_id")) not in fixed_ips}),
        "zeilen": zeilen,
        "geraete_zeilen": geraete_zeilen,
        "loesungen": loesung_bloecke,
        "ohne_stand": ohne_stand,
        "schritt": schritt,
        "loesung_quelle": "; ".join(quellen),
        "upstream": upstream,
        "fix": _zielversion(erste.get("versionsbezug"),
                            erste.get("versionsbezug_status")),
    }


# ---------------------------------------------------------------- Routen
def _tab_links(cve, query, hat_hintergrund):
    """Tab-Ziele als echte Links - Filtern bleiben erhalten, `tab` wird ersetzt."""
    basis = [(k, v) for k, v in parse_qsl(query or "",
                                          keep_blank_values=True)
             if k != "tab"]
    keys = [("loesung", i18n.t("cve.tab.solution")),
            ("geraete", i18n.t("cve.tab.devices")),
            ("funde", i18n.t("cve.tab.findings"))]
    if hat_hintergrund:
        keys.append(("hintergrund", i18n.t("cve.tab.background")))
    links = []
    for key, label in keys:
        paare = list(basis)
        if key != "loesung":
            paare.append(("tab", key))
        qs = urlencode(paare)
        links.append({
            "key": key, "label": label,
            "href": f"/schwachstellen/{quote(str(cve), safe='')}"
                    + (f"?{qs}" if qs else ""),
        })
    return links


def _rueckweg(query):
    """Zur Liste zurück - ohne `tab`, mit allen Filtern."""
    basis = [(k, v) for k, v in parse_qsl(query or "",
                                          keep_blank_values=True)
             if k != "tab"]
    # die CVE-Seite kommt aus der Themen-Ansicht.

    if not any(k == "ansicht" for k, _ in basis):
        basis.insert(0, ("ansicht", "funde"))
    qs = urlencode(basis)
    return "/schwachstellen" + (f"?{qs}" if qs else "")


@router.get("/schwachstellen", response_class=HTMLResponse)
def uebersicht(request: Request, quelle: str = "", geraet: str = "",
               produkt: str = "", nur_kev: int = 0, nur_epss: int = 0,
               nur_aktiv: int = 0, seite: int = 1, fehler: str = "",
               ansicht: str = "funde", paket: str = "", version: str = "",
               gruppe: str = ""):
    if ansicht not in ("funde", "themen"):
        ansicht = "funde"
    if quelle not in QUELLEN:
        quelle = ""
    if ansicht == "themen":
        geraet_ip = _geraet_ip(geraet) if geraet else ""
        liste = _liste(quelle=quelle, geraet=geraet_ip, produkt=produkt,
                       nur_kev=bool(nur_kev), nur_epss=bool(nur_epss),
                       nur_aktiv=bool(nur_aktiv), seite=seite,
                       paket=paket, version=version)
        geraete = None
    else:
        # eine Zeile je Geraet (Terms-Aggregation), nicht je Fund.

        liste = None
        geraete = _geraete_liste()
        if geraete and geraete.get("zeilen") is not None:
            gsel = (gruppe or "standard").strip()
            if gsel not in ("standard", "alle", "luecken", "haertung",
                            "unvollstaendig", "nie_geprueft", "sauber"):
                gsel = "standard"
            if gsel == "standard":
                erlaubt = {"luecken", "haertung", "unvollstaendig"}
            elif gsel == "alle":
                erlaubt = None
            else:
                erlaubt = {gsel}
            geraete = dict(geraete)
            geraete["filter_gruppe"] = gsel
            if erlaubt is not None:
                geraete["zeilen"] = [
                    z for z in geraete.get("zeilen") or []
                    if z.get("kategorie") in erlaubt]
            geraete["angezeigt"] = len(geraete.get("zeilen") or [])
    return templates.TemplateResponse("schwachstellen.html", {
        "request": request,
        "kopf": _kopf(),
        "liste": liste,
        "geraete": geraete,
        "zaehlung": _fund_zaehlung(),
        "cpu_haertung": _cpu_haertung_uebersicht(),
        "ansicht": ansicht,
        "fehler": fehler,
        "filter": liste["filter"] if liste else {},
    })


def _geraet_verlauf(ip):
    """Alle Funde eines Geräts, offene und behobene, für den Verlauf.

    : sortiert nach `erkannt_am` - `first_seen` ist im Bestand fast

    nie gesetzt (gemessen: 6 von 2544), die Liste stand damit in
    willkürlicher Reihenfolge und „die letzten 20" waren es nicht.
    """
    if client is None or not ip:
        return []
    body = {
        "size": 1000,
        "query": _geraet_match(ip),
        "sort": [{"erkannt_am": {"order": "desc", "unmapped_type": "date",
                                 "missing": "_last"}}],
        "_source": ["cve", "asset_id", "produkt", "product", "version",
                    "punkte", "cvss", "status", "behoben_grund",
                    "erkannt_am", "first_seen", "geprueft_am", "stand",
                    "scan_id", "zuletzt_gesehen_am", "last_seen",
                    "behoben_am", "behoben_durch", "wieder_offen_am",
                    "quelle", "fix", "paket", "versionsbezug",
                    "versionsbezug_status"],
    }
    try:
        r = client.search(index=INDEX, body=body)
    except Exception:
        return []
    return [_fund_zeile(h["_source"], h["_id"]) for h in r["hits"]["hits"]]


def _zaehle_geraet(ip, offen=True):
    """: offen/behoben aus dem Index zaehlen, nicht aus der Liste.


    `_geraet_verlauf` liest hoechstens 500 Dokumente. Die KPI „Offen" zeigte
    dadurch 500 statt 622 - und die Grafik haette am letzten Punkt eine
    andere Zahl gehabt als die Kachel daneben.
    """
    if client is None or not ip:
        return 0
    q = {"bool": {"must": [_geraet_match(ip), _ohne_haertung()]}}
    if offen:
        q["bool"]["must_not"] = [{"terms": {"status": list(FUND_CLOSED)}}]
    else:
        q["bool"]["must"].append({"terms": {"status": list(FUND_CLOSED)}})
    try:
        return client.count(index=INDEX, body={"query": q})["count"]
    except Exception:
        return 0


TAGE_WAHL = (30, 90, 365)


def _chart_pfad(punkte, ob, h1, xw, n, br, re):
    """: Linienpfad und Flaeche. Ein einziger Punkt wird zur Stufe.


    Ohne diese Regel waere ein Gerät mit einem Tag Daten ein schwebender
    Punkt ohne Aussage - die Stufe zeigt: ab hier steigt der Bestand.
    """
    if len(punkte) == 1:
        px, py = punkte[0]
        sx = min(px + (xw / max(1, n - 1)) / 2.0, br - re)
        pfad = (f"M {px:.1f},{ob + h1:.1f} L {px:.1f},{py:.1f} "
                f"L {sx:.1f},{py:.1f}")
        return pfad, pfad + f" L {sx:.1f},{ob + h1:.1f} Z"
    pfad = "M " + " L ".join(f"{px:.1f},{py:.1f}" for px, py in punkte)
    return pfad, (pfad + f" L {punkte[-1][0]:.1f},{ob + h1:.1f}"
                  + f" L {punkte[0][0]:.1f},{ob + h1:.1f} Z")


def _verlauf_reihe(ip, tage=0):
    """: Bestand und Bewegung je Tag - aus Aggregationen.


    Reihen: `offen` ist der BESTAND (kumuliert), `neu`/`behoben` sind die
    Bewegungen des Tages. Datenfelder: `erkannt_am` und `behoben_am`;
    `first_seen` ist im Bestand fast nie gesetzt (6 von 2544).
    """
    leer = {"leer": True, "tage": 30, "start": "", "ende": "",
            "offen_letzter": 0}
    if client is None or not ip:
        return leer
    # TZ kann fehlen, wenn das Modul ohne init() benutzt wird (Tests,
    # Skripte). Dann UTC - nie abstuerzen.
    tz = TZ or timezone.utc
    heute = datetime.now(tz).replace(hour=0, minute=0, second=0, microsecond=0)
    try:
        tage = int(tage or 0)
    except (TypeError, ValueError):
        tage = 0

    erst = None
    try:
        r = client.search(index=INDEX, body={
            "size": 0, "query": _geraet_match(ip),
            "aggs": {"a": {"min": {"field": "erkannt_am"}}}})
        wert = r["aggregations"]["a"].get("value")
        if wert:
            erst = datetime.fromtimestamp(wert / 1000,
                                           tz=timezone.utc).astimezone(tz)
    except Exception:
        pass

    if tage not in TAGE_WAHL:
        # Automatisch: der kleinste Zeitraum, der die Daten zeigt. Mit
        # neun Tagen Bestand waeren 90 Tage zu 90 % leer.
        tage = 30
        if erst:
            alter = (heute - erst).days
            tage = 30 if alter <= 30 else (90 if alter <= 90 else 365)
    start = heute - timedelta(days=tage - 1)

    def _tage(feld):
        try:
            r = client.search(index=INDEX, body={
                "size": 0, "query": _geraet_match(ip),
                "aggs": {"h": {"date_histogram": {
                    "field": feld, "calendar_interval": "day",
                    "time_zone": str(tz), "min_doc_count": 0,
                    "extended_bounds": {"min": start.strftime("%Y-%m-%d"),
                                        "max": heute.strftime("%Y-%m-%d")}}}}})
            return {b["key_as_string"][:10]: b["doc_count"]
                    for b in r["aggregations"]["h"]["buckets"]}
        except Exception:
            return {}

    def _zaehl(q):
        try:
            return client.count(index=INDEX, body={"query": {"bool": {"must": [
                _geraet_match(ip), q]}}})["count"]
        except Exception:
            return 0

    grenze = start.isoformat()
    basis = (_zaehl({"range": {"erkannt_am": {"lt": grenze}}})
             - _zaehl({"range": {"behoben_am": {"lt": grenze}}}))
    undatiert = _zaehl({"bool": {
        "must_not": [{"terms": {"status": list(FUND_CLOSED)}}],
        "must": [{"bool": {"must_not": [{"exists": {"field": "erkannt_am"}}]}}]}})
    stand = max(0, basis) + undatiert

    neu, behoben = _tage("erkannt_am"), _tage("behoben_am")
    reihe = []
    for i in range(tage):
        tag = (start + timedelta(days=i)).strftime("%Y-%m-%d")
        n, b = neu.get(tag, 0), behoben.get(tag, 0)
        stand += n - b
        reihe.append({"tag": tag, "offen": max(0, stand), "neu": n,
                      "behoben": b})

    # Tage vor der ersten Erhebung sind nicht "0 offene Funde",

    # sondern unbekannt. Die Kurve beginnt am ersten Datentag; davor wird
    # der Bereich als Lücke (schraffiert) gezeichnet. Der Zeitraum-Filter
    # bleibt unverändert - die Achse zeigt weiter die gewählten Tage.
    erst_tag = erst.strftime("%Y-%m-%d") if erst else ""
    daten_i = 0
    if erst_tag and reihe and erst_tag > reihe[0]["tag"]:
        daten_i = next((i for i, z in enumerate(reihe) if z["tag"] >= erst_tag),
                       len(reihe))
        for z in reihe[:daten_i]:
            z["offen"] = None
    daten = [(i, z) for i, z in enumerate(reihe) if z["offen"] is not None]
    if not daten:                     # kein Tag mit Daten: alter Zustand
        daten = list(enumerate(reihe))
        daten_i = 0
        for _i, z in daten:
            z["offen"] = 0

    # ---- : eine Achse, eine Flaeche. ViewBox 800x135 ergibt bei

    # 1091 px Breite rund 184 px Hoehe - Vorgabe 160 bis 200.
    br, hg = 800, 135
    li, re, ob, un = 46, 14, 12, 20
    xw = br - li - re
    h1 = hg - ob - un
    n = len(reihe)

    def xs(i):
        return li + (xw * i / (n - 1)) if n > 1 else li + xw / 2

    offen_max = max([z["offen"] for _i, z in daten] + [1])
    offen_max = max(10, int(math.ceil(offen_max / 10.0) * 10))

    punkte = [(xs(i), ob + h1 - (z["offen"] / offen_max) * h1)
              for i, z in daten]
    pfad, flaeche = _chart_pfad(punkte, ob, h1, xw, n, br, re)

    # Hoechstens vier Beschriftungen, immer ab 0.
    y_ticks = [{"y": round(ob + h1 - (v / offen_max) * h1, 1), "text": str(v)}
               for v in (0, offen_max // 3, (2 * offen_max) // 3, offen_max)]

    schritt = max(1, math.ceil((n - 1) / 7))
    idx = list(range(0, n, schritt))
    if idx[-1] != n - 1:
        idx.append(n - 1)
    x_ticks = [{"x": round(xs(i), 1),
                "text": reihe[i]["tag"][8:10] + "." + reihe[i]["tag"][5:7] + "."}
               for i in idx]

    # der Tag mit den meisten neuen Funden ist die Erstaufnahme -

    # als Stufe kennzeichnen, nicht als Anstieg stehen lassen.
    # Erstaufnahme ist der ERSTE Tag mit Funden, nicht der Tag mit

    # den meisten. Auf 192.0.2.19 lagen am 10.12. 605 Funde, am 13.12.
    # kamen 9203 dazu - die Grafik nannte den 13.12. "Erstaufnahme" und
    # behauptete damit, das Geraet sei erst drei Tage spaeter aufgenommen.
    erstaufnahme, sprung = None, None
    if reihe:
        erster_i = next((k for k, z in enumerate(reihe) if z["neu"]), None)
        if erster_i is not None:
            z = reihe[erster_i]
            erstaufnahme = {"x": round(xs(erster_i), 1),
                            "datum": z["tag"][8:10] + "." + z["tag"][5:7] + ".",
                            "anzahl": z["neu"],
                            "links": xs(erster_i) < li + 90}
            mi = 0
            for _k, _z in enumerate(reihe):
                if int(_z["neu"] or 0) > int(reihe[mi]["neu"] or 0):
                    mi = _k
            mz = reihe[mi]
            if mi != erster_i and mz["neu"] > 2 * max(1, z["neu"]):
                sprung = {"x": round(xs(mi), 1),
                          "datum": mz["tag"][8:10] + "." + mz["tag"][5:7] + ".",
                          "anzahl": mz["neu"],
                          "links": xs(mi) < li + 90}

    # die Lücke vor dem ersten Datentag - Fläche und Beschriftung.

    luecke = None
    if daten_i and reihe:
        x0 = xs(0)
        x1 = xs(daten_i) if daten_i < len(reihe) else xs(len(reihe) - 1)
        luecke = {"x": round(x0, 1), "y": ob,
                  "breite": round(max(0.0, x1 - x0), 1), "hoehe": h1,
                  "text_x": round((x0 + x1) / 2, 1),
                  "text_y": round(ob + h1 / 2 + 4, 1),
                  "beschriftung": (x1 - x0) > 110}

    return {
        "leer": not any(z["neu"] or z["behoben"] or z["offen"] for z in reihe),
        "tage": tage,
        "start": start.strftime("%d.%m."),
        "ende": heute.strftime("%d.%m."),
        "breite": br, "hoehe": hg,
        "pfad": pfad, "flaeche": flaeche,
        "punkt_letzter": (round(punkte[-1][0], 1),
                          round(punkte[-1][1], 1)),
        "x_ticks": x_ticks,
        "y_ticks": y_ticks,
        "offen_max": offen_max,
        "offen_letzter": (reihe[-1]["offen"] or 0) if reihe else 0,
        "bewegung_tage": sum(1 for z in reihe if z["neu"] or z["behoben"]),
        "erstaufnahme": erstaufnahme,
        "sprung": sprung,
        "luecke": luecke,
        "neu_summe": sum(z["neu"] for z in reihe),
        "behoben_summe": sum(z["behoben"] for z in reihe),
        "undatiert": undatiert,
        "daten_seit": erst.strftime("%d.%m.%Y") if erst else "",
    }


def paket_gruppen_rows(paket_daten):
    return (paket_daten or {}).get("zeilen") or []


# ---------------------------------------------------------------- 

def _erster_satz(text, maxlen=220):
    s = " ".join(str(text or "").split())
    if not s:
        return ""
    m = re.search(r"^(.+?[.!?])(?:\s|$)", s)
    if m:
        s = m.group(1)
    if len(s) > maxlen:
        s = s[:maxlen - 1].rstrip() + "…"
    return s


def _stand_text(wert):
    if not wert:
        return ""
    try:
        d = datetime.fromisoformat(str(wert).replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(TZ or timezone.utc).strftime("%d.%m.%Y %H:%M")
    except Exception:
        return str(wert)[:16]


def _exploit_doku_alle():
    """: ndr-cve-Dokumente (Exploits/Metasploit). Fehlt der Index: {}."""

    if client is None:
        return {}
    try:
        r = client.search(index="ndr-cve", body={
            "size": 5000, "query": {"match_all": {}},
            "_source": ["cve", "exploits", "metasploit", "quelle_stand",
                        "quellen"]})
    except Exception:
        return {}
    aus = {}
    for h in r.get("hits", {}).get("hits", []):
        d = h.get("_source") or {}
        if d.get("cve"):
            aus[str(d["cve"])] = d
    return aus


def _cve_exploit_doku(cve):
    """: ein ndr-cve-Dokument fuer die CVE-Seite; fehlt es: {}."""

    if client is None or not cve:
        return {}
    try:
        return client.get(index="ndr-cve", id=cve).get("_source") or {}
    except Exception:
        pass
    try:
        r = client.search(index="ndr-cve", body={
            "size": 1, "query": {"term": {"cve": cve}},
            "_source": ["cve", "exploits", "metasploit", "quelle_stand",
                        "quellen"]})
        hits = r.get("hits", {}).get("hits", [])
        return (hits[0].get("_source") or {}) if hits else {}
    except Exception:
        return {}


def _geraet_exploits(ip, doku, device_cves):
    """Exploit-Eintraege und Metasploit-Karte fuer die Geraeteseite."""
    if not doku:
        return [], "", {}
    cves = {str(c) for c in (device_cves or []) if c}
    meta = {}
    for cve, d in doku.items():
        ex = d.get("exploits") or []
        msf = bool(d.get("metasploit") or any(
            isinstance(e, dict) and str(e.get("quelle") or "").lower()
            == "metasploit" for e in ex))
        meta[cve] = msf
    aus, staende = [], []
    for cve in sorted(cves):
        d = doku.get(cve)
        if not d:
            continue
        ex = [e for e in (d.get("exploits") or []) if isinstance(e, dict)]
        if not ex:
            continue
        if d.get("quelle_stand"):
            staende.append(d["quelle_stand"])
        for e in ex:
            aus.append({
                "cve": cve,
                "name": str(e.get("name") or "-"),
                "quelle": str(e.get("quelle") or "").strip().lower(),
                "url": str(e.get("url") or ""),
                "beschreibung": _erster_satz(e.get("beschreibung") or ""),
                "typ": str(e.get("typ") or ""),
                "plattform": str(e.get("plattform") or ""),
            })
    quellenstand = ""
    if staende:
        try:
            quellenstand = _stand_text(max(str(x) for x in staende))
        except Exception:
            quellenstand = _stand_text(staende[0])
    return aus, quellenstand, meta


def _pruefendpunkt_da(request):
    """: Gibt es POST /scan/geraet/{asset_id} schon?"""

    try:
        for r in request.app.routes:
            if getattr(r, "path", "") == "/scan/geraet/{asset_id}":
                return True
    except Exception:
        pass
    return False


@router.post("/schwachstellen/geraet/{asset_id}/plausibilitaet/freigeben")
def plausibilitaet_freigeben(asset_id: str):
    """Paketflut fuer genau diesen Rechner freigeben (Schalter in der UI)."""
    ziel_id = asset_id
    if client is not None:
        try:
            if not client.exists(index=ASSET_INDEX, id=asset_id):
                _r = client.search(index=ASSET_INDEX, size=1, body={
                    "query": {"term": {"ip": asset_id}}, "_source": False})
                _h = _r.get("hits", {}).get("hits", [])
                if _h:
                    ziel_id = str(_h[0]["_id"])
        except Exception:
            pass
        try:
            client.update(index=ASSET_INDEX, id=ziel_id, body={"script": {
                "source": (
                    "if (ctx._source.schwachstellen == null) { "
                    "ctx._source.schwachstellen = [:]; } "
                    "if (ctx._source.schwachstellen.plausibilitaet == null) { "
                    "ctx._source.schwachstellen.plausibilitaet = [:]; } "
                    "ctx._source.schwachstellen.plausibilitaet.freigabe = true; "
                    "ctx._source.schwachstellen.plausibilitaet_freigabe = true;"
                )}}, refresh=True)
        except Exception as e:
            print(f"[schwachstellen] Plausibilitaet freigeben {asset_id}: "
                  f"{str(e)[:100]}", flush=True)
    return RedirectResponse(
        f"/schwachstellen/geraet/{quote(ziel_id, safe='')}", status_code=303)


@router.get("/schwachstellen/geraet/{asset_id}", response_class=HTMLResponse)
def geraet(request: Request, asset_id: str, quelle: str = "",
           nur_kev: int = 0, nur_epss: int = 0, tage: int = 0,
           verlauf: str = "", plan: str = "", paket: str = "",
           mit_behoben: int = 0, seite: int = 1, alle: int = 0,
           nur_ausnutzbar: int = 0):
    """: ein Gerät - nach CVE gruppiert und mit Verlauf."""

    # GEMESSEN - /schwachstellen/geraet/<ip> zeigte eine leere

    # Seite, wenn die Funde inzwischen am MAC-Asset haengen (oder umgekehrt).
    # Gibt es das Asset unter der IP nicht, aber eines mit ihrer MAC,
    # umleiten auf dessen Schluessel.
    if client is not None:
        try:
            _aid = str(asset_id or "")
            if ipaddress.ip_address(_aid):
                if not client.exists(index=ASSET_INDEX, id=_aid):
                    _r = client.search(index=ASSET_INDEX, size=1, body={
                        "query": {"term": {"ip": _aid}}, "_source": False})
                    _h = _r.get("hits", {}).get("hits", [])
                    if _h and str(_h[0]["_id"]) != _aid:
                        return RedirectResponse(
                            f"/schwachstellen/geraet/{_h[0]['_id']}"
                            + (f"?{request.url.query}" if request.url.query else ""),
                            status_code=303)
        except ValueError:
            pass
        except Exception:
            pass
    ip = _geraet_ip(asset_id) or asset_id
    info = _geraet_info(ip)
    inventor = _inventar(ip)
    # Vorgabe sind die ausnutzbaren Funde. 8.851 Paketstaende auf

    # einem Pi-hole sind Bestand, kein Handlungsbedarf; "alle=1" zeigt sie.
    # Hat ein Geraet ausschliesslich nicht eingestufte Funde, wird

    # NICHT leer angezeigt - dann steht der Bestand da, mit Hinweis.
    # /: Offen zaehlt nur die Paketluecken, getrennt von Härtung.

    paket_daten = _paket_gruppen(ip, info, inventor, info.get("os") or "")
    dienste_erkannt = _erkannte_dienste(ip)
    haertung = _haertung_funde(ip)
    _offen = paket_daten["offen"]
    # „Ausnutzbar" zaehlt weiter nur KEV.

    _ausn = paket_daten["kev"]
    # Vorgabe: alle offenen Funde, die gefaehrlichen (KEV/ausnutzbar)
    # stehen durch die Sortierung oben. Der Filter ist optional.
    nur_ausn = bool(nur_ausnutzbar)
    zwangs_alle = False
    if nur_ausn and _ausn == 0:
        nur_ausn = False
        zwangs_alle = True
    alle_funde = not nur_ausn
    liste = _liste(quelle=quelle, geraet=ip, nur_kev=bool(nur_kev),
                   nur_epss=bool(nur_epss), inventar=inventor,
                   os_text=info.get("os") or "",
                   mit_behoben=bool(mit_behoben), seite=seite,
                   nur_ausnutzbar=nur_ausn)
    # Die Kennzahlen oben beschreiben das GERAET, nicht den Filter.

    # Vorher stand dort "Funde 8" (nur die ausnutzbaren), waehrend 8845 offen
    # waren - eine Zahl, die luegt, sobald man sie liest.
    _cves_offen = 0
    if client is not None:
        try:
            _cr = client.search(index=INDEX, body={
                "size": 0,
                "query": _filter("", ip, "", False, mit_behoben=False),
                "aggs": {"c": {"cardinality": {"field": "cve"}}}})
            _cves_offen = _cr["aggregations"]["c"]["value"]
        except Exception:
            _cves_offen = 0
    if not _cves_offen:
        _cves_offen = sum(z["cves"] for z in paket_daten["zeilen"])
    _behoben = _zaehle_geraet(ip, offen=False)
    cve_doku = _exploit_doku_alle()
    device_cves = set(paket_daten.get("alle_cves") or [])
    for z in paket_gruppen_rows(paket_daten):
        device_cves.update(str(c.get("cve")) for c in z.get("cve_liste") or []
                           if c.get("cve"))
    device_cves.update(str(g.get("cve")) for g in liste.get("zeilen") or []
                       if g.get("cve"))
    exploits, quellenstand, msf_map = _geraet_exploits(
        ip, cve_doku, device_cves)
    for g in liste.get("zeilen") or []:
        cve = str(g.get("cve") or "")
        g["metasploit"] = bool(msf_map.get(cve))
    verlauf_liste = _geraet_verlauf(ip)
    kennzahlen = {
        "offen": _offen,
        "ausnutzbar": _ausn,
        "ohne_fix": paket_daten.get("ohne_fix", 0),
        "ohne_fix_text": _deckel_text(paket_daten.get("ohne_fix", 0)),
        "behoben": _behoben,
        "cves": _cves_offen,
        "funde": _offen,
        "funde_liste": liste["funde"],
        "pakete": paket_daten["pakete"],
        "haertung": len(haertung),
        # In der Uebersicht keine Zahl ueber 50; Details stehen

        # in den Zeilen darunter.
        "offen_text": _deckel_text(_offen),
        "ausnutzbar_text": _deckel_text(_ausn),
        "behoben_text": _deckel_text(_behoben),
        "cves_text": _deckel_text(_cves_offen),
        "pakete_text": _deckel_text(paket_daten["pakete"]),
        "haertung_text": _deckel_text(len(haertung)),
        "weitere_text": _deckel_text(max(0, _offen - liste["funde"])),
    }
    # Plan als Tabelle. Vorgabe zehn Zeilen; Suche und „alle" in

    # der Adresse (plan=alle, paket=...).
    plan_daten = _plan_fuer_geraet(ip, info)
    suche = paket.strip().lower()
    mit, ohne = plan_daten["mit"], plan_daten["ohne_gruppen"]
    if suche:
        mit = [g for g in mit if suche in (g["paket"] or g["produkt"]).lower()]
        ohne = [g for g in ohne if suche in (g["paket"] or g["produkt"]).lower()]
    alle = plan == "alle"
    # Gruppen ohne Befehl werden GEZEIGT, nicht versteckt. Vorgabe

    # sind zehn je Art; „alle" zeigt alles. Vorher waren die ohne Befehl
    # nur auf „alle" da - bei .55 mit 0 behebbaren Gruppen blieb die
    # Schublade leer, obwohl zwei Gruppen existierten.
    gezeigt = mit if (alle or suche) else mit[:10]
    ohne_zeigen = ohne if (alle or suche) else ohne[:10]
    ohne_rest = len(ohne) - len(ohne_zeigen)
    mit_summe = sum(g["anzahl"] for g in mit)
    summe = plan_daten["summe"] or 0
    plan_ansicht = dict(plan_daten, gruppen=gezeigt, ohne_gruppen=ohne_zeigen,
                        ohne_rest=ohne_rest,
                        # Kopfzeile: die ganze Anlage. Der Filter steht
                        # getrennt darunter („x von y").
                        ohne_anzahl=len(plan_daten["ohne_gruppen"]),
                        ohne_summe=plan_daten["summe_ohne"],
                        mit_anzahl=len(plan_daten["mit"]),
                        mit_summe=mit_summe,
                        mit_prozent=(round(mit_summe * 100 / summe)
                                     if summe else 0),
                        ohne_gezeigt_anzahl=len(ohne_zeigen),
                        ohne_gezeigt_summe=sum(g["anzahl"] for g in ohne_zeigen),
                        gesamt=len(plan_daten["gruppen"]),
                        gefiltert=len(mit) + len(ohne), suche=paket.strip(),
                        alle=alle,
                        anzeige=len(gezeigt) + len(ohne_zeigen))
    # Der Knopf „Neu prüfen" ist nur aktiv, wenn der Endpunkt aus

    # wirklich registriert ist. Sonst sichtbar deaktiviert.

    pruefbar = _pruefendpunkt_da(request)
    drawer_offen = bool(paket.strip()) or plan in ("alle", "offen")
    plan_qs = urlencode({k: v for k, v in
                         (("tage", tage), ("quelle", quelle),
                          ("nur_kev", nur_kev or ""),
                          ("nur_epss", nur_epss or "")) if v})
    chart = _verlauf_reihe(ip, tage)
    chart_qs = urlencode({k: v for k, v in
                          (("quelle", quelle), ("nur_kev", nur_kev or ""),
                           ("nur_epss", nur_epss or "")) if v})
    return templates.TemplateResponse("schwachstellen_geraet.html", {
        "request": request,
        "aktiv": "/schwachstellen",
        "info": info,
        "ip": ip,
        "liste": liste,
        "alle_funde": alle_funde,
        "zwangs_alle": zwangs_alle,
        "verlauf": verlauf_liste,
        "verlauf_alle": verlauf == "alle",
        "verlauf_total": kennzahlen["offen"] + kennzahlen["behoben"],
        "chart": chart,
        "chart_qs": chart_qs,
        "plan_qs": plan_qs,
        "pruefbar": pruefbar,
        "drawer_offen": drawer_offen,
        "plan": plan_ansicht,
        "inventar": inventor,
        "kennzahlen": kennzahlen,
        "paket_gruppen": paket_daten,
        "erkannte_dienste": dienste_erkannt,
        "haertung": haertung,
        "exploits": exploits,
        "quellenstand": quellenstand,
        "filter": {"quelle": quelle, "nur_kev": bool(nur_kev),
                   "nur_epss": bool(nur_epss)},
    })


@router.get("/schwachstellen/eigen/{kid}", response_class=HTMLResponse)
def eigen_detail(request: Request, kid: str, asset: str = ""):
    """Detailseite fuer einen Fund ohne CVE-ID.

    Die Kennung wird aus dem Dokument gerechnet, nicht gespeichert. Damit
    findet sie auch Dokumente, die vor dieser Aenderung geschrieben wurden.
    """
    kid = (kid or "").strip().upper()
    treffer = None
    if asset:
        try:
            r = client.search(index=INDEX, body={
                "size": 2000, "query": {"term": {"asset_id": asset}}})
        except Exception:
            r = {"hits": {"hits": []}}
        for h in r["hits"]["hits"]:
            if kennung(h["_source"]) == kid:
                treffer = h["_source"]
                break
    if treffer is None:
        return RedirectResponse(
            "/schwachstellen?fehler=Fund%20nicht%20gefunden", status_code=303)
    geraet = _geraet_info(treffer.get("asset_id") or asset)
    return templates.TemplateResponse("schwachstellen_eigen.html", {
        "request": request, "kid": kid, "d": treffer, "geraet": geraet})


@router.get("/schwachstellen/fund/{fid}", response_class=HTMLResponse)
def fund_detail(request: Request, fid: str):
    fid = (fid or "").strip()
    try:
        r = client.get(index=INDEX, id=fid)
    except Exception:
        return RedirectResponse(
            "/schwachstellen?fehler=Fund%20nicht%20gefunden", status_code=303)
    d = r["_source"]
    geraet = _geraet_info(d.get("asset_id"))
    return templates.TemplateResponse("schwachstellen_fund.html", {
        "request": request, "f": _fund_zeile(d, fid), "d": d,
        "geraet": geraet, "beheben": _beheben(d, geraet)})


@router.get("/schwachstellen/{cve}", response_class=HTMLResponse)
def detail(cve: str, request: Request, tab: str = ""):
    cve = cve.strip().upper()
    query = request.url.query or ""
    werte = dict(parse_qsl(query, keep_blank_values=True))
    geraet = werte.get("geraet") or ""
    geraet_ip = _geraet_ip(geraet) if geraet else ""
    quelle = werte.get("quelle") or ""
    produkt = werte.get("produkt") or ""
    daten = _detail(cve, quelle=quelle, geraet=geraet_ip, produkt=produkt)
    if daten is None:
        if _detail(cve) is not None:
            return RedirectResponse(
                "/schwachstellen?fehler=Keine+Funde+fuer+diesen+Filter",
                status_code=303)
        return RedirectResponse(
            "/schwachstellen?fehler=" + "CVE%20nicht%20gefunden", status_code=303)
    hat_hintergrund = bool(daten["kev"] or daten["cisa_da"]
                           or daten["beschreibung"])
    erlaubt = {"loesung", "geraete", "funde"}
    if hat_hintergrund:
        erlaubt.add("hintergrund")
    if tab not in erlaubt:
        tab = "loesung" if daten["loesungen"] else "geraete"
    von = werte.get("von") or ""
    if von:
        name = von
        for g in daten.get("geraete_zeilen") or []:
            if str(g.get("ip")) == str(von):
                name = g.get("name") or von
                break
        zurueck = f"/assets/{quote(str(von), safe='')}?tab=schwachstellen"
        zurueck_text = i18n.t("cve.back_to", name=name)
    else:
        zurueck = _rueckweg(query)
        zurueck_text = i18n.t("cve.back")
    teile = []
    if geraet:
        teile.append(i18n.t("cve.filter.device", v=geraet))
    if produkt:
        teile.append(i18n.t("cve.filter.product", v=produkt))
    if quelle:
        teile.append(i18n.t("cve.filter.source", v=quelle))
    # „alle zeigen" entfernt die fachlichen Filter, behält den Reiter.
    rest = [(k, v) for k, v in parse_qsl(query, keep_blank_values=True)
            if k not in ("geraet", "produkt", "quelle")]
    if rest:
        rest_qs = urlencode(rest)
        filter_reset = f"/schwachstellen/{quote(cve, safe='')}?{rest_qs}"
    else:
        filter_reset = f"/schwachstellen/{quote(cve, safe='')}"
    return templates.TemplateResponse("schwachstellen_cve.html", {
        "request": request, "c": daten,
        "zurueck": zurueck, "zurueck_text": zurueck_text, "tab": tab,
        "tab_links": _tab_links(cve, query, hat_hintergrund),
        "filter_hinweis": "gefiltert auf " + " · ".join(teile) if teile else "",
        "filter_reset": filter_reset,
    })
