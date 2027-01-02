# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""" B: Sicherheitsbild eines Linux-Rechners.


Was hier drin steht und warum:

    ssh_autorisiert  wer darf ohne Passwort rein - der wichtigste Punkt
    sshd_config      die vier Einstellungen, die zaehlen
    sudoers          welche Dateien es gibt (Hash, nicht Inhalt)
    gruppen          wer ist in sudo/docker/adm - docker ist root
    konten           welche Konten existieren, gesperrt oder nicht
    dienste_aktiv    was beim Start laeuft
    timer            was periodisch laeuft
    cron             was cron ausfuehrt

Was hier NICHT drin steht: Dateiinhalte, private Schluessel, Passwoerter.
Fingerprints statt Schluesselmaterial - ein Fingerprint beweist, dass ein
Schluessel da ist, ohne ihn zu verraten.
"""
import base64
import hashlib
import os
import pwd
import re
import subprocess

MAX_BYTES = 100 * 1024


def _rufe(befehl, timeout=20):
    try:
        r = subprocess.run(befehl, capture_output=True, text=True,
                           timeout=timeout)
        return r.stdout if r.returncode == 0 else None
    except Exception:
        return None


def _sha256_datei(pfad):
    try:
        with open(pfad, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except Exception:
        return None


def _fingerprint(zeile):
    """Aus einer authorized_keys-Zeile den SHA256-Fingerprint.

    SSH-Fingerprints sind standardisiert: SHA256 des Blobs, base64 ohne
    Padding. Wer das selbst rechnet, muss es richtig machen - deshalb hier
    dieselbe Rechnung wie `ssh-keygen -lf`.
    """
    teile = zeile.split()
    if len(teile) < 2:
        return None
    try:
        blob = base64.b64decode(teile[1])
        h = hashlib.sha256(blob).digest()
        return "SHA256:" + base64.b64encode(h).decode().rstrip("=")
    except Exception:
        return None


def hole_ssh_autorisiert():
    """Wer hat Schluessel hinterlegt, und welche?

    /etc/ssh/authorized_keys.d/* gehoert dazu (Debian liest es, wenn
    AuthorizedKeysFile es nennt) - gemessen auf .117 steht es in der
    sshd_config. Wer nur ~/.ssh/authorized_keys liest, uebersieht die
    Haelfte.
    """
    out = []
    pfade = []

    # alle Benutzer
    try:
        for p in pwd.getpwall():
            kandidat = os.path.join(p.pw_dir, ".ssh", "authorized_keys")
            if os.path.isfile(kandidat):
                pfade.append((p.pw_name, kandidat))
    except Exception:
        pass

    # zentrale Ablage
    zentral = "/etc/ssh/authorized_keys.d"
    if os.path.isdir(zentral):
        for name in sorted(os.listdir(zentral)):
            pfad = os.path.join(zentral, name)
            if os.path.isfile(pfad):
                pfade.append((name, pfad))

    # root hat oft /root/.ssh/authorized_keys - ist in der Liste oben
    for user, pfad in pfade:
        eintraege = []
        zeilen_gesamt = 0
        ungelesen = 0
        try:
            with open(pfad, encoding="utf-8", errors="replace") as f:
                for zeile in f:
                    zeile = zeile.strip()
                    if not zeile or zeile.startswith("#"):
                        continue
                    zeilen_gesamt += 1
                    # -8: GEMESSEN - nur Zeilen, die DIREKT mit

                    # ssh-/ecdsa-/sk- beginnen, galten als Schluessel.
                    # Eintraege mit Optionen davor
                    # (`from="10.0.0.0/8",no-pty ssh-rsa AAAA...`) fielen
                    # durch, obwohl sie in authorized_keys stehen und
                    # benutzt werden.
                    #
                    # Jetzt: Felder zerlegen und den Schluesseltyp irgendwo
                    # in den Feldern suchen. Ein Schluesseltyp ist ein
                    # bekanntes Praefix, gefolgt von einer Base64-Zeile.
                    felder = zeile.split()
                    typ_i = None
                    SCHLUESSEL_TYPEN = ("ssh-rsa", "ssh-ed25519", "ssh-dss",
                                        "ecdsa-sha2-", "sk-ssh-",
                                        "sk-ecdsa-", "ssh-xmss")
                    for i, f in enumerate(felder):
                        if f.startswith(SCHLUESSEL_TYPEN) and i + 1 < len(felder):
                            typ_i = i
                            break
                    if typ_i is None:
                        # Auflage 4: eine Zeile, die kein Schluessel

                        # ist, verschwindet nicht still. Sie wird gezaehlt.
                        ungelesen += 1
                        continue
                    # Alles ab dem Typ ist der Schluessel selbst; Optionen
                    # davor gehoeren nicht dazu.
                    schluessel_zeile = " ".join(felder[typ_i:])
                    fp = _fingerprint(schluessel_zeile)
                    typ = felder[typ_i]
                    kommentar = " ".join(felder[typ_i + 2:])[:60]
                    if fp:
                        eintraege.append({"fingerprint": fp, "typ": typ,
                                          "kommentar": kommentar})
        except Exception:
            continue
        if eintraege:
            # -7: GEMESSEN - `schluessel` stand ZWEIMAL im Dict: erst

            # als Zahl (len), dann als Liste. Der erste Wert war still
            # verloren, und wer das Feld las, konnte nicht wissen, ob er
            # eine Zahl oder eine Liste bekommt.
            # Jetzt: `schluessel` ist immer die Liste, `anzahl` die Zahl.
            eintraege.sort(key=lambda e: e.get("fingerprint") or "")
            out.append({"user": user, "datei": pfad,
                        "zeilen": zeilen_gesamt,
                        "ungelesen": ungelesen,
                        "anzahl": len(eintraege),
                        "fingerprints": [e["fingerprint"] for e in eintraege][:20],
                        "schluessel": eintraege[:20],
                        "sha256": _sha256_datei(pfad)})
    return out


def hole_sshd_config():
    """Die Einstellungen, die eine Fernanmeldung gefaehrlich machen.

    Auflage 3: `sshd -T` ist die Wahrheit, nicht die Datei. Es loest

    Includes, Match-Bloecke und Vorgaben auf - und kennt Felder, die nicht
    in der Datei stehen (`permitemptypasswords`, `pubkeyauthentication`).
    Die Datei wird trotzdem gelesen: der Hash sagt, ob jemand sie geaendert
    hat.
    """
    werte = {}

    # 1. Die aufgeloeste Konfiguration
    roh = _rufe(["sshd", "-T"], timeout=15)
    if roh:
        for zeile in roh.splitlines():
            teile = zeile.split(None, 1)
            if len(teile) == 2:
                werte[teile[0].lower()] = teile[1].strip()
        if werte:
            return {
                "permit_root_login": werte.get("permitrootlogin"),
                "password_authentication": werte.get("passwordauthentication"),
                "pubkey_authentication": werte.get("pubkeyauthentication"),
                "allow_users": werte.get("allowusers"),
                "permit_empty_passwords": werte.get("permitemptypasswords"),
                "sha256": _sha256_datei("/etc/ssh/sshd_config"),
                "quelle": "sshd -T",
            }

    # 2. Rueckfall: die Datei
    werte = {}
    schluessel = ("permitrootlogin", "passwordauthentication",
                  "pubkeyauthentication", "allowusers", "permitemptypasswords")
    try:
        with open("/etc/ssh/sshd_config", encoding="utf-8",
                  errors="replace") as f:
            for zeile in f:
                z = zeile.split("#", 1)[0].strip()
                if not z:
                    continue
                teile = z.split(None, 1)
                if len(teile) < 2:
                    continue
                k = teile[0].lower()
                if k in schluessel:
                    # letzter gewinnt - so liest sshd es auch
                    werte[k] = teile[1].strip()
    except Exception:
        pass
    return {
        "permit_root_login": werte.get("permitrootlogin"),
        "password_authentication": werte.get("passwordauthentication"),
        "pubkey_authentication": werte.get("pubkeyauthentication"),
        "allow_users": werte.get("allowusers"),
        "permit_empty_passwords": werte.get("permitemptypasswords"),
        "sha256": _sha256_datei("/etc/ssh/sshd_config"),
        "quelle": "datei (sshd -T nicht lesbar)",
    }


def hole_sudoers():
    """Welche sudoers-Dateien es gibt - Hash, nicht Inhalt."""
    out = []
    pfade = ["/etc/sudoers"]
    d = "/etc/sudoers.d"
    if os.path.isdir(d):
        for name in sorted(os.listdir(d)):
            if name.startswith(".") or name.endswith("~"):
                continue
            pfade.append(os.path.join(d, name))
    for p in pfade:
        if os.path.isfile(p):
            h = _sha256_datei(p)
            if h:
                out.append({"datei": p, "sha256": h})
    return out


def hole_gruppen():
    """Wer ist in den Gruppen, die Rechte geben.

    docker ist der wichtigste: wer in `docker` ist, ist root - ohne sudo
    und ohne Passwort.
    """
    out = {}
    for name in ("sudo", "wheel", "docker", "adm", "systemd-journal", "lxd"):
        roh = _rufe(["getent", "group", name])
        if not roh:
            continue
        teile = roh.strip().split(":")
        if len(teile) >= 4:
            mitglieder = [m for m in teile[3].split(",") if m]
            out[name] = mitglieder
    return out


def letzte_anmeldung(benutzer):
    """Wann war dieser Benutzer zuletzt angemeldet?

    Auflage 2: `lastlog` und `last` fehlen auf.117 (util-linux ohne

    die Extras). Zwei Quellen bleiben:

      wtmp     die Datei existiert, aber der Zeitstempel steht bei Offset
               340, nicht 332 - gemessen: bei 332 eine 0, bei 340 die Zeit.
      journal  "Accepted publickey for <user>" - genauer, weil es die
               aktuelle Sitzung kennt

    Reihenfolge: journal zuerst (aktueller), wtmp als Rueckfall.
    """
    # 1. Journal
    try:
        import json as _j
        r = subprocess.run(
            ["journalctl", "_COMM=sshd-session", "--since", "-30d",
             "-o", "json", "--no-pager", "-q"],
            capture_output=True, text=True, timeout=25)
        letzte = None
        for zeile in r.stdout.splitlines():
            try:
                e = _j.loads(zeile)
            except Exception:
                continue
            msg = str(e.get("MESSAGE") or "")
            if not msg.startswith("Accepted "):
                continue
            if f" for {benutzer} " not in msg:
                continue
            ts = e.get("__REALTIME_TIMESTAMP")
            if ts:
                from datetime import datetime, timezone
                letzte = datetime.fromtimestamp(
                    int(ts) / 1e6, timezone.utc).strftime("%Y-%m-%d %H:%M")
        if letzte:
            return letzte, "journal"
    except Exception:
        pass

    # 2. wtmp
    try:
        import struct
        import time
        with open("/var/log/wtmp", "rb") as f:
            daten = f.read()
        satz_groesse = 384
        n = len(daten) // satz_groesse
        for i in range(n - 1, max(-1, n - 20001), -1):
            satz = daten[i * satz_groesse:(i + 1) * satz_groesse]
            if len(satz) < satz_groesse:
                continue
            if struct.unpack_from("<h", satz, 0)[0] != 7:
                continue
            user = satz[44:76].split(b"\x00", 1)[0].decode(
                "utf-8", "replace")
            if user != benutzer:
                continue
            for off in (340, 332):
                try:
                    ts = struct.unpack_from("<i", satz, off)[0]
                except Exception:
                    continue
                if 946684800 < ts < 4102444800:
                    return (time.strftime("%Y-%m-%d %H:%M",
                                          time.localtime(ts)), "wtmp")
    except Exception:
        pass

    return None, None


def hole_konten():
    """Menschen und Systemkonten getrennt.

    Regel: UID < 1000 oder >= 65534 Systemkonto; eine Shell, die auf
    nologin/false endet, ist gesperrt.
    """
    konten = []
    try:
        for p in pwd.getpwall():
            gesperrt = p.pw_shell.endswith(("nologin", "false", "/sync"))
            system = p.pw_uid < 1000 or p.pw_uid >= 65534
            if system and gesperrt:
                continue          # reine Systemkonten ohne Login
            letzte, quelle_anm = letzte_anmeldung(p.pw_name)
            konten.append({
                "name": p.pw_name, "uid": p.pw_uid, "shell": p.pw_shell,
                "home": p.pw_dir, "gesperrt": gesperrt,
                "letzte_anmeldung": letzte,
                "anmeldung_quelle": quelle_anm,
            })
    except Exception:
        pass
    return konten[:100]


def hole_dienste():
    """Was beim Start laeuft. enabled, nicht running."""
    roh = _rufe(["systemctl", "list-unit-files", "--state=enabled",
                 "--type=service", "--no-pager", "--no-legend", "-q"],
                timeout=25)
    out = []
    if not roh:
        return out
    for zeile in roh.splitlines():
        teile = zeile.split()
        if len(teile) >= 2:
            out.append({"unit": teile[0], "zustand": teile[1]})
    return out[:200]


def hole_timer():
    roh = _rufe(["systemctl", "list-timers", "--all", "--no-pager",
                 "--no-legend", "-q"], timeout=20)
    out = []
    if not roh:
        return out
    for zeile in roh.splitlines():
        teile = zeile.split()
        if len(teile) >= 2:
            out.append({"unit": teile[-1],
                        "naechster_lauf": " ".join(teile[0:3])[:40]})
    return out[:100]


def hole_cron():
    """/etc/cron.* und crontab je Benutzer. Keine Skriptinhalte."""
    out = []

    # /etc/crontab und /etc/cron.d/*
    pfade = ["/etc/crontab"]
    for d in ("/etc/cron.d",):
        if os.path.isdir(d):
            for n in sorted(os.listdir(d)):
                pfade.append(os.path.join(d, n))
    for p in pfade:
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                for zeile in f:
                    z = zeile.strip()
                    if not z or z.startswith("#"):
                        continue
                    if z.startswith(("SHELL=", "PATH=", "MAILTO=")):
                        continue
                    teile = z.split(None, 6)
                    if len(teile) >= 7:
                        out.append({"quelle": p, "user": teile[5],
                                    "befehl": teile[6][:200]})
        except Exception:
            continue

    # crontab je Benutzer - nur die, die einen haben
    try:
        for pw in pwd.getpwall():
            roh = _rufe(["crontab", "-u", pw.pw_name, "-l"], timeout=10)
            if not roh:
                continue
            for zeile in roh.splitlines():
                z = zeile.strip()
                if not z or z.startswith("#") or "=" in z.split(None, 1)[0]:
                    continue
                teile = z.split(None, 5)
                if len(teile) >= 6:
                    out.append({"quelle": f"crontab:{pw.pw_name}",
                                "user": pw.pw_name,
                                "befehl": teile[5][:200]})
    except Exception:
        pass
    return out[:200]


def hole_updates():
    """Offene Aktualisierungen, getrennt nach Sicherheit und normal.

    Quelle: `apt list --upgradable` - es nennt die Herkunft in der letzten
    Spalte. Zeilen mit `security` stammen aus einem Sicherheits-Repo.
    """
    # -6: GEMESSEN - zwei Auswertwege, und der erste warf die

    # richtigen Zeilen weg: `apt-get -s upgrade` SCHREIBT die Updates als
    # "Inst ..." - und genau diese Praefixe standen in der Skip-Liste.
    # Der Ausweichpfad `apt list --upgradable` lief nur, wenn die Ausgabe
    # LEER war. Ergebnis: "0 Updates", obwohl welche anstanden.
    #
    # Jetzt zwei Auswerter, jeder mit seinem Format:
    #   Inst-Zeilen  (apt-get -s upgrade)  -> Paket, Version, [alt]
    #   name/repo   (apt list)             -> Paket, repo, Version
    liste = []

    def _inst_zeilen(roh):
        aus = []
        for zeile in roh.splitlines():
            z = zeile.strip()
            if not z.startswith("Inst "):
                continue
            felder = z.split()
            if len(felder) < 2:
                continue
            paket = felder[1]
            verfuegbar = ""
            installiert = ""
            for i, f in enumerate(felder):
                if f == "[" and i + 1 < len(felder):
                    installiert = felder[i + 1].strip("[]")
                if f == "]" and verfuegbar == "" and i + 1 < len(felder):
                    verfuegbar = felder[i + 1]
            if not verfuegbar:
                # Fallback: letztes Feld, das wie eine Version aussieht.
                for f in reversed(felder):
                    if f[:1].isdigit() and "." in f:
                        verfuegbar = f
                        break
            aus.append({"paket": paket.split("/")[0],
                        "installiert": installiert,
                        "verfuegbar": verfuegbar, "quelle": "", "sicherheit": False})
        return aus

    def _list_zeilen(roh):
        aus = []
        for zeile in roh.splitlines():
            z = zeile.strip()
            if not z or "/" not in z or z.startswith(("Listing", "WARNING",
                                                      "N: ", "Paket")):
                continue
            felder = z.split()
            if len(felder) < 2:
                continue
            name, _, repo = felder[0].partition("/")
            if not name or not repo:
                continue
            installiert = ""
            for i, f in enumerate(felder):
                if f == "from:" and i > 0:
                    installiert = felder[i - 1].strip("[]")
            aus.append({"paket": name, "installiert": installiert,
                        "verfuegbar": felder[1], "quelle": repo[:40],
                        "sicherheit": "security" in repo.lower()})
        return aus

    roh = _rufe(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"],
                timeout=40)
    if roh:
        liste = _inst_zeilen(roh)
    if not liste:
        roh2 = _rufe(["apt", "list", "--upgradable"], timeout=40)
        if roh2:
            liste = _list_zeilen(roh2)
    if not roh and not liste:
        return {"offen": 0, "sicherheit": 0, "liste": [], "stand": None,
                "hinweis": "apt nicht lesbar"}
    for e in liste:
        if not e["quelle"]:
            e["quelle"] = "security" if e["sicherheit"] else "standard"

    sicher = sum(1 for e in liste if e["sicherheit"])
    from datetime import datetime, timezone
    return {
        "offen": len(liste),
        "sicherheit": sicher,
        "liste": liste[:50],
        "stand": datetime.now(timezone.utc).isoformat(),
    }


def baue_sicherheit():
    """Der ganze Abschnitt. Unter 100 KB, sonst gekuerzt."""
    abschnitt = {
        "ssh_autorisiert": hole_ssh_autorisiert(),
        "sshd_config": hole_sshd_config(),
        "sudoers": hole_sudoers(),
        "gruppen": hole_gruppen(),
        "konten": hole_konten(),
        "dienste_aktiv": hole_dienste(),
        "timer": hole_timer(),
        "cron": hole_cron(),
        "updates": hole_updates(),
    }

    roh = len(str(abschnitt))
    if roh > MAX_BYTES:
        # Kuerzen: erst die langen Listen, dann erneut messen.
        for feld, grenze in (("dienste_aktiv", 60), ("cron", 60),
                             ("konten", 40), ("ssh_autorisiert", 10)):
            if isinstance(abschnitt.get(feld), list):
                abschnitt[feld] = abschnitt[feld][:grenze]
        abschnitt["gekuerzt"] = True
        abschnitt["groesse_roh"] = roh
    return abschnitt
