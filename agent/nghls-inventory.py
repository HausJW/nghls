# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 NGHLS
""": Linux-Sammler fuer Inventar - Pakete und lauschende Ports.


    python3 nghls-inventory.py            einmal senden
    python3 nghls-inventory.py --probe    nur anzeigen, nichts senden
    python3 nghls-inventory.py --daemon   alle 24 h

Warum das kein Scan ist: `dpkg-query` liest die Paketdatenbank, `ss` liest
die Socket-Tabelle des Kernels. Beides ist ein Blick in eine Datei, die es
ohnehin gibt. Kein nmap, kein Netzverkehr.

Der wichtige Teil ist die Adresse:
    0.0.0.0:22    -> erreichbar von ueberall
    127.0.0.1:9200 -> nur dieser Rechner
Ohne diese Unterscheidung sieht jeder Rechner nach einem offenen Tor aus.
"""
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

def _um(name, standard=""):
    """Umgebungsvariable lesen, beide Praefixe.

    Nach der Umbenennung NDR -> NGHLS heissen die Schluessel in der
    Env-Datei `NGHLS_*`. Ein Sammler, der nur `NDR_*` liest, bekommt ein
    leeres Token und antwortet mit 401 - gemessen am 15.11.
    """
    for praefix in ("NGHLS_", "NDR_"):
        wert = os.getenv(praefix + name)
        if wert:
            return wert
    return standard


# keine eigene Version. Der Host-Agent ist die Wahrheit und

# uebergibt seine VERSION an `baue_dokument()`. Eine zweite Konstante
# hier ist eine zweite Wahrheit - und die ist immer irgendwann falsch.

# kein Deckel. 800 schnitt mitten im Alphabet ab - gemessen endete

# die Liste auf einem Pi-hole bei `libgphoto2-l10n`, libvpx fehlte komplett.
# Ein Debian-Host hat 1.000-1.500 Pakete; die Liste ist der Beweis, nicht
# ein Auszug.
MAX_PAKETE = 0
MAX_PORTS = 300

# Kein Standard-Endpunkt: das Installationsskript setzt ihn.

STANDARD_ENDPUNKT = ""


def _endpunkt():
    """Umgebung, dann Datei. Ohne beides bleibt der Endpunkt leer."""
    aus_umgebung = os.getenv("NDR_ENDPUNKT", "").strip()
    if aus_umgebung:
        # Der Ereignis-Endpunkt endet auf /ingest/host
        if aus_umgebung.endswith("/ingest/host"):
            return aus_umgebung[:-len("/ingest/host")] + "/ingest/inventory"
        return aus_umgebung
    # Die Pfade waren aus der NDR-Zeit. Der Installer schreibt

    # seit nach /etc/nghls-ingest-env (KEY=VALUE, 0600), und der

    # Agent hat den Endpunkt dort. Gemessen 02.12. auf unbound:
    #   [agent] Inventar-Runde: unknown url type: ''
    # Das Inventar lief ins Leere, waehrend Ereignisse ankamen - die
    # nutzen einen anderen Weg zum Endpunkt.
    for pfad in ("/etc/ndr-endpunkt", "/opt/ndr/nghls-endpunkt.txt",
                 "/opt/nghls/nghls-endpunkt.txt", "/etc/nghls-ingest-env"):
        try:
            with open(pfad) as f:
                roh = f.read()
            wert = ""
            if "=" in roh:
                # ENVDATEI-Form. NGHLS_ENDPUNKT oder NDR_ENDPUNKT.

                for zeile in roh.splitlines():
                    zeile = zeile.strip()
                    if zeile.startswith("#") or "=" not in zeile:
                        continue
                    k, _, v = zeile.partition("=")
                    if k.strip() in ("NGHLS_ENDPUNKT", "NDR_ENDPUNKT",
                                     "ENDPUNKT"):
                        wert = v.strip().strip('"').strip("'")
                        break
            else:
                wert = roh.strip()
            if wert:
                if wert.endswith("/ingest/host"):
                    return wert[:-len("/ingest/host")] + "/ingest/inventory"
                return wert
        except Exception:
            continue
    return STANDARD_ENDPUNKT


ENDPUNKT = _endpunkt()


def _token_lesen():
    """: Welches Token schickt das Inventar?


    ZUERST das Geraete-Token. Nur damit zaehlt der Upload als Kontakt -
    ein Sammel-Token tut das nicht, und ein Geraet kann monatelang
    Inventar schicken und trotzdem als «kein Kontakt» dastehen.

    Rueckfall auf den Sammel-Schluessel nur fuer die Erstinstallation:
    vor dem ersten `/api/agenten/einloesen` gibt es kein Geraete-Token.
    """
    # 1. Die eigene Kennung. Dieselbe Datei wie der Host-Agent.
    for pfad in ("/etc/nghls-geraetetoken", "/etc/ndr-geraetetoken"):
        try:
            with open(pfad, encoding="utf-8") as f:
                t = f.read().strip()
            if t:
                return t, "geraet"
        except Exception:
            continue
    # 2. Was `install.sh` in die env schreibt.
    t = _um("INGEST_TOKEN")
    if t:
        return t, "sammel"
    # 3. Nichts da.
    return "", "fehlt"


TOKEN, TOKEN_ART = _token_lesen()
HOST = _um("HOST") or socket.gethostname()


def hole_sicherheit():
    """ B: Sicherheitsbild. Eigene Datei, eigener Test.


    Fehlt das Modul, laeuft das Inventar weiter - ein Rechner ohne
    Sicherheitsbild ist besser als ein Rechner ohne Inventar.
    """
    try:
        import sicherheit
        return sicherheit.baue_sicherheit()
    except Exception as e:
        print(f"[inventar] Sicherheit: {str(e)[:80]}", flush=True)
        return None


def _eigene_ip():
    """Die Adresse, die der Empfaenger als Absender sieht."""
    try:
        from urllib.parse import urlparse
        teile = urlparse(ENDPUNKT)
        ziel = teile.hostname or "127.0.0.1"
        port = teile.port or 80
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((ziel, port))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        return None


def _rufe(befehl, timeout=30):
    """Befehl ausfuehren, Ausgabe als Text. None bei Fehler."""
    try:
        r = subprocess.run(befehl, capture_output=True, text=True,
                           timeout=timeout)
        if r.returncode != 0:
            return None
        return r.stdout
    except Exception:
        return None


def _parse_apt_policy(text):
    """Ausgabe von `apt-cache policy <pakete>` lesen.

    Rueckgabe: {paketname: (kandidat, kandidat_quelle)}.
    `kandidat` ist None, wenn apt keinen Kandidaten nennt ("(none)").
    `kandidat_quelle` ist der Repository-Eintrag der Kandidatenfassung.
    Steht dort nur `/var/lib/dpkg/status`, wird "dpkg-status" daraus -
    die Fassung ist installiert, aber in keinem Repository mehr.
    """
    aus = {}
    name = None
    kandidat = None
    tabelle = False
    eintraege = []

    def abschliessen():
        if not name:
            return
        k = str(kandidat or "").strip()
        if not k or k == "(none)":
            aus[name] = (None, "")
            return
        quelle = ""
        nur_status = False
        for fassung, quellen in eintraege:
            if fassung != k:
                continue
            for q in quellen:
                if "/var/lib/dpkg/status" in q:
                    nur_status = True
                elif not quelle:
                    quelle = q
            break
        if not quelle and nur_status:
            quelle = "dpkg-status"
        aus[name] = (k, quelle)

    for zeile in (text or "").splitlines():
        if zeile and not zeile[0].isspace():
            if zeile.rstrip().endswith(":"):
                abschliessen()
                name = zeile.rstrip()[:-1].strip()
                kandidat = None
                tabelle = False
                eintraege = []
            continue
        if not name:
            continue
        s = zeile.strip()
        if s.startswith(("Candidate:", "Kandidat:")):
            kandidat = s.split(":", 1)[1].strip()
            continue
        if s.startswith(("Version table:", "Versions-Tabelle:",
                         "Versionstabelle:")):
            tabelle = True
            continue
        if not tabelle or not s or s.startswith(("Installed:",
                                                   "Installiert:")):
            continue
        # Fassungszeile: [*** ]<version> <prioritaet>
        m = re.match(r"^(?:\*\*\*\s+)?(\S+)\s+(-?\d+)"
                     r"(?:\s+\((?:phased|phasenweise)[^)]*\))?$", s)
        if m:
            eintraege.append((m.group(1), []))
            continue
        # Quellzeile: <prioritaet> <quelle...>
        m = re.match(r"^-?\d+\s+(.+)$", s)
        if m and eintraege:
            eintraege[-1][1].append(m.group(1).strip())
    abschliessen()
    return aus


def hole_kandidaten(pakete, timeout=25):
    """Kandidatenfassung je Paket aus apt holen.

    Ein Aufruf fuer viele Namen (Bloecke von 250), damit nicht 1.500
    Prozesse nacheinander laufen. Scheitert ein Block - apt fehlt, Zeit-
    ueberschreitung -, wird er einzeln nachgeholt. Ein Fehler hier darf
    das Inventar nie abbrechen.
    """
    namen = []
    for p in pakete:
        # dpkg schreibt bei Multi-Arch `name:amd64`; apt-cache policy
        # antwortet aber unter `name:` ohne Architektur. Deshalb hier
        # den Architektursuffix abschneiden und beim Zuordnen unten
        # noch einmal ohne Suffix suchen.
        n = str(p.get("name") or "").strip().split(":", 1)[0].strip()
        if n and n not in namen:
            namen.append(n)
    aus = {}
    if not namen:
        return aus
    for i in range(0, len(namen), 250):
        block = namen[i:i + 250]
        roh = _rufe(["env", "LC_ALL=C", "apt-cache", "policy"] + block,
                    timeout=timeout)
        teile = _parse_apt_policy(roh) if roh else {}
        if not teile:
            for n in block:
                r2 = _rufe(["env", "LC_ALL=C", "apt-cache", "policy", n],
                           timeout=10)
                if r2:
                    teile.update(_parse_apt_policy(r2))
        aus.update(teile)
    return aus


def _kandidaten_setzen(pakete, kandidaten):
    """`kandidat` und `kandidat_quelle` an jedem Paket setzen.

    Immer beide Felder: `null`/"" heisst "apt hat nichts gesagt" und ist
    von "kein Kandidat" nicht zu unterscheiden - fuer den Empfaenger ist
    beides dasselbe: keine Empfehlung. Fehlende Felder waeren dagegen
    ein alter Agent, kein fehlender Kandidat.
    """
    for p in pakete:
        name = str(p.get("name") or "")
        k = kandidaten.get(name)
        if not k:
            k = kandidaten.get(name.split(":", 1)[0])
        if k:
            p["kandidat"], p["kandidat_quelle"] = k
        else:
            p["kandidat"] = None
            p["kandidat_quelle"] = ""


def apt_listen_da(pfad="/var/lib/apt/lists"):
    """Sind apt-Paketlisten vor Ort? Ohne sie ist jeder Kandidat nur
    dpkg-status und keine Aussage ueber ein Repository."""
    try:
        for n in os.listdir(pfad):
            if ("Packages" in n or "_Packages" in n) and not n.startswith("lock"):
                return True
    except Exception:
        pass
    return False


def hole_pakete():
    """dpkg zuerst, rpm als Rueckfall.

    Gemessen auf .117: `dpkg-query -W` liefert 'Paket Version' je Zeile,
    getrennt durch Leerzeichen. Versionen enthalten Doppelpunkte
    (1:10.0p2-1) - deshalb nicht an ':' trennen.
    """
    pakete = []

    # Debian/Ubuntu
    # Auflage 6: Quellpaket mitschicken.

    # Der Debian-Tracker ist nach QUELLpaketen geschluesselt. `libssl3t64`
    # ist Binaerpaket von `openssl` - der Tracker kennt nur `openssl`.
    # Gemessen: 56 Treffer ueber Binaername, 142 ueber Quellpaket.
    # nur INSTALLIERTE Pakete. dpkg-query -W liefert auch Reste

    # (`rc` = entfernt, Konfiguration bleibt) und halb Installiertes.
    # Gemessen auf dem pihole: `deb12`-Pakete standen im Inventar, obwohl
    # die Suite laengst trixie war - das waren rc-Reste.
    roh = _rufe(["dpkg-query", "-W",
                 "-f=${binary:Package}\t${source:Package}\t${source:Version}\t"
                 "${Version}\t${db:Status-Abbrev}\t${Priority}\t${Essential}\n"])
    if roh:
        for zeile in roh.splitlines():
            teile = zeile.split("\t")
            if len(teile) < 5:
                continue
            # ii = installiert und konfiguriert. Alles andere raus.
            if teile[4].strip()[:2] != "ii":
                continue
            name, quelle_p, quelle_v, version = (
                teile[0].strip(), teile[1].strip(), teile[2].strip(),
                teile[3].strip())
            if not name:
                continue
            prio = teile[5].strip().lower() if len(teile) > 5 else ""
            ess = (teile[6].strip().lower() in ("yes", "true", "1")
                   if len(teile) > 6 else False)
            eintrag = {"name": name, "version": version, "quelle": "dpkg",
                       "prioritaet": prio or "unknown",
                       "essentiell": ess}
            # source:Package kann eine Version enthalten: "openssl (3.5.1-1)"
            q = quelle_p.split("(")[0].strip()
            if q and q != name:
                eintrag["quelle_paket"] = q
            if quelle_v:
                eintrag["quelle_version"] = quelle_v
            pakete.append(eintrag)
        try:
            kandidaten = hole_kandidaten(pakete)
        except Exception as e:
            print(f"[inventar] apt-cache policy: {str(e)[:80]}", flush=True)
            kandidaten = {}
        _kandidaten_setzen(pakete, kandidaten)
        return pakete, "dpkg"

    # RHEL/Fedora/openSUSE
    roh = _rufe(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"])
    if roh:
        for zeile in roh.splitlines():
            teile = zeile.split("\t")
            if len(teile) < 2:
                continue
            pakete.append({"name": teile[0].strip(),
                           "version": teile[1].strip(), "quelle": "rpm"})
        _kandidaten_setzen(pakete, {})
        return pakete, "rpm"

    return [], None


def hole_ports():
    """ss -tulpn. Fallback: /proc/net/tcp (ohne Prozessnamen).

    Ausgabe von ss:
        udp   UNCONN 0  0   127.0.0.54:53   0.0.0.0:*  users:(("systemd-resolve",pid=1,fd=2))
        tcp   LISTEN 0  4096 0.0.0.0:22     0.0.0.0:*  users:(("sshd",pid=1,fd=3))
    """
    roh = _rufe(["ss", "-tulpn", "-H"])
    ports = []
    if roh is None:
        return _ports_aus_proc()

    for zeile in roh.splitlines():
        teile = zeile.split()
        if len(teile) < 5:
            continue
        proto = teile[0]
        # -9: GEMESSEN - gesucht wurde ein Token mit GENAU einem

        # Doppelpunkt. IPv6-Adressen haben mehrere: `[::]:22` und
        # `[fe80::1]:53` fielen komplett raus, `0.0.0.0:80` blieb.
        #
        # Jetzt: letztes `:` trennt Adresse und Port. Eckige Klammern um
        # die Adresse gehoeren zu IPv6 und werden entfernt.
        lokal = None
        for t in teile:
            if t.startswith("users:"):
                break
            if ":" not in t:
                continue
            # Port muss nach dem letzten Doppelpunkt stehen und eine Zahl
            # sein - das unterscheidet die Adresse vom Rest der Zeile.
            kopf, _, port_k = t.rpartition(":")
            if port_k.isdigit() and kopf:
                lokal = t
                break
        if not lokal:
            continue

        adresse, _, port_s = lokal.rpartition(":")
        adresse = adresse.strip("[]")
        try:
            port = int(port_s)
        except ValueError:
            continue

        prozess = ""
        if "users:" in zeile:
            teil = zeile.split("users:", 1)[1]
            if '(("' in teil:
                prozess = teil.split('(("', 1)[1].split('"', 1)[0]

        # ss haengt die Schnittstelle an ("127.0.0.53%lo") und schreibt bei
        # "alle Adressen" ein "*". Beides ist fuer die Anzeige irrefuehrend:
        # ohne Normalisierung steht dort ein Wert, den niemand deuten kann.
        adresse = adresse.strip("[]").split("%")[0]
        if adresse in ("*", ""):
            adresse = "0.0.0.0" if proto == "tcp" else "0.0.0.0"
        ports.append({"proto": proto, "port": port,
                      "adresse": adresse, "prozess": prozess})
    return ports


def _ports_aus_proc():
    """/proc/net/tcp + udp, wenn ss fehlt. Ohne Prozessnamen."""
    ports = []
    for datei, proto in (("/proc/net/tcp", "tcp"),
                         ("/proc/net/tcp6", "tcp"),
                         ("/proc/net/udp", "udp"),
                         ("/proc/net/udp6", "udp")):
        try:
            with open(datei) as f:
                zeilen = f.readlines()[1:]
        except Exception:
            continue
        for zeile in zeilen:
            teile = zeile.split()
            if len(teile) < 4:
                continue
            # Spalte 1: local_address als HEX:PORT
            lokal = teile[1]
            _, _, port_hex = lokal.partition(":")
            try:
                port = int(port_hex, 16)
            except ValueError:
                continue
            adresse = ""
            if len(teile) > 3 and teile[3] != "0A":   # 0A = LISTEN
                if proto == "tcp":
                    continue
            ports.append({"proto": proto, "port": port,
                          "adresse": adresse, "prozess": ""})
    return ports


def hole_os():
    """Was fuer ein System ist das?"""
    text = ""
    try:
        with open("/etc/os-release") as f:
            for zeile in f:
                if zeile.startswith("PRETTY_NAME="):
                    text = zeile.split("=", 1)[1].strip().strip('"')
                    break
    except Exception:
        pass
    if not text:
        text = f"{sys.platform}"
    return text


def hole_kernel():
    try:
        with open("/proc/sys/kernel/osrelease") as f:
            return f.read().strip()
    except Exception:
        return ""


def hole_mitigations():
    """: CPU-Mitigations lesen - /sys/devices/system/cpu/vulnerabilities/*.


    Eine Datei je Klasse (meltdown, spectre_v1, ...), Inhalt z.B.
    "Mitigation: PTI" oder "Vulnerable: No microcode". Nur lesen, kein
    Kommando, keine Rechte nötig.
    """
    aus = {}
    ordner = "/sys/devices/system/cpu/vulnerabilities"
    try:
        namen = sorted(os.listdir(ordner))
    except Exception:
        return aus
    for n in namen:
        try:
            with open(os.path.join(ordner, n), encoding="utf-8",
                      errors="replace") as f:
                aus[n] = f.read().strip()[:200]
        except Exception:
            continue
    return aus


def baue_dokument(agent_version):
    """Das Inventar-Dokument. `agent_version` ist PFLICHT.

    Kein Default, kein Fallback: fehlt der Parameter, ist das ein
    Programmierfehler und soll laut scheitern (Python wirft TypeError).
    Ein stiller Standardwert waere wieder eine zweite Wahrheit.
    """
    if not agent_version:
        raise ValueError("agent_version fehlt - der Aufrufer muss seine "
                         "VERSION uebergeben")

    pakete, quelle = hole_pakete()
    ports = hole_ports()
    gekuerzt = False

    # Die Gesamtzahl merken, BEVOR gekuerzt wird. Eine Liste, die

    # bei `libgsound0t64` endet und `gekuerzt: false` behauptet, ist
    # schlimmer als eine kurze - man sieht nicht, dass etwas fehlt.
    # Gemessen: 192.0.2.19 hatte 800 Pakete, gekuerzt=False, und
    # `openssl` fehlte in der Softwareliste.
    paket_count_gesamt = len(pakete)
    port_count_gesamt = len(ports)

    if MAX_PAKETE and len(pakete) > MAX_PAKETE:
        pakete = pakete[:MAX_PAKETE]
        gekuerzt = True
    if len(ports) > MAX_PORTS:
        ports = ports[:MAX_PORTS]
        gekuerzt = True

    # die MACs mitsenden, damit die Aufnahme das Geraet erkennt.

    try:
        import importlib.util as _ilu
        _p = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "nghls-host-agent.py")
        _spec = _ilu.spec_from_file_location("_hostagent", _p)
        _mod = _ilu.module_from_spec(_spec)
        _spec.loader.exec_module(_mod)
        macs = _mod.hole_macs()
        uuids = [u for u in [_mod.hole_uuid()] if u]
    except Exception:
        # `uuids` fehlte hier. Scheitert der Import (z. B. wenn

        # baue_dokument einzeln getestet wird), warf die Funktion spaeter
        # UnboundLocalError - statt eine leere Liste zu schicken.
        macs = []
        uuids = []

    # Container: nur lesen, nur wenn Docker laeuft. Ein Host ohne Docker
    # soll nicht mit einem Fehler aufwachen, sondern mit einer leeren Liste.
    try:
        import container as _container
        container = _container.liste()
    except Exception:
        container = []

    doc = {
        "host": HOST,
        "ip": _eigene_ip(),
        "macs": macs,
        "uuids": uuids,
        "os": hole_os(),
        "kernel": hole_kernel(),
        "erfasst_am": datetime.now(timezone.utc).isoformat(),
        "agent_version": agent_version,
        "pakete": pakete,
        "ports": ports,
        "container": container,
        "container_count": len(container),
        "container_laufend": sum(1 for c in container
                                 if c.get("state") == "running"),
        "sicherheit": hole_sicherheit(),
        # CPU-Mitigations, Status und Fund.

        "mitigations": hole_mitigations(),
        "apt_paketlisten": apt_listen_da(),
    }
    # immer beide Zahlen, nicht nur bei Kuerzung. Dann ist

    # `paket_count_gesamt > len(pakete)` die verlaessliche Anzeige fuer
    # "es fehlt etwas", unabhaengig vom Flag.
    doc["paket_count_gesamt"] = paket_count_gesamt
    doc["port_count_gesamt"] = port_count_gesamt
    if gekuerzt:
        doc["gekuerzt"] = True
    return doc, quelle


def sende(doc):
    koerper = json.dumps(doc).encode("utf-8")
    req = urllib.request.Request(ENDPUNKT, data=koerper, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", f"Bearer {TOKEN}")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            a = json.loads(r.read())
            print(f"[inventar] {a.get('pakete')} Pakete, {a.get('ports')} Ports "
                  f"({a.get('ports_offen')} offen) -> gespeichert als "
                  f"{a.get('tag')}", flush=True)
            if a.get("gekuerzt"):
                print("[inventar] gekuerzt (Grenze erreicht)", flush=True)
            return True
    except urllib.error.HTTPError as e:
        print(f"[inventar] HTTP {e.code}: {e.read()[:200]}", flush=True)
        return False
    except Exception as e:
        print(f"[inventar] nicht erreichbar: {str(e)[:100]}", flush=True)
        return False


def _eigene_version():
    """Die Version des Agenten, der daneben liegt.

    Das Inventar hat keine eigene Nummer - es wird mit dem Agenten
    ausgeliefert und traegt dieselbe. Vorher rief `lauf()` die Funktion
    ohne Argument auf und starb mit TypeError: der einzige Weg, das
    Inventar von Hand zu schicken, war damit zu.
    """
    import re as _re
    pfad = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "nghls-host-agent.py")
    try:
        with open(pfad, "r", encoding="utf-8", errors="replace") as f:
            m = _re.search(r'^VERSION\s*=\s*"([^"]+)"', f.read(), _re.M)
        if m:
            return m.group(1)
    except Exception:
        pass
    return os.environ.get("NGHLS_AGENT_VERSION", "unbekannt")


def probe():
    doc, quelle = baue_dokument(_eigene_version())
    print(f"Host:    {doc['host']} ({doc.get('ip')})")
    print(f"System:  {doc['os']}")
    print(f"Kernel:  {doc['kernel']}")
    print(f"Quelle:  {quelle or 'KEINE'}")
    print(f"Pakete:  {len(doc['pakete'])}")
    for p in doc["pakete"][:3]:
        print(f"   {p['name']} {p['version']} "
              f"(Kandidat: {p.get('kandidat') or '-'}"
              f"{', ' + p['kandidat_quelle'] if p.get('kandidat_quelle') else ''}"
              f")")
    print(f"Ports:   {len(doc['ports'])}")
    for p in doc["ports"][:8]:
        lokal = "nur lokal" if _nur_lokal(p["adresse"]) else "erreichbar"
        print(f"   {p['port']}/{p['proto']:4} {p['adresse'] or '(leer)':16} "
              f"{p['prozess'] or '?':14} {lokal}")
    offen = sum(1 for p in doc["ports"] if not _nur_lokal(p["adresse"]))
    print(f"Offen (nicht nur lokal): {offen}")


def _nur_lokal(adresse):
    if not adresse:
        return False
    a = str(adresse).strip("[]")
    if a.startswith(("127.", "::1")):
        return True
    return a in ("localhost",)


def lauf():
    if not TOKEN:
        print("[inventar] NGHLS_INGEST_TOKEN fehlt. Abbruch.", flush=True)
        sys.exit(2)
    doc, _ = baue_dokument(_eigene_version())
    sende(doc)


TAKT_ABHOLEN_S = 60       # so oft fragen wir nach einem Auftrag
TAKT_VOLL_S = 8 * 3600   # so oft melden wir ungefragt Inventar


def _auftrag_holen():
    """: Liegt ein Auftrag fuer uns vor?


    Rueckgabe (jetzt_melden, takt_s). Bei jedem Fehler: (False, None) -
    eine unerreichbare Aufnahme ist kein Grund, den Dienst anzuhalten.
    """
    basis = ENDPUNKT
    # ENDPUNKT ist die Aufnahme-Adresse (".../ingest/host"); der
    # Auftrags-Endpunkt liegt unter derselben Wurzel.
    for suffix in ("/ingest/host", "/ingest/inventory", "/ingest/"):
        if basis.endswith(suffix):
            basis = basis[: -len(suffix)]
            break
    url = basis.rstrip("/") + "/api/agenten/auftrag"
    try:
        req = urllib.request.Request(url, method="GET")
        req.add_header("Authorization", f"Bearer {TOKEN}")
        req.add_header("User-Agent", f"nghls-inventory/{_eigene_version()}")
        with urllib.request.urlopen(req, timeout=20) as r:
            daten = json.loads(r.read().decode() or "{}")
    except Exception as e:
        print(f"[inventar] Auftrag nicht abholbar: {str(e)[:80]}", flush=True)
        return False, None

    jetzt = bool(daten.get("inventar_jetzt"))
    try:
        takt = int(daten.get("inventar_takt_s") or 0)
    except (TypeError, ValueError):
        takt = 0
    if not (10 <= takt <= 3600):
        takt = TAKT_ABHOLEN_S
    aid = daten.get("auftrag_id")
    if jetzt:
        print(f"[inventar] Auftrag {aid}: melde sofort", flush=True)
    return jetzt, takt


def daemon():
    """Beim Start, alle 24 h ungefragt - und alle 60 s auf Auftrag.

    : Der 24-Stunden-Schlaf war das Problem. Ein Auftrag aus der

    Oberflaeche lag bis zu einem Tag ungesehen da.
    """
    if not TOKEN:
        print("[inventar] NGHLS_INGEST_TOKEN fehlt. Abbruch.", flush=True)
        sys.exit(2)

    naechste_vollmeldung = 0.0   # 0 = jetzt sofort
    while True:
        jetzt_ts = time.time()

        # 1. Auftrag abholen (billig: ein GET, kein Inventar)
        sofort, takt = _auftrag_holen()
        if sofort:
            naechste_vollmeldung = 0.0
        takt = takt or TAKT_ABHOLEN_S

        # 2. Melden, wenn faellig
        if jetzt_ts >= naechste_vollmeldung:
            try:
                doc, _ = baue_dokument(_eigene_version())
                sende(doc)
                naechste_vollmeldung = jetzt_ts + TAKT_VOLL_S
            except Exception as e:
                print(f"[inventar] Runde: {str(e)[:100]}", flush=True)
                # Nicht 24 h schweigen: in einer Minute nochmal.
                naechste_vollmeldung = jetzt_ts + 60

        time.sleep(takt)


if __name__ == "__main__" and not ENDPUNKT:
    print("kein Endpunkt gesetzt - install.sh schreibt ihn nach "
          "/etc/ndr-endpunkt", file=sys.stderr)
    sys.exit(2)

if __name__ == "__main__":
    if "--probe" in sys.argv:
        probe()
    elif "--daemon" in sys.argv:
        daemon()
    else:
        lauf()
