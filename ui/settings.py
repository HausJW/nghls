""": Konfiguration aus dem Code ziehen.


Zehn Netzwerte standen fest im Code. Ein Fremder mit 192.0.2.0/24 bekam ein System,
das ihm dauerhaft "Internet weg" meldet, weil wan.py alles ausserhalb 10.0.0.0/8 als
extern zaehlte.

Regel: Kein Wert, der von der Umgebung abhaengt, steht im Code. Jeder hat eine
Umgebungsvariable, einen Standard, und der Standard reproduziert das bisherige
Verhalten exakt.

Verwendung:
    import settings
    cidr = settings.get("INTERNAL_CIDR")          # zur Aufrufzeit, nicht beim Import!
    alle = settings.all()                          # fuer die /settings-Seite

Wichtig: NICHT beim Import in eine Modulkonstante lesen. Sonst laesst sich A-148
nicht testen, ohne den Prozess neu zu starten.
"""
import ipaddress
import json
import os
import shutil

# eingebauter Heimnetz-Standard. Der 192.168-Teil steht getrennt,

# damit der oeffentliche Export ihn nicht zu 192.0.2.0.0/16 verunstaltet.
STANDARD_CIDR = ("10.0.0.0/8", "172.16.0.0/12", "192." "168.0.0/16")

# ---- Das Register ------------------------------------------------------------
# Jeder Eintrag: Name, Standard, Typ, Gruppe, Beschreibung, secret?
# Typen: str, cidr, ip, ip_list, prefix_list

SETTINGS = [
    {
        "name": "INTERNAL_CIDR",
        "default": ",".join(STANDARD_CIDR),
        "type": "cidr",
        "group": "Netz",
        "secret": False,
        "help": "Alles ausserhalb dieser Range gilt als extern. "
                "Heimnetz mit 192.0.2.0/24? Dann hier eintragen.",
    },
    {
        "name": "EXPORTER_INTERNAL",
        "default": "",
        "type": "ip_list",
        "group": "Flows",
        "secret": False,
        "help": "Ueberschreiben: interne Flow-Exporteure. Ohne Eintrag aus den "
                "Quellen abgeleitet (IPFIX/softflowd intern, UDM extern). "
                "Mehrere mit Komma trennen.",
        "quelle": "intern",
    },
    {
        "name": "EXPORTER_EXTERNAL",
        "default": "",
        "type": "ip_list",
        "group": "Flows",
        "secret": False,
        "help": "Ueberschreiben: Exporteure mit geroutetem Verkehr. Ohne Eintrag "
                "aus den Quellen abgeleitet (UDM extern, softflowd intern).",
        "quelle": "intern",
    },
    {
        "name": "SOURCE_INTERNAL",
        "default": "",
        "type": "ip",
        "group": "Quellen",
        "secret": False,
        "help": "Rückfall für alte Installationen. Wird sonst aus der "
                "IPFIX-Quelle gelesen.",
    },
    {
        "name": "SOURCE_INTERNAL_LABEL",
        "default": "softflowd",
        "type": "str",
        "group": "Quellen",
        "secret": False,
        "help": "Anzeigename für den produktiven internen Exporteur.",
    },
    {
        "name": "SOURCE_EXTERNAL",
        "default": "",
        "type": "ip",
        "group": "Quellen",
        "secret": False,
        "help": "IP der Firewall, die externen Verkehr exportiert.",
    },
    {
        "name": "INTERNAL_PREFIXES",
        "default": "10.,192.0.2.",
        "type": "prefix_list",
        "group": "Netz",
        "secret": False,
        "help": "Präfixe, die als intern gelten (einfacher Vergleich, für "
                "Peer-Listen). Mehrere mit Komma trennen.",
    },
    {
        "name": "SUPPRESS_ASSETS",
        "default": "",
        "type": "ip_list",
        "group": "Erkennung",
        "secret": False,
        "help": "Assets, die nie einen Alarm auslösen - etwa ein bewusst stillgelegtes "
                "Testgerät. Mehrere mit Komma trennen.",
    },
    # ---- : die restlichen 22 Werte, die bisher direkt per os.getenv gelesen wurden ----

    {
        "name": "OS_HOST",
        "default": "opensearch",
        "type": "str",
        "group": "Speicher",
        "secret": False,
        "help": "Hostname des OpenSearch-Containers (im Compose-Netz, nicht die IP des Hosts).",
    },
    {
        "name": "OS_PORT",
        "default": "9200",
        "type": "int",
        "group": "Speicher",
        "secret": False,
        "help": "Port der OpenSearch-REST-API.",
    },
    {
        "name": "OVERRIDE_DB",
        "default": "/app/data/overrides.db",
        "type": "str",
        "group": "Speicher",
        "secret": False,
        "help": "SQLite-Datei der Rollen-Overrides. Muss im gemounteten data-Verzeichnis liegen, "
                "sonst sind die Overrides beim nächsten Containerwechsel weg.",
    },
    {
        "name": "DISPLAY_TZ",
        "default": "Europe/Berlin",
        "type": "str",
        "group": "System",
        "secret": False,
        "help": "Zeitzone für alle Anzeigen (IANA-Name, z.B. Europe/Berlin). "
                "Muss von ZoneInfo gekannt werden.",
    },
    {
        "name": "STREAM_OK",
        "default": "60",
        "type": "int",
        "group": "Quellen",
        "secret": False,
        "help": "Sekunden ohne neue Daten, bis eine Stream-Quelle auf warn geht.",
    },
    {
        "name": "STREAM_WARN",
        "default": "300",
        "type": "int",
        "group": "Quellen",
        "secret": False,
        "help": "Sekunden ohne neue Daten, bis eine Stream-Quelle auf down geht.",
    },
    {
        "name": "DETECT_INTERVAL_MIN",
        "default": "5",
        "type": "int",
        "group": "Erkennung",
        "secret": False,
        "help": "Minuten zwischen zwei Detektor-Läufen.",
    },
    {
        "name": "DETECT_LOOKBACK_MIN",
        "default": "15",
        "type": "int",
        "group": "Erkennung",
        "secret": False,
        "help": "Minuten, die ein Detektor-Lauf rückwärts betrachtet.",
    },
    {
        "name": "ALERT_MIN_SCORE",
        "default": "20",
        "type": "int",
        "group": "Erkennung",
        "secret": False,
        "help": "Ab diesem Score wird ein Fund ein Alarm; darunter landet er in "
                "ndr-observations. Über 60 alarmiert praktisch nichts mehr.",
    },
    {
        "name": "OBS_RETENTION_DAYS",
        "default": "7",
        "type": "int",
        "group": "Erkennung",
        "secret": False,
        "help": "Aufbewahrung der Beobachtungen in Tagen.",
    },
    {
        "name": "NX_THRESHOLD",
        "default": "50",
        "type": "int",
        "group": "Erkennung",
        "secret": False,
        "help": "NXDOMAIN-Anzahl im Fenster, ab der ein Host auffällt.",
    },
    {
        "name": "NX_HIGH",
        "default": "500",
        "type": "int",
        "group": "Erkennung",
        "secret": False,
        "help": "NXDOMAIN-Anzahl im Fenster für die höchste Stufe. "
                "Muss über NX_THRESHOLD liegen, sonst ist hoch unerreichbar.",
    },
    {
        "name": "PROFILE_MIN_FLOWS",
        "default": "5",
        "type": "int",
        "group": "Erkennung",
        "secret": False,
        "help": "Ab wie vielen Flüssen ein Asset ein Profil bekommt. Darunter bleibt "
                "es „dünn“ und wird nicht bewertet.",
    },
    {
        "name": "PROFILE_PEER_LIMIT",
        "default": "150",
        "type": "int",
        "group": "Erkennung",
        "secret": False,
        "help": "Wie viele Partner je Asset im Profil gespeichert werden.",
    },
    {
        "name": "RISK_THRESHOLD_SERVER",
        "default": "40",
        "type": "int",
        "group": "Risiko",
        "secret": False,
        "help": "Risikoschwelle für Server, Hypervisoren, NAS und Firewalls. "
                "Darunter entsteht kein Alarm.",
    },
    {
        "name": "RISK_THRESHOLD_CLIENT",
        "default": "50",
        "type": "int",
        "group": "Risiko",
        "secret": False,
        "help": "Risikoschwelle für Arbeitsplätze, Notebooks und Mobilgeräte.",
    },
    {
        "name": "RISK_THRESHOLD_IOT",
        "default": "45",
        "type": "int",
        "group": "Risiko",
        "secret": False,
        "help": "Risikoschwelle für Geräte ohne eigenen Nutzer: Kameras, Steckdosen, "
                "Sensoren, Drucker, Wallboxen.",
    },
    {
        "name": "RISK_THRESHOLD_UNKNOWN",
        "default": "60",
        "type": "int",
        "group": "Risiko",
        "secret": False,
        "help": "Risikoschwelle für Geräte ohne bekannte Rolle. Höher, weil ein "
                "unbekanntes Gerät leichter falsch bewertet wird.",
    },
    {
        "name": "ASSISTANT_BASE_URL",
        "default": "",
        "type": "str",
        "group": "Assistent",
        "secret": False,
        "help": "OpenAI-kompatible Basis des Modellservers (Ollama). Der Assistent holt "
                "die Modellliste zur Laufzeit von hier.",
        "quelle": "assistent",
    },
    {
        "name": "ASSISTANT_MODEL",
        "default": "",
        "type": "str",
        "group": "Assistent",
        "secret": False,
        "help": "Modellname. Leer = Regelmodus. Ein Name mit \":cloud\" wird ohne "
                "Freigabe abgelehnt und die Antwort kommt aus den Werkzeugen.",
        "quelle": "assistent",
    },
    {
        "name": "ASSISTANT_API_KEY",
        "default": "",
        "type": "str",
        "group": "Assistent",
        "secret": True,
        "status_only": True,
        "help": "Schlüssel für OpenAI-kompatible Anbieter (OpenAI, Anthropic, "
                "eigener Server). Wird als Authorization: Bearer mitgeschickt. "
                "Leer = kein Schlüssel.",
        "quelle": "assistent",
    },
    {
        "name": "ASSISTANT_ALLOW_CLOUD",
        "default": "false",
        "type": "str",
        "group": "Assistent",
        "secret": False,
        "help": "true = auch Cloud-Modelle sind erlaubt. Jeder Prompt verlässt dann "
                "das Haus - ohne Freigabe bleibt das aus.",
        "quelle": "assistent",
    },
    {
        "name": "LEGACY_DETECTOR",
        "default": "false",
        "type": "str",
        "group": "Erkennung",
        "secret": False,
        "help": "true = der alte Detektor läuft zusätzlich zum Regelwerk. Nicht "
                "empfohlen: zwei Erkennungssysteme schreiben zwei Alarmformate.",
        "quelle": "intern",
    },
    {
        "name": "RISK_MAX_POINTS",
        "default": "100",
        "type": "int",
        "group": "Risiko",
        "secret": False,
        "help": "Obergrenze der Risikopunkte je Gerät. Jede Regel ist schon "
                "einzeln gedeckelt; ohne Gesamtdeckel summieren sich viele "
                "Regeln zu Werten weit über 100.",
    },
    {
        "name": "RISK_HALF_LIFE_H",
        "default": "72",
        "type": "int",
        "group": "Risiko",
        "secret": False,
        "help": "Halbwertszeit der Findings in Stunden. Nach dieser Zeit zählt ein "
                "Finding nur noch halb.",
    },
    {
        "name": "RISK_CAP_FACTOR",
        "default": "3",
        "type": "int",
        "group": "Risiko",
        "secret": False,
        "help": "Deckel für das Risikokonto: das Vielfache der Schwelle dieser Rolle. "
                "Verhindert, dass ein Asset den Vergleich dominiert.",
    },
    {
        "name": "NX_WINDOW_MIN",
        "default": "60",
        "type": "int",
        "group": "Erkennung",
        "secret": False,
        "help": "Fenster in Minuten, in dem NXDOMAIN gezählt wird.",
    },
    {
        "name": "BASELINE_INTERVAL_MIN",
        "default": "15",
        "type": "int",
        "group": "Baseline",
        "secret": False,
        "help": "Minuten zwischen zwei Baseline-Berechnungen.",
    },
    {
        "name": "BASELINE_HISTORY_HOUR",
        "default": "0",
        "type": "int",
        "group": "Baseline",
        "secret": False,
        "help": "Stunde (0-23) des täglichen Snapshot in ndr-baseline-history.",
    },
    {
        "name": "BASELINE_HISTORY_MINUTE",
        "default": "5",
        "type": "int",
        "group": "Baseline",
        "secret": False,
        "help": "Minute des täglichen Snapshot.",
    },
    {
        "name": "NVD_API_KEY",
        "default": "",
        "type": "str",
        # NVD bleibt bei den Schwachstellen - dort gehoert es hin,

        # und `tests/test_schluessel_links.py` haelt das fest. Auffindbar
        # wird es ueber die Sprungliste und den sprechenden Namen, nicht
        # durch Umsortieren.
        "group": "Schwachstellen",
        "secret": True,
        "status_only": True,
        # Der Schlüssel gehört zur Quelle CVE-Feed. Die Karte unter

        # Allgemein entfällt; der Wert bleibt hier lesbar (Rückweg offen).
        "quelle": "cve-feed",
        "help": "Ohne Schlüssel 5 Anfragen je 30 s, mit Schlüssel 50. "
                "Leer = ohne Schlüssel.",
        "link": "https://nvd.nist.gov/developers/request-an-api-key",
        "link_text": "Schlüssel anfordern",
    },
    {
        "name": "OTX_API_KEY",
        "default": "",
        "type": "str",
        "group": "Threat Intel",
        "secret": True,
        # Der Schluessel gehoert zur Quelle AlienVault OTX - dort wird

        # er gesetzt und geprueft. Hier bleibt er nur im Register.
        "quelle": "otx",
        "help": "AlienVault-OTX-Schlüssel. Leer = OTX wird nicht abgefragt.",
        "link": "https://otx.alienvault.com/api",
        "link_text": "Schlüssel holen",
    },
    {
        "name": "OTX_TTL_HOURS",
        "default": "24",
        "type": "int",
        # reine Technik mit brauchbarem Standard - gehoert zu den

        # erweiterten Einstellungen, nicht in die offene Liste.
        "group": "Erkennung",
        "secret": False,
        "help": "Stunden, die ein OTX-Ergebnis im Cache bleibt.",
        "quelle": "otx",
    },
    {
        "name": "VT_API_KEY",
        "default": "",
        "type": "str",
        "group": "Threat Intel",
        "secret": True,
        # VirusTotal ist eine Quelle; Schlüssel und Zustand stehen

        # dort zusammen. Die Karte unter Allgemein entfällt.
        "quelle": "virustotal",
        "help": "VirusTotal-Schlüssel. Leer = VirusTotal wird nicht abgefragt.",
        "link": "https://www.virustotal.com/gui/my-apikey",
        "link_text": "Schlüssel holen",
    },
    {
        "name": "VT_MIN_SCORE",
        "default": "20",
        "type": "int",
        "group": "Threat Intel",
        "secret": False,
        "help": "Ab wie vielen VT-Engines ein Treffer als Fund zählt.",
        "quelle": "virustotal",
    },
    {
        "name": "VT_TTL_HOURS",
        "default": "24",
        "type": "int",
        "group": "Threat Intel",
        "secret": False,
        "help": "Stunden, die ein VT-Ergebnis im Cache bleibt.",
        "quelle": "virustotal",
    },
    {
        "name": "TI_CACHE_DB",
        "default": "/app/data/ti-cache.db",
        "type": "str",
        "group": "Threat Intel",
        "secret": False,
        "help": "SQLite-Datei des TI-Caches. Muss im gemounteten data-Verzeichnis liegen.",
    },
    # ---- : Berichte verschicken -----------------------------------------

    # Zugangsdaten (Passwort, Bot-Token) stehen NICHT im Formular und NICHT in
    # settings.json - sie kommen aus der Umgebung (.env). Die Seite zeigt nur
    # "gesetzt" oder "fehlt"; kein Wert, auch keine letzten vier Zeichen.
    {
        "name": "BERICHT_KANAL",
        "default": "kein",
        "type": "str",
        "group": "Berichte",
        "secret": False,
        "help": "Wohin ein Bericht geht: kein, smtp oder telegram. "
                "Ohne Kanal antwortet der Senden-Knopf mit einer Begründung.",
    },
    {
        "name": "SMTP_HOST",
        "default": "",
        "type": "str",
        "group": "Berichte",
        "secret": False,
        "help": "SMTP-Server, z. B. mail.example.org.",
    },
    {
        "name": "SMTP_PORT",
        "default": "587",
        "type": "int",
        "group": "Berichte",
        "secret": False,
        "help": "SMTP-Port. 587 = STARTTLS, 465 = TLS von Anfang an.",
    },
    {
        "name": "SMTP_USER",
        "default": "",
        "type": "str",
        "group": "Berichte",
        "secret": False,
        "help": "SMTP-Benutzer. Leer = keine Anmeldung.",
    },
    {
        "name": "SMTP_PASS",
        "default": "",
        "type": "str",
        "group": "Berichte",
        "secret": True,
        "env_only": True,
        "status_only": True,
        "help": "SMTP-Passwort. Ausschliesslich aus der Umgebung (.env) - "
                "nicht über diese Seite änderbar.",
    },
    {
        "name": "SMTP_FROM",
        "default": "",
        "type": "str",
        "group": "Berichte",
        "secret": False,
        "help": "Absenderadresse. Leer = SMTP_BENUTZER wird verwendet.",
    },
    {
        "name": "SMTP_TO",
        "default": "",
        "type": "str",
        "group": "Berichte",
        "secret": False,
        "help": "Empfänger. Mehrere mit Komma trennen.",
    },
    {
        "name": "SMTP_TLS",
        "default": "true",
        "type": "str",
        "group": "Berichte",
        "secret": False,
        "help": "true = verschlüsselt (STARTTLS ab Port 587, TLS ab Port 465). "
                "false nur in einem abgeschlossenen Netz.",
    },
    {
        "name": "TELEGRAM_TOKEN",
        "default": "",
        "type": "str",
        "group": "Berichte",
        "secret": True,
        "env_only": True,
        "status_only": True,
        "help": "Bot-Token von @BotFather. Ausschliesslich aus der Umgebung (.env).",
    },
    {
        "name": "TELEGRAM_CHAT_ID",
        "default": "",
        "type": "str",
        "group": "Berichte",
        "secret": False,
        "help": "Chat-ID des Empfängers. Der Bot muss dort Mitglied sein.",
    },
]

# ---- Interner Index ----------------------------------------------------------
_BY_NAME = {s["name"]: s for s in SETTINGS}

# ---- Die Datei, die die Oberfläche schreibt ----------------------------------
# Vorrang: Datei -> Umgebung -> Standard. Liegt im gemounteten data-Verzeichnis,
# überlebt also Container-Neustarts und steht in .gitignore.
SETTINGS_FILE = os.getenv("SETTINGS_FILE", "/app/data/settings.json")
BACKUP_FILE = SETTINGS_FILE + ".bak"

# Werte, die ohne Neustart greifen (werden zur Aufrufzeit gelesen). Alles andere
# steht als Modulkonstante im Code und braucht einen Neustart des UI-Containers.
LIVE = {"INTERNAL_CIDR", "INTERNAL_PREFIXES", "EXPORTER_INTERNAL",
        "EXPORTER_EXTERNAL", "SUPPRESS_ASSETS",
        "SOURCE_INTERNAL", "SOURCE_EXTERNAL",
        "SOURCE_INTERNAL_LABEL",
        # werden zur Aufrufzeit gelesen (profiles.detect / risk.rechne)
        "PROFILE_MIN_FLOWS", "RISK_HALF_LIFE_H", "RISK_CAP_FACTOR",
        "RISK_MAX_POINTS",
        # der Versand liest jede Einstellung beim Senden neu

        "BERICHT_KANAL", "SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASS",
        "SMTP_FROM", "SMTP_TO", "SMTP_TLS", "TELEGRAM_TOKEN",
        "TELEGRAM_CHAT_ID"}

_file_cache = {"sig": None, "values": {}}


def needs_restart(name):
    return name not in LIVE


def _file_values():
    """Werte aus settings.json, mit mtime-Cache.

    Eine kaputte Datei ist kein Startabbruch (A-164): sie wird ignoriert, der
    Fehler geloggt, und es gilt Umgebung/Standard. Sonst repariert man eine
    kaputte Einstellung ohne Oberfläche.
    """
    try:
        st = os.stat(SETTINGS_FILE)
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        _file_cache["sig"], _file_cache["values"] = None, {}
        return {}
    if _file_cache["sig"] == sig:
        return _file_cache["values"]
    try:
        with open(SETTINGS_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError("kein JSON-Objekt")
        _file_cache["values"] = {str(k): v for k, v in data.items()
                                 if isinstance(v, (str, int, float, bool))}
    except Exception as e:
        print(f"[settings] {SETTINGS_FILE} unlesbar ({e}) - "
              f"benutze Umgebung/Standard", flush=True)
        _file_cache["values"] = {}
    _file_cache["sig"] = sig
    return _file_cache["values"]


def _read_file_raw():
    try:
        with open(SETTINGS_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_file_raw(data):
    """Sicherung, dann atomar schreiben - nie eine halbe Datei hinterlassen."""
    d = os.path.dirname(SETTINGS_FILE) or "."
    os.makedirs(d, exist_ok=True)
    if os.path.exists(SETTINGS_FILE):
        shutil.copy2(SETTINGS_FILE, BACKUP_FILE)     # A-167
        # die Sicherung traegt dieselben Schluessel.

        try:
            os.chmod(BACKUP_FILE, 0o600)
        except OSError:
            pass
    # GEMESSEN - settings.json stand mit 644 da, und darin

    # NVD_API_KEY, OTX_API_KEY, VT_API_KEY im Klartext. 644 heisst: jeder
    # Benutzer auf der Maschine liest die Schluessel.
    #
    # Die Datei wird mit 600 angelegt (os.open mit 0o600 VOR dem
    # Schreiben - chmod nach dem Schreiben liesse ein Fenster offen).
    tmp = SETTINGS_FILE + ".tmp"
    try:
        if os.path.exists(tmp):
            os.unlink(tmp)
    except OSError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    # Auch die Sicherung ist ein Klartext-Dokument.
    os.replace(tmp, SETTINGS_FILE)
    try:
        os.chmod(SETTINGS_FILE, 0o600)
    except OSError:
        pass
    _file_cache["sig"] = None
    return True


def file_set(name, raw_value):
    """Schreibt einen Wert in settings.json. Typprüfung ist Sache des Aufrufers."""
    # C-9: jede Schreibspur nennen - sonst ist hinterher nicht zu sehen, wer
    # die Produktionsdatei verändert hat.
    print(f"[settings] schreibe {name} -> {SETTINGS_FILE}", flush=True)
    data = _read_file_raw()
    data[name] = raw_value
    _write_file_raw(data)
    return True


def file_clear(name):
    print(f"[settings] entferne {name} aus {SETTINGS_FILE}", flush=True)
    data = _read_file_raw()
    if name in data:
        del data[name]
        _write_file_raw(data)
    return True


def file_value(name):
    """Rohwert aus der Datei (oder None). Nicht typkonvertiert."""
    return _file_values().get(name)


_cidr_geloggt = set()


def _convert(entry, raw):
    """Wandelt den Rohstring in den Zieltyp. Gibt None bei ungueltigem Wert.

    : `cidr` darf mehrere Netze kommagetrennt enthalten. Ungueltige

    Teile werden mit einer Logzeile verworfen, die gueltigen bleiben. Ist
    nichts gueltig, gibt es None - der Aufrufer nimmt dann Umgebung bzw.
    den eingebauten Standard.
    """
    t = entry["type"]
    if raw is None:
        return None
    raw = str(raw).strip()
    if not raw:
        return None
    try:
        if t == "str":
            return raw
        if t == "cidr":
            gueltig, falsch = [], []
            for teil in raw.split(","):
                stueck = teil.strip()
                if not stueck:
                    continue
                try:
                    ipaddress.ip_network(stueck, strict=False)
                    gueltig.append(stueck)
                except ValueError:
                    falsch.append(stueck)
            if falsch:
                schluessel = (entry.get("name"), tuple(falsch))
                if schluessel not in _cidr_geloggt:
                    _cidr_geloggt.add(schluessel)
                    print(f"[settings] {entry.get('name')} enthaelt "
                          f"ungueltige Netzangabe(n) {', '.join(falsch)!r} "
                          f"- verworfen", flush=True)
            return ",".join(gueltig) if gueltig else None
        if t == "ip":
            ipaddress.ip_address(raw)
            return raw
        if t == "ip_list":
            teile = [p.strip() for p in raw.split(",") if p.strip()]
            for p in teile:
                ipaddress.ip_address(p)
            return teile
        if t == "prefix_list":
            return [p.strip() for p in raw.split(",") if p.strip()]
        if t == "int":
            return int(raw)
    except ValueError:
        return None
    return None


def get(name, default=None):
    """Wert aus der Umgebung, sonst Standard. Typgerecht umgewandelt.

    Liest IMMER zur Aufrufzeit - nicht beim Import. Sonst wirkt eine Aenderung
    der Umgebungsvariable erst nach einem Neustart (A-148).
    """
    entry = _BY_NAME.get(name)
    if not entry:
        # Namen außerhalb des Registers (z. B. RULE_<ID>_ENABLED, dynamisch je
        # Regel): nur die Datei kann sie setzen, sonst gilt der Standard.
        fv = _file_values().get(name)
        if fv is not None and str(fv).strip():
            return str(fv)
        return default

    # 1) Datei (von der Oberfläche geschrieben) hat Vorrang
    fv = _file_values().get(name)
    if fv is not None:
        wert = _convert(entry, str(fv))
        if wert is not None:
            return wert
        print(f"[settings] Datei-Wert {name}={fv!r} ungueltig, ignoriere",
              flush=True)

    # 2) Umgebung
    raw_env = os.getenv(name)
    # Leer gesetzt ist wie nicht gesetzt: docker-compose schreibt "${OTX_API_KEY}"
    # bei fehlender Variable als leeren String ins Container-Environment.
    if raw_env is not None and raw_env.strip():
        wert = _convert(entry, raw_env)
        if wert is not None:
            return wert
        # Ungueltige Umgebungsvariable: Standard nehmen, nicht abstuerzen.
        print(f"[settings] {name}={raw_env!r} ungueltig, nehme Standard",
              flush=True)

    wert = _convert(entry, entry["default"])
    if wert is None and entry["type"] == "cidr":
        # Auch ein unbrauchbarer Standard (z. B. im Export

        # verstuemmelt) darf nicht still None werden.
        print(f"[settings] Standard fuer {name} ungueltig - "
              f"eingebauter Bereich {','.join(STANDARD_CIDR)}", flush=True)
        return ",".join(STANDARD_CIDR)
    return wert if wert is not None else default


def source(name):
    """Woher kommt der effektive Wert: 'env' oder 'default'."""
    entry = _BY_NAME.get(name)
    if not entry:
        return "file" if _file_values().get(name) is not None else "default"
    fv = _file_values().get(name)
    if fv is not None and _convert(entry, str(fv)) is not None:
        return "file"
    raw_env = os.getenv(name)
    if raw_env is not None and raw_env.strip() and _convert(entry, raw_env) is not None:
        return "env"
    return "default"


def all():
    """Alle Eintraege mit effektivem Wert und Herkunft - Grundlage fuer /settings."""
    out = []
    for e in SETTINGS:
        out.append({
            "name": e["name"],
            "value": get(e["name"]),
            "default": _convert(e, e["default"]),
            "source": source(e["name"]),
            "type": e["type"],
            "group": e["group"],
            "secret": e["secret"],
            "env_only": e.get("env_only", False),
            "status_only": e.get("status_only", False),
            "help": e["help"],
            "link": e.get("link"),
            "link_text": e.get("link_text"),
            # Einträge, die bei einer Quelle eingerichtet werden.

            "quelle": e.get("quelle"),
        })
    return out


def validate():
    """Prueft alle Werte. Gibt eine Liste von Problemen zurueck (leer = alles gut)."""
    probleme = []
    for e in SETTINGS:
        raw_env = os.getenv(e["name"])
        if raw_env is None:
            continue
        if _convert(e, raw_env) is None:
            probleme.append({
                "name": e["name"],
                "value": raw_env,
                "problem": f"kein gueltiger Wert vom Typ {e['type']}",
            })
    return probleme
