FROM python:3.12-slim
WORKDIR /app
# Der Commit gehoert in das Bild, nicht in eine Datei, die beim

# Update daneben liegt.
#
# GEMESSEN: `ui/COMMIT` schreibt aktualisieren.sh beim Update, und
# `COPY . /app/` nimmt sie mit. Das heisst: das Bild traegt den Commit,
# der zum BETRIEB des Hosts passte, nicht den, aus dem es gebaut wurde.
# Wer ein Bild aus einem anderen Stand baut, sieht trotzdem die alte
# Nummer — die Datei ist aelter als der Build.
#
# Also beim Bau setzen: docker compose build --build-arg NGHLS_COMMIT=…
# Das Make-Ziel/compose unten reicht das durch.
ARG NGHLS_COMMIT=""
ENV NGHLS_COMMIT=$NGHLS_COMMIT
# httpx: fastapi.testclient braucht es.

RUN pip install --no-cache-dir fastapi==0.115.* uvicorn==0.32.* jinja2 opensearch-py requests python-multipart httpx
# Alle Python-Dateien auf einmal: einzelne COPY-Zeilen haben zweimal gefehlt
# (domain_utils.py, settings.py) und den Rebuild stillschweigend kaputtgemacht.
# COPY . /app/ nimmt auch scan_targets.yaml mit — die UI prueft
# dieselbe Erlaubnisliste wie der Scanner (Befund C).
# der Baukontext ist jetzt das Repo (compose). Kopiert wird, was

# die UI braucht - `ui/` selbst und die zwei gemeinsamen Module, die
# `einrichtung.py` importiert. Ohne `fritzbox` brach die Fritzbox-Pruefung
# im Assistenten mit ModuleNotFoundError ab.
COPY ui/ /app/
COPY kern/ /app/kern
COPY dienste/discovery/fritzbox.py /app/fritzbox.py
# unifi_namen.py fehlte im Bild - "No module named 'unifi_namen'".

COPY dienste/discovery/unifi_namen.py /app/unifi_namen.py
# unifi_namen.anreichern importiert `geraete._besserer_name` — ohne

# dieses Modul brach die sofortige Uebernahme nach dem Speichern ab.
COPY dienste/discovery/geraete.py /app/geraete.py
# pbs.py fehlte im Bild — „Testen und speichern" bei der Quelle

# meldete für jede Eingabe „PBS-Modul nicht ladbar: No module named 'pbs'".
COPY dienste/discovery/pbs.py /app/pbs.py
COPY dienste/collector/pbs_alarme.py /app/pbs_alarme.py
COPY dienste/collector/eigene-regeln-vorgabe.yaml /app/eigene-regeln-vorgabe.yaml
COPY agent/maskierung.py /app/maskierung.py
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=8s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://localhost:8080/healthz',timeout=6).status==200 else 1)"
CMD ["uvicorn","main:app","--host","0.0.0.0","--port","8080","--log-level","warning"]
