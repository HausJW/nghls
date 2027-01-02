FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir opensearch-py requests
# eigene Module gehoeren ins Image. Einzelne COPY-Zeilen haben

# schon mehrfach eine Datei vergessen — deshalb alle .py auf einmal.
# Baukontext ist jetzt das Repo, damit die beiden Auswerter aus

# collector/ mit ins Bild kommen - sie werden vom Discovery-Takt gerufen.
COPY dienste/discovery/ /app/
COPY dienste/collector/pbs_alarme.py /app/pbs_alarme.py
COPY dienste/collector/ha_namen.py /app/ha_namen.py
COPY ui/exporter.py /app/exporter.py
COPY ui/settings.py /app/settings.py
# -2: GEMESSEN - `oui.csv` liegt DIREKT in discovery/, also

# bringt `COPY . /app/` sie schon mit. Die zweite Zeile kopierte
# aus `oui/oui.csv` - dieses Verzeichnis gibt es nicht (die Datei
# heisst discovery/oui.csv), und der Build brach ab.
CMD ["python", "-u", "discovery.py"]
