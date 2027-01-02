FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir opensearch-py pyyaml
# Alles auf einmal: einzelne COPY-Zeilen haben schon vier Dateien vergessen
# (domain_utils.py, settings.py, overrides.py, rules/). Das ist der fuenfte Fall.
COPY . /app/
# die hostapd-Formen liegen in discovery/ap_parser.py. Der Build

# sieht nur ./collector — ap_parser.py wird von dortherein verlinkt
# (collector/ap_parser.py ist ein Symlink auf ../discovery/ap_parser.py).

CMD ["python", "-u", "collector.py"]
