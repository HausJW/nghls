FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir opensearch-py requests
# dns_quellen.py gehoert dazu — einzelne COPY-Zeilen haben

# schon mehrfach eine Datei vergessen (collector, ingest, discovery).
COPY . /app/
CMD ["python", "-u", "dns.py"]
