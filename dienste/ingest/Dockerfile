FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir fastapi==0.115.* uvicorn==0.32.* opensearch-py pyyaml
# COPY . /app/ — einzelne COPY-Zeilen haben schon fuenfmal eine Datei vergessen.
COPY . /app/
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=8s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://localhost:8090/health',timeout=6).status==200 else 1)"
CMD ["python", "ingest.py"]
