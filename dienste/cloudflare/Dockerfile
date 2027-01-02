# Cloudflare-Connector. Nur Standardbibliothek, kein pip.

FROM python:3.12-slim

RUN useradd -r -u 10001 -m nghls
WORKDIR /app
COPY job.py /app/job.py
USER nghls

CMD ["python", "-u", "job.py"]
