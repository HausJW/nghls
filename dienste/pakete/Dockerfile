FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir opensearch-py

# GEMESSEN - der Baukontext war `./pakete`, und job.py importiert

# `seiten` aus scanner/seiten.py. Die Datei war im Image nicht da:

#     ModuleNotFoundError: No module named 'seiten'
# Der Container startete alle 30 s neu, elf andere liefen.
#
# Jetzt kommt der Kontext aus dem Repo. Kopiert wird trotzdem nur, was
# dieser Dienst braucht - kein `.env`, kein `data/`, keine Tests.
COPY dienste/pakete/ /app/
# Seiten (Katalog-Quellen) - der Import, der fehlte.

COPY dienste/scanner/seiten.py /app/seiten.py
COPY dienste/scanner/haertung.py /app/haertung.py
COPY kern/ /app/kern/

CMD ["python", "job.py", "--daemon"]
