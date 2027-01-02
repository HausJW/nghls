# Kein Docker-SDK: der Socket wird mit dem Standardmodul gelesen.
FROM python:3.12-slim

WORKDIR /app
COPY waechter.py /app/waechter.py

# Absichtlich root: der Docker-Socket ist root:docker. Ein eigener Nutzer
# muesste erst in die Gruppe — und die GID ist auf jeder Maschine anders.
CMD ["python", "-u", "/app/waechter.py"]
