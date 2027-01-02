FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir opensearch-py
COPY collector.py .
CMD ["python", "-u", "collector.py"]
