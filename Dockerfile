FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt ./
RUN pip install --no-cache-dir Flask==3.1.3 Werkzeug==3.1.9 cryptography==50.0.2 "requests>=2.32.0"

COPY server.py ./
COPY templates/ ./templates/
COPY static/ ./static/

RUN mkdir -p /app/data
ENV AIRUPI_SYNC_DB=/app/data/airupi_sync.db

EXPOSE 5000
CMD ["python", "-m", "flask", "--app", "server", "run", "--host", "0.0.0.0", "--port", "5000"]
