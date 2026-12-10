FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -r appuser && useradd -r -g appuser -s /usr/sbin/nologin appuser \
    && mkdir -p /data /etc/objstore && chown appuser:appuser /data

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY store.py .
COPY zones.json seed.json /etc/objstore/

USER appuser
EXPOSE 9000
CMD ["uvicorn", "store:app", "--host", "0.0.0.0", "--port", "9000", "--no-server-header"]
