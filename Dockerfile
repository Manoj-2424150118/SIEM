# Active Defense Node (webhook_listener.py) — see docker-compose.yml.
FROM python:3.12-slim

# iptables is the Linux enforcement path; the compose service grants
# NET_ADMIN so the container can actually add DROP rules.
RUN apt-get update \
    && apt-get install -y --no-install-recommends iptables \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY webhook_listener.py incident_ledger.py ./

# Ledger + rotating log live on the named volume (see compose), so
# incident history survives `docker compose down`.
ENV SIEM_INCIDENTS_PATH=/data/incidents.jsonl
RUN mkdir -p /data
VOLUME ["/data"]

EXPOSE 5001
CMD ["python", "webhook_listener.py"]
