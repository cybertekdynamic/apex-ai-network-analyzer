FROM python:3.12-slim

LABEL org.opencontainers.image.title="Apex AI Network Analyzer" \
      org.opencontainers.image.description="OPNsense / switch / server / Docker syslog collector with local Ollama triage and a SOC dashboard" \
      org.opencontainers.image.source="https://github.com/cybertekdynamic/apex-ai-network-analyzer"

ENV APP_PORT=18420 \
    SYSLOG_PORT=15514 \
    DATA_DIR=/app/data \
    OLLAMA_URL=http://localhost:11434 \
    OLLAMA_MODEL=hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF:Q4_K_M \
    OLLAMA_NUM_CTX=8192 \
    TZ=America/Chicago

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --disable-pip-version-check -r /app/requirements.txt

# nobody:users (99:100) is the Unraid default owner for bind-mounted appdata
RUN mkdir -p /app/data /app/static && chown 99:100 /app/data

COPY main.py /app/main.py
COPY templates/ /app/templates/
COPY static/ /app/static/

USER 99:100

EXPOSE 18420/tcp 15514/udp
VOLUME ["/app/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-B", "-c", "import os, urllib.request as u; port = int(os.getenv('WEB_PORT') or os.getenv('APP_PORT') or 18420); u.urlopen(f'http://127.0.0.1:{port}/healthz', timeout=4).read()"]

CMD ["sh", "-c", "exec python -B -u -m uvicorn main:app --host 0.0.0.0 --port ${WEB_PORT:-${APP_PORT:-18420}} --workers 1"]
