FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN groupadd --gid 10001 renewgate && \
    useradd --uid 10001 --gid renewgate --create-home --shell /usr/sbin/nologin renewgate && \
    mkdir -p /app/storage && chown -R renewgate:renewgate /app

COPY requirements.txt ./
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY --chown=renewgate:renewgate app ./app
COPY --chown=renewgate:renewgate dashboard ./dashboard
COPY --chown=renewgate:renewgate data ./data
COPY --chown=renewgate:renewgate engine ./engine
COPY --chown=renewgate:renewgate integrations ./integrations
COPY --chown=renewgate:renewgate ledger ./ledger
COPY --chown=renewgate:renewgate mcp_server ./mcp_server
COPY --chown=renewgate:renewgate policy ./policy
COPY --chown=renewgate:renewgate scripts ./scripts

USER renewgate

EXPOSE 8000 8501

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8000\")}/healthz', timeout=3)"

CMD ["python", "-c", "import os, uvicorn; uvicorn.run('app.main:app', host='0.0.0.0', port=int(os.environ.get('PORT', '8000')), workers=int(os.environ.get('WEB_CONCURRENCY', '2')))"]
