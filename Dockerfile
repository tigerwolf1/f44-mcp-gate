FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8010 \
    F44_SQLITE_PATH=/app/data/f44_v3.sqlite3

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY f44 /app/f44
COPY gate_server.py index.html f44_prism_logo.svg f44_hero_gates.jpg f44_tile_bg.jpg f44_og_card.jpg f44_demo_reel.mp4 favicon.ico README.md LICENSE TERMS_OF_SERVICE.md PRIVACY_POLICY.md /app/

RUN adduser --disabled-password --gecos "" f44user \
    && mkdir -p /app/data \
    && chown -R f44user:f44user /app

USER f44user

EXPOSE 8010

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import os, urllib.request; port = os.environ.get('PORT', '8010'); urllib.request.urlopen(f'http://127.0.0.1:{port}/api/v1/health', timeout=4).read()"

CMD ["sh", "-c", "python3 -m uvicorn gate_server:app --host 0.0.0.0 --port ${PORT:-8010}"]
