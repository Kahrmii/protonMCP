# syntax=docker/dockerfile:1
# Proton-Mail-MCP-Server – schlankes Image, läuft ohne Root.

# Basis-Image: python:3.14-slim, per Digest gepinnt (Stand 2026-11-15) – Update siehe README.
# ---------- Build-Stufe: Abhängigkeiten in ein eigenes venv installieren ----------
FROM python@sha256:9aaa474097d094040649f2162a627c0049b408f52138d980916788d80f04802f AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
COPY requirements.lock /tmp/requirements.lock
RUN /opt/venv/bin/pip install --no-compile -r /tmp/requirements.lock

# ---------- Laufzeit-Stufe: nur venv + Quellcode, keine Build-Werkzeuge ----------
FROM python@sha256:9aaa474097d094040649f2162a627c0049b408f52138d980916788d80f04802f
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONPATH=/app/src \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data

# Eigener Benutzer ohne Login-Shell und ohne Home-Rechte; feste UID für vorhersehbare Dateirechte.
RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app \
 && mkdir -p /data && chown app:app /data

COPY --from=build /opt/venv /opt/venv
COPY --chown=root:root src /app/src

USER app
WORKDIR /app
EXPOSE 8765
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8765/health', timeout=4).status == 200 else 1)"]

CMD ["python", "-m", "proton_mcp.server"]
