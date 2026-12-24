# Build from the repository root: docker compose -f grc/docker-compose.yml up --build
FROM python:3.12-slim

# English OCR is built in. Optional extra packs, e.g. --build-arg OCR_EXTRA_PACKAGES=tesseract-ocr-ara
ARG OCR_EXTRA_PACKAGES=""

RUN apt-get update \
    && apt-get install -y --no-install-recommends poppler-utils tesseract-ocr tesseract-ocr-eng $OCR_EXTRA_PACKAGES \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 grc

WORKDIR /app
COPY grc/requirements.txt grc/requirements.txt
RUN pip install --no-cache-dir -r grc/requirements.txt

# GRC validates against the shared contracts and Red's finding schema.
COPY contracts contracts
COPY red/schemas red/schemas
COPY grc grc
RUN rm -rf grc/.venv grc/var && mkdir -p /data && chown grc /data
# Fail the build if PDF extraction or English OCR is not really available.
RUN python grc/diagnostics.py

USER grc
EXPOSE 8765
HEALTHCHECK --interval=15s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/api/v1/health')"
ENTRYPOINT ["python", "grc/server.py", "--host", "0.0.0.0", "--db", "/data/grc.sqlite3"]
