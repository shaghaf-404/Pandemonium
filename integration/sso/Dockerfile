FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PANDEMONIUM_SSO_HOST=0.0.0.0 \
    PANDEMONIUM_SSO_PORT=8080

WORKDIR /app
COPY pyproject.toml README.md ./
COPY pandemonium_sso ./pandemonium_sso
RUN chmod -R a+rX /app/pandemonium_sso \
    && pip install --no-cache-dir . \
    && useradd --system --uid 10001 --create-home sso

USER sso
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).read()"

CMD ["python", "-m", "pandemonium_sso"]
