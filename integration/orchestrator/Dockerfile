# E08 orchestrator image. Build from the repository root:
#   docker build -f integration/orchestrator/Dockerfile -t pandemonium-orchestrator .
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PANDEMONIUM_REPO_ROOT=/app

WORKDIR /app
COPY contracts /app/contracts
COPY red /app/red
COPY integration/orchestrator /app/integration/orchestrator
COPY integration/orchestrator/tests/fixtures/demo-rounds.json /app/demo/demo-rounds.json

RUN python -m pip install --no-cache-dir /app/red /app/integration/orchestrator

FROM base AS test
COPY grc /app/grc
RUN python -m pip install --no-cache-dir "pytest>=7"
WORKDIR /app/integration/orchestrator
ENTRYPOINT []
CMD ["python", "-m", "pytest", "-q", "tests"]

FROM base AS runtime
WORKDIR /work
ENTRYPOINT ["pandemo-orchestrate"]
CMD ["run", "--help"]
