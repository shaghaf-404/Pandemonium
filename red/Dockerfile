# syntax=docker/dockerfile:1
#
# Pandemonium Red — container image.
#
# Build context is this directory (red/):
#     docker build -t pandemonium-red:0.1.0 .
#     docker build --target test -t pandemonium-red:test .   # test image
#
# Red is a CLI (`pandemo`), not a server: it makes outbound HTTP calls to
# HexStrike / Ollama / GRC and writes its results under /work/out. The image
# therefore exposes no ports and defines no HEALTHCHECK (there is nothing to
# probe; `pandemo status` is the connectivity check and is run on demand).

ARG PYTHON_VERSION=3.12

# --------------------------------------------------------------------------
# builder: install Red + its optional runtime dependencies into a venv.
# --------------------------------------------------------------------------
FROM python:${PYTHON_VERSION}-slim AS builder

# PyYAML is only needed to read config/allowlist.example.yaml (declared as the
# `yaml` extra in pyproject.toml). Pinned here so image builds are repeatable.
ARG PYYAML_VERSION=6.0.2
# Playwright drives the headless browser that confirms XSS (SRS M04-02).
ARG PLAYWRIGHT_VERSION=1.66.1

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"

WORKDIR /build
COPY pyproject.toml MANIFEST.in README.md ./
COPY pandemonium_red ./pandemonium_red
RUN pip install "pyyaml==${PYYAML_VERSION}" "playwright==${PLAYWRIGHT_VERSION}" .
# Drop the installer from the venv that gets copied into the runtime image.
RUN pip uninstall -y pip setuptools wheel || true

# --------------------------------------------------------------------------
# test: the full pytest suite, run as an unprivileged user.
#       docker build --target test -t pandemonium-red:test . && \
#       docker run --rm pandemonium-red:test
# Not part of the default (runtime) target, so tests never ship in the image.
# --------------------------------------------------------------------------
FROM python:${PYTHON_VERSION}-slim AS test

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --gid 10001 pandemo \
    && useradd --uid 10001 --gid pandemo --no-create-home --shell /usr/sbin/nologin pandemo

WORKDIR /app
COPY pyproject.toml MANIFEST.in README.md ./
COPY pandemonium_red ./pandemonium_red
COPY config ./config
COPY fixtures ./fixtures
COPY schemas ./schemas
COPY tests ./tests
# Editable so ``paths.assets_root()`` resolves to /app in the checkout-style
# deployment tests, exactly as it does with a repository checkout locally.
RUN pip install -e ".[dev]" \
    && mkdir /scratch && chown pandemo:pandemo /scratch

# Source stays root-owned; some tests write ./out, so run from a scratch dir.
WORKDIR /scratch
USER pandemo
ENV PYTEST_ADDOPTS="-p no:cacheprovider"
CMD ["python", "-m", "pytest", "-q", "/app/tests"]

# --------------------------------------------------------------------------
# runtime (default target): no pip, no compilers, non-root.
# --------------------------------------------------------------------------
FROM python:${PYTHON_VERSION}-slim AS runtime

LABEL org.opencontainers.image.title="pandemonium-red" \
      org.opencontainers.image.description="Pandemonium Red (CNC 418) offensive-agent CLI" \
      org.opencontainers.image.source="https://github.com/shaghaf-404/Pandemonium" \
      org.opencontainers.image.licenses="MIT"

ARG APP_UID=10001

RUN groupadd --gid ${APP_UID} pandemo \
    && useradd --uid ${APP_UID} --gid pandemo --no-create-home --shell /usr/sbin/nologin pandemo \
    && mkdir -p /work/out \
    && chown -R pandemo:pandemo /work

COPY --from=builder /opt/venv /opt/venv

# Chromium for `pandemo webcheck --browser`, in the build Playwright expects.
# Playwright's own installer needs libatomic1, which the slim image lacks.
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright
RUN apt-get update \
    && apt-get install -y --no-install-recommends libatomic1 \
    && /opt/venv/bin/playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*

# Runtime assets that live outside the Python package in the repo (see
# pandemonium_red/paths.py). Root-owned and read-only to the app user, so the
# image never depends on files from a developer's checkout.
COPY config   /opt/pandemo-red/config
COPY fixtures /opt/pandemo-red/fixtures
COPY schemas  /opt/pandemo-red/schemas

# The app user has no home directory and the root filesystem is read-only, so
# the browser keeps its throwaway profile in /tmp.
ENV HOME=/tmp \
    PATH="/opt/venv/bin:${PATH}" \
    PANDEMO_ASSETS_DIR=/opt/pandemo-red \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Reports, SARIF, findings and the ledger go to ./out (= /work/out). Mount a
# volume there; everything else in the container can stay read-only.
WORKDIR /work
VOLUME ["/work/out"]
USER pandemo

# `docker run IMAGE <args>` == `pandemo <args>`; override CMD freely.
ENTRYPOINT ["pandemo"]
CMD ["--help"]
