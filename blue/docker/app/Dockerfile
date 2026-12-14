# Blue AI/SOAR services: console (approval UI), case watcher, triage, ML, GRC link.
# Built from blue/ by docker-compose.yml (profile soc). State lives in the
# mounted ./var, so the same models, cases and audit log are used inside and
# outside Docker.
# The full python image already has libgomp (XGBoost) and curl, so no apt step.
FROM python:3.12-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 TZ=UTC

RUN useradd --create-home --uid 1000 blue

WORKDIR /app
COPY pyproject.toml README.md ./
COPY pandemonium_blue ./pandemonium_blue
# Editable install: the package finds configs/, schemas/ and var/ next to it under /app.
RUN pip install -e ".[soar,soar-lab,ml,schema]"
COPY configs ./configs
COPY schemas ./schemas
COPY experiments ./experiments
RUN mkdir -p /app/var && chown -R blue:blue /app/var

USER blue
ENTRYPOINT ["pandemonium-blue"]
CMD ["--help"]
