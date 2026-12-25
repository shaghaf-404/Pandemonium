# The lab targets: the synthetic applications in red/fixtures/apps, standard
# library only. Build context is red/ (see lab/targets/compose.yaml).
FROM python:3.12-slim
RUN useradd --uid 10002 --no-create-home --shell /usr/sbin/nologin target
WORKDIR /srv/apps
COPY fixtures/apps/ ./
COPY --from=targets sim_ext.py ./
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER target
ENTRYPOINT ["python"]
