FROM python:3.14-slim@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /opt/rdrs

RUN groupadd --gid 1000 rdrs && \
    useradd --uid 1000 --gid 1000 --create-home rdrs

COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY --chown=1000:1000 app ./app
COPY --chown=1000:1000 config.yaml ./config.yaml
COPY --chown=1000:1000 tests ./tests
COPY --chown=1000:1000 pytest.ini ./pytest.ini

RUN mkdir -p data/sandbox data/quarantine logs && \
    chown -R 1000:1000 data logs && \
    chmod 700 data/quarantine

USER 1000:1000

EXPOSE 8000

CMD ["python", "-m", "app.core.file_monitor"]
