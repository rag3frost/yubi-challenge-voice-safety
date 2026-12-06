# Pinned by digest: a moved tag can never change the build.
FROM python:3.12.13-slim-bookworm@sha256:4766d8b510c428e595d74b9cc5bbb2fae8e26316fffb4adc89908d79aacd58a2

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONHASHSEED=0 PYTHONPATH=/app/src \
    PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

# Runtime is pure stdlib; only the test tools are installed, hash-locked from uv.lock.
COPY requirements.lock .
RUN pip install --require-hashes -r requirements.lock

COPY pyproject.toml ./
COPY src ./src
COPY tests ./tests
COPY data ./data

# Code version for the report's provenance block (no .git inside the image).
ARG VOICEGUARD_COMMIT=unknown
ENV VOICEGUARD_COMMIT=$VOICEGUARD_COMMIT

RUN useradd --create-home --uid 10001 app && mkdir -p /app/out && chown app /app/out
USER app

# End-to-end: invariant suite, then generate -> audit -> score -> benchmark -> report.
CMD ["sh", "-c", "python -m pytest -q -p no:cacheprovider && python -m voiceguard run --calls 20000 --out /app/out"]
