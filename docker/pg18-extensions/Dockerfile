FROM pgvector/pgvector:pg18

LABEL org.opencontainers.image.source="https://github.com/jaemunpark-source/OS"
LABEL org.opencontainers.image.description="PostgreSQL 18 with pgvector and pg_bigm extensions for OS CI"

ARG PG_BIGM_TAG=v1.2-20261118

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends build-essential ca-certificates curl postgresql-server-dev-18; \
    curl -fsSL "https://github.com/pgbigm/pg_bigm/archive/refs/tags/${PG_BIGM_TAG}.tar.gz" -o /tmp/pg_bigm.tar.gz; \
    mkdir -p /tmp/pg_bigm; \
    tar -xzf /tmp/pg_bigm.tar.gz -C /tmp/pg_bigm --strip-components=1; \
    make -C /tmp/pg_bigm USE_PGXS=1 PG_CONFIG=/usr/lib/postgresql/18/bin/pg_config install; \
    rm -rf /tmp/pg_bigm /tmp/pg_bigm.tar.gz /var/lib/apt/lists/*
