# TheHub's unit environment, baked once (TheHub #62438). develop's `unit`
# lane spends ~200 s of every run on apt, pip and Postgres before a test
# starts (62416); a pull request's unit run (62722) starts from this instead.
#
# The build context is a TheHub checkout's backend/, not this repository:
#   docker build -f <mykronos>/deploy/images/thehub-ci/Dockerfile <thehub>/backend
# so TheHub's requirements.txt is the one the image carries, and nothing from
# TheHub other than that file is copied in. Nothing secret goes in.
#
# The same environment as develop's unit lane, not more: TheHub's own backend
# base, Debian's postgresql with the pgvector that matches it, nodejs (#358),
# git and build-essential. No PowerShell: the lane has none, so its
# pwsh-gated tests skip there and must skip here too. pip stays, unlike
# ci-tools: 62722 installs a pull request's changed requirements.txt over the
# baked set at run time.
#
# /opt/thehub-ci/requirements.sha256 is what Delivery pins beside the digest
# (`thehub_ci` in deploy/concourse/pipelines/thehub.yml); gate-smoke compares
# develop's requirements.txt with it every night and reports drift to the Hub.
#
# checkov:skip=CKV_DOCKER_2: No HEALTHCHECK: a task image, never a service.
# checkov:skip=CKV_DOCKER_3: Concourse tasks run as root in their container; the run drops to uid 65534 for the tests (62722) and to postgres for the database.
# checkov:skip=CKV_DOCKER_7: The version is BASE_IMAGE, passed pinned by sha256 digest in Delivery's build command.
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
ARG APT_REFRESH=unset
ARG DEBIAN_FRONTEND=noninteractive
RUN echo "apt refresh: ${APT_REFRESH}" \
    && echo 'Acquire::ForceIPv4 "true";' > /etc/apt/apt.conf.d/99force-ipv4 \
    && apt-get update \
    && apt-get -y -o Dpkg::Options::=--force-confold upgrade \
    && apt-get install -y --no-install-recommends \
       git build-essential ca-certificates nodejs postgresql postgresql-contrib \
    && PGVER="$(ls /usr/lib/postgresql | head -1)" \
    && test -n "$PGVER" \
    && apt-get install -y --no-install-recommends "postgresql-${PGVER}-pgvector" \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/thehub-ci
COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir pytest \
    && sha256sum requirements.txt | cut -d' ' -f1 > /opt/thehub-ci/requirements.sha256 \
    && git --version && node --version && python -c "import pytest, sqlalchemy" \
    && echo "requirements.txt sha256 $(cat /opt/thehub-ci/requirements.sha256)"
WORKDIR /
