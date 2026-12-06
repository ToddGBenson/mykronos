# TheHub's unit environment, baked once (TheHub #62438). develop's `unit`
# lane spends ~200 s of every run on apt, pip, pwsh and Postgres before a
# test starts (62416); a pull request's unit run (62722) starts from this.
#
# Build it with build.sh beside this file, never by hand: it takes TheHub's
# requirements.txt from git (origin/develop's blob, not a working tree, whose
# line endings a Windows checkout rewrites), builds under TheHub's
# docker-test lock and prints the digest and hash to pin. The context holds
# exactly requirements.txt and test-constraints.txt. Nothing secret goes in.
#
# The same environment as develop's unit lane: TheHub's own backend base,
# Debian's postgresql with the pgvector that matches it, nodejs (#358), git,
# build-essential, and pwsh 7.5.13 by the lane's own version and sha256
# (#62673; a test reads both from thehub.yml). pip stays, unlike ci-tools:
# 62722 installs a pull request's changed requirements.txt at run time.
#
# Baked for the pin review: /opt/thehub-ci/requirements.sha256 (what the
# pipeline pins; gate-smoke compares develop's file with it every night),
# pip-freeze.txt (what TheHub's floors resolved to) and pwsh-version.txt.
#
# Not reproducible, by design: the base image (by digest) and pwsh (by
# version and sha256) are pinned; apt and pip are not. apt upgrades and
# installs whatever Debian serves that day (APT_REFRESH only names the
# refresh), TheHub's requirements.txt is floors, so pip takes the newest
# each allows, and test-constraints.txt pins exact versions without hashes.
# Two builds from the same commits can differ. What makes the image
# immutable is the digest pin alone: Concourse and the compose entry take
# it by digest, never by tag. So a rebuild is a new image to review: read
# its pip-freeze.txt before pinning it (a bad resolve has shipped before).
#
# checkov:skip=CKV_DOCKER_2: No HEALTHCHECK: a task image, never a service.
# checkov:skip=CKV_DOCKER_3: Concourse tasks run as root in their container; the run drops to uid 65534 for the tests (62722) and to postgres for the database.
# checkov:skip=CKV_DOCKER_7: The base is the ARG BASE_IMAGE default above, pinned by sha256 digest; checkov cannot resolve an ARG. build.sh refuses a default that is not digest-pinned and passes it as BASE_IMAGE, and test_thehub_ci_image.py asserts the pinned default.
ARG BASE_IMAGE=python:3.14-slim@sha256:9aaa474097d094040649f2162a627c0049b408f52138d980916788d80f04802f
FROM ${BASE_IMAGE}
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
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
    && ICU="$(apt-cache --names-only search '^libicu[0-9]+$' | cut -d' ' -f1 | sort -V | tail -1)" \
    && test -n "$ICU" \
    && apt-get install -y --no-install-recommends "postgresql-${PGVER}-pgvector" "$ICU" \
    && rm -rf /var/lib/apt/lists/*
ENV POWERSHELL_TELEMETRY_OPTOUT=1 POWERSHELL_UPDATECHECK=Off
RUN PWSH_VERSION=7.5.13 \
    && case "$(dpkg --print-architecture)" in \
         amd64) PWSH_ARCH=x64;   PWSH_SHA256=e9256bfc6ac98fcbec97270e8a986577a7346a587837cc80d30595eef3c2546b ;; \
         arm64) PWSH_ARCH=arm64; PWSH_SHA256=6a556353ccfb0a414b80322334eac29a540a398537d3cf8dcc3ecec9cd8abd66 ;; \
         *) echo "no pinned pwsh ${PWSH_VERSION} for $(dpkg --print-architecture)" >&2; exit 1 ;; \
       esac \
    && TGZ="/tmp/powershell-${PWSH_VERSION}-linux-${PWSH_ARCH}.tar.gz" \
    && python -c 'import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], sys.argv[2])' \
       "https://github.com/PowerShell/PowerShell/releases/download/v${PWSH_VERSION}/${TGZ##*/}" "$TGZ" \
    && echo "${PWSH_SHA256}  ${TGZ}" | sha256sum -c - \
    && mkdir -p /opt/microsoft/powershell/7 \
    && tar -xzf "$TGZ" -C /opt/microsoft/powershell/7 \
    && rm -f "$TGZ" \
    && chmod +x /opt/microsoft/powershell/7/pwsh \
    && ln -s /opt/microsoft/powershell/7/pwsh /usr/local/bin/pwsh \
    && GOT="$(pwsh -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.ToString()')" \
    && test "$GOT" = "$PWSH_VERSION" \
    && mkdir -p /opt/thehub-ci && echo "$GOT" > /opt/thehub-ci/pwsh-version.txt
WORKDIR /opt/thehub-ci
COPY requirements.txt test-constraints.txt ./
RUN if grep -q $'\r' requirements.txt; then echo "requirements.txt has CR line endings: build from git's blob (build.sh), not a Windows working tree" >&2; exit 1; fi \
    && pip install --no-cache-dir -c test-constraints.txt -r requirements.txt \
    && pip check \
    && sha256sum requirements.txt | cut -d' ' -f1 > /opt/thehub-ci/requirements.sha256 \
    && pip freeze --all > /opt/thehub-ci/pip-freeze.txt \
    && git --version && node --version && python -c "import pytest, sqlalchemy" \
    && echo "requirements.txt sha256 $(cat /opt/thehub-ci/requirements.sha256)"
WORKDIR /
