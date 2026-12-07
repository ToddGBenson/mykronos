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
#
# TheHub #63063: three stages, so the shipped image carries only what develop's
# unit lane runs (git, a local postgres with pgvector, node, pwsh, python and
# TheHub's requirements), not what building them needed:
#   wheels  builds every requirement as a wheel, with the toolchain (today all
#           of develop's requirements have cp314 manylinux wheels, so it
#           compiles nothing; the stage keeps the build honest if one stops);
#   node    fetches the official node build pr-gates pins (version and sha256,
#           checked before unpacking; python's tarfile reads the .xz, as the
#           slim base has no xz) and keeps bin/node only: no npm, and no
#           Debian nodejs, libnode or node-undici (#358's tests need node, not
#           Debian's);
#   final   the base, git, postgresql and its pgvector, ICU, pwsh 7.5.13 by
#           the lane's version and sha256 (#62673), and pip installing the
#           wheels offline. No build-essential, binutils, linux-libc-dev,
#           Debian nodejs or postgresql-contrib (uuid-ossp and pgcrypto ship in
#           Debian's postgresql-NN; the smoke test creates all three
#           extensions the migrations need).
# pip stays, unlike ci-tools: 62722 installs a pull request's changed
# requirements.txt at run time. With no compiler here, that install must be
# binary-only (pip --only-binary=:all:), so a requirement with no wheel fails
# by name instead of half-building.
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

# -- wheels: every requirement as a wheel, built with the toolchain ---------------
FROM ${BASE_IMAGE} AS wheels
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG DEBIAN_FRONTEND=noninteractive
RUN echo 'Acquire::ForceIPv4 "true";' > /etc/apt/apt.conf.d/99force-ipv4 \
    && apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY requirements.txt test-constraints.txt ./
RUN if grep -q $'\r' requirements.txt; then echo "requirements.txt has CR line endings: build from git's blob (build.sh), not a Windows working tree" >&2; exit 1; fi \
    && pip wheel --no-cache-dir -c test-constraints.txt -r requirements.txt -w /wheels

# -- node: the official build pr-gates pins, bin/node only -------------------------
FROM ${BASE_IMAGE} AS node
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN NODE_VERSION=24.22.3 \
    && case "$(dpkg --print-architecture)" in \
         amd64) NODE_ARCH=x64;   NODE_SHA256=4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb ;; \
         arm64) NODE_ARCH=arm64; NODE_SHA256=6e51a2ada00f0011cc266f65d98922b403d7ad88f809ca2aa615a5fe1ce6e86c ;; \
         *) echo "no pinned node ${NODE_VERSION} for $(dpkg --print-architecture)" >&2; exit 1 ;; \
       esac \
    && NODE_NAME="node-v${NODE_VERSION}-linux-${NODE_ARCH}" \
    && TXZ="/tmp/${NODE_NAME}.tar.xz" \
    && python -c 'import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], sys.argv[2])' \
       "https://nodejs.org/dist/v${NODE_VERSION}/${NODE_NAME}.tar.xz" "$TXZ" \
    && echo "${NODE_SHA256}  ${TXZ}" | sha256sum -c - \
    && python -c 'import sys, tarfile; t = tarfile.open(sys.argv[1], "r:xz"); t.extract(sys.argv[2] + "/bin/node", "/tmp", filter="data")' \
       "$TXZ" "$NODE_NAME" \
    && install -m 0755 "/tmp/${NODE_NAME}/bin/node" /usr/local/bin/node \
    && test "$(/usr/local/bin/node --version)" = "v${NODE_VERSION}"

# -- final: what the unit lane runs, and nothing it does not -----------------------
FROM ${BASE_IMAGE}
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG APT_REFRESH=unset
ARG DEBIAN_FRONTEND=noninteractive
RUN echo "apt refresh: ${APT_REFRESH}" \
    && echo 'Acquire::ForceIPv4 "true";' > /etc/apt/apt.conf.d/99force-ipv4 \
    && apt-get update \
    && apt-get -y -o Dpkg::Options::=--force-confold upgrade \
    && apt-get install -y --no-install-recommends git ca-certificates postgresql \
    && PGVER="$(ls /usr/lib/postgresql | head -1)" \
    && test -n "$PGVER" \
    && ICU="$(apt-cache --names-only search '^libicu[0-9]+$' | cut -d' ' -f1 | sort -V | tail -1)" \
    && test -n "$ICU" \
    && apt-get install -y --no-install-recommends "postgresql-${PGVER}-pgvector" "$ICU" \
    && rm -rf /var/lib/apt/lists/*
COPY --from=node /usr/local/bin/node /usr/local/bin/node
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
# The wheels are mounted for this one RUN, not copied: a COPY would keep every
# wheel in a layer of its own that a later rm cannot shrink.
RUN --mount=type=bind,from=wheels,source=/wheels,target=/wheels \
    if grep -q $'\r' requirements.txt; then echo "requirements.txt has CR line endings: build from git's blob (build.sh), not a Windows working tree" >&2; exit 1; fi \
    && pip install --no-cache-dir --no-index --find-links /wheels -c test-constraints.txt -r requirements.txt \
    && pip check \
    && sha256sum requirements.txt | cut -d' ' -f1 > /opt/thehub-ci/requirements.sha256 \
    && pip freeze --all > /opt/thehub-ci/pip-freeze.txt \
    && echo "requirements.txt sha256 $(cat /opt/thehub-ci/requirements.sha256)"
# Smoke: every tool the lane runs, and a postgres that creates the migrations'
# extensions (as the unprivileged postgres user, in a throwaway cluster).
RUN git --version && node -e 'import("node:fs").then(() => console.log("node ok"))' \
    && pwsh -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.ToString()' \
    && python -c "import pytest, sqlalchemy" \
    && PGBIN="/usr/lib/postgresql/$(ls /usr/lib/postgresql | head -1)/bin" \
    && D="$(mktemp -d)" && chown postgres "$D" \
    && su postgres -s /bin/bash -c "$PGBIN/initdb -D $D/data >/dev/null && $PGBIN/pg_ctl -s -D $D/data -o '-k $D -h \"\"' -w start \
       && psql -q -h $D -d postgres -v ON_ERROR_STOP=1 -c 'CREATE EXTENSION \"uuid-ossp\"' -c 'CREATE EXTENSION pgcrypto' -c 'CREATE EXTENSION vector' \
       && $PGBIN/pg_ctl -s -D $D/data -w stop" \
    && rm -rf "$D"
WORKDIR /
