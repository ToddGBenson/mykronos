# Mykronos backend (spec 15 §2, D-038).
#
# Build from the REPOSITORY ROOT, not from backend/:
#
#   docker build -f backend/Dockerfile -t mykronos-backend .
#
# The workflow templates live at the repo root and are read from disk at
# startup, so the build context has to include them. A Dockerfile that cannot
# be built from the directory it sits in is worth saying out loud.
#
# Multi-stage so the runtime image carries the wheel and its dependencies but
# not the build toolchain. A smaller image is a smaller thing for the
# container scanner to find CVEs in, and this platform scans its own images.

FROM python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90 AS build

WORKDIR /src
RUN pip install --no-cache-dir --quiet build

# Dependency metadata before source, so editing a module does not invalidate
# the layer that resolved the dependencies.
COPY backend/pyproject.toml backend/README.md ./
COPY backend/mykronos ./mykronos

RUN python -m build --wheel --outdir /dist


FROM python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90 AS runtime

# Non-root, created before anything else so the layers it owns are correct
# from the start. This process holds the GitHub App key path, every repo's
# ingestion token and the lake; root inside the container buys nothing it
# needs and costs a container escape's worth of difference.
RUN useradd --create-home --uid 10001 mykronos

# Security updates for the base image, and no curl.
#
# The platform's own container scan found curl and libcurl4 carrying four
# high-severity advisories in this image - installed only so a healthcheck
# could run, in an image that ships a Python interpreter perfectly capable of
# making an HTTP request. Removing a package removes every CVE it will ever
# have.
#
# The rule that put curl here still holds and is not being broken: a
# healthcheck must not use a binary the image does not ship. `python` is the
# entrypoint of this image, so it is the one binary guaranteed present.
RUN apt-get update -qq \
    && apt-get upgrade -y -qq \
    && rm -rf /var/lib/apt/lists/*

# No setuid or setgid binaries. The base image ships eight (su, passwd, mount,
# chsh, chfn, gpasswd, newgrp, umount); this service runs as uid 10001 and
# needs none of them, and each is a way for a local foothold to become root.
# compose's no-new-privileges blocks them at runtime too; this removes them
# from the image, so the guarantee does not depend on how it is run.
RUN find / -xdev -perm /6000 -type f -exec chmod a-s {} + \
    && test -z "$(find / -xdev -perm /6000 -type f)"

# pip and setuptools from the base image, not from this project's
# dependencies. The platform's own scan found the last remaining findings
# there: setuptools (CVE-2025-47273, path traversal) and the msgpack pip
# vendors (GHSA-6v7p-g79w-8964). Neither appears in pyproject.toml, which is
# exactly why they went unnoticed - a dependency audit of this project would
# never have looked at them.
RUN pip install --no-cache-dir --quiet --upgrade pip setuptools

# The dependencies come from the lock, never from the resolver.
#
# `pip install <wheel>` resolved pyproject.toml's floors against PyPI on every
# build, so two builds of one commit could ship different code, and a release
# published an hour before a build -- including a malicious one from a
# hijacked maintainer account -- went straight into production. The lock
# names every package at an exact version with the sha256 of every artifact
# PyPI holds for it; `--require-hashes` refuses anything else, including a
# re-uploaded file under the same version. `--only-binary :all:` because an
# sdist build fetches its build backend outside the hash check.
#
# Then the project's own wheel with `--no-deps`: by this point every
# dependency is installed, and nothing is allowed to resolve a second time.
# `pip check` fails the build if the lock and pyproject.toml have drifted far
# enough that the wheel's requirements are not met (the test in
# tests/test_dependency_lock.py catches it earlier, on every lane).
#
# Regenerate with the command at the top of backend/requirements.txt (also in
# backend/README.md).
COPY backend/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --quiet --require-hashes --only-binary :all: \
        -r /tmp/requirements.txt \
    && rm -f /tmp/requirements.txt

COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir --quiet --no-deps /tmp/*.whl && rm -f /tmp/*.whl \
    && python -m pip check

# pip goes once it has done its job, following the same rule as npm in the
# frontend image: removing a package removes every CVE it will ever have.
#
# Upgrading was not enough here and the reason is worth knowing. pip carries
# its dependencies *vendored*, and declares their versions in
# `_vendor/vendor.txt` - which is what Trivy reads. Upgrading setuptools to
# 84.0.0 left that file still saying `setuptools==70.3.0` and
# `msgpack==1.1.2`, so the findings persisted against an image that no longer
# had the vulnerable code. Both readings are defensible; the way to satisfy
# both is for the package not to be there.
#
# Nothing at runtime needs pip: the entrypoint is uvicorn, and every
# dependency is already installed. `! command -v pip` fails the build if it
# survives, so a base-image change cannot quietly reinstate it.
RUN python -m pip uninstall -y -q pip \
    && rm -rf /usr/local/lib/python3.13/site-packages/pip \
              /usr/local/bin/pip /usr/local/bin/pip3 \
    && ! command -v pip

# The lake, the write-ahead buffer and the operational database all live here.
# Mounted as a volume in compose: without one, a deploy destroys every
# finding, decision and token the platform has recorded.
RUN mkdir -p /data && chown mykronos:mykronos /data
VOLUME ["/data"]

COPY --chown=mykronos:mykronos workflow-templates /app/workflow-templates
# All four reviewed policy files, not two. `governance-policy-v1.yaml` and
# `stride-map-v1.yaml` were absent from the image entirely, and their
# loaders fell back to a path relative to the module - the repo root from
# a checkout, the site-packages parent from a wheel. Production logged
# 'no score computed' and carried on with an empty weight table. The agent
# playbooks (spec 36 §5) ship the same way: without them `/api/agent/work`
# cannot name a playbook, and it fails rather than guessing one.
COPY --chown=mykronos:mykronos oracle-policy-v1.yaml maturity-model-v1.yaml \
     governance-policy-v1.yaml stride-map-v1.yaml approval-policy-v1.yaml \
     agent-playbooks-v1.yaml environment-map-v1.yaml credential-expiry-v1.yaml \
     cwe-vector-templates-v1.yaml agent-purpose-policy-v1.yaml /app/
# The pipeline files the `timeout-audit` job grades (TheHub #60729). Concourse
# answers 401 to an anonymous config read, so the caps come from the commit
# this image was built from. No secrets: every credential is a `((var))`.
COPY --chown=mykronos:mykronos deploy/concourse/pipelines /app/deploy/concourse/pipelines

USER mykronos
WORKDIR /app

# The commit this image was built from (#361).
#
# It has to arrive as a build-arg. The obvious alternative -- stamp it into
# the wheel version -- is already attempted in the pipeline's `build` job and
# already does nothing: that job renames its wheel to carry `+<short-sha>`,
# but a wheel records its version in METADATA rather than in its filename, and
# this Dockerfile compiles a *separate* wheel of its own in the build stage
# above. The stamped artifact never reaches the image, which is why every
# deployment reports `0.1.0`.
#
# Empty is the honest default and `/healthz` reports it as `source: unknown`
# (to a caller with the perimeter token -- D-157; deploy.ps1 reads this ENV
# from the container with `docker inspect` instead).
# A local `docker build` genuinely does not know the commit, and inventing one
# is worse than admitting it -- the whole reason this exists is that a
# confident wrong answer about what is deployed went unnoticed for eight days.
ARG MYKRONOS_BUILD_SHA=""

ENV MYKRONOS_BUILD_SHA=${MYKRONOS_BUILD_SHA} \
    MYKRONOS_DATALAKE_DIR=/data/datalake \
    MYKRONOS_DATABASE_URL=sqlite:////data/mykronos.db \
    MYKRONOS_WORKFLOW_TEMPLATES_DIR=/app/workflow-templates \
    MYKRONOS_ORACLE_POLICY_PATH=/app/oracle-policy-v1.yaml \
    MYKRONOS_MATURITY_MODEL_PATH=/app/maturity-model-v1.yaml \
    MYKRONOS_GOVERNANCE_POLICY_PATH=/app/governance-policy-v1.yaml \
    MYKRONOS_STRIDE_MAP_PATH=/app/stride-map-v1.yaml \
    MYKRONOS_ENVIRONMENT_MAP_PATH=/app/environment-map-v1.yaml \
    MYKRONOS_CREDENTIAL_EXPIRY_PATH=/app/credential-expiry-v1.yaml \
    MYKRONOS_CWE_VECTOR_TEMPLATES_PATH=/app/cwe-vector-templates-v1.yaml \
    MYKRONOS_APPROVAL_POLICY_PATH=/app/approval-policy-v1.yaml \
    MYKRONOS_AGENT_PURPOSE_POLICY_PATH=/app/agent-purpose-policy-v1.yaml \
    MYKRONOS_AGENT_PLAYBOOKS_PATH=/app/agent-playbooks-v1.yaml \
    MYKRONOS_PIPELINE_DEFINITIONS_DIR=/app/deploy/concourse/pipelines \
    PYTHONUNBUFFERED=1

EXPOSE 8100

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://localhost:8100/healthz', timeout=3).status == 200 else 1)"]

# `--no-server-header` because the application cannot win this one from
# middleware. Uvicorn appends `server: uvicorn` *after* the app returns, so an
# app-level header does not replace it — it sits alongside, and the response
# carries two `Server` headers, one of which still names the server. Seen on a
# live container, which is the only place it is visible: Starlette's TestClient
# never adds uvicorn's copy, so the test passed while production did not (B-025).
CMD ["python", "-m", "uvicorn", "mykronos.main:app", \
     "--host", "0.0.0.0", "--port", "8100", "--log-level", "info", \
     "--no-server-header"]
