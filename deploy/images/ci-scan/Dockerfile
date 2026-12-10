# The toolchain of the three lanes that paid most for installing it at run
# time (TheHub #62689): thehub/sast, thehub/dependencies and thehub/containers
# (its upload). Measured from Concourse build logs on 2026-12-09, those lanes
# spent 166 s, 147 s and 77 s of every build on apt, pip and release
# downloads: about 32 minutes of worker time a day between them. The record
# is in the pull request that added this file. Host tasks only: a `linux`
# remote worker cannot reach the local registry this is pinned in.
#
# What is baked, and what the tasks used to fetch each run:
#   git, curl, jq           apt-get update && apt-get install, every task
#   semgrep 1.97.0          pip install "setuptools<81" semgrep==1.97.0, in
#                           its own venv here so the uploader's newer
#                           opentelemetry cannot break it (the run-time
#                           install printed that conflict on every build)
#   osv-scanner v2.7.1      was v2.5.0, a curl of the release binary each run
#   syft v1.57.2            was v1.51.0, a curl of the release tarball each run
#   the mykronos uploader   MYKRONOS_INSTALL_UPLOADER, pip from GitHub at
#                           MYKRONOS_REF, with its dependencies
# No version here is older than a lane that still downloads the tool at run
# time; backend/tests/test_ci_scan_image.py holds that.
#
# The image records the mykronos ref it was built from at
# /usr/local/share/ci-scan/mykronos-ref, and every task on it refuses to run
# when that is not the pipeline's MYKRONOS_REF (as ci-tools does, #62700):
# a ref bump is a rebuild.
#
# Every Python package is pinned and hashed (pip --require-hashes):
#   semgrep-requirements.txt   semgrep's tree, compiled from semgrep.in
#   uploader-requirements.txt  the uploader's tree: backend/requirements.txt
#                              at MYKRONOS_REF, byte for byte (the reviewed
#                              lock the backend image ships); the uploader
#                              itself goes on with --no-deps
# so an image-refresh installs the same versions, and a change is a diff.
#
# pip goes once the last install is done, for the ci-tools reason: pip's
# vendored setuptools, msgpack and urllib3 were HIGHs the containers lane
# gated on. That is defence in depth for the scan, NOT the control against a
# run-time install: ensurepip, venv and curl remain in the image, and pip
# comes back offline in seconds. The control is the pipeline text, held by
# test_ci_scan_image.py (no task on this image installs or calls pip).
#
# Build, push and pin: README.md beside this file. The `ci-scan`
# x-mykronos-build recipe in deploy/concourse/docker-compose.yml is what
# image-refresh rebuilds and what the containers lane scans. Nothing secret
# goes in: the tasks bring their credentials as params at run time.
#
# checkov:skip=CKV_DOCKER_2: No HEALTHCHECK: a task image, never a service.
# checkov:skip=CKV_DOCKER_3: Concourse runs a task as root in its container whatever the image's USER, so a USER line would not change how any task runs.
# checkov:skip=CKV_DOCKER_7: The version is the recipe's base, passed as BASE_IMAGE; image_refresh.plan_mykronos refuses a base not pinned by sha256 digest.
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG APT_REFRESH=unset
ARG MYKRONOS_REF=v18
ARG DEBIAN_FRONTEND=noninteractive
RUN echo "apt refresh: ${APT_REFRESH}" \
    && echo 'Acquire::ForceIPv4 "true";' > /etc/apt/apt.conf.d/99force-ipv4 \
    && apt-get update \
    && apt-get -y -o Dpkg::Options::=--force-confold upgrade \
    && apt-get install -y --no-install-recommends git curl jq ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# The release binaries, by version and sha256 (amd64: the workers are), the
# sha256 as each release's own checksums file gives it. Newer than the v2.5.0
# and v1.51.0 the run-time downloads pinned: both are built with go1.27.3,
# which fixes the Go stdlib HIGHs trivy found in the older builds (#62689).
RUN test "$(dpkg --print-architecture)" = amd64 \
    && curl -sSfL -o /usr/local/bin/osv-scanner \
       https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64 \
    && echo "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8  /usr/local/bin/osv-scanner" \
       | sha256sum -c - \
    && chmod 0755 /usr/local/bin/osv-scanner \
    && curl -sSfL -o /tmp/syft.tar.gz \
       https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_amd64.tar.gz \
    && echo "ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b  /tmp/syft.tar.gz" \
       | sha256sum -c - \
    && tar -xzf /tmp/syft.tar.gz -C /usr/local/bin syft \
    && rm -f /tmp/syft.tar.gz \
    && osv-scanner --version && syft version
# semgrep in a venv of its own. setuptools stays in it, held below 81:
# semgrep's opentelemetry imports pkg_resources at load, which 81 removed.
COPY semgrep-requirements.txt uploader-requirements.txt /tmp/ci-scan/
RUN python -m venv /opt/semgrep \
    && /opt/semgrep/bin/pip install --no-cache-dir --require-hashes --no-deps \
       -r /tmp/ci-scan/semgrep-requirements.txt \
    && /opt/semgrep/bin/python -m pip uninstall --yes pip \
    && ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep \
    && semgrep --version
# The uploader at the pipelines' ref, its tree from the hashed lock, then pip
# goes, and the build proves it.
RUN pip install --no-cache-dir --require-hashes -r /tmp/ci-scan/uploader-requirements.txt \
    && pip install --no-cache-dir --no-deps \
       "mykronos @ git+https://github.com/ToddGBenson/mykronos@${MYKRONOS_REF}#subdirectory=backend" \
    && pip check \
    && rm -rf /tmp/ci-scan \
    && python -m pip uninstall --yes pip \
    && ! python -m pip --version \
    && python -c "import mykronos.upload, mykronos.reachability" \
    && mkdir -p /usr/local/share/ci-scan \
    && printf '%s\n' "${MYKRONOS_REF}" > /usr/local/share/ci-scan/mykronos-ref \
    && git --version && curl --version && jq --version
