# The verdict path's tools, baked once (TheHub #62655). Every hook report,
# resolve-sha, supersede check, `pick` and `derive-estate-images` ran
# `apt-get update && apt-get install` before seconds of work: 0:24-2:09 per
# report, and resolve-sha hit its cap three times and stopped a production
# deploy. Pinned by digest in deploy/concourse/pipelines/{thehub,mykronos}.yml
# and declared as an `x-mykronos-build` recipe in deploy/concourse/
# docker-compose.yml, so image-refresh rebuilds it and the containers lane
# scans it. Nothing secret goes in: the tasks bring their credentials as
# params at run time.
#
# MYKRONOS_REF: derive-estate-images ran the uploader install at
# ((mykronos-ref)) only to import mykronos.estate_images (stdlib + PyYAML),
# so the module is baked at that ref, with no dependencies.
# backend/tests/test_ci_tools_image.py holds this, the recipe and the vars
# file to one ref.
#
# checkov:skip=CKV_DOCKER_2: No HEALTHCHECK: a task image, never a service.
# checkov:skip=CKV_DOCKER_3: Concourse runs a task as root in its container whatever the image's USER, so a USER line would not change how any task runs.
# checkov:skip=CKV_DOCKER_7: The version is the recipe's base, passed as BASE_IMAGE; image_refresh.plan_mykronos refuses a base not pinned by sha256 digest.
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
ARG APT_REFRESH=unset
ARG MYKRONOS_REF=v18
ARG DEBIAN_FRONTEND=noninteractive
RUN echo "apt refresh: ${APT_REFRESH}" \
    && echo 'Acquire::ForceIPv4 "true";' > /etc/apt/apt.conf.d/99force-ipv4 \
    && apt-get update \
    && apt-get -y -o Dpkg::Options::=--force-confold upgrade \
    && apt-get install -y --no-install-recommends git curl jq openssh-client ca-certificates \
    && rm -rf /var/lib/apt/lists/*
#
# pip goes once it has installed them. No task on this image installs
# anything at run time (test_ci_tools_image.py holds that), and pip's vendored
# copies were 5 of the HIGHs the containers lane gated main on (oracle-gate
# 299, cf0df860): pkg_resources from setuptools 70.3.0 (CVE-2025-47273),
# msgpack 1.1.2 (CVE-2026-114613, GHSA-6v7p-g79w-8964) and urllib3 2.7.0
# (CVE-2026-97687, CVE-2026-97689), all read from pip/_vendor/vendor.txt.
# Upgrading pip was not enough: 26.3 still vendors setuptools 70.3.0.
RUN pip install --no-cache-dir "pyyaml>=6.0" \
    && pip install --no-cache-dir --no-deps \
       "mykronos @ git+https://github.com/ToddGBenson/mykronos@${MYKRONOS_REF}#subdirectory=backend" \
    && python -m pip uninstall --yes pip \
    && ! python -m pip --version \
    && python -c "import yaml, mykronos.estate_images" \
    && mkdir -p /usr/local/share/ci-tools \
    && printf '%s\n' "${MYKRONOS_REF}" > /usr/local/share/ci-tools/mykronos-ref \
    && git --version && curl --version && jq --version && ssh -V
