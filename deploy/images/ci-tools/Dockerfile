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
# checkov:skip=CKV_DOCKER_3: Concourse tasks run as root in their container; the hooks write /etc and /tmp.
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
RUN pip install --no-cache-dir "pyyaml>=6.0" \
    && pip install --no-cache-dir --no-deps \
       "mykronos @ git+https://github.com/ToddGBenson/mykronos@${MYKRONOS_REF}#subdirectory=backend" \
    && python -c "import yaml, mykronos.estate_images" \
    && git --version && curl --version && jq --version && ssh -V
