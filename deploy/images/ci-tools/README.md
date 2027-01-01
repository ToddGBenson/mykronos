# ci-tools: build, push and pin (TheHub #62655, #62700)

The tools image every verdict-path plumbing task runs on (hook reports,
`resolve-sha`, `superseded`, `pick`, `derive-estate-images`). It is built
from `Dockerfile` here, pushed to the LAN registry on the Concourse host, and
pinned **by digest** in `deploy/concourse/pipelines/thehub.yml`,
`deploy/concourse/pipelines/mykronos.yml` and the `ci-tools` recipe in
`deploy/concourse/docker-compose.yml` (`backend/tests/test_ci_tools_image.py`
holds the three to one pin).

The image **records the mykronos ref it was built from** at
`/usr/local/share/ci-tools/mykronos-ref`. thehub's `derive-estate-images`
imports `mykronos.estate_images` from the image, and refuses to run when that
record is not the pipeline's `mykronos-ref` (TheHub #62700). So a ref bump
means a rebuild: editing the three text values (`deploy/concourse/vars/*.yml`,
the recipe's `MYKRONOS_REF`, the Dockerfile's `ARG MYKRONOS_REF`) without one
fails the next `containers` build, by design, with this file named.

`image-refresh` rebuilds it with the rest of the estate. By hand (a bootstrap,
or a ref bump between refreshes), Delivery does this on the Concourse host:

## 1. Build and push

In a mykronos checkout of the commit that names the ref. `BASE_IMAGE` and
`MYKRONOS_REF` are the recipe's (`x-mykronos-build` under `ci-tools` in
`deploy/concourse/docker-compose.yml`); `APT_REFRESH` is today's date; the tag
is `1-p<APT_REFRESH>`.

```sh
BASE=$(python3 -c "import yaml; print(yaml.safe_load(open('deploy/concourse/docker-compose.yml'))['services']['ci-tools']['x-mykronos-build']['base'])")
REF=$(python3 -c "import yaml; print(yaml.safe_load(open('deploy/concourse/vars/thehub.yml'))['mykronos-ref'])")
DAY=$(date -u +%Y%m%d)
docker build \
  --build-arg BASE_IMAGE="$BASE" \
  --build-arg APT_REFRESH="$DAY" \
  --build-arg MYKRONOS_REF="$REF" \
  -t "localhost:5000/mykronos/ci-tools:1-p$DAY" \
  deploy/images/ci-tools
docker run --rm "localhost:5000/mykronos/ci-tools:1-p$DAY" cat /usr/local/share/ci-tools/mykronos-ref   # prints $REF
docker push "localhost:5000/mykronos/ci-tools:1-p$DAY"
# the manifest digest Concourse pulls by:
docker inspect --format '{{index .RepoDigests 0}}' "localhost:5000/mykronos/ci-tools:1-p$DAY"
```

Where the registry asks for a password, `docker push` needs one too: see
`registry_push` in `deploy/concourse/VAULT.md` (TheHub #63483).

## 2. Pin the digest

Replace the current pin (and the tag beside it) in the three files, as one
pin-only commit on the branch that needs it:

```sh
OLD=$(grep -o 'sha256:[0-9a-f]\{64\}' deploy/concourse/docker-compose.yml | head -1)   # check it is the ci-tools one
NEW=sha256:<the digest above>
sed -i "s/$OLD/$NEW/" deploy/concourse/pipelines/thehub.yml \
  deploy/concourse/pipelines/mykronos.yml deploy/concourse/docker-compose.yml
```

`backend/tests/test_ci_tools_image.py` then checks that both pipelines and the
recipe carry one pin, and that it is not the placeholder.

## 3. Check, then merge (the merge is the apply)

- Before merging, confirm the worker can pull it:
  `crane digest --insecure localhost:5000/mykronos/ci-tools:1-p$DAY`, or a
  `docker pull` by digest. A hook whose image cannot be pulled never runs.
- Merge. In the same batch, re-export TheHub's committed pipeline mirror.
