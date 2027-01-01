# ci-scan: build, check, push and pin (TheHub #62689)

The toolchain image for thehub's `sast`, `dependencies` and `containers`
(upload) lanes: git, curl, jq, semgrep, osv-scanner, syft and the mykronos
uploader at the pipelines' `mykronos-ref`. It is pinned **by digest** in two
places, and `backend/tests/test_ci_scan_image.py` holds them to one value:

- `deploy/concourse/pipelines/thehub.yml`, the `ci-scan` resource
  (`source.tag` and `version.digest`);
- `deploy/concourse/docker-compose.yml`, the `ci-scan` service's `image:`
  (tag and digest after `@`).

`image-refresh` rebuilds it with the rest of the estate (the `ci-scan`
`x-mykronos-build` recipe), and the containers lane scans it. Python packages
come only from the two hashed locks beside the Dockerfile:
`semgrep-requirements.txt` (from `semgrep.in`, regenerate with the `uv`
command in its header) and `uploader-requirements.txt` (exactly
`backend/requirements.txt` at the ref; a ref bump replaces it with
`git show <ref>:backend/requirements.txt`).

By hand (the first pin, or a ref bump), Delivery does this on the Concourse
host, under the docker test lock, in a mykronos checkout at the reviewed head.
Every container carries the lock owner's label and the host caps
(`--cpus 2 --memory 2g`; the build itself up to 3g), with the memory floors
checked first.

On the Concourse host (Windows, Git Bash), Git Bash rewrites `/tmp/...`,
`/src` and `/var/run/...` in `-v` and `-w` into Windows paths, so a
bind-mount `docker run` goes in the operator's pwsh script with pwsh-native
paths (or, in Git Bash, `MSYS_NO_PATHCONV=1` before each such command). The
`sh` below is the shape, not a script to paste into Git Bash.

## 1. Build

```sh
BASE=$(python3 -c "import yaml; print(yaml.safe_load(open('deploy/concourse/docker-compose.yml'))['services']['ci-scan']['x-mykronos-build']['base'])")
REF=$(python3 -c "import yaml; print(yaml.safe_load(open('deploy/concourse/vars/thehub.yml'))['mykronos-ref'])")
DAY=$(date -u +%Y%m%d)
IMAGE="localhost:5000/mykronos/ci-scan:1-p$DAY"
# Under TheHub's lock with --no-container: a `docker build` starts no
# labelled container, so without it the lock's 300 s no-container rule
# reclaims the hold mid-export. (deploy/images/thehub-ci/build.sh does the same.)
bash <TheHub checkout>/scripts/docker-test-lock.sh run ci-scan-build \
  --no-container --exclusive --max-hold 3600 -- \
  docker build --provenance=false --label "docker-test-lock.owner=<you>" \
    --build-arg BASE_IMAGE="$BASE" --build-arg APT_REFRESH="$DAY" --build-arg MYKRONOS_REF="$REF" \
    -t "$IMAGE" deploy/images/ci-scan 2>&1 | tee ci-scan-build.log
```

`--no-container` skips the lock's own memory reading, so read MemAvailable in
the Docker VM first and build only at 4096 MB or more.

## 2. Evidence, before anything is pushed

Paste all three into the pin pull request:

```sh
# a. the build's last step succeeded (the tools print their versions)
tail -n 20 ci-scan-build.log
# b. semgrep scans inside the image, with a local rule and no network
mkdir -p /tmp/ci-scan-probe && printf 'import os\nos.system(input())\n' > /tmp/ci-scan-probe/a.py
printf 'rules:\n- id: probe\n  pattern: os.system(...)\n  message: probe\n  languages: [python]\n  severity: WARNING\n' > /tmp/ci-scan-probe/rule.yml
OWNER=docker-test-lock.owner=<you>
MSYS_NO_PATHCONV=1 docker run --rm --label "$OWNER" --network none --cpus 2 --memory 2g \
  -v /tmp/ci-scan-probe:/src -w /src "$IMAGE" \
  semgrep scan --config rule.yml --metrics off --error .   # exit 1 with one finding is the pass
MSYS_NO_PATHCONV=1 docker run --rm --label "$OWNER" --network none --cpus 2 --memory 2g "$IMAGE" cat /usr/local/share/ci-scan/mykronos-ref   # prints $REF
# c. the HIGH and CRITICAL count, the number the containers lane will see
#    (trivy at the tag thehub.yml's `trivy` resource pins; 0.58.1 today)
MSYS_NO_PATHCONV=1 docker run --rm --label "$OWNER" --cpus 2 --memory 2g \
  -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:0.58.1 \
  image --severity HIGH,CRITICAL --format json "$IMAGE" \
  | python3 -c "import json,sys; r=json.load(sys.stdin).get('Results') or []; print(sum(len(x.get('Vulnerabilities') or []) for x in r), 'HIGH/CRITICAL')"
```

## 3. Push, and read THIS image's digest

Where the registry asks for a password, `docker push` needs one too: see
`registry_push` in `deploy/concourse/VAULT.md` (TheHub #63483).

```sh
docker push "$IMAGE"
# The repository's own entry, not the first RepoDigest (an image can carry several):
DIGEST=$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$IMAGE" \
  | grep -F "localhost:5000/mykronos/ci-scan@" | head -n 1 | cut -d@ -f2)
echo "$DIGEST"   # sha256:<64 hex>
crane digest --insecure "$IMAGE"   # must print the same value
```

## 4. Pin: one pin-only commit, two files

Replace the ci-scan values only. Never take "the first sha256 in the compose
file" (that is another image's pin):

```sh
OLD_DIGEST=$(python3 -c "import yaml; print([r for r in yaml.safe_load(open('deploy/concourse/pipelines/thehub.yml'))['resources'] if r['name']=='ci-scan'][0]['version']['digest'])")
OLD_TAG=$(python3 -c "import yaml; print([r for r in yaml.safe_load(open('deploy/concourse/pipelines/thehub.yml'))['resources'] if r['name']=='ci-scan'][0]['source']['tag'])")
# The first pin replaces the all-zero placeholder sha256:000...000.
sed -i "s|mykronos/ci-scan, tag: $OLD_TAG|mykronos/ci-scan, tag: 1-p$DAY|; s|$OLD_DIGEST|$DIGEST|" deploy/concourse/pipelines/thehub.yml
sed -i "s|mykronos/ci-scan:$OLD_TAG@$OLD_DIGEST|mykronos/ci-scan:1-p$DAY@$DIGEST|" deploy/concourse/docker-compose.yml
git diff --stat   # exactly these two files, one line each
```

The all-zero digest appears only in the ci-scan entries, so the digest `sed` is
safe on the first pin. Then `test_ci_scan_image.py` must be all green, including
`test_the_pin_is_what_delivery_pushed_not_the_placeholder`.

## 5. Merge (the merge is the apply)

The pin commit moves the head, so it needs its own review. Merge it, then
re-export TheHub's committed pipeline mirror in the same batch. Rollback: revert
the merge, and the tasks go back to installing at run time.
