#!/usr/bin/env bash
# Build and push thehub-ci, then print what to pin (TheHub #62438).
#
# Delivery runs this on the Concourse host (Git Bash), from a mykronos
# checkout at the reviewed head:
#
#   bash deploy/images/thehub-ci/build.sh --thehub <TheHub checkout> [--no-fetch] [--no-push]
#
# What it guards against:
#   * The working tree. That checkout has core.autocrlf, so its
#     requirements.txt is CRLF and hashes as nothing develop ever had; the
#     pin would read stale every night. The file is origin/develop's blob
#     (git cat-file), its bytes hashed unfiltered (hash-object --no-filters)
#     against the blob id. A blob that itself holds a CR is refused, and so
#     is a CR in this checkout's Dockerfile or test-constraints.txt; nothing
#     else is checked for CRs.
#   * The 02:40-04:15Z backup window: refused inside it.
#   * The host: the build runs under TheHub's own docker-test lock,
#     --exclusive (it is uncapped, ~2.3 GB and ~5 minutes). The lock is the
#     one in the TheHub checkout it is given; this script names no path.
#   * --provenance=false, so the registry gets one image manifest, the digest
#     Concourse pulls by, not an index with an attestation beside it.
#   * The image is checked for the hash before it is pushed. That check
#     names a path inside the container, so it runs with MSYS_NO_PATHCONV=1:
#     Git Bash would otherwise rewrite /opt/... into a Windows path.
#
# Before running it, check the Docker VM has at least 4 GB of memory free:
# --exclusive with --no-container skips the lock's own memory reading.
#
# The tag and repository are thehub.yml's `thehub_ci` anchor; the base is
# the Dockerfile's pinned BASE_IMAGE default. A refresh edits those first.
set -euo pipefail

die() { printf 'build.sh: %s\n' "$*" >&2; exit 1; }

THEHUB="" FETCH=1 PUSH=1
while [ "$#" -gt 0 ]; do
  case "$1" in
    --thehub) THEHUB="${2:-}"; shift 2 ;;
    --no-fetch) FETCH=0; shift ;;
    --no-push) PUSH=0; shift ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ -n "$THEHUB" ] || die "usage: build.sh --thehub <TheHub checkout> [--no-fetch] [--no-push]"
git -C "$THEHUB" rev-parse --git-dir >/dev/null 2>&1 || die "$THEHUB is not a git checkout"
LOCK="$THEHUB/scripts/docker-test-lock.sh"
[ -f "$LOCK" ] || die "no scripts/docker-test-lock.sh in $THEHUB: the build must run under TheHub's lock"

# THEHUB_CI_BUILD_CLOCK (HH:MM, UTC) is for the tests only.
NOW="${THEHUB_CI_BUILD_CLOCK:-$(date -u +%H:%M)}"
if [[ ! "$NOW" < "02:40" ]] && [[ "$NOW" < "04:15" ]]; then
  die "it is $NOW UTC, inside the 02:40-04:15Z backup window; run it outside the window"
fi

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PIPELINE="$HERE/../../concourse/pipelines/thehub.yml"
REPOSITORY="$(sed -n 's/^ *THEHUB_CI_REPOSITORY: *\([^ ]*\) *$/\1/p' "$PIPELINE")"
TAG="$(sed -n 's/^ *THEHUB_CI_TAG: *\([^ ]*\) *$/\1/p' "$PIPELINE")"
BASE="$(sed -n 's/^ARG BASE_IMAGE=\(.*\)$/\1/p' "$HERE/Dockerfile")"
[[ "$REPOSITORY" =~ ^[a-z0-9/-]+$ ]] || die "no THEHUB_CI_REPOSITORY in thehub.yml"
[[ "$TAG" =~ ^[0-9]+-p[0-9]{8}$ ]] || die "no THEHUB_CI_TAG in thehub.yml"
[[ "$BASE" =~ @sha256:[0-9a-f]{64}$ ]] || die "the Dockerfile's BASE_IMAGE default is not digest-pinned"

if [ "$FETCH" = 1 ]; then git -C "$THEHUB" fetch -q origin develop; fi
DEVELOP="$(git -C "$THEHUB" rev-parse --verify 'origin/develop^{commit}')"
BLOB="$(git -C "$THEHUB" rev-parse --verify "$DEVELOP:backend/requirements.txt")"

CTX="$(mktemp -d)"
trap 'rm -rf "$CTX"' EXIT
git -C "$THEHUB" cat-file blob "$BLOB" > "$CTX/requirements.txt"
[ "$(git -C "$THEHUB" hash-object --no-filters "$CTX/requirements.txt")" = "$BLOB" ] \
  || die "requirements.txt is not byte for byte develop's blob $BLOB"
if grep -qU $'\r' "$CTX/requirements.txt"; then
  die "develop's requirements.txt blob has CR line endings; fix it in TheHub first"
fi
for f in Dockerfile test-constraints.txt; do
  if grep -qU $'\r' "$HERE/$f"; then
    die "$f in this checkout has CR line endings; check it out again (.gitattributes keeps it LF)"
  fi
  cp "$HERE/$f" "$CTX/$f"
done
SHA256="$(sha256sum "$CTX/requirements.txt" | cut -d' ' -f1)"
IMAGE="${REGISTRY:-localhost:5000}/$REPOSITORY:$TAG"
echo "thehub-ci: building $IMAGE from TheHub develop $DEVELOP (requirements.txt sha256 $SHA256)"

cat > "$CTX/steps.sh" <<'STEPS'
set -euo pipefail
docker build --provenance=false \
  --build-arg BASE_IMAGE="$BASE" --build-arg APT_REFRESH="${TAG##*-p}" \
  -t "$IMAGE" -f "$CTX/Dockerfile" "$CTX"
# Only this line: the build's -f and context paths above NEED the conversion.
GOT="$(MSYS_NO_PATHCONV=1 docker run --rm --network none "$IMAGE" cat /opt/thehub-ci/requirements.sha256)"
if [ "$GOT" != "$SHA256" ]; then
  echo "build.sh: the image carries requirements sha256 ${GOT:-nothing}, not $SHA256; not pushed" >&2
  exit 1
fi
if [ "$PUSH" = 1 ]; then docker push "$IMAGE"; fi
STEPS
export BASE TAG IMAGE CTX SHA256 PUSH
bash "$LOCK" run thehub-ci-build --no-container --exclusive --max-hold 3600 -- bash "$CTX/steps.sh"

if [ "$PUSH" = 0 ]; then
  echo "thehub-ci: built $IMAGE and not pushed (--no-push); nothing to pin."
  exit 0
fi
# The digest for this repository: an image can carry several RepoDigests.
REF="$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$IMAGE" \
  | grep -F "${IMAGE%:*}@" | head -n 1 || true)"
DIGEST="${REF##*@}"
[[ "$DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || die "no pushed digest for ${IMAGE%:*} on $IMAGE (got '$REF')"
cat <<PIN
thehub-ci pushed. Pin these, and nothing else, in one pin-only commit:
  deploy/concourse/pipelines/thehub.yml (anchor thehub_ci):
    THEHUB_CI_DIGEST: "$DIGEST"
    THEHUB_CI_REQUIREMENTS_SHA256: "$SHA256"
  deploy/concourse/docker-compose.yml (thehub-ci): the same digest after the tag
Built from TheHub develop $DEVELOP.
PIN
