"""deploy/images/thehub-ci/build.sh: how Delivery builds thehub-ci (TheHub #62438, review B2).

The command used to live in the PR body and copied requirements.txt out of
the Concourse host's TheHub WORKING TREE. That checkout has core.autocrlf, so
the file there is CRLF and its sha256 (16b57926...) is not develop's blob
(0bd0ea5c...): the pinned hash would never match develop, and gate-smoke
would file a false "stale" incident every night. The script takes the file
from git (`origin/develop:backend/requirements.txt`), checks the bytes are
that blob's, refuses inside the 02:40-04:15Z backup window, and builds under
TheHub's own docker-test lock, --exclusive, with --provenance=false. It finds
the lock through the TheHub checkout it is given, never a path of its own.

The review of fdd489fa (2026-12-06) added four rules, each red here on that
head's script first:
  S1  a pin is printed only after a marker the locked steps leave once the
      push succeeds, never on the lock's exit code alone;
  S2  the 4 GB floor is enforced: MemAvailable in the Docker VM, read under
      the lock before the build, and an unreadable reading refuses;
  N2  no variable moves the clock out of the window (the tests stub `date`);
  N4  deploy/images/thehub-ci must be clean at mykronos HEAD, and the PIN
      block names that HEAD.

Run here with stubs for docker, date and the lock, against a copy of the
script committed in a scratch mykronos checkout: nothing is built or pushed.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "deploy" / "images" / "thehub-ci" / "build.sh"
PIPELINE = ROOT / "deploy" / "concourse" / "pipelines" / "thehub.yml"
BASE = "python:3.14-slim@sha256:9aaa474097d094040649f2162a627c0049b408f52138d980916788d80f04802f"
DEVELOP = b"fastapi>=1.0\npytest>=9.1.1\n"
DIGEST = "sha256:" + "d" * 64

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

DOCKER_STUB = r"""#!/usr/bin/env bash
printf '%s\n' "$*" >> "$STUB_LOG/docker"
# Git Bash rewrites a /path argument of a native Windows program (docker)
# unless MSYS_NO_PATHCONV=1, so each call records what it would have had.
printf '%s MSYS_NO_PATHCONV=%s\n' "$1" "${MSYS_NO_PATHCONV-unset}" >> "$STUB_LOG/docker-env"
# Whether the call ran inside the lock stub's child.
printf '%s|%s\n' "${STUB_UNDER_LOCK:-0}" "$*" >> "$STUB_LOG/docker-locked"
case "$1" in
  build)
    ctx="${@: -1}"
    cp "$ctx/requirements.txt" "$STUB_LOG/seen-requirements.txt"
    exit "${STUB_BUILD_RC:-0}" ;;
  run)
    case "$*" in
      *"/proc/meminfo"*)
        # The Docker VM's /proc/meminfo (kB). MemFree is low on purpose:
        # the floor is MemAvailable, the memory-floor measure.
        if [ -n "${STUB_VM_UNREADABLE:-}" ]; then echo "probe failed" >&2; exit 125; fi
        printf 'MemTotal:       16000000 kB\nMemFree:          102400 kB\nMemAvailable:   %s kB\n' \
          "${STUB_VM_AVAILABLE_KB:-8388608}" ;;
      *) printf '%s\n' "$STUB_IMAGE_SHA" ;;
    esac ;;
  push) exit "${STUB_PUSH_RC:-0}" ;;
  inspect)
    # RepoDigests in the order docker lists them; `index ... 0` gets only the first.
    {
      if [ -n "${STUB_OTHER_DIGEST:-}" ]; then
        printf '%s\n' "localhost:5000/elsewhere/thehub-ci@$STUB_OTHER_DIGEST"
      fi
      printf '%s\n' "localhost:5000/mykronos/thehub-ci@$STUB_DIGEST"
    } | case "$*" in *"index .RepoDigests 0"*) head -n 1 ;; *) cat ;; esac ;;
esac
"""

LOCK_STUB = r"""#!/usr/bin/env bash
printf '%s\n' "$*" >> "$STUB_LOG/lock"
while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do shift; done
shift
export STUB_UNDER_LOCK=1
exec "$@"
"""

# Review S1: a lock that runs its child and exits 0 whatever the child did.
SWALLOWING_LOCK_STUB = r"""#!/usr/bin/env bash
printf '%s\n' "$*" >> "$STUB_LOG/lock"
while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do shift; done
shift
export STUB_UNDER_LOCK=1
"$@" || true
exit 0
"""

DATE_STUB = r"""#!/usr/bin/env bash
printf '%s\n' "$STUB_CLOCK"
"""


def _script(path: Path, text: str) -> None:
    """An executable with LF endings, on any host (write_text would give CRLF on Windows)."""
    path.write_bytes(text.encode())
    path.chmod(0o755)


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                          text=True).stdout.strip()


def _commit(repo: Path, message: str) -> str:
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


def _thehub(tmp_path: Path, committed: bytes = DEVELOP,
            lock: str = LOCK_STUB) -> tuple[Path, str]:
    repo = tmp_path / "thehub"
    (repo / "backend").mkdir(parents=True)
    (repo / "backend" / "requirements.txt").write_bytes(committed)
    _git(repo, "init", "-q")
    sha = _commit(repo, "develop")
    _git(repo, "update-ref", "refs/remotes/origin/develop", sha)
    # The Windows checkout's working tree: CRLF, and a line develop never had.
    (repo / "backend" / "requirements.txt").write_bytes(b"fastapi>=1.0\r\nlocal-only==1\r\n")
    (repo / "scripts").mkdir()
    _script(repo / "scripts" / "docker-test-lock.sh", lock)
    return repo, sha


def _mykronos(tmp_path: Path) -> tuple[Path, str]:
    """A mykronos checkout holding the script and what it reads, committed:
    the script refuses a deploy/images/thehub-ci with changes against HEAD."""
    repo = tmp_path / "mykronos"
    if not repo.exists():
        image_dir = repo / "deploy" / "images" / "thehub-ci"
        image_dir.mkdir(parents=True)
        for name in ("build.sh", "Dockerfile", "test-constraints.txt"):
            shutil.copyfile(SCRIPT.parent / name, image_dir / name)
        (image_dir / "build.sh").chmod(0o755)
        pipelines = repo / "deploy" / "concourse" / "pipelines"
        pipelines.mkdir(parents=True)
        shutil.copyfile(PIPELINE, pipelines / "thehub.yml")
        _git(repo, "init", "-q")
        _commit(repo, "mykronos")
    return repo, _git(repo, "rev-parse", "HEAD")


def _run(tmp_path: Path, repo: Path, *, clock: str = "12:00", image_sha: str | None = None,
         extra: tuple[str, ...] = (), env_extra: dict[str, str] | None = None,
         ) -> subprocess.CompletedProcess[str]:
    mykronos, _ = _mykronos(tmp_path)
    log = tmp_path / "log"
    log.mkdir(exist_ok=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    _script(bin_dir / "docker", DOCKER_STUB)
    _script(bin_dir / "date", DATE_STUB)
    env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", STUB_LOG=str(log),
               STUB_DIGEST=DIGEST, STUB_CLOCK=clock,
               STUB_IMAGE_SHA=image_sha or hashlib.sha256(DEVELOP).hexdigest())
    for name in ("MSYS_NO_PATHCONV", "THEHUB_CI_BUILD_CLOCK", "REGISTRY"):
        env.pop(name, None)
    env.update(env_extra or {})
    script = mykronos / "deploy" / "images" / "thehub-ci" / "build.sh"
    return subprocess.run(["bash", str(script), "--thehub", str(repo), "--no-fetch", *extra],
                          env=env, capture_output=True, text=True, timeout=60)


def _log(tmp_path: Path, name: str) -> str:
    path = tmp_path / "log" / name
    return path.read_text() if path.exists() else ""


def _docker_calls(tmp_path: Path, verb: str) -> list[str]:
    return [ln for ln in _log(tmp_path, "docker").splitlines() if ln.startswith(verb + " ")]


def test_it_builds_develops_blob_not_the_working_tree(tmp_path: Path) -> None:
    repo, sha = _thehub(tmp_path)
    r = _run(tmp_path, repo)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "log" / "seen-requirements.txt").read_bytes() == DEVELOP
    want = hashlib.sha256(DEVELOP).hexdigest()
    assert f"THEHUB_CI_REQUIREMENTS_SHA256: \"{want}\"" in r.stdout
    assert f"THEHUB_CI_DIGEST: \"{DIGEST}\"" in r.stdout
    assert sha in r.stdout, "the develop commit it was built from"
    # TheHub #63480: deploy-tool's suite runs in thehub-ci through a second
    # copy of the pin, the `thehub_ci_image` image_resource.
    assert "(anchor thehub_ci_image)" in r.stdout


def test_it_builds_without_provenance_from_the_pinned_base_under_the_exclusive_lock(
    tmp_path: Path,
) -> None:
    repo, _ = _thehub(tmp_path)
    assert _run(tmp_path, repo).returncode == 0
    tag = re.search(r"THEHUB_CI_TAG: (\S+)", PIPELINE.read_text(encoding="utf-8"))
    assert tag
    (build,) = _docker_calls(tmp_path, "build")
    assert "--provenance=false" in build.split()
    assert f"BASE_IMAGE={BASE}" in build
    assert f"-t localhost:5000/mykronos/thehub-ci:{tag.group(1)}" in build
    lock = _log(tmp_path, "lock")
    assert lock.startswith("run ") and "--exclusive" in lock.split()
    assert _docker_calls(tmp_path, "push")


@pytest.mark.parametrize("clock", ["02:40", "03:30", "04:14"])
def test_it_refuses_inside_the_backup_window(tmp_path: Path, clock: str) -> None:
    repo, _ = _thehub(tmp_path)
    r = _run(tmp_path, repo, clock=clock)
    assert r.returncode != 0 and "02:40" in r.stderr
    assert _log(tmp_path, "docker") == "" and _log(tmp_path, "lock") == ""


@pytest.mark.parametrize("clock", ["02:39", "04:15"])
def test_the_window_edges_are_outside_it(tmp_path: Path, clock: str) -> None:
    repo, _ = _thehub(tmp_path)
    assert _run(tmp_path, repo, clock=clock).returncode == 0


def test_no_variable_moves_the_clock_out_of_the_window(tmp_path: Path) -> None:
    """Review N2: THEHUB_CI_BUILD_CLOCK, "for the tests only", let any
    environment that set it skip the backup window. The script now reads
    `date -u` alone, and the tests put a `date` on PATH instead."""
    repo, _ = _thehub(tmp_path)
    r = _run(tmp_path, repo, clock="03:30", env_extra={"THEHUB_CI_BUILD_CLOCK": "12:00"})
    assert r.returncode != 0 and "02:40" in r.stderr, r.stdout
    assert _log(tmp_path, "docker") == "" and _log(tmp_path, "lock") == ""


def test_a_develop_blob_with_carriage_returns_is_refused(tmp_path: Path) -> None:
    repo, _ = _thehub(tmp_path, committed=b"fastapi>=1.0\r\n")
    r = _run(tmp_path, repo)
    assert r.returncode != 0 and "CR" in r.stderr
    assert _log(tmp_path, "docker") == ""


def test_no_lock_in_the_thehub_checkout_is_refused(tmp_path: Path) -> None:
    repo, _ = _thehub(tmp_path)
    (repo / "scripts" / "docker-test-lock.sh").unlink()
    r = _run(tmp_path, repo)
    assert r.returncode != 0 and "docker-test-lock.sh" in r.stderr
    assert _log(tmp_path, "docker") == ""


def test_an_image_that_does_not_carry_the_hash_is_not_pushed(tmp_path: Path) -> None:
    repo, _ = _thehub(tmp_path)
    r = _run(tmp_path, repo, image_sha="e" * 64)
    assert r.returncode != 0
    assert not _docker_calls(tmp_path, "push")


def test_no_push_builds_and_checks_and_pushes_nothing(tmp_path: Path) -> None:
    repo, _ = _thehub(tmp_path)
    r = _run(tmp_path, repo, extra=("--no-push",))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "not pushed (--no-push)" in r.stdout and "Pin these" not in r.stdout
    assert _docker_calls(tmp_path, "build") and not _docker_calls(tmp_path, "push")


# -- S1: a lock that loses its child's exit code ----------------------------


@pytest.mark.parametrize("failure", ["build", "hash", "push"])
def test_a_lock_that_swallows_a_failure_gets_no_pin(tmp_path: Path, failure: str) -> None:
    """Review S1: the script trusted the lock's exit code. With a lock that
    swallows its child's failure, a failed build, hash check or push exited 0
    and printed a PIN block with the digest the tag ALREADY had: the previous
    image's, a stale pin that looks exactly like a good one."""
    repo, _ = _thehub(tmp_path, lock=SWALLOWING_LOCK_STUB)
    env = {"build": {"STUB_BUILD_RC": "1"}, "hash": {}, "push": {"STUB_PUSH_RC": "1"}}[failure]
    r = _run(tmp_path, repo, image_sha="e" * 64 if failure == "hash" else None, env_extra=env)
    assert r.returncode != 0, r.stdout
    assert "Pin these" not in r.stdout and DIGEST not in r.stdout
    assert "success marker" in r.stderr, r.stderr


def test_a_lock_that_swallows_a_failed_build_with_no_push_says_nothing_was_built(
    tmp_path: Path,
) -> None:
    repo, _ = _thehub(tmp_path, lock=SWALLOWING_LOCK_STUB)
    r = _run(tmp_path, repo, extra=("--no-push",), env_extra={"STUB_BUILD_RC": "1"})
    assert r.returncode != 0, r.stdout
    assert "not pushed (--no-push)" not in r.stdout
    assert "nothing built" in r.stderr, r.stderr


# -- S2: the 4 GB floor in the Docker VM ------------------------------------


def test_under_4096_mb_available_in_the_docker_vm_nothing_is_built(tmp_path: Path) -> None:
    """Review S2: the floor was a header comment. --exclusive with
    --no-container skips the lock's own memory reading, so the script reads
    MemAvailable inside the VM itself, under the lock, before the build."""
    repo, _ = _thehub(tmp_path)
    r = _run(tmp_path, repo, env_extra={"STUB_VM_AVAILABLE_KB": str(4095 * 1024)})
    assert r.returncode != 0
    assert "4095 MB" in r.stderr and "4096 MB floor" in r.stderr, r.stderr
    assert not _docker_calls(tmp_path, "build") and not _docker_calls(tmp_path, "push")
    assert "Pin these" not in r.stdout


def test_an_unreadable_vm_memory_reading_refuses_rather_than_passes(tmp_path: Path) -> None:
    repo, _ = _thehub(tmp_path)
    r = _run(tmp_path, repo, env_extra={"STUB_VM_UNREADABLE": "1"})
    assert r.returncode != 0
    assert "could not read the Docker VM's available memory" in r.stderr, r.stderr
    assert not _docker_calls(tmp_path, "build")


def test_4096_mb_available_is_enough(tmp_path: Path) -> None:
    repo, _ = _thehub(tmp_path)
    r = _run(tmp_path, repo, env_extra={"STUB_VM_AVAILABLE_KB": str(4096 * 1024)})
    assert r.returncode == 0, r.stdout + r.stderr


def test_the_memory_probe_is_a_capped_offline_run_of_the_pinned_base_under_the_lock(
    tmp_path: Path,
) -> None:
    repo, _ = _thehub(tmp_path)
    assert _run(tmp_path, repo).returncode == 0
    calls = _log(tmp_path, "docker-locked").splitlines()
    (probe,) = [c for c in calls if "/proc/meminfo" in c]
    under_lock, args = probe.split("|", 1)
    assert under_lock == "1", "read under the lock: the build's own moment"
    words = args.split()
    assert words[0] == "run" and "--rm" in words and BASE in words
    for flag in ("--network none", "--memory 32m", "--cpus 0.2"):
        assert flag in args, flag
    (build,) = [i for i, c in enumerate(calls) if c.split("|", 1)[1].startswith("build ")]
    assert calls.index(probe) < build, "before the build"
    # A container path, like the hash check's: no Git Bash path conversion.
    (line,) = [ln for ln in SCRIPT.read_text(encoding="utf-8").splitlines()
               if "/proc/meminfo" in ln and "docker" in ln]
    assert "MSYS_NO_PATHCONV=1 docker run" in line


# -- N4: the recipe is the reviewed one --------------------------------------


@pytest.mark.parametrize("staged", [False, True])
def test_a_recipe_with_changes_against_head_is_refused(tmp_path: Path, staged: bool) -> None:
    """Review N4: the Dockerfile and test-constraints.txt are copied from the
    mykronos checkout; a local edit would be built and pinned unreviewed."""
    repo, _ = _thehub(tmp_path)
    mykronos, head = _mykronos(tmp_path)
    dockerfile = mykronos / "deploy" / "images" / "thehub-ci" / "Dockerfile"
    dockerfile.write_bytes(dockerfile.read_bytes() + b"RUN true\n")
    if staged:
        _git(mykronos, "add", "-A")
    r = _run(tmp_path, repo)
    assert r.returncode != 0 and head in r.stderr and "clean" in r.stderr, r.stderr
    assert _log(tmp_path, "docker") == "" and _log(tmp_path, "lock") == ""


def test_the_pin_block_names_the_mykronos_head_of_the_recipe(tmp_path: Path) -> None:
    repo, _ = _thehub(tmp_path)
    _, head = _mykronos(tmp_path)
    r = _run(tmp_path, repo)
    assert r.returncode == 0, r.stdout + r.stderr
    pin = r.stdout.split("Pin these", 1)[1]
    assert f"mykronos {head}" in pin


# -- earlier reviews -----------------------------------------------------------


def test_only_the_container_path_docker_runs_skip_git_bash_path_conversion(
    tmp_path: Path,
) -> None:
    # Review BL1: on the Concourse host docker is a native Windows program, so
    # Git Bash rewrites `cat /opt/thehub-ci/...` into C:/Program Files/Git/opt/...
    # and the check fails after the whole build. The build's -f and context
    # are host paths and NEED the conversion, so only the runs skip it.
    repo, _ = _thehub(tmp_path)
    assert _run(tmp_path, repo).returncode == 0
    calls = [ln.split(" ", 1) for ln in _log(tmp_path, "docker-env").splitlines()]
    assert {env for verb, env in calls if verb == "run"} == {"MSYS_NO_PATHCONV=1"}
    assert {env for verb, env in calls if verb == "build"} == {"MSYS_NO_PATHCONV=unset"}
    (run_line,) = [ln for ln in SCRIPT.read_text(encoding="utf-8").splitlines()
                   if "/opt/thehub-ci/" in ln and "docker" in ln]
    assert "MSYS_NO_PATHCONV=1 docker run" in run_line


def test_the_cr_checks_read_binary_so_git_bash_grep_sees_a_cr() -> None:
    # Review N-a: Git Bash's grep strips CRs in text mode, so `grep -q $'\r'`
    # never matches there; -U reads the bytes as they are.
    lines = [ln for ln in SCRIPT.read_text(encoding="utf-8").splitlines()
             if "grep" in ln and "$'\\r'" in ln]
    assert len(lines) == 2 and all("grep -qU " in ln for ln in lines), lines


def test_the_blob_check_hashes_the_bytes_unfiltered_under_autocrlf(tmp_path: Path) -> None:
    # Review N-b: with core.autocrlf=true, a plain hash-object hashes a CRLF
    # copy as the LF blob, so the byte-for-byte check passed what it should
    # refuse. A git that hands back CRLF bytes must fail that check.
    repo, _ = _thehub(tmp_path)
    _git(repo, "config", "core.autocrlf", "true")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    real_git = shutil.which("git")
    _script(bin_dir / "git",
            "#!/usr/bin/env bash\n"
            'if [ "$3" = cat-file ]; then\n'
            f'  "{real_git}" "$@" | sed \'s/$/\\r/\'\n'
            "else\n"
            f'  exec "{real_git}" "$@"\n'
            "fi\n")
    r = _run(tmp_path, repo)
    assert r.returncode != 0 and "byte for byte" in r.stderr, r.stderr
    assert _log(tmp_path, "docker") == ""


def test_the_pinned_digest_is_this_repositorys_not_the_first_listed(tmp_path: Path) -> None:
    # Review N-d: `index .RepoDigests 0` took whichever digest came first.
    repo, _ = _thehub(tmp_path)
    other = "sha256:" + "a" * 64
    r = _run(tmp_path, repo, env_extra={"STUB_OTHER_DIGEST": other})
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"THEHUB_CI_DIGEST: \"{DIGEST}\"" in r.stdout
    assert other not in r.stdout


def test_the_script_names_no_private_path() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert not re.search(r"[A-Za-z]:\\|/home/|/Users/|C:/", text)
    assert "\r" not in text, "bash in Git Bash fails on CRLF; .gitattributes keeps it LF"
