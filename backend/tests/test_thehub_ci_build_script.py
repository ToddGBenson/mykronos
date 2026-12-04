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

Run here with stubs for docker and the lock: nothing is built or pushed.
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
case "$1" in
  build)
    ctx="${@: -1}"
    cp "$ctx/requirements.txt" "$STUB_LOG/seen-requirements.txt" ;;
  run) printf '%s\n' "$STUB_IMAGE_SHA" ;;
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
exec "$@"
"""


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                          text=True).stdout.strip()


def _thehub(tmp_path: Path, committed: bytes = DEVELOP) -> tuple[Path, str]:
    repo = tmp_path / "thehub"
    (repo / "backend").mkdir(parents=True)
    (repo / "backend" / "requirements.txt").write_bytes(committed)
    _git(repo, "init", "-q")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "commit", "-q", "-m", "develop")
    sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "update-ref", "refs/remotes/origin/develop", sha)
    # The Windows checkout's working tree: CRLF, and a line develop never had.
    (repo / "backend" / "requirements.txt").write_bytes(b"fastapi>=1.0\r\nlocal-only==1\r\n")
    (repo / "scripts").mkdir()
    (repo / "scripts" / "docker-test-lock.sh").write_text(LOCK_STUB)
    return repo, sha


def _run(tmp_path: Path, repo: Path, *, clock: str = "12:00", image_sha: str | None = None,
         extra: tuple[str, ...] = (), env_extra: dict[str, str] | None = None,
         ) -> subprocess.CompletedProcess[str]:
    log = tmp_path / "log"
    log.mkdir(exist_ok=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    (bin_dir / "docker").write_text(DOCKER_STUB)
    (bin_dir / "docker").chmod(0o755)
    env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", STUB_LOG=str(log),
               STUB_DIGEST=DIGEST, THEHUB_CI_BUILD_CLOCK=clock,
               STUB_IMAGE_SHA=image_sha or hashlib.sha256(DEVELOP).hexdigest())
    env.pop("MSYS_NO_PATHCONV", None)
    env.update(env_extra or {})
    return subprocess.run(["bash", str(SCRIPT), "--thehub", str(repo), "--no-fetch", *extra],
                          env=env, capture_output=True, text=True, timeout=60)


def _log(tmp_path: Path, name: str) -> str:
    path = tmp_path / "log" / name
    return path.read_text() if path.exists() else ""


def test_it_builds_develops_blob_not_the_working_tree(tmp_path: Path) -> None:
    repo, sha = _thehub(tmp_path)
    r = _run(tmp_path, repo)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "log" / "seen-requirements.txt").read_bytes() == DEVELOP
    want = hashlib.sha256(DEVELOP).hexdigest()
    assert f"THEHUB_CI_REQUIREMENTS_SHA256: \"{want}\"" in r.stdout
    assert f"THEHUB_CI_DIGEST: \"{DIGEST}\"" in r.stdout
    assert sha in r.stdout, "the develop commit it was built from"


def test_it_builds_without_provenance_from_the_pinned_base_under_the_exclusive_lock(
    tmp_path: Path,
) -> None:
    repo, _ = _thehub(tmp_path)
    assert _run(tmp_path, repo).returncode == 0
    tag = re.search(r"THEHUB_CI_TAG: (\S+)", PIPELINE.read_text(encoding="utf-8"))
    assert tag
    (build,) = [ln for ln in _log(tmp_path, "docker").splitlines() if ln.startswith("build ")]
    assert "--provenance=false" in build.split()
    assert f"BASE_IMAGE={BASE}" in build
    assert f"-t localhost:5000/mykronos/thehub-ci:{tag.group(1)}" in build
    lock = _log(tmp_path, "lock")
    assert lock.startswith("run ") and "--exclusive" in lock.split()
    assert any(ln.startswith("push ") for ln in _log(tmp_path, "docker").splitlines())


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
    assert not any(ln.startswith("push ") for ln in _log(tmp_path, "docker").splitlines())


def test_only_the_container_path_docker_run_skips_git_bash_path_conversion(
    tmp_path: Path,
) -> None:
    # Review BL1: on the Concourse host docker is a native Windows program, so
    # Git Bash rewrites `cat /opt/thehub-ci/...` into C:/Program Files/Git/opt/...
    # and the check fails after the whole build. The build's -f and context
    # are host paths and NEED the conversion, so only the run skips it.
    repo, _ = _thehub(tmp_path)
    assert _run(tmp_path, repo).returncode == 0
    calls = dict(ln.split(" ", 1) for ln in _log(tmp_path, "docker-env").splitlines())
    assert calls["run"] == "MSYS_NO_PATHCONV=1"
    assert calls["build"] == "MSYS_NO_PATHCONV=unset"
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
    (bin_dir / "git").write_text(
        "#!/usr/bin/env bash\n"
        'if [ "$3" = cat-file ]; then\n'
        f'  "{real_git}" "$@" | sed \'s/$/\\r/\'\n'
        "else\n"
        f'  exec "{real_git}" "$@"\n'
        "fi\n")
    (bin_dir / "git").chmod(0o755)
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


def test_the_header_asks_for_free_docker_vm_memory_first() -> None:
    # Review N-c: --exclusive --no-container skips the lock's memory reading.
    head = SCRIPT.read_text(encoding="utf-8").split("set -euo pipefail", 1)[0]
    assert "4 GB" in head


def test_the_script_names_no_private_path() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert not re.search(r"[A-Za-z]:\\|/home/|/Users/|C:/", text)
    assert "\r" not in text, "bash in Git Bash fails on CRLF; .gitattributes keeps it LF"
