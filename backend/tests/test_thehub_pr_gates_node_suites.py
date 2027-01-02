"""`pr-gates` runs TheHub's node suites on the pull request (TheHub #62807).

TheHub pins its frontend behaviour with node suites (backend/tests/unit/
*.test.mjs and inline scripts) that pytest wrappers run through `node`. `unit`
has had node since #358, but only after the merge: no pull request's verdict
ran one, so TheHub #890's head was green on `Concourse / thehub` while its
Studio suite was red.

Now `fetch-node` hands `gates` a node binary pinned by version and sha256, and
the end of `gates` runs every wrapper that calls shutil.which("node") on the
branch's tree, with REQUIRE_NODE=1, failing on any skip that names node.

The node block is EXECUTED here, as it stands in the pipeline, on small trees
with a stub node, rather than grepped for words.
"""

from __future__ import annotations

import json
import re
import stat
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.pipeline_steps import find, job_plan

PIPELINE = Path(__file__).resolve().parents[2] / "deploy" / "concourse" / "pipelines" / "thehub.yml"
NODE_VERSION = "24.22.3"


def _doc() -> dict[str, Any]:
    return yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))


def _job(name: str) -> dict[str, Any]:
    return next(j for j in _doc()["jobs"] if j["name"] == name)


def _script(job: str, task: str) -> str:
    return str(find(_job(job)["plan"], task)["config"]["run"]["args"][-1])


def _node_block() -> str:
    lines = _script("pr-gates", "gates").splitlines()
    begin = next(i for i, ln in enumerate(lines) if ln.startswith("# BEGIN node suites"))
    end = lines.index("# END node suites")
    return "\n".join(lines[begin + 1:end]) + "\n"


# -- shape ------------------------------------------------------------------


@pytest.mark.parametrize("job", ["pr-gates", "gate-smoke"])
def test_fetch_node_runs_first_in_the_wrapper_that_holds_gates(job: str) -> None:
    """In the same timed `do:` as `gates`, ahead of it: a download that fails
    stops the `do:` before gates writes ran/rc, so `linux_absent` reads it as
    infrastructure (cancelled, asked again), never a red verdict."""
    wrapper = next(s for s in job_plan(_job(job))
                   if any(i.get("task") == "gates" for i in s.get("do") or []))
    assert [s.get("task") for s in wrapper["do"]] == ["fetch-node", "gates"]
    assert wrapper["on_failure"]["task"] == "linux-worker-absent"
    assert wrapper["on_error"]["task"] == "linux-worker-absent"


def test_fetch_node_gets_no_credential_and_runs_no_branch_code() -> None:
    fetch = find(_job("pr-gates")["plan"], "fetch-node")
    assert fetch["tags"] == ["linux"]
    assert not fetch.get("params")
    assert "((" not in json.dumps(fetch)
    assert fetch["input_mapping"] == {"pr": "pr-tree"}
    assert fetch["config"]["inputs"] == [{"name": "pr"}]
    assert fetch["config"]["outputs"] == [{"name": "node"}]
    # Its cache holds only the tarball, re-checked against the pin each run.
    assert fetch["config"]["caches"] == [{"path": "node-dist"}]
    script = _script("pr-gates", "fetch-node")
    # It reads only whether `pr` holds a head; nothing under pr/ is executed.
    assert re.findall(r"\bpr/\S+", script) == ["pr/.git/HEAD"]


def test_the_node_binary_is_pinned_by_version_and_sha256() -> None:
    script = _script("pr-gates", "fetch-node")
    assert re.findall(r"^NODE_VERSION=(\S+)$", script, re.M) == [NODE_VERSION]
    pins = dict(re.findall(r"^\s+(amd64|arm64)\) NODE_ARCH=\S+;\s+NODE_SHA256=([0-9a-f]{64}) ;;$",
                           script, re.M))
    assert set(pins) == {"amd64", "arm64"}
    # Node.js's SHASUMS256.txt for v24.22.3 (GPG-signed by a releaser).
    assert pins["amd64"] == "4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb"
    assert pins["arm64"] == "6e51a2ada00f0011cc266f65d98922b403d7ad88f809ca2aa615a5fe1ce6e86c"
    assert "https://nodejs.org/dist/v${NODE_VERSION}/${NODE_NAME}.tar.xz" in script


def test_the_tarball_is_checked_before_it_is_unpacked_and_the_binary_after() -> None:
    lines = [ln.strip() for ln in _script("pr-gates", "fetch-node").splitlines()]
    check = lines.index('echo "${NODE_SHA256}  ${NODE_TXZ}" | sha256sum -c -')
    unpack = next(i for i, ln in enumerate(lines) if "tarfile.open" in ln)
    version = lines.index('if [ "$NODE_GOT" != "v${NODE_VERSION}" ]; then')
    assert check < unpack < version


def test_a_tick_with_no_head_downloads_nothing(tmp_path: Path) -> None:
    (tmp_path / "pr").mkdir()
    r = subprocess.run(["bash", "-ec", _script("pr-gates", "fetch-node")], cwd=tmp_path,
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "no node to fetch" in r.stdout
    assert not (tmp_path / "node-dist").exists()


def test_gates_takes_node_and_still_no_credential() -> None:
    gates = find(_job("pr-gates")["plan"], "gates")
    assert {"name": "node"} in gates["config"]["inputs"]
    assert not gates.get("params")


def test_the_node_suites_run_after_the_deploy_gates_and_count_in_the_verdict() -> None:
    script = _script("pr-gates", "gates")
    deploy = script.index('bash "$JUDGE/scripts/pr_deploy_gates.sh"')
    begin = script.index("# BEGIN node suites")
    end = script.index("# END node suites")
    fold = script.index('[ "$NODE_RC" -eq 0 ] || [ "$DEPLOY_RC" -ne 0 ] || DEPLOY_RC=1')
    verdict = script.index('exit "$DEPLOY_RC"')
    assert deploy < begin < end < fold < verdict


def test_the_branchs_tests_run_unprivileged_with_require_node() -> None:
    block = _node_block()
    assert "NODE_AS=(setpriv --reuid=65534 --regid=65534 --clear-groups --)" in block
    assert block.count('"${NODE_AS[@]}" env -i ') == 1
    assert "REQUIRE_NODE=1" in block
    assert "--noconftest" in block


# -- behaviour: the block, executed -------------------------------------------


def _exe(path: Path, body: str) -> None:
    path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8", newline="\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


WRAPPER = '''\
import shutil
import subprocess


def test_the_suite_runs_under_node():
    node = shutil.which("node")
    assert node, "node not on PATH"
    out = subprocess.run([node, "suite.mjs"], capture_output=True, text=True)
    assert out.returncode == 0, out.stdout
'''


def _tree(tmp_path: Path, files: dict[str, str] | None = None, node: bool = True,
          suite_rc: int = 0) -> Path:
    """A task directory as `gates` sees it: pr/ with one node wrapper (unless
    `files` replaces it), and fetch-node's node/bin with a stub node. The stub
    python3 beside it is this interpreter, which has pytest, as the task's
    python3 has the hash-locked one."""
    pr = tmp_path / "pr"
    (pr / "backend" / "tests" / "unit").mkdir(parents=True)
    (pr / ".git").mkdir()
    (pr / ".git" / "HEAD").write_text("a" * 40 + "\n", encoding="utf-8")
    chosen = files if files is not None else {"tests/unit/test_suite.py": WRAPPER}
    for rel, text in chosen.items():
        p = pr / "backend" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text), encoding="utf-8")
    nb = tmp_path / "node" / "bin"
    nb.mkdir(parents=True)
    if node:
        _exe(nb / "node", f'[ "${{1:-}}" = --version ] && {{ echo v{NODE_VERSION}; exit 0; }}\n'
                          f'echo "ran $1"; exit {suite_rc}\n')
    _exe(nb / "python3", f'exec "{Path(sys.executable).as_posix()}" -X utf8 "$@"\n')
    return tmp_path


def _run(root: Path) -> tuple[int, str]:
    (root / "block.sh").write_text(
        "set -euo pipefail\nDEPLOY_RC=0\n" + _node_block()
        + 'echo "NODE_RC=$NODE_RC"\n',
        encoding="utf-8", newline="\n")
    r = subprocess.run(["bash", "block.sh"], cwd=root, capture_output=True, text=True, timeout=300)
    out = r.stdout + r.stderr
    assert r.returncode == 0, f"the block itself died under set -e: {out}"
    m = re.search(r"^NODE_RC=(\d+)$", out, re.M)
    assert m, out
    return int(m.group(1)), out


linux_only = pytest.mark.skipif(
    sys.platform == "win32",
    reason="the stub node has no .exe and env -i drops PATHEXT, so a Windows shutil.which "
           "cannot see it; the task, and CI, are Linux",
)


@linux_only
def test_a_passing_node_suite_passes(tmp_path: Path) -> None:
    rc, out = _run(_tree(tmp_path))
    assert rc == 0, out
    assert f"node v{NODE_VERSION}, REQUIRE_NODE=1" in out
    assert "1 test files call node" in out
    assert "1 passed" in out


@linux_only
def test_a_failing_node_suite_fails_the_gates(tmp_path: Path) -> None:
    rc, out = _run(_tree(tmp_path, suite_rc=1))
    assert rc != 0, out
    assert "the node suites failed" in out


@linux_only
def test_no_node_handed_over_fails(tmp_path: Path) -> None:
    rc, out = _run(_tree(tmp_path, node=False))
    assert rc == 1, out
    assert "fetch-node handed over no node" in out


@linux_only
def test_no_node_suite_found_fails(tmp_path: Path) -> None:
    rc, out = _run(_tree(tmp_path, files={"tests/unit/test_plain.py": "def test_x():\n    pass\n"}))
    assert rc == 1, out
    assert "no node suite was found" in out


@linux_only
def test_a_skip_that_names_node_fails_even_without_require_node(tmp_path: Path) -> None:
    """44 of TheHub's 65 wrappers predate REQUIRE_NODE and skip on a missing
    node whatever it says; with node present such a skip is still a failure."""
    files = {"tests/unit/test_old.py": '''\
        import shutil
        import pytest


        def test_old():
            if shutil.which("node") is None or True:
                pytest.skip("node not on PATH")
        '''}
    rc, out = _run(_tree(tmp_path, files=files))
    assert rc == 1, out
    assert "skipped for want of node" in out


@linux_only
def test_a_test_that_needs_an_uninstalled_package_is_skipped_and_named(tmp_path: Path) -> None:
    files = {"tests/unit/test_suite.py": WRAPPER, "tests/unit/test_app.py": '''\
        import shutil


        def test_needs_the_app():
            assert shutil.which("node")
            import fastapi_not_installed_62807  # noqa: F401
        '''}
    rc, out = _run(_tree(tmp_path, files=files))
    assert rc == 0, out
    assert "needs fastapi_not_installed_62807, not in pr-gates" in out


@linux_only
def test_a_module_missing_from_backend_itself_still_fails(tmp_path: Path) -> None:
    files = {"tests/unit/test_suite.py": WRAPPER, "services/__init__.py": "",
             "tests/unit/test_typo.py": '''\
        import shutil
        import services.no_such_module_62807  # noqa: F401


        def test_typo():
            assert shutil.which("node")
        '''}
    rc, out = _run(_tree(tmp_path, files=files))
    assert rc != 0, out
    assert "No module named 'services.no_such_module_62807'" in out


@linux_only
def test_a_conftest_fixture_is_skipped_but_an_unknown_one_fails(tmp_path: Path) -> None:
    conftest = "import pytest\n\n\n@pytest.fixture\ndef app_client():\n    return object()\n"
    asks = '''\
        import shutil


        def test_wants(app_client):
            assert shutil.which("node")
        '''
    rc, out = _run(_tree(tmp_path, files={"tests/conftest.py": conftest,
                                          "tests/unit/test_suite.py": WRAPPER,
                                          "tests/unit/test_wants.py": asks}))
    assert rc == 0, out
    assert "needs the conftest fixture app_client" in out
    rc, out = _run(_tree(tmp_path / "unknown", files={"tests/unit/test_suite.py": WRAPPER,
                                                       "tests/unit/test_wants.py": asks}))
    assert rc != 0, out
    assert "fixture 'app_client' not found" in out


def test_the_plugin_is_the_pipelines_not_the_branchs() -> None:
    """Written from the block, into a directory only root writes, never read
    from the pull request's tree."""
    block = _node_block()
    assert 'cat > "$NODE_HOME/plugin/pr_gates_node_suites.py" <<\'PLUGIN\'' in block
    assert 'PYTHONPATH="$PWD:$NODE_HOME/plugin"' in block
