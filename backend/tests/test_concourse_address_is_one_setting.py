"""Concourse's address is one setting, not a literal in every consumer (TheHub #63313).

Concourse's web node moves off this host (DOT-4, epic 34873). Before this
story, the fly logins, the deploy verdict, Auto Deploy and the pipelines each
wrote `127.0.0.1:8080` (or `localhost:8080`) themselves, so the move was a code
change in a dozen files. Now each kind of consumer reads one setting, which
defaults to today's address:

* PowerShell: `Get-ConcourseEndpoint` in `deploy/OperatorEndpoint.ps1`
  (`CONCOURSE_URL` / `CONCOURSE_CA_CERT`, else the operator's endpoints.psd1);
* the backend: `MYKRONOS_CONCOURSE_URL` / `MYKRONOS_CONCOURSE_CA_CERT`, whose
  deployed default is in `deploy/mykronos/docker-compose.yml`;
* the TheHub pipeline: the `((concourse-url))` var in `vars/thehub.yml`.

The scan below fails when a Concourse address appears anywhere else in the
code this repository runs. A default belongs in one of the places listed in
ALLOWED, each with its reason; anything new either reads the setting or is
added there with one.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]

#: Today's Concourse as a consumer writes it. Port 8080 on loopback, on the
#: Docker host gateway name, or on the compose service name.
CONCOURSE_ADDRESS = re.compile(
    r"(?i)(?:127\.0\.0\.1|localhost|host\.docker\.internal|concourse):8080"
)

#: What is scanned: the code and configuration this repository runs. Tests
#: are not (they pin the defaults on purpose), nor are specs and history.
SCANNED_DIRS = ("deploy", "scripts", "backend/mykronos")
SCANNED_SUFFIXES = {".ps1", ".psd1", ".psm1", ".py", ".sh", ".yml", ".yaml", ".toml", ".json"}
SCANNED_FILES = ("backend/.env.example", "docs/OPERATOR-TASKS.md")

#: The only lines that may name a Concourse address, by file: a substring of
#: the line, and why it is allowed. Each must still match, or the entry is stale.
ALLOWED: dict[str, dict[str, str]] = {
    "deploy/OperatorEndpoint.ps1": {
        "$script:ConcourseDefaultUrl = 'http://127.0.0.1:8080'": (
            "THE default every PowerShell consumer shares, through Get-ConcourseEndpoint."
        ),
    },
    "deploy/mykronos/docker-compose.yml": {
        "MYKRONOS_CONCOURSE_URL: ${MYKRONOS_CONCOURSE_URL:-http://concourse:8080}": (
            "The backend container's default: the compose service name, the "
            "backend's side of the same setting."
        ),
    },
    "deploy/concourse/vars/thehub.yml": {
        "concourse-url: http://localhost:8080": (
            "The pipeline var's value, which the self-applying set-pipeline job reads."
        ),
    },
    "deploy/concourse/set-thehub-pipeline.ps1": {
        '[string]$ConcourseLinkUrl = "http://localhost:8080",': (
            "The hand apply's copy of that var; test_pipeline_conformance holds "
            "the two equal."
        ),
    },
    "scripts/audit_pipeline_timeouts.py": {
        'os.environ.get("CONCOURSE_URL", "http://127.0.0.1:8080")': (
            "A host Python script: the default for the same CONCOURSE_URL the "
            "PowerShell setting reads."
        ),
    },
    "deploy/concourse/docker-compose.yml": {
        "CONCOURSE_EXTERNAL_URL: ${CONCOURSE_EXTERNAL_URL:-http://localhost:8080}": (
            "Server side: the local web node's own external URL. It moves with "
            "the web node; it is not a consumer."
        ),
    },
    "deploy/concourse/setup.ps1": {
        '"CONCOURSE_EXTERNAL_URL=http://localhost:8080"': (
            "Server side: setup.ps1 stands the local web node up and writes its "
            "own .env."
        ),
        "Concourse is up on http://localhost:8080": (
            "Server side: the local web node it just started, published on loopback."
        ),
    },
    "backend/mykronos/ci.py": {
        "refused: compose defaulted it to `http://localhost:8080`": (
            "Prose: browser_url's docstring, the history of TheHub #60924."
        ),
        "URL is used only when it names a real host: `http://concourse:8080` is a": (
            "Prose: the same docstring, why a service name is no link."
        ),
    },
    "backend/mykronos/api/dashboard.py": {
        "# link to http://concourse:8080 resolves nowhere from a laptop": (
            "Prose: a comment on the same rule."
        ),
    },
}


def _scanned() -> list[Path]:
    files = [ROOT / name for name in SCANNED_FILES]
    for top in SCANNED_DIRS:
        for path in sorted((ROOT / top).rglob("*")):
            if not path.is_file() or path.suffix not in SCANNED_SUFFIXES:
                continue
            relative = path.relative_to(ROOT).as_posix()
            if "/tests/" in f"/{relative}" or "__pycache__" in relative or "/bin/" in relative:
                continue
            files.append(path)
    return files


def _hits(path: Path) -> list[tuple[int, str]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    return [
        (n, line.strip())
        for n, line in enumerate(text.splitlines(), 1)
        if CONCOURSE_ADDRESS.search(line)
    ]


def test_no_consumer_hard_codes_the_concourse_address() -> None:
    stray = []
    for path in _scanned():
        relative = path.relative_to(ROOT).as_posix()
        allowed = ALLOWED.get(relative, {})
        for n, line in _hits(path):
            if not any(fragment in line for fragment in allowed):
                stray.append(f"{relative}:{n}: {line}")
    assert not stray, (
        "A Concourse address is written into a consumer. Read the setting instead "
        "(PowerShell: Get-ConcourseEndpoint in deploy/OperatorEndpoint.ps1; backend: "
        "settings.concourse_url / concourse_ca_cert; thehub.yml: ((concourse-url))), "
        "or, for a default, add it to ALLOWED with its reason:\n" + "\n".join(stray)
    )


@pytest.mark.parametrize(
    ("relative", "fragment"),
    [(file, fragment) for file, fragments in ALLOWED.items() for fragment in fragments],
)
def test_every_allowed_line_still_exists_once(relative: str, fragment: str) -> None:
    text = (ROOT / relative).read_text(encoding="utf-8")
    assert text.count(fragment) == 1, (
        f"ALLOWED[{relative!r}] names {fragment!r}, which the file holds "
        f"{text.count(fragment)} times. Remove a stale entry with its last use."
    )


def test_the_scan_catches_every_shape_it_is_for(tmp_path: Path) -> None:
    for shape in (
        "$Base = 'http://127.0.0.1:8080'",
        'Concourse = "http://localhost:8080/"',
        "CONCOURSE_URL: http://host.docker.internal:8080",
        "MYKRONOS_CONCOURSE_URL=http://concourse:8080",
        "curl -s HTTP://LOCALHOST:8080/api/v1/info",
    ):
        probe = tmp_path / "probe.ps1"
        probe.write_text(shape + "\n", encoding="utf-8")
        assert _hits(probe), shape
    for unrelated in ("http://127.0.0.1:8100/healthz", "VAULT_ADDR=http://127.0.0.1:8200"):
        probe = tmp_path / "probe.ps1"
        probe.write_text(unrelated + "\n", encoding="utf-8")
        assert not _hits(probe), unrelated


def test_the_scan_reads_the_consumers_this_story_moved() -> None:
    """A scan that skipped these would pass for the wrong reason."""
    scanned = {path.relative_to(ROOT).as_posix() for path in _scanned()}
    for consumer in (
        "deploy/OperatorEndpoint.ps1",
        "deploy/concourse/Connect-AgentFly.ps1",
        "deploy/concourse/set-pipeline.ps1",
        "deploy/concourse/set-personal-soc-pipeline.ps1",
        "deploy/concourse/set-thehub-pipeline.ps1",
        "deploy/concourse/pipelines/thehub.yml",
        "deploy/mykronos/ConcourseRead.ps1",
        "deploy/mykronos/AutoDeploy.ps1",
        "deploy/mykronos/Watch-AutoDeploy.ps1",
        "deploy/mykronos/deploy.ps1",
        "deploy/mykronos/docker-compose.yml",
        "backend/mykronos/ci.py",
        "scripts/audit_pipeline_timeouts.py",
        "backend/.env.example",
        "docs/OPERATOR-TASKS.md",
    ):
        assert consumer in scanned, consumer


# --- PowerShell: every fly login and every reader takes the setting -----------

FLY_LOGINS = (
    "Connect-AgentFly.ps1",
    "set-pipeline.ps1",
    "set-personal-soc-pipeline.ps1",
    "set-thehub-pipeline.ps1",
)


@pytest.mark.parametrize("script", FLY_LOGINS)
def test_every_fly_login_reads_the_setting_and_passes_its_ca(script: str) -> None:
    text = (ROOT / "deploy" / "concourse" / script).read_text(encoding="utf-8")
    assert '. (Join-Path $PSScriptRoot "..\\OperatorEndpoint.ps1")' in text
    assert "Resolve-ConcourseLogin -Concourse $Concourse -CaCert $CaCert" in text
    assert re.search(r'\[string\]\$Concourse = ""', text), "-Concourse must default to the setting"
    assert re.search(r'\[string\]\$CaCert = ""', text)
    logins = re.findall(r"login --concourse-url \$Concourse(.*)", text)
    assert logins, f"{script} has no fly login"
    assert all(rest.strip().startswith("@caArgs") for rest in logins), logins
    code = re.sub(r"<#.*?#>", "", text, flags=re.DOTALL)
    code = "\n".join(line for line in code.splitlines() if not line.lstrip().startswith("#"))
    assert "--insecure" not in code and "skip-ssl-validation" not in code, (
        "verification is never switched off: a CA, or the system's trust"
    )


def test_the_deploy_verdict_and_auto_deploy_read_concourse_one_way() -> None:
    read = (ROOT / "deploy" / "mykronos" / "ConcourseRead.ps1").read_text(encoding="utf-8")
    assert ". (Join-Path $PSScriptRoot '..\\OperatorEndpoint.ps1')" in read
    assert "Get-ConcourseEndpoint" in read
    # Off loopback, only https: who answers is what the verdict trusts.
    assert "plain http off this host" in read
    auto = (ROOT / "deploy" / "mykronos" / "AutoDeploy.ps1").read_text(encoding="utf-8")
    promoted = auto[auto.index("function Get-PromotedSha") : auto.index("function Get-MainHead")]
    assert "Read-ConcourseJson" in promoted and "Invoke-RestMethod" not in promoted
    assert "ConcourseUrl" not in promoted
    watch = (ROOT / "deploy" / "mykronos" / "Watch-AutoDeploy.ps1").read_text(encoding="utf-8")
    assert "[string]$ConcourseUrl" not in watch


# --- the pipeline: one var ------------------------------------------------------


def test_thehub_pipeline_links_take_the_var() -> None:
    document = yaml.safe_load(
        (ROOT / "deploy" / "concourse" / "pipelines" / "thehub.yml").read_text(encoding="utf-8")
    )
    text = (ROOT / "deploy" / "concourse" / "pipelines" / "thehub.yml").read_text(encoding="utf-8")
    assert "CONCOURSE_URL: ((concourse-url))" in text
    assert document["anchors"]["hub_params"]["CONCOURSE_URL"] == "((concourse-url))"
    committed = yaml.safe_load(
        (ROOT / "deploy" / "concourse" / "vars" / "thehub.yml").read_text(encoding="utf-8")
    )
    # Today's value: the job links in TheHub's reports do not change on merge.
    assert committed["concourse-url"] == "http://localhost:8080"


# --- the backend: every Concourse call can carry the CA -------------------------

BACKEND = ROOT / "backend" / "mykronos"


def _calls(tree: ast.AST, name: str) -> list[ast.Call]:
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            called = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if called == name:
                found.append(node)
    return found


@pytest.mark.parametrize("cls", ["ConcourseClient", "ConcourseWhyReader"])
def test_every_concourse_client_is_built_with_the_ca(cls: str) -> None:
    missing = []
    total = 0
    for path in sorted(BACKEND.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for call in _calls(tree, cls):
            total += 1
            if "ca_cert" not in {kw.arg for kw in call.keywords}:
                missing.append(f"{path.relative_to(ROOT).as_posix()}:{call.lineno}")
    assert total, f"no {cls}( found: has it been renamed?"
    assert not missing, f"{cls} built without ca_cert= (MYKRONOS_CONCOURSE_CA_CERT): {missing}"


def _functions(path: Path) -> dict[str, ast.AST]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {
        node.name: node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
    }


@pytest.mark.parametrize(
    ("module", "scope"),
    [
        ("ci.py", "ConcourseClient"),
        ("ci_why.py", "ConcourseWhyReader"),
        ("jobs.py", "check_concourse"),
        ("jobs.py", "_concourse_fetch"),
    ],
)
def test_every_http_call_to_concourse_passes_the_tls_setting(module: str, scope: str) -> None:
    node = _functions(BACKEND / module)[scope]
    calls = [
        call
        for call in ast.walk(node)
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and isinstance(call.func.value, ast.Name)
        and call.func.value.id == "httpx2"
    ]
    assert calls, f"{module}:{scope} makes no httpx2 call: has it moved?"
    for call in calls:
        spread = [kw.value for kw in call.keywords if kw.arg is None]
        assert any(
            isinstance(value, ast.Call) and getattr(value.func, "id", "") == "concourse_tls"
            for value in spread
        ), f"{module}:{scope} line {call.lineno} calls Concourse without **concourse_tls(...)"
