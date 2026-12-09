"""A `verifier` credential reads, and is refused everything else (TheHub #62766).

The read-only purposes before it, `security-champion` and `delivery` (TheHub
#61954), are read-only at the perimeter only. Alone, such a credential passes
for the GETs in `gate.AGENT_READ`. Beside the perimeter token, on a path the
gate exempts, or on a deployment with no gate configured, it is a full agent,
and `Role.AGENT` may write. For every route nobody listed, that is
allow-by-default.

A verifier is deny-by-default. Its credential passes exactly the agent read
GETs and nothing else, whatever else the request carries: every other request
is a 403 from the auth layer, before routing, so no handler and no body
validation runs. The routes below are read from the app's own route table,
not from a list kept here, so a route added later is refused without anybody
remembering to add it.
"""

from __future__ import annotations

import re
import secrets
import tempfile
import uuid
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from starlette.routing import compile_path
from starlette.websockets import WebSocketDisconnect

from mykronos.adminauth import ActorKind, Principal, Role
from mykronos.agents import TOKEN_PREFIX, AgentCredentialError, mint_agent_credential
from mykronos.auth import hash_token
from mykronos.config import Settings
from mykronos.db.models import AgentCredential, AuditLogEntry, Delegation
from mykronos.gate import TOKEN_HEADER, is_agent_readable, is_exempt
from mykronos.github import FakeGitHubClient
from mykronos.github.factory import FakeGitHubClientFactory
from mykronos.lake import compact
from mykronos.main import create_app
from mykronos.schemas import utcnow
from tests.conftest import ADMIN_TOKEN, INSTALLATION, REPO, VIEWER_TOKEN, issue_token

GATE = "hub-token-value"
VERIFIER = "verifier"
MUTATING = frozenset({"POST", "PUT", "PATCH", "DELETE"})

#: The two refusals, word for word. Both are written by middleware before
#: routing; no handler says either, so a match proves the auth layer answered.
VERIFIER_REFUSED = (
    "This credential's purpose is 'verifier': it may make only the GETs in "
    "mykronos.gate.AGENT_READ, whatever else the request carries."
)
PERIMETER_REFUSED = (
    "This agent credential may only read here without the perimeter token "
    "(GET on mykronos.gate.AGENT_READ)."
)

# --------------------------------------------------------------------------
# The route table, read at collection.
# --------------------------------------------------------------------------


def _served() -> list[tuple[str, str]]:
    """Every `(METHOD, path)` the app serves, from its own route table.

    No lifespan runs, so the app touches no file: the paths below are never
    created. Recent FastAPI keeps an included router as one entry and walks it
    with `iter_route_contexts` (as test_route_authz_matrix.py does). HEAD is
    left out: Starlette adds it beside GET, and it is refused like any non-GET.
    """
    import fastapi.routing

    unused = Path(tempfile.gettempdir()) / "mykronos-verifier-route-table"
    app = create_app(
        Settings(
            datalake_dir=unused / "datalake",
            database_url=f"sqlite:///{(unused / 'mykronos.db').as_posix()}",
            run_compaction_in_background=False,
            run_jobs_in_background=False,
            gate_token="",
            github_app_id="",
            github_app_private_key_path=None,
        )
    )
    walk = getattr(fastapi.routing, "iter_route_contexts", None)
    routes = list(walk(app.routes)) if walk is not None else list(app.routes)
    served: set[tuple[str, str]] = set()
    for route in routes:
        path = getattr(route, "path", None)
        for method in getattr(route, "methods", None) or ():
            if path and method != "HEAD":
                served.add((method, path))
    return sorted(served)


SERVED = _served()

#: A plausible value for each path parameter; anything unnamed is a uuid.
#: The verifier is refused before routing, so these only have to make the URL
#: one the route matches, which each test checks.
DUMMY_ID = str(uuid.UUID(int=62766))
PLAUSIBLE = {"capability": "sast", "sha": "a" * 40, "subject": "x"}
_PARAM = re.compile(r"\{([^}:]+)(?::[^}]+)?\}")


def _url(template: str, values: dict[str, str] | None = None) -> str:
    chosen = {**PLAUSIBLE, **(values or {})}
    return _PARAM.sub(lambda m: chosen.get(m.group(1), DUMMY_ID), template)


MUTATING_ROUTES = [f"{m} {p}" for m, p in SERVED if m in MUTATING]
#: The GETs a verifier may make: those whose URL `gate.AGENT_READ` admits.
READABLE = [f"{m} {p}" for m, p in SERVED if is_agent_readable(m, _url(p))]
OTHER_GETS = [f"{m} {p}" for m, p in SERVED if m == "GET" and f"{m} {p}" not in READABLE]

#: The agent read routes, pinned. A route that starts matching AGENT_READ (or
#: stops) fails `test_the_read_routes_are_the_pinned_list` until it is named
#: here on purpose, because adding one widens what a verifier may read.
READ_ROUTES = frozenset(
    {
        # [TheHub #63161] The record a delegation rests on: counts, never a
        # rationale or a note (test_agent_read_scorecard.py pins its keys).
        "GET /api/agent/scorecard",
        "GET /api/agents/whoami",
        "GET /api/approvals",
        "GET /api/approvals/delegations",
        "GET /api/approvals/delegations/{delegation_id}/stats",
        "GET /api/approvals/samples",
        "GET /api/approvals/shadow-reviews",
        "GET /api/approvals/{request_id}",
        "GET /api/approvals/{request_id}/chain",
        "GET /api/approvals/{request_id}/evidence",
        "GET /api/briefing/daily",
        "GET /api/briefing/weekly",
        "GET /api/dashboard/briefing",
        "GET /api/dashboard/findings/{finding_id}",
        "GET /api/dashboard/repos/{repo_id}/findings",
        "GET /api/dashboard/repos/{repo_id}/open-findings",
        "GET /api/dashboard/repos/{repo_id}/risk-acceptances",
        "GET /api/dashboard/repos/{repo_id}/risk-acceptances/{acceptance_id}",
        "GET /api/dashboard/repos/{repo_id}/scan-health",
        "GET /api/dashboard/triage",
        "GET /api/risk-acceptances",
        "GET /api/risk-acceptances/{record_id}",
    }
)

# --------------------------------------------------------------------------
# Apps and callers.
# --------------------------------------------------------------------------


def _settings(root: Path, gate: str) -> Settings:
    return Settings(
        datalake_dir=root / "datalake",
        database_url=f"sqlite:///{(root / 'mykronos.db').as_posix()}",
        run_compaction_in_background=False,
        run_jobs_in_background=False,
        admin_token=ADMIN_TOKEN,
        viewer_token=VIEWER_TOKEN,
        gate_token=gate,
        github_app_id="",
        github_app_private_key_path=None,
        # Hundreds of requests from one credential; the limiter is not the
        # control under test.
        rate_limit_requests_per_minute=100_000,
    )


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _operator() -> dict[str, str]:
    return {TOKEN_HEADER: GATE, **_bearer(ADMIN_TOKEN)}


def _mint(client: TestClient, purpose: str, headers: dict[str, str] | None = None) -> Any:
    response = client.post(
        "/api/agents/credentials",
        json={"family": "claude-opus-5.5", "purpose": purpose},
        headers=headers or _operator(),
    )
    assert response.status_code == 201, response.text
    return response.json()


def _say(response: Any) -> str:
    return f"{response.status_code}: {response.text[:300]}"


#: How the verifier's credential reaches the app. `alone` is how it is meant
#: to be used; the other two are where a read-only perimeter purpose turns
#: into a full agent, and where deny-by-default has to hold anyway.
CARRIERS = ("alone", "beside-the-perimeter-token", "no-gate-configured")


@pytest.fixture(scope="module")
def apps(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, Any]]:
    """A gated app and an ungated one, each with a person-minted verifier."""
    with ExitStack() as stack:
        out: dict[str, Any] = {}
        for name, gate in (("gated", GATE), ("open", "")):
            root = tmp_path_factory.mktemp(f"verifier-{name}")
            client = stack.enter_context(TestClient(create_app(_settings(root, gate))))
            out[name] = (client, _mint(client, VERIFIER)["token"])
        yield out


def _caller(apps: dict[str, Any], carrier: str) -> tuple[TestClient, dict[str, str]]:
    if carrier == "no-gate-configured":
        client, token = apps["open"]
        return client, _bearer(token)
    client, token = apps["gated"]
    if carrier == "beside-the-perimeter-token":
        return client, {TOKEN_HEADER: GATE, **_bearer(token)}
    return client, _bearer(token)


def _refusal(carrier: str, url: str) -> str:
    """Alone, the perimeter refuses first, as it does for every read-only
    purpose; on a path it exempts, and wherever it has already let the
    request through, the verifier check does."""
    if carrier == "alone" and not is_exempt(url):
        return PERIMETER_REFUSED
    return VERIFIER_REFUSED


# --------------------------------------------------------------------------
# 1. Every mutating route is a 403.
# --------------------------------------------------------------------------


class TestEveryMutatingRouteIsRefused:
    def test_the_route_table_was_read(self) -> None:
        """Guards the parametrisation below: an empty walk would collect
        nothing and pass. The decision route is named so a walk that finds
        only some routes fails too."""
        assert MUTATING_ROUTES
        assert "POST /api/approvals/{request_id}/decisions" in MUTATING_ROUTES
        assert OTHER_GETS
        assert "GET /api/agents/credentials" in OTHER_GETS

    @pytest.mark.parametrize("carrier", CARRIERS)
    @pytest.mark.parametrize("key", MUTATING_ROUTES)
    def test_refused_before_routing(self, apps: dict[str, Any], key: str, carrier: str) -> None:
        method, template = key.split(" ", 1)
        url = _url(template)
        assert compile_path(template)[0].match(url), f"{url} does not reach {template}"
        client, headers = _caller(apps, carrier)

        response = client.request(method, url, headers=headers, json={})

        assert response.status_code == 403, _say(response)
        assert response.json() == {"detail": _refusal(carrier, url)}, _say(response)


class TestEveryOtherReadIsRefused:
    """Deny-by-default covers the GETs too: only the agent reads pass."""

    @pytest.mark.parametrize("carrier", CARRIERS)
    @pytest.mark.parametrize("key", OTHER_GETS)
    def test_refused_before_routing(self, apps: dict[str, Any], key: str, carrier: str) -> None:
        template = key.split(" ", 1)[1]
        url = _url(template)
        client, headers = _caller(apps, carrier)

        response = client.get(url, headers=headers)

        assert response.status_code == 403, _say(response)
        assert response.json() == {"detail": _refusal(carrier, url)}, _say(response)

    @pytest.mark.parametrize("carrier", CARRIERS)
    @pytest.mark.parametrize("method", ["HEAD", "OPTIONS"])
    def test_head_and_options_on_a_read_route(
        self, apps: dict[str, Any], carrier: str, method: str
    ) -> None:
        client, headers = _caller(apps, carrier)

        response = client.request(method, "/api/approvals", headers=headers)

        assert response.status_code == 403, _say(response)

    @pytest.mark.parametrize("carrier", CARRIERS)
    def test_a_websocket_is_closed_on_it(self, apps: dict[str, Any], carrier: str) -> None:
        """No websocket is served today, and the perimeter gate (an HTTP
        middleware) passes websockets straight through. One added later is
        closed on a verifier with 1008, policy, rather than the router's 1000."""
        client, headers = _caller(apps, carrier)

        with (
            pytest.raises(WebSocketDisconnect) as closed,
            client.websocket_connect("/api/approvals", headers=headers),
        ):
            pass

        assert closed.value.code == 1008

    def test_a_refusal_is_audited_with_the_purpose(self, apps: dict[str, Any]) -> None:
        client, headers = _caller(apps, "beside-the-perimeter-token")

        client.post("/api/approvals/x/decisions", headers=headers, json={})

        with client.app.state.db.session() as session:
            entries = list(
                session.execute(
                    select(AuditLogEntry).where(AuditLogEntry.action == "verifier.refused")
                ).scalars()
            )
            session.expunge_all()
        (entry, *_) = [e for e in entries if e.detail.get("path") == "/api/approvals/x/decisions"]
        assert entry.actor_kind == "agent"
        assert entry.detail["purpose"] == VERIFIER
        assert entry.detail["method"] == "POST"


class TestAPathIsMatchedWhole:
    """In Python's `re`, `$` also matches before a trailing newline, and so
    does Starlette's router: `GET /api/approvals%0a` is served as
    `/api/approvals`. The allow-lists match the whole path the router sees,
    so a trailing newline is neither an agent read nor an exempt path."""

    def test_the_patterns(self) -> None:
        assert is_agent_readable("GET", "/api/approvals")
        assert is_exempt("/healthz")
        assert not is_agent_readable("GET", "/api/approvals\n")
        assert not is_agent_readable("GET", "/api/agents/whoami\n")
        assert not is_exempt("/healthz\n")
        assert not is_exempt("/api/oracle/deploy-gate\n")

    @pytest.mark.parametrize("carrier", CARRIERS)
    def test_a_verifier_read_with_a_trailing_newline(
        self, apps: dict[str, Any], carrier: str
    ) -> None:
        client, headers = _caller(apps, carrier)

        response = client.get("/api/approvals%0a", headers=headers)

        assert response.status_code == 403, _say(response)

    def test_a_trailing_newline_is_not_exempt(self, apps: dict[str, Any]) -> None:
        client, _ = apps["gated"]

        response = client.get("/healthz%0a")

        assert response.status_code == 401, _say(response)


# --------------------------------------------------------------------------
# 2. The agent read routes answer 200.
# --------------------------------------------------------------------------

IMAGE = "postgres:15"
RULE = "CVE-2026-62766"


@contextmanager
def _estate(root: Path, gate: str) -> Iterator[dict[str, Any]]:
    """An app with one of everything a read route names: a repository, a
    finding, a risk acceptance and its approval request, a delegation."""
    with TestClient(create_app(_settings(root, gate))) as client:
        github = FakeGitHubClient()
        github.add_repo(REPO, files={"README.md": "# payments"})
        github.installations[INSTALLATION] = {"id": INSTALLATION, "suspended_at": None}
        client.app.state.github_factory = FakeGitHubClientFactory(github)

        onboarded = client.post(
            "/api/repos",
            json={
                "github_repo_full_name": REPO,
                "github_installation_id": INSTALLATION,
                "default_branch": "main",
                "scanned_by": "github_actions",
            },
            headers=_operator(),
        )
        assert onboarded.status_code == 201, onboarded.text

        ingest = _bearer(issue_token(client, REPO, "containers"))
        run = client.post(
            "/api/ingest/scan-run",
            json={
                "scan_run_id": "scan-62766",
                "repo_full_name": REPO,
                "capability": "containers",
                "tool_name": "trivy",
                "commit_sha": "a91f2c7",
                "branch": "main",
                "triggered_by": "push",
                "started_at": "2026-09-20T09:00:00",
                "scan_status": "success",
                "finding_count": 1,
            },
            headers=ingest,
        )
        assert run.status_code == 200, run.text
        found = client.post(
            "/api/ingest/findings",
            json={
                "scan_run_id": "scan-62766",
                "capability": "containers",
                "findings": [
                    {
                        "rule_id": RULE,
                        "title": f"{RULE} in libc6",
                        "description": "x",
                        "severity": "medium",
                        "file_path": "library/postgres",
                        "package_name": "libc6",
                        "package_version": "2.36",
                        "raw_finding_json": {"image": IMAGE},
                    }
                ],
            },
            headers=ingest,
        )
        assert found.status_code == 200, found.text
        compact(client.app.state.catalog, client.app.state.buffer)
        finding_id = str(
            client.app.state.catalog.query(
                "SELECT finding_id FROM findings WHERE rule_id = ?", [RULE]
            )[0][0]
        )

        proposed = client.post(
            "/api/risk-acceptances",
            json={
                "repo": REPO,
                "scope": {"capability": "containers", "image": IMAGE, "fixed_version": "absent"},
                "deviation_type": "vendor_dependency",
                "justification": "Debian has not published a fix for this package.",
                "residual_likelihood": "low",
                "residual_impact": "low",
                "risk_owner": "risk-owner",
                "requested_until": (date.today() + timedelta(days=60)).isoformat(),
                "premises": [{"type": "no_fixed_version"}],
                "milestones": [
                    {"title": "Apply the fix", "due": "2026-11-25", "ends_weakness": True}
                ],
            },
            headers=_operator(),
        )
        assert proposed.status_code == 201, proposed.text

        with client.app.state.db.session() as session:
            delegation = Delegation(
                granted_by="operator",
                grant_request_id="test",
                duty="finding_disposition",
                tiers=["low", "medium"],
                approver_families=["claude-opus-5.5"],
                constraints={"approver_purposes": ["security-champion"]},
                sampling=0.0,
                expires_at=utcnow() + timedelta(days=30),
            )
            session.add(delegation)
            session.flush()
            delegation_id = delegation.id

        yield {
            "client": client,
            "token": _mint(client, VERIFIER)["token"],
            "ids": {
                "repo_id": str(onboarded.json()["id"]),
                "finding_id": finding_id,
                "request_id": str(proposed.json()["approval_request_id"]),
                "record_id": str(proposed.json()["risk_acceptance"]["id"]),
                "acceptance_id": str(proposed.json()["risk_acceptance"]["id"]),
                "delegation_id": str(delegation_id),
            },
        }


@pytest.fixture(scope="module")
def estates(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, dict[str, Any]]]:
    """The estate behind a gate, and on a deployment with none."""
    with ExitStack() as stack:
        yield {
            name: stack.enter_context(
                _estate(tmp_path_factory.mktemp(f"verifier-estate-{name}"), gate)
            )
            for name, gate in (("gated", GATE), ("open", ""))
        }


@pytest.fixture(scope="module")
def estate(estates: dict[str, dict[str, Any]]) -> dict[str, Any]:
    return estates["gated"]


def _reader(
    estates: dict[str, dict[str, Any]], carrier: str
) -> tuple[dict[str, Any], dict[str, str]]:
    """The estate a carrier reads, and the verifier's headers there."""
    if carrier == "no-gate-configured":
        return estates["open"], _bearer(estates["open"]["token"])
    headers = _bearer(estates["gated"]["token"])
    if carrier == "beside-the-perimeter-token":
        headers = {TOKEN_HEADER: GATE, **headers}
    return estates["gated"], headers


class TestTheAgentReadRoutesAnswer:
    def test_the_read_routes_are_the_pinned_list(self) -> None:
        assert set(READABLE) == READ_ROUTES

    @pytest.mark.parametrize("carrier", CARRIERS)
    @pytest.mark.parametrize("key", sorted(READ_ROUTES))
    def test_200(self, estates: dict[str, dict[str, Any]], key: str, carrier: str) -> None:
        estate, headers = _reader(estates, carrier)
        url = _url(key.split(" ", 1)[1], estate["ids"])

        response = estate["client"].get(url, headers=headers)

        assert response.status_code == 200, f"{url} -> {_say(response)}"

    @pytest.mark.parametrize("carrier", CARRIERS)
    def test_as_a_viewer_whatever_it_carries(
        self, estates: dict[str, dict[str, Any]], carrier: str
    ) -> None:
        """Served as a viewer even beside the perimeter token or with no gate:
        raw output stays withheld, and no `may_write` check in any handler can
        pass."""
        estate, headers = _reader(estates, carrier)

        me = estate["client"].get("/api/agents/whoami", headers=headers)

        assert me.status_code == 200, _say(me)
        assert (me.json()["kind"], me.json()["role"]) == ("agent", "viewer")
        assert me.json()["provenance"]["purpose"] == VERIFIER

    def test_through_the_tunnel_the_perimeter_token_is_still_wanted(
        self, estate: dict[str, Any]
    ) -> None:
        # The gate looks for the header, not its value.
        headers = {**_bearer(estate["token"]), "Cf-Connecting-Ip": "the-edge"}

        response = estate["client"].get("/api/approvals", headers=headers)

        assert response.status_code == 401, _say(response)


class TestAVerifierAnAgentMintedIsNoWider:
    """The read bypass is trusted only on a credential a person minted, as for
    every read-only purpose; the restriction holds on any credential."""

    def test_refused_alone_and_beside_the_perimeter_token(self, estate: dict[str, Any]) -> None:
        client: TestClient = estate["client"]
        author = _mint(client, "author")["token"]
        child = _mint(client, VERIFIER, headers={TOKEN_HEADER: GATE, **_bearer(author)})
        full = {TOKEN_HEADER: GATE, **_bearer(child["token"])}

        alone = client.get("/api/approvals", headers=_bearer(child["token"]))
        read = client.get("/api/approvals", headers=full)
        write = client.post("/api/agents/credentials", headers=full, json={"family": "x"})

        assert alone.status_code == 401, _say(alone)
        assert read.status_code == 200, _say(read)
        assert write.status_code == 403, _say(write)
        assert write.json() == {"detail": VERIFIER_REFUSED}


# --------------------------------------------------------------------------
# 3. At mint.
# --------------------------------------------------------------------------


#: Each prints as `verifier`, or folds to it, and is not it. Written as escapes:
#: ruff refuses literal invisible characters in source.
LOOKALIKES = {
    "zero-width-space": "verifier\u200b",
    "soft-hyphen": "veri\u00adfier",
    "variation-selector-16": "verifier\ufe0f",
    "hangul-filler": "verifier\u3164",
    "braille-blank": "verifier\u2800",
    "fullwidth": "\uff56\uff45\uff52\uff49\uff46\uff49\uff45\uff52",
    "mathematical-bold": (
        "\U0001d42f\U0001d41e\U0001d42b\U0001d422\U0001d41f\U0001d422\U0001d41e\U0001d42b"
    ),
    "cyrillic-ie": "v\u0435rifi\u0435r",
    "cyrillic-i": "ver\u0456f\u0456er",
    "dotless-i": "ver\u0131fier",
    "combining-acute": "ve\u0301rifier",
    "no-break-space": "verif\u00a0ier",
}

#: Plain ASCII that is not `verifier` and names it: refused, not guessed at.
#: Any purpose whose letters contain `verif` must be exactly `verifier`.
ASCII_NEAR_MISSES = [
    "Verifier",
    "VERIFIER",
    "verifiers",
    "verifier-agent",
    "verifer",
    "veri-fier",
    "verification-bot",
]


def _mint_as_operator(client: TestClient, auth: dict[str, str], purpose: str) -> Any:
    return client.post(
        "/api/agents/credentials",
        json={"family": "claude-opus-5.5", "purpose": purpose},
        headers=auth,
    )


class TestAtMint:
    """A near miss of a purpose that RESTRICTS fails open: the operator meant
    a read-only credential and would get one that may write. So it is refused
    at mint rather than issued and trusted."""

    @pytest.mark.parametrize("purpose", [pytest.param(v, id=k) for k, v in LOOKALIKES.items()])
    def test_a_lookalike_of_verifier_is_refused(
        self, client: TestClient, admin_auth: dict[str, str], purpose: str
    ) -> None:
        response = _mint_as_operator(client, admin_auth, purpose)

        assert response.status_code == 403, _say(response)
        assert "ASCII" in response.json()["detail"], _say(response)

    @pytest.mark.parametrize("purpose", ASCII_NEAR_MISSES)
    def test_an_ascii_near_miss_is_refused(
        self, client: TestClient, admin_auth: dict[str, str], purpose: str
    ) -> None:
        response = _mint_as_operator(client, admin_auth, purpose)

        assert response.status_code == 403, _say(response)
        assert "'verifier'" in response.json()["detail"], _say(response)

    @pytest.mark.parametrize(
        "purpose",
        [pytest.param("r\u00e9viseur", id="accented"), pytest.param("auth\tor", id="tab")],
    )
    def test_any_purpose_that_is_not_printable_ascii_is_refused(
        self, client: TestClient, admin_auth: dict[str, str], purpose: str
    ) -> None:
        response = _mint_as_operator(client, admin_auth, purpose)

        assert response.status_code == 403, _say(response)
        assert "ASCII" in response.json()["detail"], _say(response)

    @pytest.mark.parametrize(
        "purpose",
        ["author", "independent-reviewer", "security-champion", "delivery", "ux", "a b", ""],
    )
    def test_other_ascii_purposes_mint_as_before(
        self, client: TestClient, admin_auth: dict[str, str], purpose: str
    ) -> None:
        assert _mint_as_operator(client, admin_auth, purpose).status_code == 201

    def test_the_exact_spelling_mints(self, client: TestClient, admin_auth: dict[str, str]) -> None:
        response = client.post(
            "/api/agents/credentials",
            json={"family": "claude-opus-5.5", "purpose": f"  {VERIFIER} "},
            headers=admin_auth,
        )

        assert response.status_code == 201, _say(response)

    def test_a_read_only_agent_may_not_mint(self, client: TestClient) -> None:
        """Depth behind the 403 above: an agent served as a viewer (a verifier,
        or a read-only purpose let through the perimeter alone) never mints a
        child, which could carry any purpose and write."""
        reader = Principal(
            actor="agent:claude:reader",
            role=Role.VIEWER,
            kind=ActorKind.AGENT,
            provenance={"purpose": VERIFIER, "instance": "i-1", "on_behalf_of": "operator"},
        )

        with pytest.raises(AgentCredentialError):
            mint_agent_credential(
                client.app.state.db, minted_by=reader, family="claude", purpose="author"
            )


def _written(client: TestClient, purpose: str) -> str:
    """A credential row written straight to the store, past mint: one minted
    before the mint rule, or by code that does not call it."""
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    with client.app.state.db.session() as session:
        session.add(
            AgentCredential(
                token_sha256=hash_token(token),
                actor=f"agent:test:{uuid.uuid4().hex[:8]}",
                family="claude-opus-5.5",
                lineage=[],
                on_behalf_of="operator",
                purpose=purpose,
                minted_by="operator",
                minted_at=utcnow(),
                expires_at=utcnow() + timedelta(hours=1),
            )
        )
    return token


class TestTheRestrictionAgreesWithMint:
    """Whatever mint refuses because it reads as `verifier` is held to the
    verifier's reads if it exists anyway, beside the perimeter token too."""

    @pytest.mark.parametrize(
        "purpose",
        [
            *(pytest.param(v, id=k) for k, v in LOOKALIKES.items()),
            pytest.param("Verifier", id="capital"),
            pytest.param("verifier-2", id="suffixed-digit"),
        ],
    )
    def test_held_to_the_reads(self, apps: dict[str, Any], purpose: str) -> None:
        client, _ = apps["gated"]
        full = {TOKEN_HEADER: GATE, **_bearer(_written(client, purpose))}

        me = client.get("/api/agents/whoami", headers=full)
        write = client.post("/api/agents/credentials", headers=full, json={"family": "x"})

        assert me.status_code == 200, _say(me)
        assert me.json()["role"] == "viewer", _say(me)
        assert write.status_code == 403, _say(write)
        assert write.json() == {"detail": VERIFIER_REFUSED}

    def test_a_purpose_that_only_contains_it_is_not(self, apps: dict[str, Any]) -> None:
        """Mint refuses `verification-bot` now; one that exists already keeps
        what it had, so shipping this breaks no live credential but a verifier."""
        client, _ = apps["gated"]
        full = {TOKEN_HEADER: GATE, **_bearer(_written(client, "verification-bot"))}

        me = client.get("/api/agents/whoami", headers=full)

        assert me.json()["role"] == "agent", _say(me)
