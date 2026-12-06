#!/usr/bin/env python3
"""The agent-credential route inventory (TheHub #63018, #63020; D-187).

Every mutating route the backend serves (POST, PUT, PATCH, DELETE), with:

- **guard**: the auth dependency its signature carries, as the authz matrix
  derives it (`tests/test_route_authz_matrix.py::_derived_scheme`): `human`,
  `writer`, `principal`, `ingest-token`, `repo-read-token`, `hmac`, `public`;
- **exempt**: whether the perimeter gate lets the path through without its
  token (`mykronos.gate.is_exempt`);
- **handler_checks**: the write checks the handler's own source names. Static,
  and only a hint: a handler can delegate its check to a helper;
- **observed**: what an agent credential of each purpose actually gets, by
  carrier, measured by sending the authz matrix's dummy request (valid enough
  to reach the handler, naming nothing that exists) to a throwaway app.

Carriers (how an agent credential reaches the app):

- `alone`: the gate is on and the request carries only the agent bearer;
- `beside`: the gate is on and the request also carries the perimeter token
  (`X-Hub-Token`), which is how agents call the API today;
- `no-gate`: no `MYKRONOS_GATE_TOKEN` is configured, bearer only.

An observed value is `401`, a `403-<why>` the auth layer or the handler wrote,
or `admitted-<status>`: the auth layer let the agent through and the handler
answered (a 404 for a dummy id that would be a 200 with a real one, a 422 for a
body the handler's own validation refused, and so on).

**Nothing real is touched.** A scratch lake and SQLite database in a temporary
directory, every `MYKRONOS_*` variable removed from this process before the
backend is imported, and every outbound connection or name lookup that is not
loopback refused. The agent credentials it mints live only in the scratch
database and are never printed or written.

**No `.env` is read.** Importing `mykronos.main` runs its module-level
`app = create_app()`, and `Settings` reads `.env` from the working directory.
So the script changes into an empty temporary directory of its own before the
backend is imported, and stops if a `.env` is there. The apps it measures are
built with `_env_file=None` as well.

Two limits of the network guard: loopback is allowed, so a local service is
out of reach only because the scratch settings name none; and it patches
`socket.socket.connect` and `socket.getaddrinfo` in this process only, so a
subprocess, or a Windows overlapped connect, is not covered.

    python scripts/agent_route_inventory.py          # rewrite both outputs
    python scripts/agent_route_inventory.py --check  # exit 1 if either drifted

Run it with the backend's environment (the CI venv); it imports the backend
and its tests, like `scripts/dump_openapi.py`.
"""

from __future__ import annotations

import argparse
import atexit
import inspect
import json
import logging
import os
import re
import shutil
import socket
import sys
import tempfile
import uuid
from contextlib import ExitStack
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND = REPO_ROOT / "backend"
JSON_OUT = BACKEND / "tests" / "fixtures" / "agent_routes" / "inventory.json"
MD_OUT = REPO_ROOT / "docs" / "agent-route-inventory.md"

# --------------------------------------------------------------------------
# Guards, before the backend is imported.
# --------------------------------------------------------------------------

for _name in [k for k in os.environ if k.startswith("MYKRONOS_")]:
    del os.environ[_name]

_LOOPBACK = frozenset({"127.0.0.1", "::1", "localhost"})
_real_connect = socket.socket.connect
_real_getaddrinfo = socket.getaddrinfo


def _host(value: Any) -> str:
    host = value[0] if isinstance(value, tuple) else value
    return host.decode() if isinstance(host, bytes) else str(host)


def _loopback_connect(self: socket.socket, address: Any) -> None:
    if self.family in (socket.AF_INET, socket.AF_INET6) and _host(address) not in _LOOPBACK:
        raise OSError(f"agent_route_inventory refused a connection to {_host(address)!r}")
    _real_connect(self, address)


def _loopback_getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
    if host is not None and _host(host) not in _LOOPBACK:
        raise socket.gaierror(f"agent_route_inventory refused a lookup of {_host(host)!r}")
    return _real_getaddrinfo(host, *args, **kwargs)


socket.socket.connect = _loopback_connect  # type: ignore[method-assign,assignment]
socket.getaddrinfo = _loopback_getaddrinfo

# `mykronos.main` builds an app at import, and its `Settings` reads `.env` from
# the working directory (and puts the default `datalake` there). Import it from
# an empty directory, so a `.env` beside the caller is never loaded. Every path
# this script writes is absolute.
_IMPORT_CWD = Path(tempfile.mkdtemp(prefix="agent-route-inventory-"))
os.chdir(_IMPORT_CWD)


@atexit.register
def _remove_import_cwd() -> None:
    os.chdir(REPO_ROOT)
    shutil.rmtree(_IMPORT_CWD, ignore_errors=True)


if Path(".env").exists():
    raise SystemExit("agent_route_inventory: a .env is in the import directory; refusing to import")

sys.path.insert(0, str(BACKEND))

from fastapi.routing import APIRoute  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from mykronos.config import Settings  # noqa: E402
from mykronos.gate import AGENT_READ_PURPOSES, TOKEN_HEADER, is_exempt  # noqa: E402
from mykronos.main import create_app  # noqa: E402
from tests.conftest import ADMIN_TOKEN, VIEWER_TOKEN, WEBHOOK_SECRET  # noqa: E402
from tests.test_route_authz_matrix import (  # noqa: E402
    MUTATING,
    _derived_scheme,
    _request,
    _served_routes,
)

GATE = "inventory-perimeter-token"

#: The purposes measured. Every purpose outside `gate.AGENT_READ_PURPOSES`
#: (and not reading as `verifier`) resolves exactly as `author` does, so one
#: stands for all of them: `ux`, `hubops-reviewer`, `secrets`, `ci-triage`,
#: `helper`, `authz-matrix`, any free text.
PURPOSES: dict[str, str] = {
    "author": (
        "any purpose outside gate.AGENT_READ_PURPOSES, minted by a person (ux, hubops-reviewer, "
        "secrets, ci-triage, docs, triage and any other free text resolve the same way)"
    ),
    "security-champion": "in gate.AGENT_READ_PURPOSES, minted by a person",
    "delivery": "in gate.AGENT_READ_PURPOSES, minted by a person",
    "verifier": "VERIFIER_PURPOSE (#1284): VerifierScope and the viewer downgrade apply",
    "security-champion (agent-minted)": (
        "a child an `author` agent minted with purpose security-champion: the gate's read "
        "bypass trusts the purpose only on a person-minted credential"
    ),
}

CARRIERS: dict[str, str] = {
    "alone": "gate on; the agent bearer only",
    "beside": "gate on; the agent bearer and the perimeter token (X-Hub-Token)",
    "no-gate": "no MYKRONOS_GATE_TOKEN configured; the agent bearer only",
}

#: The seven routes a `verifier` credential wrote on main before #1284 (TheHub
#: #63018). Named so the regression test the story asks for can find them.
SEEN_IN_63018 = frozenset(
    {
        "DELETE /api/dashboard/triage/{finding_id}/claim",
        "DELETE /api/dashboard/triage/{finding_id}/snooze",
        "POST /api/dashboard/auto-triage/run",
        "POST /api/dashboard/inventory/reindex",
        "POST /api/exposure/probe",
        "POST /api/libraries/baseline",
        "POST /api/libraries/facts/refresh",
    }
)

#: Bodies for routes whose authz-matrix dummy body the handler's own
#: validation refuses with a 422 (after its write check, but a 422 alone does
#: not prove that). Each names nothing that exists, so the handler answers a
#: 404 or creates a row in the scratch database.
BODIES: dict[str, dict[str, Any]] = {
    "PATCH /api/dashboard/findings/{finding_id}/status": {
        "status": "false_positive",
        "reason": "agent route inventory",
    },
    "PATCH /api/libraries/managed": {
        "ecosystem": "pypi",
        "package_name": "agent-route-inventory-example",
        "status": "banned",
    },
    "POST /api/approvals": {
        "duty": "finding_disposition",
        "subject_ref": "agent-route-inventory",
        "statement": "agent route inventory",
    },
    "POST /api/dashboard/rule-vectors": {
        "capability": "sast",
        "tool": "inventory",
        "rule_id": "inventory-rule",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    },
    "POST /api/dashboard/triage/clusters/{cluster_id}/disposition": {
        "status": "false_positive",
        "reason": "agent route inventory",
    },
    "POST /api/exposure/endpoints": {"url": "https://example.test"},
}

#: Routes whose agent write the scratch data cannot reach, with the verdict
#: read from the handler instead and why. Kept short: each is a measurement
#: this script could not make, and says so in the outputs.
READ_FROM_THE_HANDLER: dict[str, tuple[str, str]] = {
    "PATCH /api/libraries/managed": (
        "yes",
        "libraries.set_entry lets an agent mark an in-use library tolerated and set its "
        "owner and note; banning, lifting a ban and loosening an approved library are a "
        "person's. The scratch lake has no SBOM, so only the ban (person-only) is reachable.",
    ),
}

#: Words in a handler's source that name a write check. A hint, not a proof.
_HANDLER_CHECKS = (
    ("may_write", re.compile(r"\bmay_write\b")),
    ("_require_writer", re.compile(r"\b_require_writer\(")),
    ("_writer", re.compile(r"\b_writer\(")),
    ("require_admin", re.compile(r"\brequire_admin\(")),
    ("Role.ADMIN", re.compile(r"\bRole\.ADMIN\b")),
    ("is_human", re.compile(r"\bis_human\b")),
    ("is_agent", re.compile(r"\bis_agent\b")),
)

_PARAM = re.compile(r"\{([^}:]+)(?::[^}]+)?\}")
_PLAUSIBLE = {"capability": "sast", "sha": "a" * 40, "subject": "x"}
_DUMMY_ID = str(uuid.UUID(int=63018))


def _url(template: str) -> str:
    """A concrete path for `is_exempt`, as test_verifier_purpose.py builds one."""
    return _PARAM.sub(lambda m: _PLAUSIBLE.get(m.group(1), _DUMMY_ID), template)


def _settings(root: Path, gate: str) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        datalake_dir=root / "datalake",
        database_url=f"sqlite:///{(root / 'mykronos.db').as_posix()}",
        run_compaction_in_background=False,
        run_jobs_in_background=False,
        admin_token=ADMIN_TOKEN,
        viewer_token=VIEWER_TOKEN,
        github_webhook_secret=WEBHOOK_SECRET,
        gate_token=gate,
        github_app_id="",
        github_app_private_key_path=None,
        hub_api_url="",
        hub_api_token="",
        rate_limit_requests_per_minute=100_000,
    )


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _mint(client: TestClient, purpose: str, headers: dict[str, str]) -> str:
    response = client.post(
        "/api/agents/credentials",
        json={"family": "inventory", "purpose": purpose, "ttl_hours": 1},
        headers=headers,
    )
    if response.status_code != 201:
        raise SystemExit(f"mint {purpose!r} answered {response.status_code}: {response.text[:200]}")
    return str(response.json()["token"])


def _send(spec: dict[str, Any], client: TestClient, key: str, headers: dict[str, str]) -> Any:
    if key in BODIES:
        method, path = key.split(" ", 1)
        return client.request(method, _url(path), headers=headers, json=BODIES[key])
    return _request({"spec": spec, "client": client}, key, headers)


def _classify(response: Any) -> str:
    code = response.status_code
    if code == 401:
        return "401"
    if code == 422:
        try:
            detail = response.json().get("detail")
        except ValueError:
            detail = None
        # FastAPI's own validation answers a list of errors, before the
        # handler runs; a handler's own 422 is a string.
        if isinstance(detail, list):
            return "422-body-refused-before-the-handler"
    if code != 403:
        return f"admitted-{code}"
    text = response.text
    if "may only read here without the perimeter token" in text:
        return "403-perimeter-reads-only"
    if "it may make only the GETs in" in text:
        return "403-verifier-scope"
    if "must be taken by a person" in text:
        return "403-human-only"
    if "must be done by a person" in text:
        return "403-handler-person-only"
    if "you have 'agent'" in text:
        return "403-handler-admin-only"
    if "you have 'viewer'" in text:
        return "403-served-as-viewer"
    return "403-handler-other"


def _handler_checks(route: Any) -> list[str]:
    original = getattr(route, "original_route", route)
    if not isinstance(original, APIRoute):
        return []
    try:
        source = inspect.getsource(original.endpoint)
    except (OSError, TypeError):
        return []
    return [name for name, pattern in _HANDLER_CHECKS if pattern.search(source)]


def _verdict(observed: dict[str, dict[str, str]]) -> str:
    """Whether a non-human principal can write here outside the perimeter gate.

    `yes` when any purpose is admitted beside the token or with no gate and the
    handler answered something other than a 422; `unproven` when the only
    answer past the auth dependencies is a 422 (a handler's 422 may come before
    its own write check; FastAPI's comes before the handler runs at all); `no`
    otherwise."""
    outcomes = [
        result
        for by_carrier in observed.values()
        for carrier, result in by_carrier.items()
        if carrier in ("beside", "no-gate")
    ]
    if any(r.startswith("admitted-") and r != "admitted-422" for r in outcomes):
        return "yes"
    if any(r in ("admitted-422", "422-body-refused-before-the-handler") for r in outcomes):
        return "unproven"
    return "no"


def measure() -> dict[str, Any]:
    # Every refusal logs a warning; a thousand of them bury the one line this prints.
    logging.disable(logging.WARNING)
    with ExitStack() as stack:
        scratch = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        apps: dict[str, tuple[TestClient, dict[str, str]]] = {}
        for name, gate in (("gated", GATE), ("open", "")):
            client = stack.enter_context(TestClient(create_app(_settings(scratch / name, gate))))
            operator = {**({TOKEN_HEADER: gate} if gate else {}), **_bearer(ADMIN_TOKEN)}
            tokens = {p: _mint(client, p, operator) for p in PURPOSES if "(" not in p}
            child_headers = {**({TOKEN_HEADER: gate} if gate else {}), **_bearer(tokens["author"])}
            tokens["security-champion (agent-minted)"] = _mint(
                client, "security-champion", child_headers
            )
            apps[name] = (client, tokens)

        gated_client = apps["gated"][0]
        served = _served_routes(gated_client.app)  # type: ignore[arg-type]
        spec = gated_client.app.openapi()  # type: ignore[attr-defined]
        mutating = sorted(k for k in served if k.split(" ", 1)[0] in MUTATING)

        routes: dict[str, Any] = {}
        for key in mutating:
            route = served[key]
            observed: dict[str, dict[str, str]] = {}
            for purpose in PURPOSES:
                by_carrier: dict[str, str] = {}
                for carrier in CARRIERS:
                    client, tokens = apps["open" if carrier == "no-gate" else "gated"]
                    headers = _bearer(tokens[purpose])
                    if carrier == "beside":
                        headers = {TOKEN_HEADER: GATE, **headers}
                    by_carrier[carrier] = _classify(_send(spec, client, key, headers))
                observed[purpose] = by_carrier
            verdict, source = _verdict(observed), "measured"
            if key in READ_FROM_THE_HANDLER:
                verdict, source = READ_FROM_THE_HANDLER[key][0], READ_FROM_THE_HANDLER[key][1]
            routes[key] = {
                "guard": _derived_scheme(route),
                "exempt": is_exempt(_url(key.split(" ", 1)[1])),
                "handler_checks": _handler_checks(route),
                "seen_in_63018": key in SEEN_IN_63018,
                "observed": observed,
                "non_human_write_outside_gate": verdict,
                "verdict_source": source,
            }

    verdicts = [r["non_human_write_outside_gate"] for r in routes.values()]
    return {
        "about": (
            "Generated by scripts/agent_route_inventory.py (TheHub #63018, #63020; D-187). "
            "Do not edit by hand: rerun the script."
        ),
        "agent_read_purposes": sorted(AGENT_READ_PURPOSES),
        "carriers": CARRIERS,
        "purposes": PURPOSES,
        "summary": {
            "mutating_routes": len(routes),
            "by_guard": _count(r["guard"] for r in routes.values()),
            "exempt_mutating_routes": sorted(k for k, r in routes.items() if r["exempt"]),
            "non_human_write_outside_gate": _count(verdicts),
        },
        "routes": routes,
    }


def _count(values: Any) -> dict[str, int]:
    out: dict[str, int] = {}
    for value in values:
        out[value] = out.get(value, 0) + 1
    return dict(sorted(out.items()))


# --------------------------------------------------------------------------
# The Markdown appendix.
# --------------------------------------------------------------------------


def _cell(by_carrier: dict[str, str], carriers: tuple[str, ...]) -> str:
    values = [by_carrier[c] for c in carriers]
    if len(set(values)) == 1:
        return values[0]
    return " / ".join(f"{c}: {v}" for c, v in zip(carriers, values, strict=True))


def render(data: dict[str, Any]) -> str:
    s = data["summary"]
    lines = [
        "# Agent credentials and the mutating routes",
        "",
        "<!-- Generated by scripts/agent_route_inventory.py. Do not edit by hand. -->",
        "",
        "The appendix to [D-187](decisions/D-187-agent-credential-purposes-are-an-allow-list-"
        "with-a-route-scope-each.md) (TheHub #63018, #63020). Regenerate with "
        "`python scripts/agent_route_inventory.py`; `--check` fails if this file or "
        "`backend/tests/fixtures/agent_routes/inventory.json` has drifted from the route table. "
        "No CI job runs `--check` yet (a D-187 follow-up), so this is a snapshot of the "
        "commit it was last generated on.",
        "",
        "Each row is measured, not read from the code: the authz matrix's dummy request "
        "(valid enough to reach the handler, naming nothing that exists) sent to a "
        "throwaway app with an agent credential of each purpose. `admitted-<status>` "
        "means the auth layer let the agent through and the handler answered; a 404 "
        "there is a dummy id that would be a 200 with a real one.",
        "",
        "## Summary",
        "",
        f"- Mutating routes (POST, PUT, PATCH, DELETE): **{s['mutating_routes']}**.",
        "- By the guard their signature carries: "
        + ", ".join(f"`{k}` {v}" for k, v in s["by_guard"].items())
        + ".",
        "- Mutating routes on a path the perimeter gate exempts: "
        + ", ".join(f"`{k}`" for k in s["exempt_mutating_routes"])
        + ".",
        "- A non-human principal can write outside the perimeter gate (beside the "
        "perimeter token, or with no gate configured): "
        + ", ".join(f"`{k}` {v}" for k, v in s["non_human_write_outside_gate"].items())
        + "."
        + (
            " `unproven` means the only answer past the auth dependencies was a 422, "
            "which may come before the handler's own write check."
            if "unproven" in s["non_human_write_outside_gate"]
            else ""
        ),
        "",
        "## Carriers",
        "",
        "| Carrier | Meaning |",
        "|---|---|",
        *(f"| `{k}` | {v} |" for k, v in data["carriers"].items()),
        "",
        "## Purposes measured",
        "",
        "| Purpose | What it stands for |",
        "|---|---|",
        *(f"| `{k}` | {v} |" for k, v in data["purposes"].items()),
        "",
        "## Every mutating route",
        "",
        "Columns: the guard; whether the gate exempts the path; the write checks the "
        "handler's source names (a hint); what a writer purpose (`author`) gets beside "
        "the perimeter token and with no gate; what `security-champion` and `delivery` "
        "get alone, then beside the token and with no gate; what `verifier` gets on "
        "every carrier; and the verdict. A route marked **63018** is one of the seven a "
        "verifier wrote before #1284.",
        "",
        "| Route | Guard | Exempt | Handler checks | `author` beside / no gate "
        "| read purposes alone | read purposes beside / no gate | `verifier` | "
        "Non-human write outside the gate |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    outside = ("beside", "no-gate")
    for key, r in data["routes"].items():
        o = r["observed"]
        reads_alone = _cell(
            {"sc": o["security-champion"]["alone"], "d": o["delivery"]["alone"]}, ("sc", "d")
        )
        reads_outside = _cell(
            {
                "sc": _cell(o["security-champion"], outside),
                "d": _cell(o["delivery"], outside),
            },
            ("sc", "d"),
        )
        mark = " **63018**" if r["seen_in_63018"] else ""
        verdict = r["non_human_write_outside_gate"]
        if r["verdict_source"] != "measured":
            verdict += " (read from the handler, below)"
        lines.append(
            f"| `{key}`{mark} | {r['guard']} | {'yes' if r['exempt'] else ''} "
            f"| {', '.join(r['handler_checks'])} | {_cell(o['author'], outside)} "
            f"| {reads_alone} | {reads_outside} "
            f"| {_cell(o['verifier'], tuple(data['carriers']))} "
            f"| {verdict} |"
        )
    lines += ["", "**Read from the handler, not measured:**", ""]
    lines += [
        f"- `{key}`: {r['verdict_source']}"
        for key, r in data["routes"].items()
        if r["verdict_source"] != "measured"
    ]
    lines += [
        "",
        "An agent-minted child of purpose `security-champion` is in the JSON beside "
        "these. It gets what `author` gets: the gate's read bypass trusts a purpose "
        "only on a credential a person minted, and beside the token nothing checks "
        "the purpose at all.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument(
        "--check", action="store_true", help="exit 1 if either output has drifted"
    )
    args = parser.parse_args()

    data = measure()
    as_json = json.dumps(data, indent=2, sort_keys=False) + "\n"
    as_md = render(data)

    if args.check:
        drifted = [
            path.relative_to(REPO_ROOT).as_posix()
            for path, text in ((JSON_OUT, as_json), (MD_OUT, as_md))
            # A Windows checkout may hold CRLF; the content is what is compared.
            if not path.exists()
            or path.read_text(encoding="utf-8").replace("\r\n", "\n") != text
        ]
        if drifted:
            print("Drifted from the route table; rerun the script: " + ", ".join(drifted))
            return 1
        print("The agent route inventory matches the route table.")
        return 0

    JSON_OUT.parent.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(as_json, encoding="utf-8", newline="\n")
    MD_OUT.write_text(as_md, encoding="utf-8", newline="\n")
    s = data["summary"]
    written = " and ".join(p.relative_to(REPO_ROOT).as_posix() for p in (JSON_OUT, MD_OUT))
    print(
        f"Wrote {written}: "
        f"{s['mutating_routes']} mutating routes; non-human write outside the gate "
        f"{s['non_human_write_outside_gate']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
