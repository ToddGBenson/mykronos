"""The reviewer and its key probe on the anthropic Python SDK 2.x (TheHub #62779).

2.0 is the first SDK release that sends API version 2026-10-21, and it changed
what goes on the wire: the key is sent as `Authorization: Bearer` instead of
`x-api-key`, a client holds one credential, and an empty key is sent instead of
refused. The other reviewer tests replace `anthropic.Anthropic` with a fake, so
none of them can see any of that.

These drive the INSTALLED SDK instead. `anthropic.Anthropic` is wrapped only to
hand it an httpx2 MockTransport, so the client is built from exactly the
arguments `reviewer.run_review` and `reviewer_key.probe_key` pass, and every
request is answered in-process: nothing reaches api.anthropic.com.

Pinned here, through the platform's own call sites:

- both send `anthropic-version: 2026-10-21` and `Authorization: Bearer <key>`,
  and no `x-api-key` (red on 1.x, which sends 2023-06-01 and `x-api-key`);
- the key passed in is the only credential sent: the client is built with
  `api_key` alone, and an `ANTHROPIC_AUTH_TOKEN` in the environment does not
  ride along, now that the key and a token share the `Authorization` header;
- the review request carries no `temperature`, `top_p` or `top_k` (a 400 on
  2026-10-21, on every model), and keeps adaptive thinking and the JSON schema;
- the SDK's own exceptions still sort a 401/403 as a refused key and a 5xx or a
  connection failure as unreachable, and the request id is still read;
- a blank key, from either source, sends nothing.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import anthropic
import httpx2
import pytest

from mykronos import reviewer_key
from mykronos.approvals import reviewer
from mykronos.config import Settings
from mykronos.db import Database
from mykronos.jobs import JobSkipped
from tests.test_reviewer import (  # noqa: F401 - fixtures and helpers
    APPROVE,
    _bearer,
    _delegate,
    _mint,
    _request,
    _review,
    tiered,
)
from tests.test_reviewer_key import Recorder

KEY = "sk-ant-test-not-a-real-key"
API_VERSION = "2026-10-21"
SAMPLING = ("temperature", "top_p", "top_k")
#: Everything that selects a credential on a 2.x client (one at most).
CREDENTIAL_ARGS = ("api_key", "auth_token", "credentials", "config", "profile")
#: What the SDK would otherwise read from the environment or from disk.
AMBIENT = (
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_PROFILE",
    "ANTHROPIC_CONFIG_DIR",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_FEDERATION_RULE_ID",
    "ANTHROPIC_ORGANIZATION_ID",
    "ANTHROPIC_IDENTITY_TOKEN",
    "ANTHROPIC_IDENTITY_TOKEN_FILE",
)


def _message(answer: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-5",
        "content": [{"type": "text", "text": json.dumps(answer)}],
        "stop_reason": "end_turn",
        "stop_sequence": None,
        "usage": {"input_tokens": 1, "output_tokens": 1},
    }


MODELS_PAGE = {"data": [], "has_more": False, "first_id": None, "last_id": None}


def _error(status: int) -> dict[str, Any]:
    kind = {401: "authentication_error", 403: "permission_error"}.get(status, "api_error")
    return {"type": "error", "error": {"type": kind, "message": f"status {status}"}}


class Wire:
    """Every request the SDK sent, what to answer it with, and the arguments
    each client was built from."""

    def __init__(self, status: int = 200, body: dict[str, Any] | None = None) -> None:
        self.requests: list[httpx2.Request] = []
        self.built: list[dict[str, Any]] = []
        self.status = status
        self.body = body
        self.fail: Exception | None = None

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        if self.fail is not None:
            raise self.fail
        body = self.body
        if body is None:
            body = MODELS_PAGE if request.url.path.endswith("/models") else _message(APPROVE)
        return httpx2.Response(self.status, json=body, headers={"request-id": "req_wire"})

    @property
    def last(self) -> httpx2.Request:
        assert self.requests, "nothing was sent"
        return self.requests[-1]


@pytest.fixture
def wire(monkeypatch: pytest.MonkeyPatch) -> Callable[..., Wire]:
    """The real `anthropic.Anthropic`, built from the platform's own arguments,
    with only a MockTransport added. Records the arguments it was built with."""
    for name in AMBIENT:
        monkeypatch.delenv(name, raising=False)
    real = anthropic.Anthropic

    def install(**kwargs: Any) -> Wire:
        recorder = Wire(**kwargs)

        def build(**args: Any) -> anthropic.Anthropic:
            recorder.built.append(args)
            transport = httpx2.MockTransport(recorder)
            return real(**args, http_client=httpx2.Client(transport=transport))

        monkeypatch.setattr(anthropic, "Anthropic", build)
        return recorder

    return install


@pytest.fixture
def live(client: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    """The reviewer in `live` mode with its own key setting."""
    monkeypatch.setattr(client.app.state.settings, "reviewer_api_key", KEY)
    monkeypatch.setattr(client.app.state.settings, "reviewer_mode", "live")
    return client


def _start_review(client: Any, admin_auth: dict[str, str]) -> Any:
    _delegate(client)
    author = _mint(client, admin_auth)
    request = _request(client, _bearer(author["token"]))
    return _review(client, _bearer(author["token"]), request)


class TestWhatTheReviewerSends:
    def test_api_version_2026_10_21_and_the_key_as_a_bearer_token(
        self, live, admin_auth, tiered, wire  # noqa: F811
    ) -> None:
        sent = wire()

        response = _start_review(live, admin_auth)

        assert response.status_code == 200, response.text
        assert len(sent.requests) == 1
        request = sent.last
        assert (request.method, request.url.host, request.url.path) == (
            "POST", "api.anthropic.com", "/v1/messages",
        )
        assert request.headers["anthropic-version"] == API_VERSION
        assert request.headers["authorization"] == f"Bearer {KEY}"
        assert "x-api-key" not in request.headers

    def test_the_request_body_keeps_its_shape_and_sends_no_sampling(
        self, live, admin_auth, tiered, wire  # noqa: F811
    ) -> None:
        sent = wire()

        _start_review(live, admin_auth)

        body = json.loads(sent.last.content)
        assert not set(SAMPLING) & set(body), body
        assert body["model"] == "claude-opus-5-5"
        assert body["thinking"] == {"type": "adaptive"}
        assert body["output_config"]["effort"] == "high"
        assert body["output_config"]["format"]["type"] == "json_schema"
        assert body["output_config"]["format"]["schema"] == reviewer.REVIEW_SCHEMA
        assert [m["role"] for m in body["messages"]] == ["user"]
        assert "fallbacks" not in body

    def test_the_answer_and_its_request_id_are_read(
        self, live, admin_auth, tiered, wire  # noqa: F811
    ) -> None:
        wire()

        body = _start_review(live, admin_auth).json()

        assert (body["verdict"], body["state"]) == ("approve", "approved")
        assert body["api_request_id"] == "req_wire"

    def test_the_client_is_given_one_credential(
        self, live, admin_auth, tiered, wire  # noqa: F811
    ) -> None:
        sent = wire()

        _start_review(live, admin_auth)

        (args,) = sent.built
        assert [a for a in CREDENTIAL_ARGS if args.get(a) is not None] == ["api_key"]

    def test_an_auth_token_in_the_environment_is_not_sent_too(
        self, live, admin_auth, tiered, wire, monkeypatch  # noqa: F811
    ) -> None:
        sent = wire()
        monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "ambient-token-not-ours")

        _start_review(live, admin_auth)

        headers = sent.last.headers
        assert headers.get_list("authorization") == [f"Bearer {KEY}"]
        assert "ambient-token-not-ours" not in str(headers.raw)


class TestHowTheReviewerReadsFailures:
    @pytest.mark.parametrize("status", [401, 403])
    def test_a_refused_key_is_a_refused_key(
        self, live, admin_auth, tiered, wire, status  # noqa: F811
    ) -> None:
        wire(status=status, body=_error(status))

        response = _start_review(live, admin_auth)

        assert response.status_code == 503
        row = reviewer_key.current(live.app.state.db)
        assert row is not None
        assert (row.state, row.http_status) == ("refused", status)

    def test_a_bad_request_is_not_a_refused_key(
        self, live, admin_auth, tiered, wire  # noqa: F811
    ) -> None:
        sent = wire(status=400, body=_error(400))

        response = _start_review(live, admin_auth)

        assert response.status_code == 503
        assert "(400)" in response.json()["detail"]
        assert reviewer_key.current(live.app.state.db) is None
        assert len(sent.requests) == 1  # a 400 is not retried

    def test_a_connection_failure_is_unavailable(
        self, live, admin_auth, tiered, wire  # noqa: F811
    ) -> None:
        sent = wire()
        sent.fail = httpx2.ConnectError("no route")

        response = _start_review(live, admin_auth)

        assert response.status_code == 503
        assert "could not reach the model" in response.json()["detail"]
        assert reviewer_key.current(live.app.state.db) is None
        # The reviewer keeps the SDK's default two retries for a dropped connection.
        assert len(sent.requests) == 3


class TestABlankKeySendsNothing:
    @pytest.mark.parametrize("configured, environment", [("", None), ("  ", "   "), ("", "\t")])
    def test_the_reviewer_refuses_before_any_request(
        self,
        live,
        admin_auth,
        tiered,  # noqa: F811
        wire,
        monkeypatch,
        configured: str,
        environment: str | None,
    ) -> None:
        sent = wire()
        monkeypatch.setattr(live.app.state.settings, "reviewer_api_key", configured)
        if environment is not None:
            monkeypatch.setenv("ANTHROPIC_API_KEY", environment)

        response = _start_review(live, admin_auth)

        assert response.status_code == 503
        assert "MYKRONOS_REVIEWER_API_KEY" in response.json()["detail"]
        assert sent.requests == [], "a blank key was sent"

    @pytest.mark.parametrize("environment", [None, "", "   "])
    async def test_the_probe_skips_before_any_request(
        self, wire, monkeypatch, settings: Settings, environment: str | None
    ) -> None:
        sent = wire()
        if environment is not None:
            monkeypatch.setenv("ANTHROPIC_API_KEY", environment)
        db = Database(settings.database_url)
        db.create_all()
        blank = SimpleNamespace(reviewer_api_key=" ", reviewer_mode="live", reviewer_model="")
        try:
            with pytest.raises(JobSkipped):
                await reviewer_key.probe_reviewer_key(db, blank, notifier=Recorder())
            row = reviewer_key.current(db)
            assert row is not None and row.state == "off"
        finally:
            db.close()
        assert sent.requests == [], "a blank key was sent"


class TestWhatTheProbeSends:
    def test_api_version_2026_10_21_and_the_key_as_a_bearer_token(self, wire) -> None:
        sent = wire()

        result = reviewer_key.probe_key(KEY)

        assert (result.state, result.http_status) == ("ok", 200)
        request = sent.last
        assert (request.method, request.url.path, request.url.params.get("limit")) == (
            "GET", "/v1/models", "1",
        )
        assert request.headers["anthropic-version"] == API_VERSION
        assert request.headers["authorization"] == f"Bearer {KEY}"
        assert "x-api-key" not in request.headers
        (args,) = sent.built
        assert [a for a in CREDENTIAL_ARGS if args.get(a) is not None] == ["api_key"]
        assert (args["timeout"], args["max_retries"]) == (reviewer_key.PROBE_TIMEOUT_SECONDS, 0)

    @pytest.mark.parametrize(
        "status, state",
        [(401, "refused"), (403, "refused"), (429, "unreachable"), (503, "unreachable")],
    )
    def test_the_sdks_errors_sort_as_before(self, wire, status: int, state: str) -> None:
        sent = wire(status=status, body=_error(status))

        result = reviewer_key.probe_key(KEY)

        assert (result.state, result.http_status) == (state, status)
        assert len(sent.requests) == 1  # max_retries=0: the job is the retry

    def test_a_connection_failure_is_unreachable(self, wire) -> None:
        sent = wire()
        sent.fail = httpx2.ConnectError("no route")

        assert reviewer_key.probe_key(KEY) == reviewer_key.ProbeResult("unreachable", None)
        assert len(sent.requests) == 1
