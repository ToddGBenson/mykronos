"""The backend verifies an https Concourse against the operator's CA (TheHub #63313).

`MYKRONOS_CONCOURSE_CA_CERT` names the PEM file of the CA that signed the web
node's certificate. Every call the backend makes to Concourse (the status
reads, the on-demand trigger, the build "why" reader, the health check and
the scheduled audits' fetch) then trusts that CA and nothing else.

Unset is today's behaviour, byte for byte: no `verify=` is passed at all. A
CA file that cannot be read is a failed read, never an unverified one.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import ssl
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from mykronos import ci, ci_why, jobs
from mykronos.ci import ConcourseClient, concourse_tls
from mykronos.ci_why import ConcourseWhyReader
from mykronos.config import Settings


@pytest.fixture(scope="module")
def ca_file(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A throwaway CA certificate (public part only), made for this run."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-only concourse ca")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    path = tmp_path_factory.mktemp("ca") / "ca.crt"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path


class _Response:
    status_code = 200

    def raise_for_status(self) -> None:
        return None

    def json(self) -> Any:
        return []


def _capture(calls: list[dict[str, Any]]) -> Any:
    def fake(url: str, **kwargs: Any) -> _Response:
        calls.append({"url": url, **kwargs})
        return _Response()

    return fake


# --- the setting ----------------------------------------------------------------


def test_the_setting_defaults_to_empty_and_reads_its_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MYKRONOS_CONCOURSE_CA_CERT", raising=False)
    assert Settings(_env_file=None).concourse_ca_cert == ""
    monkeypatch.setenv("MYKRONOS_CONCOURSE_CA_CERT", "/secrets/concourse-ca.crt")
    assert Settings(_env_file=None).concourse_ca_cert == "/secrets/concourse-ca.crt"


def test_no_ca_adds_nothing_to_the_call() -> None:
    """Today's call, exactly: not even `verify=True`."""
    assert concourse_tls("") == {}
    assert concourse_tls("   ") == {}


def test_a_ca_trusts_it_and_still_checks_the_name(ca_file: Path) -> None:
    kwargs = concourse_tls(str(ca_file))
    context = kwargs["verify"]
    assert isinstance(context, ssl.SSLContext)
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
    subjects = [dict(item[0] for item in c["subject"]) for c in context.get_ca_certs()]
    assert subjects == [{"commonName": "test-only concourse ca"}], (
        "only the operator's CA is trusted for Concourse, not the system's store"
    )


def test_a_missing_ca_file_raises_rather_than_falling_back(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        concourse_tls(str(tmp_path / "absent.crt"))


# --- every call site ------------------------------------------------------------


def test_the_status_read_passes_nothing_without_a_ca(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr("mykronos.ci.httpx2.get", _capture(calls))
    ConcourseClient("http://concourse.invalid").pipelines()
    assert calls and "verify" not in calls[0]


def test_the_status_read_verifies_against_the_ca(
    monkeypatch: pytest.MonkeyPatch, ca_file: Path
) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr("mykronos.ci.httpx2.get", _capture(calls))
    ConcourseClient("https://concourse.invalid", ca_cert=str(ca_file)).pipelines()
    assert isinstance(calls[0]["verify"], ssl.SSLContext)


def test_a_bad_ca_is_a_failed_read_not_an_unverified_one(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr("mykronos.ci.httpx2.get", _capture(calls))
    client = ConcourseClient("https://concourse.invalid", ca_cert=str(tmp_path / "absent.crt"))
    assert client.pipelines() is None
    assert calls == [], "no request may leave without the CA it was configured with"


def test_the_trigger_verifies_against_the_ca(
    monkeypatch: pytest.MonkeyPatch, ca_file: Path
) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr("mykronos.ci.httpx2.post", _capture(calls))
    client = ConcourseClient("https://concourse.invalid", ca_cert=str(ca_file))
    assert client.trigger_job("mykronos", "backend-tests", token="test-only")
    assert isinstance(calls[0]["verify"], ssl.SSLContext)


def test_the_why_reader_verifies_against_the_ca(
    monkeypatch: pytest.MonkeyPatch, ca_file: Path
) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr("mykronos.ci_why.httpx2.get", _capture(calls))
    ConcourseWhyReader("https://concourse.invalid", ca_cert=str(ca_file))._plan("7")
    assert isinstance(calls[0]["verify"], ssl.SSLContext)


def test_the_audits_fetch_verifies_against_the_ca(
    monkeypatch: pytest.MonkeyPatch, ca_file: Path
) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr("mykronos.jobs.httpx2.get", _capture(calls))
    jobs._concourse_fetch("https://concourse.invalid", ca_cert=str(ca_file))("/api/v1/info")
    assert isinstance(calls[0]["verify"], ssl.SSLContext)
    calls.clear()
    jobs._concourse_fetch("http://concourse.invalid")("/api/v1/info")
    assert "verify" not in calls[0]


def test_the_health_check_verifies_against_the_ca(
    monkeypatch: pytest.MonkeyPatch, ca_file: Path
) -> None:
    built: list[dict[str, Any]] = []

    class FakeAsyncClient:
        def __init__(self, **kwargs: Any) -> None:
            built.append(kwargs)

        async def __aenter__(self) -> FakeAsyncClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str) -> _Response:
            return _Response()

    monkeypatch.setattr("mykronos.jobs.httpx2.AsyncClient", FakeAsyncClient)
    result = asyncio.run(jobs.check_concourse("https://concourse.invalid", ca_cert=str(ca_file)))
    assert result.reachable
    assert isinstance(built[0]["verify"], ssl.SSLContext)
    built.clear()
    asyncio.run(jobs.check_concourse("http://concourse.invalid"))
    assert "verify" not in built[0]


def test_the_modules_share_one_helper() -> None:
    """One place decides how Concourse is verified; the readers import it."""
    assert ci_why.concourse_tls is ci.concourse_tls
    assert jobs.concourse_tls is ci.concourse_tls
