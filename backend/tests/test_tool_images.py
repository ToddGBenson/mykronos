"""Findings in tool images are listed, not scored (#666, Oracle policy 1.12).

On 2026-10-01 the ZAP scanner image - declared `x-mykronos-role: tool` in the
demo compose, run against synthetic data - carried 30 of the mykronos
repository's 39 open highs and held its score at no_go, so every deploy needed
an override. The role was declared and derived, and stopped at the build log.
These tests follow it the rest of the way: compose -> report -> finding ->
score, and pin that nothing is guessed and nothing is hidden.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from mykronos.adapters.base import ScanContext
from mykronos.adapters.containers_trivy import normalize
from mykronos.config import get_settings
from mykronos.estate_images import annotate_reports, derive
from mykronos.oracle import OracleEngine, load_policy
from mykronos.oracle.deploy_gate import _in_scope_sql
from mykronos.schemas import TriggeredBy
from tests.conftest import REPO, finding_payload, issue_token, post_findings, post_scan

ZAP = "ghcr.io/zaproxy/zaproxy:weekly"
PG = "postgres:15"


def _compose(root: Path) -> None:
    (root / "demo").mkdir()
    (root / "demo" / "docker-compose.yml").write_text(
        "x-mykronos-role: tool\nservices:\n  zap:\n    image: " + ZAP + "\n",
        encoding="utf-8",
    )
    (root / "docker-compose.yml").write_text(
        "services:\n  db:\n    image: " + PG + "\n", encoding="utf-8"
    )


def _report(image: str, extra: dict | None = None) -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Trivy", "version": "0.58.1", "rules": [
                    {"id": "CVE-1", "shortDescription": {"text": "CVE-1 summary"}}
                ]}},
                "results": [
                    {
                        "ruleId": "CVE-1",
                        "level": "error",
                        "message": {"text": "Package: libx\nInstalled Version: 1.0\n"
                                    "Vulnerability CVE-1\nSeverity: HIGH\nFixed Version: \n"},
                        "locations": [{"physicalLocation": {
                            "artifactLocation": {"uri": image, "uriBaseId": "ROOTPATH"},
                            "region": {"startLine": 1}}}],
                    }
                ],
                "properties": {"imageName": image, **(extra or {})},
            }
        ],
    }


def _context() -> ScanContext:
    return ScanContext(
        repo_full_name=REPO, capability="containers", tool_name="trivy",
        tool_version="0.58.1", commit_sha="a91f2c7", branch="main",
        workflow_run_id="", triggered_by=TriggeredBy.PUSH, workspace=None,
    )


class TestTheRoleReachesTheReport:
    def test_only_the_declared_tool_is_marked(self, tmp_path: Path) -> None:
        _compose(tmp_path)
        results = tmp_path / "results"
        results.mkdir()
        (results / "trivy-estate-zap.sarif").write_text(json.dumps(_report(ZAP)))
        (results / "trivy-estate-pg.sarif").write_text(json.dumps(_report(PG)))

        counts = annotate_reports(derive(tmp_path, {}), results)

        assert counts == {"reports": 2, "tool_reports": 1}
        zap = json.loads((results / "trivy-estate-zap.sarif").read_text())
        pg = json.loads((results / "trivy-estate-pg.sarif").read_text())
        assert zap["runs"][0]["properties"]["mykronosRole"] == "tool"
        assert "mykronosRole" not in pg["runs"][0]["properties"]

    def test_an_image_any_compose_runs_as_a_service_is_not_a_tool(
        self, tmp_path: Path
    ) -> None:
        """The stricter answer wins: losing a finding to a disagreement is the
        error worth avoiding."""
        _compose(tmp_path)
        (tmp_path / "other.yml").write_text(
            "services:\n  live-zap:\n    image: " + ZAP + "\n", encoding="utf-8"
        )
        (tmp_path / "docker-compose.override.yml").write_text(
            "services:\n  live-zap:\n    image: " + ZAP + "\n", encoding="utf-8"
        )
        results = tmp_path / "results"
        results.mkdir()
        (results / "trivy-estate-zap.sarif").write_text(json.dumps(_report(ZAP)))

        counts = annotate_reports(derive(tmp_path, {}), results)

        assert counts["tool_reports"] == 0


#: A tool served from the estate's own registry, as compose declares it.
_DIGEST = "sha256:" + "6" * 64
_CI_TOOLS = "${REGISTRY:-localhost:5000}/mykronos/ci-tools:1-p20261202@" + _DIGEST
#: What the containers lane scanned it as: the lane sets REGISTRY to the LAN
#: address for `derive-estate-images`, but the upload step annotates from a
#: derivation that never heard it, so its reference says localhost:5000.
_SCANNED = "192.0.2.1:5000/mykronos/ci-tools:1-p20261202@" + _DIGEST


def _registry_compose(root: Path, extra_services: str = "") -> None:
    (root / "docker-compose.yml").write_text(
        "services:\n"
        "  ci-tools:\n    image: " + _CI_TOOLS + "\n    x-mykronos-role: tool\n"
        "  db:\n    image: ${REGISTRY:-localhost:5000}/library/postgres:15.20\n"
        + extra_services,
        encoding="utf-8",
    )


def _write_reports(results: Path, *images: str) -> None:
    results.mkdir()
    for index, image in enumerate(images):
        (results / f"trivy-estate-{index}.sarif").write_text(json.dumps(_report(image)))


def _role(results: Path, index: int) -> str | None:
    document = json.loads((results / f"trivy-estate-{index}.sarif").read_text())
    return document["runs"][0]["properties"].get("mykronosRole")


class TestTheRoleSurvivesTheRegistry:
    """TheHub #62655: a declared tool is a tool whichever registry it was scanned from.

    oracle-gate/299 on main cf0df860 counted 1 critical and 83 highs from the
    ci-tools image, declared `x-mykronos-role: tool`, because its report named
    `192.168.65.254:5000/...` and the annotation looked for `localhost:5000/...`.
    """

    def test_a_declared_tool_scanned_under_another_registry_is_marked(
        self, tmp_path: Path
    ) -> None:
        _registry_compose(tmp_path)
        results = tmp_path / "results"
        _write_reports(results, _SCANNED, "192.0.2.1:5000/library/postgres:15.20")

        # `{}`: the upload step's derivation, which sets no REGISTRY.
        counts = annotate_reports(derive(tmp_path, {}), results)

        assert counts == {"reports": 2, "tool_reports": 1}
        assert _role(results, 0) == "tool"
        assert _role(results, 1) is None

    def test_the_same_registry_still_matches(self, tmp_path: Path) -> None:
        _registry_compose(tmp_path)
        results = tmp_path / "results"
        _write_reports(results, _SCANNED)

        counts = annotate_reports(derive(tmp_path, {"REGISTRY": "192.0.2.1:5000"}), results)

        assert counts["tool_reports"] == 1

    def test_a_service_sharing_the_repository_keeps_it_a_service(
        self, tmp_path: Path
    ) -> None:
        """Fail-safe, as `builds()` and `as_dict()` decide: anything running a
        repository as a service makes every report of it count, whatever its
        registry or tag."""
        _registry_compose(
            tmp_path,
            "  live:\n    image: registry.example.com/mykronos/ci-tools:2\n",
        )
        results = tmp_path / "results"
        _write_reports(
            results, _SCANNED, "registry.example.com/mykronos/ci-tools:2"
        )

        counts = annotate_reports(derive(tmp_path, {}), results)

        assert counts["tool_reports"] == 0
        assert _role(results, 0) is None
        assert _role(results, 1) is None

    def test_a_built_service_sharing_the_repository_keeps_it_a_service(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "app").mkdir()
        (tmp_path / "app" / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
        _registry_compose(
            tmp_path,
            "  app:\n    image: mykronos/ci-tools:local\n    build: ./app\n",
        )
        results = tmp_path / "results"
        _write_reports(results, _SCANNED, "192.0.2.1:5000/mykronos/ci-tools:abc123")

        counts = annotate_reports(derive(tmp_path, {}), results)

        assert counts["tool_reports"] == 0

    def test_this_repository_marks_ci_tools_as_the_lane_scans_it(
        self, tmp_path: Path
    ) -> None:
        """The real compose files, derived as the upload step derives them,
        against the name the containers lane reported on main cf0df860."""
        root = Path(__file__).resolve().parents[2]
        derivation = derive(root, {})
        ci_tools = next(
            reference for reference in derivation.images() if "/mykronos/ci-tools:" in reference
        )
        assert ci_tools.startswith("localhost:5000/")
        scanned = "192.0.2.1:5000/" + ci_tools.removeprefix("localhost:5000/")
        results = tmp_path / "results"
        _write_reports(results, scanned, "192.0.2.1:5000/mykronos-backend:abc123")

        counts = annotate_reports(derivation, results)

        assert _role(results, 0) == "tool"
        assert _role(results, 1) is None
        assert counts["tool_reports"] == 1


#: The lane's own registry as its reports name it, not as compose says it.
_LAN = "192.0.2.1:5000"


class TestEveryServiceShapeKeepsItsRepository:
    """TheHub #62655 review B1: the fail-safe must see every service, not only
    the ones the lane scans by reference or builds.

    A deploy-time override (`${VAR:-name:tag}`), a `build:` service whose
    `image:` is interpolated and an unresolved `image:` are in neither
    `as_dict()["images"]` nor `builds()`. Each still runs its repository as a
    service, so a tool elsewhere naming that repository must not mark its
    reports. On main the exact-reference match marked none of these.
    """

    def test_a_deploy_time_override_service_keeps_its_repository(
        self, tmp_path: Path
    ) -> None:
        """This repository's shape: deploy/mykronos runs the backend as a
        deploy-time override, and deploy/demo is file-level `tool`. A pin of
        the backend in the demo must not score out the product's own image."""
        (tmp_path / "deploy" / "mykronos").mkdir(parents=True)
        (tmp_path / "deploy" / "mykronos" / "docker-compose.yml").write_text(
            "services:\n  backend:\n"
            "    image: ${MYKRONOS_IMAGE_BACKEND:-mykronos-backend:latest}\n",
            encoding="utf-8",
        )
        (tmp_path / "deploy" / "demo").mkdir(parents=True)
        (tmp_path / "deploy" / "demo" / "docker-compose.yml").write_text(
            "x-mykronos-role: tool\nservices:\n  backend:\n"
            "    image: ${REGISTRY:-localhost:5000}/mykronos-backend:abc123\n",
            encoding="utf-8",
        )
        results = tmp_path / "results"
        _write_reports(results, _LAN + "/mykronos-backend:def456")

        counts = annotate_reports(derive(tmp_path, {}), results)

        assert _role(results, 0) is None
        assert counts["tool_reports"] == 0

    def test_a_built_service_with_an_interpolated_image_keeps_its_repository(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "app").mkdir()
        (tmp_path / "app" / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
        (tmp_path / "docker-compose.yml").write_text(
            "services:\n"
            "  app:\n    image: ${REGISTRY:-localhost:5000}/acme/app:1\n    build: ./app\n"
            "  mirror:\n    image: mirror.example/acme/app:1\n    x-mykronos-role: tool\n",
            encoding="utf-8",
        )
        results = tmp_path / "results"
        _write_reports(results, _LAN + "/acme/app:1")

        counts = annotate_reports(derive(tmp_path, {}), results)

        assert _role(results, 0) is None
        assert counts["tool_reports"] == 0

    def test_an_unresolved_service_keeps_its_repository(self, tmp_path: Path) -> None:
        (tmp_path / "docker-compose.yml").write_text(
            "services:\n"
            "  app:\n    image: ${PRIVATE_REGISTRY}/acme/app:1\n"
            "  mirror:\n    image: mirror.example/acme/app:1\n    x-mykronos-role: tool\n",
            encoding="utf-8",
        )
        results = tmp_path / "results"
        _write_reports(results, "registry.internal:5000/acme/app:1")

        counts = annotate_reports(derive(tmp_path, {}), results)

        assert _role(results, 0) is None
        assert counts["tool_reports"] == 0


class TestTheRoleReachesTheFinding:
    def test_a_marked_report_stamps_its_findings(self) -> None:
        outcome = normalize(json.dumps(_report(ZAP, {"mykronosRole": "tool"})).encode(), _context())

        assert outcome.findings
        assert all(f.raw_finding_json.get("image_role") == "tool" for f in outcome.findings)

    def test_an_unmarked_report_stamps_nothing(self) -> None:
        outcome = normalize(json.dumps(_report(PG)).encode(), _context())

        assert all("image_role" not in f.raw_finding_json for f in outcome.findings)


@pytest.fixture
def policy():
    return load_policy(get_settings().oracle_policy_path)


def _seed(client, auth, run_compaction) -> None:
    post_scan(client, auth, scan_run_id="run-1")
    post_findings(
        client,
        auth,
        [
            finding_payload(rule_id="TOOL-1", severity="critical", symbol="t1",
                            code_snippet="t1()", raw_finding_json={"image_role": "tool"}),
            finding_payload(rule_id="TOOL-2", severity="critical", symbol="t2",
                            code_snippet="t2()", raw_finding_json={"image_role": "tool"}),
            finding_payload(rule_id="SVC-1", severity="critical", symbol="s1",
                            code_snippet="s1()", raw_finding_json={}),
        ],
        scan_run_id="run-1",
    )
    run_compaction()


class TestTheScore:
    def test_tool_findings_do_not_count_and_are_reported(
        self, client, auth, catalog, run_compaction, policy
    ) -> None:
        assert policy.exclude_tool_images is True, "the shipped policy (1.12 onward) turns it on"
        _seed(client, auth, run_compaction)

        decision = OracleEngine(catalog, policy).evaluate(REPO)
        snapshot = decision.inputs_snapshot

        assert snapshot["findings"]["counts_by_severity"].get("critical") == 1
        tools = snapshot["decision_scope"]["tool_images"]
        assert tools["excluded"] is True
        assert tools["open_by_severity"] == {"critical": 2}
        assert "2 open finding(s) in tool images" in decision.reasoning

    def test_off_counts_everything_as_before(
        self, client, auth, catalog, run_compaction, policy
    ) -> None:
        _seed(client, auth, run_compaction)
        off = dataclasses.replace(policy, exclude_tool_images=False)

        decision = OracleEngine(catalog, off).evaluate(REPO)

        assert decision.inputs_snapshot["findings"]["counts_by_severity"].get("critical") == 3
        assert decision.inputs_snapshot["decision_scope"]["tool_images"] == {"excluded": False}
        assert "tool images" not in decision.reasoning

    def test_excluding_lowers_the_score(self, client, auth, catalog, run_compaction, policy):
        _seed(client, auth, run_compaction)

        on = OracleEngine(catalog, policy).evaluate(REPO).overall_risk_score
        off = OracleEngine(
            catalog, dataclasses.replace(policy, exclude_tool_images=False)
        ).evaluate(REPO).overall_risk_score

        assert on < off


#: The ci-tools image as the containers lane reported it on main cf0df860.
_CI_TOOLS_SCANNED = "192.168.65.254:5000/mykronos/ci-tools:1-p20261202@" + _DIGEST


def _containers_scan(
    client, run_compaction, scan_run_id: str, commit: str, started_at: str, raw: dict
) -> None:
    containers = {"Authorization": f"Bearer {issue_token(client, REPO, 'containers')}"}
    post_scan(
        client, containers, scan_run_id=scan_run_id, commit_sha=commit,
        capability="containers", tool_name="trivy", tool_version="0.58.1",
        started_at=started_at,
    )
    post_findings(
        client,
        containers,
        [
            finding_payload(
                rule_id="CVE-2026-0001", severity="high", title="libxml2 CVE-2026-0001",
                file_path="mykronos/ci-tools", line_start=1, line_end=1, symbol=None,
                code_snippet=None, package_name="libxml2", package_version="2.9.14",
                raw_finding_json=raw,
            )
        ],
        scan_run_id=scan_run_id,
        capability="containers",
    )
    run_compaction()


class TestARescanRefreshesTheRole:
    """TheHub #62655 review N2: the rollout rests on this.

    The ci-tools rows already open on main were ingested without `image_role`.
    The fix reaches them only because compaction replaces a re-seen finding's
    `raw_finding_json` and the `v3-package-image` identity leaves the role
    out: the next scan stamps the same row rather than opening a new one.
    """

    def test_a_rescan_with_the_role_takes_the_open_row_out_of_the_gate(
        self, client, catalog, run_compaction, policy
    ) -> None:
        assert policy.exclude_tool_images is True
        query = (
            "SELECT f.finding_id, f.first_seen_scan_run_id, f.last_seen_scan_run_id, "
            "f.status, json_extract_string(f.raw_finding_json, '$.image_role'), "
            f"{_in_scope_sql(policy)} FROM findings f WHERE f.capability = 'containers'"
        )

        _containers_scan(client, run_compaction, "ctr-1", "a" * 40, "2026-12-02T01:00:00",
                         {"ruleId": "CVE-2026-0001", "image": _CI_TOOLS_SCANNED})
        before = catalog.query(query)
        assert len(before) == 1
        finding_id = before[0][0]
        assert before[0][1:] == ("ctr-1", "ctr-1", "open", None, True)

        _containers_scan(client, run_compaction, "ctr-2", "b" * 40, "2026-12-02T05:00:00",
                         {"ruleId": "CVE-2026-0001", "image": _CI_TOOLS_SCANNED,
                          "image_role": "tool"})

        assert catalog.query(query) == [(finding_id, "ctr-1", "ctr-2", "open", "tool", False)]
