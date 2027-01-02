"""`dast-edge` scans TheHub through Cloudflare and reports as its own lane (TheHub #60708, D-154).

`dast-prod` scans the origin on the LAN, so the edge's headers and TLS and the
tunnel's path allowlist were outside every scan. `dast-edge` is the same
passive baseline pointed at the public hostname, with three things around it:
proof that the request went through Cloudflare, an unauthenticated perimeter
check, and a refusal to report a crawl Cloudflare challenged as a clean scan.

Since TheHub #63637 most addresses are closed at the tunnel, and only hub's API
may still be refused by the app's gate. What is never taken for a refusal is a
200, a 404 from an app, or no answer at all.

Since TheHub #63648 the addresses come from a public resolver, for the checks
and for ZAP. The stand-in curl and ZAP below reach the inside unless they are
pinned to what that resolver said, as they do on a network whose own DNS names
the inside.

The task script is EXECUTED as it stands in the pipeline, with curl, ZAP, pip,
python3 and git stubbed to record what they were asked to do, rather than
grepped for words. The one textual change is `/zap/wrk`, ZAP's hardcoded report
directory, which is pointed at a temporary directory.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PIPELINE = ROOT / "deploy" / "concourse" / "pipelines" / "thehub.yml"
VARS = ROOT / "deploy" / "concourse" / "vars" / "thehub.yml"
JOB = "dast-edge"
TASK = "zap-baseline-edge"
SHA = "0123456789abcdef0123456789abcdef01234567"
HUB = "https://hub.example.net"
SIBLING = "https://mk.example.net"
APP = "https://app.example.net"
DEMO = "https://demo.example.net"

#: What the stand-in public resolver says about every name.
PUBLIC = ["104.16.0.1", "104.16.0.2"]
RESOLVERS = ("https://1.1.1.1/", "https://8.8.8.8/")
#: An address that is not public. A shared one (RFC 6598), because this repository
#: takes no private one.
NOT_PUBLIC = "100.64.1.2"


def _doc() -> dict[str, Any]:
    return yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))


def _jobs() -> dict[str, dict[str, Any]]:
    return {job["name"]: job for job in _doc()["jobs"]}


def _task(job: str, name: str) -> dict[str, Any]:
    return next(step for step in _jobs()[job]["plan"] if step.get("task") == name)


def _script(job: str = JOB, task: str = TASK) -> str:
    return _task(job, task)["config"]["run"]["args"][-1]


# -- shape --------------------------------------------------------------------


def test_it_runs_on_the_daily_clock_like_dast_prod() -> None:
    """Same cadence, same serialisation, same ceiling: no extra load on prod."""
    edge, prod = _jobs()[JOB], _jobs()["dast-prod"]
    triggers = [s["get"] for s in edge["plan"] if s.get("trigger")]

    assert triggers == ["daily"]
    assert not any(s.get("passed") for s in edge["plan"])
    assert edge["serial_groups"] == prod["serial_groups"]
    assert _task(JOB, TASK)["timeout"] == _task("dast-prod", "zap-baseline")["timeout"]


def test_it_is_in_the_prod_group() -> None:
    """Concourse hides a job that is in no group."""
    groups = {g["name"]: g["jobs"] for g in _doc()["groups"]}
    assert JOB in groups["prod"]


def test_the_scan_profile_is_dast_prods() -> None:
    """Baseline, passive, 5-minute spider. Not an active scan through Cloudflare.

    Two additions. `--hook` loads the request signer (#60724) and looks where
    ZAP's requests end up (#63648). `-silent` is there because ZAP cannot look up
    the add-on server with its DNS replaced. Neither changes the spider budget
    or the scan mode. `dast-prod` carries a
    hook of its own since 2026-10-21 -- it seeds the crawl from TheHub's route
    list -- and pipes its output to a log; neither is part of the profile.
    """
    profile = re.compile(r"zap-baseline\.py [^\n|]*")

    def bare(lines: list[str]) -> list[str]:
        return [
            re.sub(r' --hook="[^"]*"| -z "-silent"| 2>&1| \\$', "", line).strip()
            for line in lines
        ]

    assert bare(profile.findall(_script())) == bare(
        profile.findall(_script("dast-prod", "zap-baseline"))
    )
    assert '--hook="$SIGNER_DIR/hook.py"' in _script()
    assert "zap-full-scan" not in _script()
    assert "zap-api-scan" not in _script()


def test_it_targets_the_public_hostnames_over_https() -> None:
    params = _task(JOB, TASK)["config"]["params"]
    committed = yaml.safe_load(VARS.read_text(encoding="utf-8"))

    assert params["TARGET_URL"] == "((thehub-public-url))"
    assert params["SIBLING_URL"] == "((mykronos-public-url))"
    assert params["APP_URL"] == "((mykronos-app-public-url))"
    assert params["DEMO_URL"] == "((thehub-demo-public-url))"
    assert committed["thehub-public-url"] == "https://hub.toddbenson.net"
    assert committed["mykronos-public-url"] == "https://mykronos.toddbenson.net"
    assert committed["mykronos-app-public-url"] == "https://mykronos-app.toddbenson.net"
    applier = (ROOT / "deploy" / "concourse" / "set-thehub-pipeline.ps1").read_text(
        encoding="utf-8"
    )
    assert '"mykronos-app-public-url: $MykronosAppPublicUrl"' in applier
    assert committed["thehub-public-url"] != committed["thehub-prod-url"]


def test_it_uses_this_pipelines_token_and_never_mykronoss() -> None:
    """mykronos's ingestion token must never resolve in thehub's scope."""
    params = _task(JOB, TASK)["config"]["params"]
    assert params["MYKRONOS_TOKEN"] == "((thehub-ingestion-token))"
    assert "mykronos-ingestion-token" not in yaml.safe_dump(_jobs()[JOB])


def test_it_reports_to_thehub_under_its_own_target() -> None:
    """Distinguishable from `dast-prod` in TheHub's lifecycle, too."""
    edge = yaml.safe_dump(_jobs()[JOB])
    assert "TARGET_ENV: prod-edge" in edge
    assert "TARGET_ENV: prod\n" not in edge


def test_the_perimeter_checks_stay_under_thehubs_brute_force_threshold() -> None:
    """TheHub's IPS files `brute_force` at five 401s in five minutes."""
    rows = re.findall(r'^\s*expect "\$TARGET_URL[^"]*"\s+(?:"([^"]*)"|(\S+))', _script(), re.M)
    hub_401s = [want for quoted, bare in rows if "401" in (want := quoted or bare).split()]
    assert 0 < len(hub_401s) < 5


def test_no_address_may_answer_200() -> None:
    rows = re.findall(r'^\s*expect "([^"]*)"\s+(?:"([^"]*)"|(\S+))', _script(), re.M)
    assert len(rows) == len(REFUSED + MUST_ANSWER)
    wants = {want for _, quoted, bare in rows for want in (quoted or bare).split()}
    assert wants == {"closed", "401", "405"}


def test_the_scanner_token_comes_from_vault_with_an_apply_fallback() -> None:
    """TheHub #60724. `Add-Secret` probes Vault, then TheHub's .env."""
    params = _task(JOB, TASK)["config"]["params"]
    script = (ROOT / "deploy" / "concourse" / "set-thehub-pipeline.ps1").read_text(
        encoding="utf-8"
    )
    assert params["HUB_SCANNER_TOKEN"] == "((hub-scanner-token))"
    assert re.search(r'^Add-Secret -Name "hub-scanner-token"', script, re.M)
    assert '"HUB_SCANNER_TOKEN" -Optional' in script
    assert "hub-scanner-token" not in yaml.safe_load(VARS.read_text(encoding="utf-8"))


def test_the_signer_files_stay_out_of_the_results_directory() -> None:
    """Every *.json in /zap/wrk is parsed as a ZAP report by the upload."""
    script = _script()
    assert 'HUB_SCANNER_SCRIPT="$SIGNER_DIR/' in script
    assert 'cat > "$SIGNER_DIR/hook.py"' in script
    assert not re.search(r"cat > \S*/zap/wrk", script)


# -- the signature: a known vector, three implementations -----------------------
#
# TheHub's verifier (services/scanner_identity.py at ffe23ede) computes
# hmac.new(key.encode(), f"{ts}{path}".encode(), hashlib.sha256).hexdigest().
# The job signs in two places -- python3 for its own probes, a ZAP script for
# the crawl -- and both must agree with that byte for byte.

VECTOR_KEY = "unit-test-scanner-token"
VECTOR_TS = "1700000000"
VECTOR_PATH = "/api/auth/me"
VECTOR_HEX = "e19a5a679c9f45e5e99e69c7f2d8b987cf461f316d227b2b333bd0ee0d55669c"


def test_the_vector_is_thehubs_formula() -> None:
    mac = hmac.new(
        VECTOR_KEY.encode(), f"{VECTOR_TS}{VECTOR_PATH}".encode(), hashlib.sha256
    ).hexdigest()
    assert mac == VECTOR_HEX


def _heredoc(tag: str) -> str:
    match = re.search(rf"<<'{tag}'\n(.*?)\n{tag}\n", _script(), re.S)
    assert match, f"no <<'{tag}' heredoc in the {TASK} script"
    return match.group(1)


#: Just enough of GraalJS's `Java.type` for the sender script, backed by node's
#: crypto. Bytes come back signed, as Java's do, so `& 0xff` is exercised.
_JAVA_SHIM = r"""
const crypto = require('crypto');
const ENV = JSON.parse(process.env.SHIM_ENV);
const Java = { type(name) {
  if (name === 'java.lang.String') {
    return function (s) { this.getBytes = () => Buffer.from(String(s), 'utf8'); };
  }
  if (name === 'java.nio.charset.StandardCharsets') return { UTF_8: 'UTF-8' };
  if (name === 'java.lang.System') return { getenv: (k) => (k in ENV ? ENV[k] : null) };
  if (name === 'javax.crypto.spec.SecretKeySpec') return function (key) { this.key = key; };
  if (name === 'javax.crypto.Mac') return { getInstance() {
    let h; return { init(spec) { h = crypto.createHmac('sha256', spec.key); },
                    doFinal(data) { return Int8Array.from(h.update(data).digest()); } };
  } };
  throw new Error('unshimmed ' + name);
} };
"""

_JS_DRIVER = r"""
const out = { vector: hubScannerSignature(ENV.KEY, ENV.TS, ENV.PATH), headers: {} };
for (const [host, path] of [['hub.example.net', '/api/auth/me'], ['mk.example.net', '/api/health'],
                            ['HUB.example.net', '']]) {
  const set = {};
  const msg = { getRequestHeader: () => ({
    getURI: () => ({ getHost: () => host, getPath: () => path }),
    setHeader: (k, v) => { set[k] = v; } }) };
  sendingRequest(msg, 1, null);
  out.headers[host + (path || '<empty>')] = set['X-Hub-Scanner'] || null;
}
console.log(JSON.stringify(out));
"""


def _run_js(env: dict[str, str]) -> dict[str, Any]:
    node = shutil.which("node")
    if not node:
        pytest.skip("node is needed to execute the ZAP sender script")
    source = _JAVA_SHIM + _heredoc("JS") + _JS_DRIVER
    r = subprocess.run(
        [node, "-e", source], env={**os.environ, "SHIM_ENV": json.dumps(env)},
        capture_output=True, text=True, timeout=30,
    )
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_the_zap_sender_script_signs_the_known_vector() -> None:
    out = _run_js({"KEY": VECTOR_KEY, "TS": VECTOR_TS, "PATH": VECTOR_PATH})
    assert out["vector"] == f"{VECTOR_TS}.{VECTOR_HEX}"


def test_the_zap_sender_script_signs_hubs_host_only() -> None:
    out = _run_js({
        "KEY": VECTOR_KEY, "TS": VECTOR_TS, "PATH": VECTOR_PATH,
        "HUB_SCANNER_TOKEN": VECTOR_KEY, "HUB_SCANNER_HOST": "hub.example.net",
    })
    signed = out["headers"]["hub.example.net/api/auth/me"]
    ts, _, mac = signed.partition(".")
    expected = hmac.new(
        VECTOR_KEY.encode(), f"{ts}/api/auth/me".encode(), hashlib.sha256
    ).hexdigest()
    assert mac == expected
    assert out["headers"]["mk.example.net/api/health"] is None
    # Host compared case-insensitively; an empty path is signed as "/".
    root = out["headers"]["HUB.example.net<empty>"]
    ts, _, mac = root.partition(".")
    assert mac == hmac.new(VECTOR_KEY.encode(), f"{ts}/".encode(), hashlib.sha256).hexdigest()


def test_the_zap_sender_script_does_nothing_without_a_token() -> None:
    out = _run_js({
        "KEY": VECTOR_KEY, "TS": VECTOR_TS, "PATH": VECTOR_PATH,
        "HUB_SCANNER_HOST": "hub.example.net",
    })
    assert set(out["headers"].values()) == {None}


# -- the hook that loads it -------------------------------------------------------


class _FakeScript:
    def __init__(self, engines: list[str], accepts: str | None) -> None:
        self.list_engines = engines
        self.accepts = accepts
        self.loaded: list[tuple[str, ...]] = []
        self.enabled: list[str] = []

    def load(self, *args: str) -> str:
        self.loaded.append(args)
        if args[2] != self.accepts:
            raise RuntimeError("no such engine")
        return "OK"

    def enable(self, name: str) -> str:
        self.enabled.append(name)
        return "OK"


EDGE_ANSWER = [{"responseHeader": "HTTP/1.1 200 OK\r\nServer: cloudflare\r\nCF-RAY: 8f-LAX\r\n"}]


class _FakeCore:
    def __init__(self, answer: Any) -> None:
        self.answer = answer
        self.asked: list[str] = []

    def access_url(self, url: str) -> Any:
        self.asked.append(url)
        return self.answer


class _FakeZap:
    def __init__(
        self, engines: list[str], accepts: str | None, answer: Any = EDGE_ANSWER
    ) -> None:
        self.script = _FakeScript(engines, accepts)
        self.core = _FakeCore(answer)


def _hook(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, token: str) -> dict[str, Any]:
    namespace: dict[str, Any] = {}
    exec(compile(_heredoc("PY"), "hook.py", "exec"), namespace)  # noqa: S102 - our own heredoc
    monkeypatch.setenv("HUB_SCANNER_STATUS", str(tmp_path / "status"))
    monkeypatch.setenv("HUB_EDGE_STATUS", str(tmp_path / "edge"))
    monkeypatch.setenv("HUB_SCANNER_SCRIPT", "/s/hub-scanner-sign.js")
    monkeypatch.setenv("HUB_SCANNER_TOKEN", token)
    return namespace


def test_the_hook_loads_and_enables_an_httpsender_script(tmp_path, monkeypatch) -> None:
    hook = _hook(tmp_path, monkeypatch, "k")
    zap = _FakeZap(["Zest : Mozilla Zest", "ECMAScript : Graal.js"], accepts="Graal.js")

    hook["zap_started"](zap, "https://hub.example.net")

    assert zap.script.loaded[-1] == (
        "hub-scanner-sign", "httpsender", "Graal.js", "/s/hub-scanner-sign.js",
    )
    assert zap.script.enabled == ["hub-scanner-sign"]
    assert (tmp_path / "status").read_text(encoding="utf-8") == "signed"


def test_the_hook_fails_loudly_when_no_engine_takes_the_script(tmp_path, monkeypatch) -> None:
    hook = _hook(tmp_path, monkeypatch, "k")
    zap = _FakeZap(["Zest : Mozilla Zest"], accepts=None)

    with pytest.raises(RuntimeError):
        hook["zap_started"](zap, "https://hub.example.net")

    assert (tmp_path / "status").read_text(encoding="utf-8").startswith("failed")
    assert zap.script.enabled == []


def test_the_hook_loads_nothing_without_a_token(tmp_path, monkeypatch) -> None:
    hook = _hook(tmp_path, monkeypatch, "")
    zap = _FakeZap(["ECMAScript : Graal.js"], accepts="Graal.js")

    hook["zap_started"](zap, "https://hub.example.net")

    assert zap.script.loaded == []
    assert (tmp_path / "status").read_text(encoding="utf-8") == "unsigned"
    assert (tmp_path / "edge").read_text(encoding="utf-8") == "cloudflare"
    assert zap.core.asked == ["https://hub.example.net/"]


@pytest.mark.parametrize(
    "answer",
    [
        [{"responseHeader": "HTTP/1.1 200 OK\r\nserver: uvicorn\r\n"}],
        [{"responseHeader": "HTTP/1.1 200 OK\r\nserver: cloudflare\r\n"}],
        [{"responseHeader": "HTTP/1.1 200 OK\r\nserver: uvicorn\r\ncf-ray: 8f-LAX\r\n"}],
        [{"responseHeader": ""}],
        [],
        "url_not_found",
    ],
    ids=["inside", "no-ray", "ray-alone", "no-answer", "no-message", "zap-refused"],
)
def test_the_hook_stops_before_the_crawl_off_the_edge(tmp_path, monkeypatch, answer) -> None:
    hook = _hook(tmp_path, monkeypatch, "")
    zap = _FakeZap([], accepts=None, answer=answer)

    with pytest.raises(RuntimeError, match="through the edge"):
        hook["zap_started"](zap, "https://hub.example.net")

    assert not (tmp_path / "edge").exists()


# -- the script, executed -----------------------------------------------------

_STUBS = r"""
curl() {
  local url="" hdr="" wfmt="" out="" prev="" a code h body="an app wrote this" cf=1 rc=0 host ip
  for a in "$@"; do
    case "$prev" in -D) hdr="$a" ;; -w) wfmt="$a" ;; -o) out="$a" ;; esac
    case "$a" in http://*|https://*) url="$a" ;; esac
    prev="$a"
  done
  printf '%s %s\n' "$url" "$*" >> "$WORK/curl.calls"
  host="${url#https://}"; host="${host%%/*}"
  case "$host" in 1.1.1.1|8.8.8.8)   # the public resolvers
    case " ${DNS_DEAD:-} " in *" $host "*) return 28 ;; esac
    printf '{"Status":0,"Answer":[{"type":5,"data":"alias.example.net."}'
    for ip in ${DNS_SAYS-$PUBLIC}; do printf ',{"type":1,"data":"%s"}' "$ip"; done
    printf ']}'
    return 0 ;;
  esac
  code=$(awk -v u="$url" '$1 == u { print $2 }' "$WORK/table" | tail -n 1)
  case "$code" in
    "") code=200 ;;
    closed) code=404; body="" ;;          # the tunnel's own refusal, as measured
    lan404) code=404; body=""; cf="" ;;   # an empty 404 that never saw Cloudflare
    dead) code=000; body=""; cf=""; rc=28 ;;
  esac
  # Not pinned to the public addresses: this network's DNS names the inside.
  case " $* " in *" --resolve $host:443:${PUBLIC// /,} "*) ;; *) cf="" ;; esac
  # An empty answer leaves the file alone, as some curls do.
  [ -z "$body" ] || [ -z "$out" ] || [ "$out" = /dev/null ] || printf '%s' "$body" > "$out"
  h="HTTP/1.1 $code X\r\n"
  if [ -n "${NO_CF:-}" ] || [ -z "$cf" ]; then h="${h}server: uvicorn\r\n"
  else h="${h}server: cloudflare\r\ncf-ray: 8f00-LAX\r\n"; fi
  if [ -n "${CHALLENGE:-}" ] || [ -f "$WORK/challenged" ]; then
    h="${h}cf-mitigated: challenge\r\n"
  fi
  h="${h}strict-transport-security: max-age=31536000\r\n"
  if [ "$hdr" = "-" ]; then printf "$h"; elif [ -n "$hdr" ]; then printf "$h" > "$hdr"; fi
  [ -z "$wfmt" ] || printf '%s' "$code"
  case " $* " in *" --tls-max "*) return "${TLS_OLD_RC:-35}" ;; esac
  return "$rc"
}
zap-baseline.py() {
  printf '%s\n' "$@" > "$WORK/zap.args"
  # The hook, for real, against a ZAP that resolves by its Java's hosts file.
  local a hosts="${JAVA_TOOL_OPTIONS:-}"
  hosts="${hosts#-Djdk.net.hosts.file=}"
  [ ! -f "$hosts" ] || cat "$hosts" > "$WORK/zap.hosts"
  for a in "$@"; do case "$a" in --hook=*) cat "${a#--hook=}" > "$WORK/hook.py" ;; esac; done
  [ -n "${HOOK_SKIPPED:-}" ] || "$REAL_PY" "$WORK/zap_stub.py" "$2" || return 3
  if [ -n "${ZAP_EMPTY:-}" ]; then
    printf '{"site": []}' > "$ZAPWRK/zap.json"
  else
    printf '{"site": [{"@name": "x", "alerts": [{"alert": "A"}]}]}' > "$ZAPWRK/zap.json"
  fi
  if [ -n "${CHALLENGE_DURING_SCAN:-}" ]; then : > "$WORK/challenged"; fi
  if [ -n "${SIGNER_FAILS:-}" ]; then printf 'failed: test' > "$HUB_SCANNER_STATUS"; fi
  return "${ZAP_RC:-2}"
}
pip() { return 0; }
python3() {
  if [ "$1" = "-c" ]; then
    # The signer and the host lookup run for real; the adapter probe is stubbed.
    case "$2" in *get_adapter*) return "${ADAPTER_RC:-0}" ;; esac
    "$REAL_PY" "$@"
    return $?
  fi
  printf '%s\n' "$@" > "$WORK/upload.args"
  return 0
}
git() {
  case "$*" in *rev-parse*) echo "$SHA" ;; esac
  return 0
}
"""


#: ZAP as the hook sees it. It looks a name up in the hosts file its Java was
#: given and nowhere else, and reaches the inside when that file has no answer.
_ZAP_STUB = f"""
import os, runpy, sys
from pathlib import Path
from urllib.parse import urlsplit

WORK = Path(os.environ["WORK"])
hosts = WORK / "zap.hosts"
rows = [line.split() for line in hosts.read_text().splitlines()] if hosts.exists() else []


class Core:
    def access_url(self, url):
        found = [row[0] for row in rows if urlsplit(url).hostname in row[1:]]
        edge = found == {PUBLIC!r} and not os.environ.get("ZAP_INSIDE")
        says = "Server: cloudflare\\r\\nCF-RAY: 8f00-LAX" if edge else "server: uvicorn"
        return [{{"responseHeader": "HTTP/1.1 200 OK\\r\\n" + says + "\\r\\n\\r\\n"}}]


class Script:
    list_engines = ["ECMAScript : Graal.js"]

    def load(self, *args):
        return "OK"

    def enable(self, name):
        return "OK"


class Zap:
    core, script = Core(), Script()


runpy.run_path(str(WORK / "hook.py"))["zap_started"](Zap(), sys.argv[1])
"""


#: What TheHub's own list of ungated addresses looks like. The real webhook
#: address is in TheHub's private repository and never in this one.
HOOK = "/api/example-hook/webhook"
GATE_FILE = f'''EXEMPT_EXACT = {{
    # authenticate it the way /api/other-thing/webhook does
    "/api/example-hook/callback",
    "{HOOK}",
}}
'''

#: Every address that must be refused, and one per host that must answer.
HUB_API = [f"{HUB}/api/auth/me", f"{HUB}/api/dev/stories"]  # the gate's 401 will do
CLOSED = [  # the tunnel's own refusal, and nothing else
    f"{HUB}/docs",
    f"{HUB}/openapi.json",
    f"{SIBLING}/",
    f"{SIBLING}/api/health",
    f"{SIBLING}/docs",
    f"{SIBLING}/healthz",
    f"{APP}/",
    f"{DEMO}/",
]
REFUSED = HUB_API + CLOSED
MUST_ANSWER = [f"{HUB}{HOOK}", f"{SIBLING}/api/ingest/health"]


def _run(
    tmp_path: Path,
    codes: dict[str, int | str] | None = None,
    gate_file: str | None = GATE_FILE,
    **env: str,
) -> subprocess.CompletedProcess[str]:
    bash = shutil.which("bash")
    assert bash, "bash is required to execute the dast-edge script"
    zapwrk = tmp_path / "zapwrk"
    zapwrk.mkdir()
    table = {
        f"{HUB}/": 200,
        **dict.fromkeys(HUB_API, 401),
        **dict.fromkeys(CLOSED, "closed"),
        f"{HUB}{HOOK}": 405,
        f"{SIBLING}/api/ingest/health": 401,
        **(codes or {}),
    }
    (tmp_path / "table").write_text(
        "".join(f"{url} {code}\n" for url, code in table.items()), encoding="utf-8"
    )
    (tmp_path / "zap_stub.py").write_text(_ZAP_STUB, encoding="utf-8")
    script = _script().replace("/zap/wrk", zapwrk.as_posix())
    inherited = {k: v for k, v in os.environ.items() if k != "HUB_SCANNER_TOKEN"}
    full_env = {
        **inherited,
        "REAL_PY": Path(sys.executable).as_posix(),
        "WORK": tmp_path.as_posix(),
        "ZAPWRK": zapwrk.as_posix(),
        "SHA": SHA,
        "TARGET_URL": HUB,
        "SIBLING_URL": SIBLING,
        "APP_URL": APP,
        "DEMO_URL": DEMO,
        "PUBLIC": " ".join(PUBLIC),
        "MYKRONOS_URL": "http://mykronos.test",
        "MYKRONOS_TOKEN": "tok",
        "MYKRONOS_REF": "v99",
        "SCANNED_BRANCH": "develop",
        **env,
    }
    middleware = tmp_path / "source" / "backend" / "middleware"
    middleware.mkdir(parents=True)
    if gate_file is not None:
        (middleware / "api_gate.py").write_text(gate_file, encoding="utf-8")
    # On stdin, not as `-c`'s argument: the script is longer than a Windows
    # command line, which truncates it silently and runs the remainder.
    # `-e` as the pipeline's `bash -ec` sets it.
    return subprocess.run(
        [bash, "-e", "-s"], input=_STUBS + script, env=full_env, cwd=tmp_path,
        capture_output=True, text=True, timeout=180,
    )


def _uploaded(tmp_path: Path) -> list[str] | None:
    path = tmp_path / "upload.args"
    return path.read_text(encoding="utf-8").split("\n") if path.exists() else None


def _scanned(tmp_path: Path) -> bool:
    return (tmp_path / "zap.args").exists()


def test_a_clean_edge_is_scanned_and_uploaded_as_zap_edge(tmp_path: Path) -> None:
    r = _run(tmp_path)

    assert r.returncode == 0, r.stdout + r.stderr
    zap = (tmp_path / "zap.args").read_text(encoding="utf-8").split("\n")
    assert zap[:2] == ["-t", HUB]
    args = _uploaded(tmp_path)
    assert args is not None
    assert args[args.index("--tool") + 1] == "zap-edge"
    assert args[args.index("--capability") + 1] == "dast"
    assert args[args.index("--repo") + 1] == "ToddGBenson/TheHub"
    assert args[args.index("--commit-sha") + 1] == SHA
    assert "via Cloudflare" in r.stdout


def test_every_probe_goes_over_ipv4() -> None:
    """The host's IPv6 route is dead (#59976); ZAP's JVM prefers IPv4.

    Read from the script, not by running it: bash with a stubbed curl took over
    60 s on a loaded host (TheHub #61637) and the property is static anyway.
    """
    code = [ln for ln in _script().splitlines() if not ln.lstrip().startswith("#")]
    probes = [ln for ln in code if re.search(r"(?<![\w-])curl\s", ln)]
    # The question to the public resolver, and the one way to a public name.
    assert len(probes) == 2
    assert 'edge_curl() { curl -4 "${PINS[@]}" "$@"; }' in probes[1]
    bad = [ln for ln in probes if not re.search(r"(?<![\w-])curl\s+-4\s", ln)]
    assert not bad, bad


# -- asked of a public resolver, for curl and for ZAP (TheHub #63648) -----------


def test_checks_and_scan_go_to_the_public_address(tmp_path: Path) -> None:
    """Here as in CI since 2026-12-29, whoever asks the network's DNS gets the inside."""
    r = _run(tmp_path)

    assert r.returncode == 0, r.stdout + r.stderr
    assert f"Edge verified: {HUB}/ -> 200 via Cloudflare" in r.stdout
    assert f"Edge verified for the scan: ZAP got 'HTTP/1.1 200 OK' from {HUB}/" in r.stdout
    asked = []
    for call in _calls(tmp_path):
        url = call.split(" ", 1)[0]
        if url.startswith(RESOLVERS):
            asked.append(url)
            continue
        host = url.split("/")[2]
        assert f" --resolve {host}:443:{','.join(PUBLIC)} " in call, call
    assert asked == [
        f"https://1.1.1.1/dns-query?name={name.split('/')[2]}&type=A"
        for name in (HUB, SIBLING, APP, DEMO)
    ]
    args = (tmp_path / "zap.args").read_text(encoding="utf-8").split("\n")
    assert args[args.index("-z") + 1] == "-silent"


def test_a_silent_resolver_is_followed_by_the_second(tmp_path: Path) -> None:
    r = _run(tmp_path, DNS_DEAD="1.1.1.1")

    assert r.returncode == 0, r.stdout + r.stderr
    assert any(c.startswith("https://8.8.8.8/") for c in _calls(tmp_path))


@pytest.mark.parametrize(
    "env",
    [
        {"DNS_DEAD": "1.1.1.1 8.8.8.8"},
        {"DNS_SAYS": ""},
        {"DNS_SAYS": NOT_PUBLIC},
        {"DNS_SAYS": f"{PUBLIC[0]} {NOT_PUBLIC}"},
    ],
    ids=["no-resolver", "no-address", "inside", "inside-among-public"],
)
def test_without_a_public_address_nothing_is_asked(tmp_path: Path, env: dict[str, str]) -> None:
    r = _run(tmp_path, **env)

    assert r.returncode != 0
    assert "No public resolver gave a public address for hub.example.net" in r.stdout
    assert all(c.startswith(RESOLVERS) for c in _calls(tmp_path))
    assert NOT_PUBLIC not in r.stdout + r.stderr
    assert not _scanned(tmp_path)


def test_a_scan_that_reaches_the_inside_does_not_start(tmp_path: Path) -> None:
    """The checks passed through Cloudflare, and that says nothing about ZAP."""
    r = _run(tmp_path, ZAP_INSIDE="1")

    assert r.returncode != 0
    assert f"Edge verified: {HUB}/" in r.stdout
    assert "without Cloudflare's headers (server='uvicorn'" in r.stdout
    assert "Not crawling" in r.stdout
    assert _uploaded(tmp_path) is None


def test_a_scan_that_never_showed_its_way_is_not_uploaded(tmp_path: Path) -> None:
    r = _run(tmp_path, HOOK_SKIPPED="1")

    assert r.returncode != 0
    assert "ZAP never showed that it scanned through Cloudflare" in r.stdout
    assert _uploaded(tmp_path) is None


def test_a_response_without_cloudflare_is_not_an_edge_scan(tmp_path: Path) -> None:
    """Pinned or not, an answer from the inside would make this a second dast-prod."""
    r = _run(tmp_path, NO_CF="1")

    assert r.returncode != 0
    assert "did not traverse the edge" in r.stdout
    assert not _scanned(tmp_path)
    assert _uploaded(tmp_path) is None


def test_a_challenge_fails_and_names_the_operator_fix(tmp_path: Path) -> None:
    r = _run(tmp_path, CHALLENGE="1")

    assert r.returncode != 0
    assert "Cloudflare challenged the scanner" in r.stdout
    assert "WAF" in r.stdout and "egress address" in r.stdout
    assert not _scanned(tmp_path)
    assert _uploaded(tmp_path) is None


def test_a_challenge_that_starts_mid_crawl_is_not_uploaded(tmp_path: Path) -> None:
    r = _run(tmp_path, CHALLENGE_DURING_SCAN="1")

    assert r.returncode != 0
    assert "after the scan" in r.stdout
    assert _uploaded(tmp_path) is None


@pytest.mark.parametrize(
    ("url", "code"),
    [
        (f"{HUB}/api/auth/me", 200),
        (f"{HUB}/openapi.json", 200),
        (f"{SIBLING}/", 200),
        (f"{SIBLING}/api/health", 200),
    ],
    ids=["hub-api-open", "hub-schema-open", "tunnel-allowlist-open", "perimeter-gate-open"],
)
def test_an_open_perimeter_fails_before_any_scan(tmp_path: Path, url: str, code: int) -> None:
    r = _run(tmp_path, {url: code})

    assert r.returncode != 0
    assert f"{url} answered {code}" in r.stdout
    assert not _scanned(tmp_path)
    assert _uploaded(tmp_path) is None


# -- the tunnel, and what it closes (TheHub #63637) ----------------------------

#: Closed beside CLOSED, this leaves hub's webhook and nothing else of hub.
HUB_CLOSED = [*HUB_API, f"{HUB}/"]


def _closed(urls: list[str]) -> dict[str, int | str]:
    return dict.fromkeys(urls, "closed")


def test_every_row_is_reported_with_what_refused_it(tmp_path: Path) -> None:
    r = _run(tmp_path)

    assert r.returncode == 0, r.stdout + r.stderr
    for url in CLOSED:
        assert f"  ok   closed  {url}  (" in r.stdout
    for url in HUB_API:
        assert f"  ok   401  {url}  (" in r.stdout


def test_a_tunnel_opened_again_fails_though_a_gate_refuses(tmp_path: Path) -> None:
    """A 401 from the app means the tunnel passed the request on."""
    r = _run(tmp_path, dict.fromkeys(CLOSED, 401))

    assert r.returncode != 0
    for url in CLOSED:
        assert f"::error::{url} answered 401, expected closed" in r.stdout
    assert f"{len(CLOSED)} perimeter check(s) failed" in r.stdout
    assert not _scanned(tmp_path)


def test_a_tunnel_narrowed_to_the_webhook_passes_and_crawls_nothing(tmp_path: Path) -> None:
    """No page is left to crawl. A scan of the tunnel's 404 must not close findings."""
    r = _run(tmp_path, _closed(HUB_CLOSED))

    assert r.returncode == 0, r.stdout + r.stderr
    assert "NO CRAWL" in r.stdout
    assert not _scanned(tmp_path)
    assert _uploaded(tmp_path) is None


def test_with_the_start_page_closed_an_open_gate_still_fails(tmp_path: Path) -> None:
    r = _run(tmp_path, {**_closed(HUB_CLOSED), f"{HUB}/docs": 200})

    assert r.returncode != 0
    assert f"{HUB}/docs answered 200" in r.stdout
    assert "NO CRAWL" not in r.stdout


def test_no_refused_address_passes_on_an_answer_that_is_no_refusal(tmp_path: Path) -> None:
    """A page, an app's own 404, and an empty 404 that never saw Cloudflare."""
    answers: list[int | str] = [200, 404, "lan404"]
    for number, answer in enumerate(answers):
        work = tmp_path / str(number)
        work.mkdir()
        r = _run(work, dict.fromkeys(REFUSED, answer))

        assert r.returncode != 0, answer
        code = 200 if answer == 200 else 404
        for url in REFUSED:
            assert f"::error::{url} answered {code}, expected" in r.stdout, (url, answer)
        assert f"{len(REFUSED)} perimeter check(s) failed" in r.stdout
        assert not _scanned(work)


def test_no_answer_is_never_a_refusal(tmp_path: Path) -> None:
    every = REFUSED + MUST_ANSWER
    r = _run(tmp_path, dict.fromkeys(every, "dead"))

    assert r.returncode != 0
    assert r.stdout.count("answered unreachable, expected") == len(every)
    assert f"{len(every)} perimeter check(s) failed" in r.stdout


def test_an_address_that_must_answer_may_not_be_closed(tmp_path: Path) -> None:
    r = _run(tmp_path, _closed(HUB_CLOSED + MUST_ANSWER))

    assert r.returncode != 0
    assert f"{HUB}/<webhook> is closed at the tunnel" in r.stdout
    assert f"{SIBLING}/api/ingest/health is closed at the tunnel" in r.stdout
    assert "2 perimeter check(s) failed" in r.stdout


@pytest.mark.parametrize("still_open", HUB_API, ids=["me", "stories"])
def test_a_closed_start_page_before_an_open_api_fails(tmp_path: Path, still_open: str) -> None:
    """Otherwise a slip that closes the pages alone ends the crawl on a green job.

    Any address of hub's that still answers counts, not one of them.
    """
    r = _run(tmp_path, {**_closed(HUB_CLOSED), still_open: 401})

    assert r.returncode != 0
    assert f"but behind it these still answer: {still_open} (401)." in r.stdout
    assert "1 perimeter check(s) failed" in r.stdout
    assert "NO CRAWL" not in r.stdout


def test_the_webhooks_address_is_read_from_thehub_and_not_printed(tmp_path: Path) -> None:
    r = _run(tmp_path)

    assert r.returncode == 0, r.stdout + r.stderr
    assert any(c.startswith(f"{HUB}{HOOK} ") for c in _calls(tmp_path))
    assert "ok   405" in r.stdout
    assert HOOK not in r.stdout + r.stderr


@pytest.mark.parametrize(
    "gate_file",
    [None, "EXEMPT_EXACT = {}\n", GATE_FILE + '"/api/second/webhook"\n'],
    ids=["no-file", "no-webhook", "two-webhooks"],
)
def test_a_webhook_that_cannot_be_named_fails(tmp_path: Path, gate_file: str | None) -> None:
    r = _run(tmp_path, gate_file=gate_file)

    assert r.returncode != 0
    assert "TheHub's webhook was not checked" in r.stdout
    assert "1 perimeter check(s) failed" in r.stdout


def test_old_tls_is_a_warning_not_a_failure(tmp_path: Path) -> None:
    """Cloudflare's minimum TLS version is unmeasured and operator-owned."""
    r = _run(tmp_path, TLS_OLD_RC="0")

    assert r.returncode == 0, r.stdout + r.stderr
    assert "::warning::" in r.stdout and "accepts TLS 1.0" in r.stdout


def test_a_report_with_no_alerts_is_not_reported_as_clean(tmp_path: Path) -> None:
    r = _run(tmp_path, ZAP_EMPTY="1")

    assert r.returncode != 0
    assert "Refusing to report it as clean" in r.stdout
    assert _uploaded(tmp_path) is None


def test_a_scanner_failure_is_not_a_result(tmp_path: Path) -> None:
    r = _run(tmp_path, ZAP_RC="3")

    assert r.returncode == 3
    assert _uploaded(tmp_path) is None


def test_an_uploader_without_the_adapter_names_the_pin(tmp_path: Path) -> None:
    """`mykronos-ref` at a tag that predates D-154 fails loudly, before uploading."""
    r = _run(tmp_path, ADAPTER_RC="1")

    assert r.returncode != 0
    assert "no zap-edge adapter" in r.stdout and "mykronos-ref" in r.stdout
    assert _uploaded(tmp_path) is None


# -- signing, executed ----------------------------------------------------------

_SIGNED = re.compile(r"-H X-Hub-Scanner: (\d+)\.([0-9a-f]{64})")


def _calls(tmp_path: Path) -> list[str]:
    return (tmp_path / "curl.calls").read_text(encoding="utf-8").splitlines()


def test_the_probes_sign_the_known_vector(tmp_path: Path) -> None:
    """The job's own 401 probes sign too, so they do not count toward brute force."""
    r = _run(tmp_path, HUB_SCANNER_TOKEN=VECTOR_KEY, SIGN_TS=VECTOR_TS)

    assert r.returncode == 0, r.stdout + r.stderr
    me = next(c for c in _calls(tmp_path) if c.startswith(f"{HUB}/api/auth/me "))
    assert f"-H X-Hub-Scanner: {VECTOR_TS}.{VECTOR_HEX}" in me


def test_every_hub_probe_is_signed_and_no_sibling_probe_is(tmp_path: Path) -> None:
    r = _run(tmp_path, HUB_SCANNER_TOKEN=VECTOR_KEY)

    assert r.returncode == 0, r.stdout + r.stderr
    for call in _calls(tmp_path):
        url = call.split(" ", 1)[0]
        match = _SIGNED.search(call)
        if url.startswith(SIBLING):
            assert match is None, call
        elif url.startswith(HUB) and "--tls" not in call and " -D - " not in call:
            assert match, call
            path = url[len(HUB):] or "/"
            expected = hmac.new(
                VECTOR_KEY.encode(), f"{match.group(1)}{path}".encode(), hashlib.sha256
            ).hexdigest()
            assert match.group(2) == expected, call
    assert "X-Hub-Scanner: signed." in r.stdout


def test_the_token_is_never_printed(tmp_path: Path) -> None:
    secret = "sentinel-scanner-token-must-not-appear"
    r = _run(tmp_path, HUB_SCANNER_TOKEN=secret)

    assert r.returncode == 0, r.stdout + r.stderr
    assert secret not in r.stdout + r.stderr
    assert not any(secret in p.read_text(encoding="utf-8", errors="replace")
                   for p in (tmp_path / "zapwrk").iterdir())


def test_an_empty_token_scans_unsigned_and_warns(tmp_path: Path) -> None:
    r = _run(tmp_path, HUB_SCANNER_TOKEN="")

    assert r.returncode == 0, r.stdout + r.stderr
    assert "UNSIGNED" in r.stdout and "brute_force" in r.stdout
    assert not any(_SIGNED.search(c) for c in _calls(tmp_path))
    assert _uploaded(tmp_path) is not None


def test_a_token_with_a_broken_signer_is_not_uploaded(tmp_path: Path) -> None:
    """A token and an unsigned crawl means the signer broke, not 'no token'."""
    r = _run(tmp_path, HUB_SCANNER_TOKEN=VECTOR_KEY, SIGNER_FAILS="1")

    assert r.returncode != 0
    assert "did not sign its requests" in r.stdout
    assert _uploaded(tmp_path) is None
