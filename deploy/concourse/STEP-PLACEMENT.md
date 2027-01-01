# Where each Concourse step runs (TheHub #63494)

TheHub #63494 (CI move, option B): every step and resource check of the
`thehub`, `mykronos` and `personal-soc` pipelines, with what it needs from this
host (the Windows Docker Desktop host whose worker-1 and worker-2 run beside
production) or none. A row that needs none, and that no rule below holds here,
runs on the remote `linux` workers.

`scripts/step_placement.py` writes everything between the markers below, from
the pipelines as committed, and `backend/tests/test_step_placement.py` fails
when that part is stale or a step's tags contradict its row. The rest of this
file is by hand.

## What moved, and what did not

TheHub #63494 moves nothing: no step and no check. It classifies every step
and check, states the rules that place them, and adds the test that keeps the
pipelines' tags and this table in agreement. The pipelines change only in
comments.

A resource's `tags` would place its check, and with it the fetch of its type's
image for that check (`registry-image` is a custom type in all three
pipelines); every `get` and `put` of it still runs where its step says. But a
check also decides whether a build may start. On Concourse 8.3.4 a build of a
job that gets an unpinned resource without `passed:` starts only once that
resource's check has run since the build was created; a manual trigger waits
the same way. A `version:` pin exempts its resource from that wait, but a job
resolves a pinned version only once a check has recorded it, so after a pin
change every job that gets the resource starts no build until the check has
run. A check on a remote worker freezes when no `linux` worker is running, and
those builds then wait, or are never created, with nothing reported. So every
public image check stays here, held by R9: the 13 unpinned ones (8 in
`thehub`, 5 in `mykronos`), and the pinned ones a job gets (`thehub`'s `zap`,
which the four DAST jobs get, and `personal-soc`'s `pwsh-git` and `checkov`).

No step moves either:

- every step that passes all the rules was already on `linux` (TheHub
  #61659, #61951, #62325 and the 2026-11-16 decision);
- every other step either needs this host (R1-R4) or is held here by R5-R10.

The rows held by R7 (trust), R8 (wrapper) and R9 (build gate) are
candidates, not moves; each needs the operator's decision or its own change:

- **R7, trust.** TheHub's `source` get and check (its git history and deploy
  key) and every task that reads it, and tasks that carry a Vault var. The
  2026-11-16 decision keeps both on this host. Moving them is the operator's
  call. One existing step already crosses that line: `dast-staging`'s
  `zap-baseline` (TheHub #62099) runs on linux-3 with TheHub's `source` as an
  input and a Vault var.
- **R8, wrapper.** Steps a remote worker could run that are not inside a timed
  `do:` or `try:`: `pr-gates` and `gate-smoke`'s `get: live-pipeline`,
  `image-refresh`'s `get: kaniko`, `dast-staging`'s `get: python`, `thehub`
  `api-inventory`'s `check-inventory`, `gate-smoke`'s `smoke-verdict`, both
  `image-refresh`es' `decide`, and in `mykronos` `iac`'s `scan-iac`, `sast`'s
  `psscriptanalyzer`, `build`'s `build-backend` and `image-refresh`'s `build`.
  Each moves with a wrapper, and a task with a host-side result check, as the
  existing remote lanes do.
- **R9, build gate.** The checks of the time resources, `pr-tick`,
  `mykronos`'s `source` and both `pipelines` (triggers), of the 13 unpinned
  public images (inputs got without `passed:`), and of the pinned images a job
  gets (`zap`, `pwsh-git`, `checkov`: a new pin resolves only once its check
  has recorded it). Off-host they hold their lanes' builds pending, silently,
  while the remote hosts are off. Once the web node runs on the remote host as
  well and has held, that cost is the same as for everything else, and these
  move together.
- **TheHub reports** (`report-to-hub`, 112 hook occurrences in `thehub`) need
  `((thehub-url))` and also the `ci-tools` image from `((registry))` and
  `((concourse-url))`. They are a later candidate once TheHub and that image
  are reachable from the `linux` workers. TheHub's address alone frees one row.

## Measurements (AC3): worker-1 and worker-2 CPU over a post-merge run

`docker stats --no-stream` on `mykronos-concourse-worker-1` and `-worker-2`
every 30 s. 100% is one core; each worker is capped at 6 CPUs and 3 GiB. A
sample counts everything on the worker: `pr-gates` (two in flight), the
`mykronos` lanes and every resource check, not just `post-merge`.

**Before** (2026-12-20, before this change was applied), 64 samples
23:24:20-23:55:51Z: the end of `thehub/post-merge` #3899 (errored) and all of
#3900 (succeeded, 23:43:56-23:55:50Z).

| window | worker-1 CPU mean / median / max | worker-2 CPU mean / median / max | both, mean / max | worker-1 mem max | worker-2 mem max |
|---|---|---|---|---|---|
| whole window, 64 samples | 388% / 371% / 715% | 231% / 172% / 653% | 619% / 960% | 2502 MiB | 3036 MiB |
| post-merge #3900, 24 samples | 471% / 498% / 648% | 134% / 125% / 358% | 605% / 849% | 2502 MiB | 1537 MiB |

worker-2 reached 3036 MiB of its 3 GiB at the end of #3899.

**After**: nothing to sample for this change. It moves no step and no check,
so the workers carry the same load once it is merged. The "after" sample
belongs to the change that moves the R9 checks. The raw 30 s samples are kept
out of this public file; the table above summarises them.

<!-- BEGIN GENERATED by scripts/step_placement.py: do not edit by hand -->

## The rules

A row **needs this host** (R1-R4), is **held here** (R5-R10), runs on the web node (`set_pipeline`, `load_var`: no worker, no tags), or runs on the `linux` workers, where its step, or for a check its resource, says `tags: [linux]`. A step's tags are the ones it runs with: its own, else those of the nearest enclosing `do:` or `in_parallel:` that has any, else its job's (atc/builds/planner.go). A resource's `tags` place its check, and with it the fetch of its type's image for that check; every `get` and `put` of it keeps its own step's tags. A check also gates the start of a build (R9). No resource here sets `check_every`, so every check runs every minute (Concourse's default; the web node sets no interval). A `version:` pin is shown beside its check: it does not change where the check would run. It exempts the resource from the wait at build start, but a job resolves a new pin only once the check has recorded it, so the check of a pinned resource a job gets is held by R9 too.

- **R1** registry: pulls or pushes an image or resource type at this host's registry (`((registry))`, `localhost:5000`, `host.docker.internal`), or reaches a registry by an address that arrives as data (`--insecure`, crane, skopeo, `docker push|pull`, `trivy image` without `--input`, kaniko without `--no-push`).
- **R2** docker: uses this host's Docker socket or Docker Desktop.
- **R3** host service: names Vault, SILO, TheHub, MyKronos or Concourse by a host-only address (127.0.0.1 or localhost other than a task's own Postgres or Redis, host.docker.internal, 192.168.65.x) or by a pipeline var whose value is one (`((minio-endpoint))` is in the credential manager, not in this repository, so `STORE_HOST_VARS` in the script says it is one). A name counts: the classifier cannot tell a call from a link in a report.
- **R4** host network: names a LAN address (any other RFC 1918 address).
- **R5** consumers: a `get` whose output a step on this host or the web node reads, or that nothing reads (a trigger); or a custom resource type a check or step here uses, because a type's `tags` also place the fetch of its image for every check and step of the type that has none of its own (atc FetchImagePlan). The workers here run without `--enable-cache-streamed-volumes` or P2P streaming, so a volume a remote worker fetched is streamed back through the web node on every build: more work here, not less. A get nothing reads gains nothing by moving and makes its job wait for a remote worker.
- **R6** host side: reads a remote step's exit record (`ran`, `probed`), or runs from the `on_failure` / `on_error` of a step that holds one (the copy that runs here, `linux-worker-absent`). Operator decision 2026-11-16: this host decides a remote step's verdict.
- **R7** trust: would put a private repository's git history and deploy key (TheHub's `source`) or a Vault var on a remote worker. The 2026-11-16 decision keeps both here (only a history-free tree and the image `fetch-image` makes cross); moving them is the operator's call.
- **R8** wrapper: a step a remote worker could run that is not inside a timed `do:` or `try:`. A tagged step errors at once ("no workers satisfying") when no worker with its tag is running, and waits, before its own `timeout:` starts, when one is running but not chosen; so while the remote hosts are off a bare one fails its job, or holds it and its serial group.
- **R9** build gate: the check of a resource a job triggers on, of an unpinned resource a job gets without `passed:`, or of a resource pinned by `version:` that a job gets. For the first two, on Concourse 8.3.4 a build of the job starts only once the check has run since the build was created (atc/db/build.go `NonTriggeringResourcesChecked`, `ResourcesChecked`). A pin exempts its resource from that wait, but a job resolves a pinned version only once a check has recorded it (atc/scheduler/algorithm/pinned_resolver.go), so after a pin change the job starts no build until the check has run. A check on a remote worker that is off freezes, and the job's new builds then wait, or are never created, with nothing reported.
- **R10** unread: a task whose config is in a `file:` the classifier does not read; held here until the config is inline or the classifier reads the file.

Evidence is read from what each step references after anchors and merge keys are expanded, never from its name. A row lists every R1-R4 rule with evidence. R5-R10 are tried only where R1-R4 found nothing: R7 first, then by the kind of row, R10, R6 and R8 for a task, R8 for a put, R5 and R8 for a get, R9 for a resource's check and R5 for a resource type's. The row lists the first that holds it; so a row that needs this host may also carry a Vault var (R7) or another hold the table does not show. The summary counts a row under its first rule.

## Summary

Rows are step occurrences (a hook that runs in three places is three) and resource or resource type checks. A row's placement columns and its `here` columns add up to its `rows`.

| pipeline | rows | linux | linux-3 | web node | deferred | here R1 | here R2 | here R3 | here R4 | here R5 | here R6 | here R7 | here R8 | here R9 | here R10 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| thehub | 376 | 13 | 2 | 5 | 0 | 149 | 0 | 70 | 0 | 44 | 15 | 56 | 7 | 15 | 0 |
| mykronos | 174 | 13 | 0 | 16 | 0 | 22 | 0 | 40 | 0 | 55 | 14 | 0 | 5 | 9 | 0 |
| personal-soc | 90 | 0 | 0 | 1 | 0 | 7 | 0 | 40 | 0 | 31 | 0 | 0 | 5 | 6 | 0 |

## What each need holds here

Rows that need this host, by evidence. *Only need* counts the rows where it is the only R1-R4 evidence: at most what one change (that service reachable from the `linux` workers) would free. R5-R10 were not tried for those rows, so some may still be held here (by a Vault var, for one) after that change.

| needs (R1-R4 evidence) | rows where it is the only R1-R4 need (at most what one change frees) | rows that name it |
|---|---|---|
| R1 ((registry)) | 32 | 174 |
| R3 ((mykronos-url)) | 132 | 144 |
| R3 ((thehub-url)) | 1 | 115 |
| R3 ((concourse-url)) | 0 | 114 |
| R1 crane | 2 | 17 |
| R3 ((minio-endpoint)) | 12 | 14 |
| R1 --insecure | 0 | 5 |
| R1 trivy image | 0 | 5 |
| R3 ((thehub-demo-url)) | 0 | 2 |
| R3 ((demo-host)) | 0 | 1 |
| R3 ((thehub-prod-url)) | 0 | 1 |
| R3 localhost | 0 | 1 |

## thehub

| job | step | where | tags | evidence | rules | placement | n |
|---|---|---|---|---|---|---|---|
| (resource type check) | `check: registry-image` | check_every 1m (default) | - | R5 its tags would also place the fetch of its image for 254 checks and steps of this type here | R5 | this host | 1 |
| (resource check) | `check: source` | check_every 1m (default) | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| (resource check) | `check: deploy-tool-source` | check_every 1m (default) | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| (resource check) | `check: ci-scan` | check_every 1m (default), version pinned | - | R1 ((registry)) | R1 | this host | 1 |
| (resource check) | `check: python` | check_every 1m (default) | - | R9 a build waits for its check (a job gets it without passed:) | R9 | this host | 1 |
| (resource check) | `check: image-fetcher` | check_every 1m (default) | - | R9 a build waits for its check (a job gets it without passed:) | R9 | this host | 1 |
| (resource check) | `check: pwsh` | check_every 1m (default) | - | R9 a build waits for its check (a job gets it without passed:) | R9 | this host | 1 |
| (resource check) | `check: python313` | check_every 1m (default) | - | R9 a build waits for its check (a job gets it without passed:) | R9 | this host | 1 |
| (resource check) | `check: checkov` | check_every 1m (default) | - | R9 a build waits for its check (a job gets it without passed:) | R9 | this host | 1 |
| (resource check) | `check: sbom` | check_every 1m (default) | - | R3 ((minio-endpoint)) | R3 | this host | 1 |
| (resource check) | `check: trivy` | check_every 1m (default) | - | R9 a build waits for its check (a job gets it without passed:) | R9 | this host | 1 |
| (resource check) | `check: zap` | check_every 1m (default), version pinned | - | R9 a job resolves a new pin only once its check has recorded it | R9 | this host | 1 |
| (resource check) | `check: prowler` | check_every 1m (default) | - | R9 a build waits for its check (a job gets it without passed:) | R9 | this host | 1 |
| (resource check) | `check: kaniko` | check_every 1m (default), version pinned | - | R9 a job resolves a new pin only once its check has recorded it | R9 | this host | 1 |
| (resource check) | `check: daily` | check_every 1m (default) | - | R9 a job triggers on it | R9 | this host | 1 |
| (resource check) | `check: quarterly` | check_every 1m (default) | - | R9 a job triggers on it | R9 | this host | 1 |
| (resource check) | `check: half-hourly` | check_every 1m (default) | - | R9 a job triggers on it | R9 | this host | 1 |
| (resource check) | `check: pr-tick` | check_every 1m (default) | - | R9 a job triggers on it | R9 | this host | 1 |
| (resource check) | `check: nightly-gate-smoke` | check_every 1m (default) | - | R9 a job triggers on it | R9 | this host | 1 |
| (resource check) | `check: drift-memo` | check_every 1m (default) | - | R3 ((minio-endpoint)) | R3 | this host | 1 |
| (resource check) | `check: pipelines` | check_every 1m (default) | - | R9 a job triggers on it | R9 | this host | 1 |
| set-pipeline | `get: pipelines` | plan | - | R5 read here by set_pipeline: self, task: report-to-hub | R5 | this host | 1 |
| set-pipeline | `set_pipeline: self` | plan | - | none | - | web node | 1 |
| set-pipeline | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| set-pipeline | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| set-pipeline | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| set-pipeline | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| cicd-drift | `get: quarterly` | plan | - | R5 nothing reads it | R5 | this host | 1 |
| cicd-drift | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| cicd-drift | `get: python` | plan | - | R5 read here by task: audit | R5 | this host | 1 |
| cicd-drift | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| cicd-drift | `task: audit` | plan | - | R7 private git history (source) | R7 | this host | 1 |
| cicd-drift | `put: drift-memo` | plan > ensure | - | R3 ((minio-endpoint)) | R3 | this host | 1 |
| cicd-drift | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| cicd-drift | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| cicd-drift | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| cicd-drift | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| post-merge | `get: half-hourly` | plan | - | R5 nothing reads it | R5 | this host | 1 |
| post-merge | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| post-merge | `get: python` | plan | - | R5 read here by task: export-tree, task: report-verdict | R5 | this host | 1 |
| post-merge | `task: preflight` | plan | thehub | R3 ((mykronos-url)) | R3 | this host | 1 |
| post-merge | `task: linux-worker-probe` | plan | linux | none | - | linux | 1 |
| post-merge | `task: linux-worker-absent` | plan > on_failure | - | R7 private git history (infra) | R7 | this host | 2 |
| post-merge | `task: linux-worker-absent` | plan > on_error | - | R7 private git history (infra) | R7 | this host | 2 |
| post-merge | `task: export-tree` | plan | thehub | R7 private git history (source) | R7 | this host | 1 |
| post-merge | `task: grade` | plan | linux | none | - | linux | 1 |
| post-merge | `task: report-verdict` | plan | thehub | R3 ((concourse-url)); R3 ((thehub-url)) | R3 | this host | 1 |
| post-merge | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| post-merge | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| post-merge | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| post-merge | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| pr-gates | `get: pr-tick` | plan | - | R5 read here by task: pick | R5 | this host | 1 |
| pr-gates | `get: live-pipeline` | plan | - | R8 not in a timed wrapper | R8 | this host | 1 |
| pr-gates | `get: python313` | plan | - | R5 read here by task: export-pr, task: fetch-image | R5 | this host | 1 |
| pr-gates | `get: built` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| pr-gates | `get: image-fetcher` | plan | - | R5 read here by task: fetch-image | R5 | this host | 1 |
| pr-gates | `task: preflight` | plan | thehub | R3 ((mykronos-url)) | R3 | this host | 1 |
| pr-gates | `task: linux-worker-probe` | plan | linux | none | - | linux | 1 |
| pr-gates | `task: linux-worker-absent` | plan > on_failure | - | R6 the host side of a remote step | R6 | this host | 3 |
| pr-gates | `task: pick` | plan > on_failure | thehub | R3 ((mykronos-url)); R1 ((registry)) | R1 R3 | this host | 1 |
| pr-gates | `task: linux-worker-absent` | plan > on_error | - | R6 the host side of a remote step | R6 | this host | 3 |
| pr-gates | `task: pick` | plan > on_error | thehub | R3 ((mykronos-url)); R1 ((registry)) | R1 R3 | this host | 1 |
| pr-gates | `task: pick` | plan | thehub | R3 ((mykronos-url)); R1 ((registry)) | R1 R3 | this host | 1 |
| pr-gates | `task: export-pr` | plan | thehub | R7 private git history (pr) | R7 | this host | 1 |
| pr-gates | `task: fetch-node` | plan | linux | none | - | linux | 1 |
| pr-gates | `task: gates` | plan | linux | none | - | linux | 1 |
| pr-gates | `task: linux-verdict` | plan | thehub | R6 the host side of a remote step | R6 | this host | 2 |
| pr-gates | `load_var: built_sha` | plan | - | none | - | web node | 1 |
| pr-gates | `task: fetch-image` | plan | thehub | R1 ((registry)) | R1 | this host | 1 |
| pr-gates | `task: api-inventory` | plan | linux | none | - | linux | 1 |
| pr-gates | `task: report-check-run` | plan | thehub | R3 ((mykronos-url)) | R3 | this host | 1 |
| pr-gates | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| pr-gates | `task: report-check-run` | job > on_failure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| pr-gates | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| pr-gates | `task: report-check-run` | job > on_error | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| pr-gates | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| pr-gates | `task: report-check-run` | job > on_abort | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| pr-gates | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| gate-smoke | `get: nightly-gate-smoke` | plan | - | R5 nothing reads it | R5 | this host | 1 |
| gate-smoke | `get: live-pipeline` | plan | - | R8 not in a timed wrapper | R8 | this host | 1 |
| gate-smoke | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| gate-smoke | `get: python313` | plan | - | R5 read here by task: export-pr, task: smoke-inputs | R5 | this host | 1 |
| gate-smoke | `task: preflight` | plan | thehub | R3 ((mykronos-url)) | R3 | this host | 1 |
| gate-smoke | `task: thehub-ci-drift` | plan | thehub | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| gate-smoke | `task: smoke-inputs` | plan | thehub | R7 private git history (source) | R7 | this host | 1 |
| gate-smoke | `task: export-pr` | plan | thehub | R7 private git history (pr) | R7 | this host | 1 |
| gate-smoke | `task: fetch-node` | plan | linux | none | - | linux | 1 |
| gate-smoke | `task: gates` | plan | linux | none | - | linux | 1 |
| gate-smoke | `task: linux-worker-absent` | plan > on_failure | - | R6 the host side of a remote step | R6 | this host | 1 |
| gate-smoke | `task: linux-worker-absent` | plan > on_error | - | R6 the host side of a remote step | R6 | this host | 1 |
| gate-smoke | `task: linux-verdict` | plan | thehub | R6 the host side of a remote step | R6 | this host | 1 |
| gate-smoke | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| gate-smoke | `task: smoke-verdict` | job > on_failure | - | R8 not in a timed wrapper | R8 | this host | 1 |
| gate-smoke | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| gate-smoke | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| gate-smoke | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| unit | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| unit | `get: python` | plan | - | R5 read here by task: export-tree, task: git-guards and 3 more | R5 | this host | 1 |
| unit | `task: preflight` | plan | thehub | R3 ((mykronos-url)) | R3 | this host | 1 |
| unit | `task: report-check-run` | plan | thehub | R3 ((mykronos-url)) | R3 | this host | 1 |
| unit | `task: export-tree` | plan | thehub | R7 private git history (source) | R7 | this host | 1 |
| unit | `task: git-guards` | plan | thehub | R7 private git history (source) | R7 | this host | 1 |
| unit | `task: superseded` | plan | thehub | R1 ((registry)) | R1 | this host | 1 |
| unit | `task: linux-worker-probe` | plan | linux | none | - | linux | 1 |
| unit | `task: pytest-on-linux` | plan | linux | none | - | linux | 1 |
| unit | `task: linux-finished` | plan | thehub | R6 the host side of a remote step | R6 | this host | 1 |
| unit | `task: pytest` | plan > on_error | thehub | R6 the host side of a remote step | R6 | this host | 1 |
| unit | `task: pytest` | plan > on_failure | thehub | R6 the host side of a remote step | R6 | this host | 1 |
| unit | `task: linux-verdict` | plan | thehub | R7 private git history (infra) | R7 | this host | 1 |
| unit | `task: upload-unit` | plan > ensure | thehub | R3 ((mykronos-url)) | R3 | this host | 1 |
| unit | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| unit | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| unit | `task: report-check-run` | job > on_failure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| unit | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| unit | `task: report-check-run` | job > on_error | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| unit | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| qa | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| qa | `get: python` | plan | - | R5 read here by task: check-links | R5 | this host | 1 |
| qa | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| qa | `task: check-links` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| qa | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| qa | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| qa | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| qa | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| build | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| build | `task: preflight` | plan | thehub | R3 ((mykronos-url)) | R3 | this host | 1 |
| build | `get: kaniko` | plan | - | R5 read here by task: kaniko | R5 | this host | 1 |
| build | `task: resolve-sha` | plan | thehub | R1 ((registry)) | R1 | this host | 1 |
| build | `task: superseded` | plan | thehub | R1 ((registry)) | R1 | this host | 1 |
| build | `task: kaniko` | plan | thehub | R1 ((registry)) | R1 | this host | 1 |
| build | `task: registry-login` | plan | thehub | R1 ((registry)); R1 crane | R1 | this host | 1 |
| build | `task: push-image` | plan | thehub | R1 ((registry)); R1 crane | R1 | this host | 1 |
| build | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| build | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| build | `task: report-check-run` | job > on_failure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| build | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| build | `task: report-check-run` | job > on_error | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| build | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| deploy-tool | `get: deploy-tool-source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| deploy-tool | `get: kaniko` | plan | - | R5 read here by task: kaniko | R5 | this host | 1 |
| deploy-tool | `get: trivy` | plan | - | R5 read here by task: scan-image | R5 | this host | 1 |
| deploy-tool | `task: resolve-sha` | plan | thehub | R1 ((registry)) | R1 | this host | 1 |
| deploy-tool | `task: deploy-tool-suite` | plan | thehub | R1 ((registry)) | R1 | this host | 1 |
| deploy-tool | `task: kaniko` | plan | thehub | R1 ((registry)) | R1 | this host | 1 |
| deploy-tool | `task: registry-login` | plan | thehub | R1 ((registry)); R1 crane | R1 | this host | 1 |
| deploy-tool | `task: push-image` | plan | thehub | R1 ((registry)); R1 crane | R1 | this host | 1 |
| deploy-tool | `task: scan-image` | plan | thehub | R1 ((registry)); R1 --insecure; R1 trivy image | R1 | this host | 1 |
| deploy-tool | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| deploy-tool | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| deploy-tool | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| deploy-tool | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| secrets | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| secrets | `get: python` | plan | - | R5 read here by task: gitleaks | R5 | this host | 1 |
| secrets | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| secrets | `task: gitleaks` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| secrets | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| secrets | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| secrets | `task: report-check-run` | job > on_failure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| secrets | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| secrets | `task: report-check-run` | job > on_error | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| secrets | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| sast | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| sast | `get: ci-scan` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| sast | `get: pwsh` | plan | - | R5 read here by task: psscriptanalyzer | R5 | this host | 1 |
| sast | `task: preflight` | plan | thehub | R3 ((mykronos-url)) | R3 | this host | 1 |
| sast | `task: semgrep` | plan | thehub | R3 ((mykronos-url)); R1 ((registry)) | R1 R3 | this host | 1 |
| sast | `task: psscriptanalyzer` | plan > ensure | - | R7 private git history (source) | R7 | this host | 1 |
| sast | `task: upload-psscriptanalyzer` | plan > ensure > ensure | - | R3 ((mykronos-url)); R1 ((registry)) | R1 R3 | this host | 1 |
| sast | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| sast | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| sast | `task: report-check-run` | job > on_failure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| sast | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| sast | `task: report-check-run` | job > on_error | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| sast | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dependencies | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| dependencies | `get: ci-scan` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| dependencies | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| dependencies | `task: osv-scanner` | plan | - | R3 ((mykronos-url)); R1 ((registry)) | R1 R3 | this host | 1 |
| dependencies | `task: sbom-and-evidence` | plan | - | R3 ((mykronos-url)); R1 ((registry)) | R1 R3 | this host | 1 |
| dependencies | `put: sbom` | plan | - | R3 ((minio-endpoint)) | R3 | this host | 1 |
| dependencies | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dependencies | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dependencies | `task: report-check-run` | job > on_failure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| dependencies | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dependencies | `task: report-check-run` | job > on_error | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| dependencies | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| containers | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| containers | `get: ci-scan` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| containers | `get: trivy` | plan | - | R5 read here by task: scan-image | R5 | this host | 1 |
| containers | `task: preflight` | plan | thehub | R3 ((mykronos-url)) | R3 | this host | 1 |
| containers | `task: resolve-sha` | plan | thehub | R1 ((registry)) | R1 | this host | 1 |
| containers | `task: derive-estate-images` | plan | thehub | R1 ((registry)); R3 localhost | R1 R3 | this host | 1 |
| containers | `task: superseded` | plan | thehub | R1 ((registry)) | R1 | this host | 1 |
| containers | `task: scan-image` | plan | thehub | R1 ((registry)); R1 --insecure; R1 trivy image | R1 | this host | 1 |
| containers | `task: upload` | plan > ensure | - | R3 ((mykronos-url)); R1 ((registry)) | R1 R3 | this host | 1 |
| containers | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| containers | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| containers | `task: report-check-run` | job > on_failure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| containers | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| containers | `task: report-check-run` | job > on_error | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| containers | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| container-tiers | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| container-tiers | `get: python` | plan | - | R5 read here by task: digest-verdict, task: export-tree | R5 | this host | 1 |
| container-tiers | `get: image-fetcher` | plan | - | R5 read here by task: fetch-image | R5 | this host | 1 |
| container-tiers | `task: preflight` | plan | thehub | R3 ((mykronos-url)) | R3 | this host | 1 |
| container-tiers | `task: linux-worker-probe` | plan | linux | none | - | linux | 1 |
| container-tiers | `task: linux-worker-absent` | plan > on_failure | - | R7 private git history (infra) | R7 | this host | 2 |
| container-tiers | `task: linux-worker-absent` | plan > on_error | - | R7 private git history (infra) | R7 | this host | 2 |
| container-tiers | `task: export-tree` | plan | thehub | R7 private git history (source) | R7 | this host | 1 |
| container-tiers | `load_var: sha` | plan | - | none | - | web node | 1 |
| container-tiers | `task: superseded` | plan | thehub | R1 ((registry)) | R1 | this host | 1 |
| container-tiers | `task: fetch-image` | plan | thehub | R1 ((registry)) | R1 | this host | 1 |
| container-tiers | `load_var: digest` | plan | - | none | - | web node | 1 |
| container-tiers | `task: tiers` | plan | linux | none | - | linux | 1 |
| container-tiers | `task: digest-verdict` | plan > ensure | thehub | R6 the host side of a remote step | R6 | this host | 1 |
| container-tiers | `task: linux-verdict` | plan | thehub | R7 private git history (infra) | R7 | this host | 1 |
| container-tiers | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| container-tiers | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| container-tiers | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| container-tiers | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| oracle-gate | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| oracle-gate | `get: python` | plan | - | R5 read here by task: evaluate | R5 | this host | 1 |
| oracle-gate | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| oracle-gate | `task: evaluate` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| oracle-gate | `task: report-check-run` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| oracle-gate | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| oracle-gate | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| oracle-gate | `task: report-check-run` | job > on_failure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| oracle-gate | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| oracle-gate | `task: report-check-run` | job > on_error | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| oracle-gate | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| deploy-demo | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| deploy-demo | `get: python` | plan | - | R5 read here by task: request-deploy | R5 | this host | 1 |
| deploy-demo | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| deploy-demo | `task: request-deploy` | plan | - | R3 ((minio-endpoint)); R3 ((thehub-demo-url)) | R3 | this host | 1 |
| deploy-demo | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| deploy-demo | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| deploy-demo | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| deploy-demo | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| api-inventory | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| api-inventory | `get: python` | plan | - | R5 read here by task: export-tree, task: report-inventory | R5 | this host | 1 |
| api-inventory | `get: image-fetcher` | plan | - | R5 read here by task: fetch-image | R5 | this host | 1 |
| api-inventory | `task: preflight` | plan | thehub | R3 ((mykronos-url)) | R3 | this host | 1 |
| api-inventory | `task: export-tree` | plan | thehub | R7 private git history (source) | R7 | this host | 1 |
| api-inventory | `load_var: sha` | plan | - | none | - | web node | 1 |
| api-inventory | `task: fetch-image` | plan | thehub | R1 ((registry)) | R1 | this host | 1 |
| api-inventory | `task: check-inventory` | plan | thehub | R8 not in a timed wrapper | R8 | this host | 1 |
| api-inventory | `task: report-inventory` | plan | thehub | R3 ((mykronos-url)) | R3 | this host | 1 |
| api-inventory | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| api-inventory | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| api-inventory | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| api-inventory | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| functional-demo | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| functional-demo | `get: python` | plan | - | R5 read here by task: run-functional | R5 | this host | 1 |
| functional-demo | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| functional-demo | `task: run-functional` | plan | - | R3 ((mykronos-url)); R3 ((thehub-demo-url)) | R3 | this host | 1 |
| functional-demo | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| functional-demo | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| functional-demo | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| functional-demo | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dast-demo | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| dast-demo | `get: zap` | plan | - | R5 read here by task: zap-baseline | R5 | this host | 1 |
| dast-demo | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| dast-demo | `task: zap-baseline` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| dast-demo | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dast-demo | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dast-demo | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dast-demo | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| iac | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| iac | `get: python` | plan | - | R5 read here by task: upload | R5 | this host | 1 |
| iac | `get: checkov` | plan | - | R5 read here by task: scan-iac | R5 | this host | 1 |
| iac | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| iac | `task: scan-iac` | plan | - | R7 private git history (source) | R7 | this host | 1 |
| iac | `task: upload` | plan > ensure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| iac | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| iac | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| iac | `task: report-check-run` | job > on_failure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| iac | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| iac | `task: report-check-run` | job > on_error | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| iac | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| prompt-evals | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| prompt-evals | `get: python` | plan | - | R5 read here by task: run-evals | R5 | this host | 1 |
| prompt-evals | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| prompt-evals | `task: run-evals` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| prompt-evals | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| prompt-evals | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| prompt-evals | `task: report-check-run` | job > on_failure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| prompt-evals | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| prompt-evals | `task: report-check-run` | job > on_error | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| prompt-evals | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dast-prod | `get: daily` | plan | - | R5 nothing reads it | R5 | this host | 1 |
| dast-prod | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| dast-prod | `get: zap` | plan | - | R5 read here by task: zap-baseline | R5 | this host | 1 |
| dast-prod | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| dast-prod | `task: zap-baseline` | plan | - | R3 ((mykronos-url)); R3 ((thehub-prod-url)) | R3 | this host | 1 |
| dast-prod | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dast-prod | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dast-prod | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dast-prod | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dast-edge | `get: daily` | plan | - | R5 nothing reads it | R5 | this host | 1 |
| dast-edge | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| dast-edge | `get: zap` | plan | - | R5 read here by task: zap-baseline-edge | R5 | this host | 1 |
| dast-edge | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| dast-edge | `task: zap-baseline-edge` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| dast-edge | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dast-edge | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dast-edge | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dast-edge | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dast-staging | `get: daily` | plan | - | R5 nothing reads it | R5 | this host | 1 |
| dast-staging | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| dast-staging | `get: python` | plan | - | R8 not in a timed wrapper | R8 | this host | 1 |
| dast-staging | `get: zap` | plan | - | R5 read here by task: report-dast | R5 | this host | 1 |
| dast-staging | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| dast-staging | `task: linux-worker-probe` | plan | small | none | - | linux-3 (TheHub #62099) | 1 |
| dast-staging | `task: linux-worker-absent` | plan > on_failure | - | R7 private git history (infra) | R7 | this host | 1 |
| dast-staging | `task: linux-worker-absent` | plan > on_error | - | R7 private git history (infra) | R7 | this host | 1 |
| dast-staging | `task: zap-baseline` | plan | small | R7 Vault ((thehub-staging-url-on-linux-3)); R7 private git history (source) | R7 | linux-3 (TheHub #62099) | 1 |
| dast-staging | `task: linux-worker-absent` | plan > on_failure | - | R7 private git history (infra); R7 private git history (ran) | R7 | this host | 1 |
| dast-staging | `task: linux-worker-absent` | plan > on_error | - | R7 private git history (infra); R7 private git history (ran) | R7 | this host | 1 |
| dast-staging | `task: report-dast` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| dast-staging | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dast-staging | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dast-staging | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| dast-staging | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| cloud-posture | `get: daily` | plan | - | R5 nothing reads it | R5 | this host | 1 |
| cloud-posture | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| cloud-posture | `get: python` | plan | - | R5 read here by task: upload | R5 | this host | 1 |
| cloud-posture | `get: prowler` | plan | - | R5 read here by task: prowler-azure | R5 | this host | 1 |
| cloud-posture | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| cloud-posture | `task: prowler-azure` | plan | - | R7 Vault ((azure-client-id)); R7 Vault ((azure-client-secret)); R7 Vault ((azure-subscription-id)); R7 Vault ((azure-tenant-id)) | R7 | this host | 1 |
| cloud-posture | `task: upload` | plan > ensure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| cloud-posture | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| cloud-posture | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| cloud-posture | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| cloud-posture | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| image-refresh | `get: daily` | plan | - | R5 nothing reads it | R5 | this host | 1 |
| image-refresh | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| image-refresh | `get: python` | plan | - | R5 read here by task: decide, task: export-tree and 1 more | R5 | this host | 1 |
| image-refresh | `get: kaniko` | plan | - | R8 not in a timed wrapper | R8 | this host | 1 |
| image-refresh | `get: trivy` | plan | - | R5 read here by task: scan | R5 | this host | 1 |
| image-refresh | `task: plan` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| image-refresh | `task: export-tree` | plan | thehub | R7 private git history (source) | R7 | this host | 1 |
| image-refresh | `task: build` | plan | linux | none | - | linux | 1 |
| image-refresh | `task: scan` | plan | - | R1 --insecure; R1 trivy image | R1 | this host | 1 |
| image-refresh | `task: decide` | plan | - | R8 not in a timed wrapper | R8 | this host | 1 |
| image-refresh | `task: registry-login` | plan | thehub | R1 ((registry)); R1 crane | R1 | this host | 1 |
| image-refresh | `task: publish` | plan | - | R1 crane | R1 | this host | 1 |
| image-refresh | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| image-refresh | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| image-refresh | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| image-refresh | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| remediate | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| remediate | `get: python` | plan | - | R5 read here by task: patchwork | R5 | this host | 1 |
| remediate | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| remediate | `task: patchwork` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| remediate | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| remediate | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| remediate | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| remediate | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| ai-models | `get: source` | plan | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| ai-models | `get: python` | plan | - | R5 read here by task: model-inventory | R5 | this host | 1 |
| ai-models | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| ai-models | `task: model-inventory` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| ai-models | `task: report-to-hub` | job > on_success | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| ai-models | `task: report-to-hub` | job > on_failure | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| ai-models | `task: report-to-hub` | job > on_error | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |
| ai-models | `task: report-to-hub` | job > on_abort | - | R3 ((concourse-url)); R1 ((registry)); R3 ((thehub-url)) | R1 R3 | this host | 1 |

## mykronos

| job | step | where | tags | evidence | rules | placement | n |
|---|---|---|---|---|---|---|---|
| (resource type check) | `check: registry-image` | check_every 1m (default) | - | R5 its tags would also place the fetch of its image for 65 checks and steps of this type here | R5 | this host | 1 |
| (resource check) | `check: weekly` | check_every 1m (default) | - | R9 a job triggers on it | R9 | this host | 1 |
| (resource check) | `check: nightly` | check_every 1m (default) | - | R9 a job triggers on it | R9 | this host | 1 |
| (resource check) | `check: source` | check_every 1m (default) | - | R9 a job triggers on it | R9 | this host | 1 |
| (resource check) | `check: python` | check_every 1m (default) | - | R9 a build waits for its check (a job gets it without passed:) | R9 | this host | 1 |
| (resource check) | `check: pwsh` | check_every 1m (default) | - | R9 a build waits for its check (a job gets it without passed:) | R9 | this host | 1 |
| (resource check) | `check: checkov` | check_every 1m (default) | - | R9 a build waits for its check (a job gets it without passed:) | R9 | this host | 1 |
| (resource check) | `check: node` | check_every 1m (default) | - | R9 a build waits for its check (a job gets it without passed:) | R9 | this host | 1 |
| (resource check) | `check: trivy` | check_every 1m (default) | - | R9 a build waits for its check (a job gets it without passed:) | R9 | this host | 1 |
| (resource check) | `check: wheel` | check_every 1m (default) | - | R3 ((minio-endpoint)) | R3 | this host | 1 |
| (resource check) | `check: sbom` | check_every 1m (default) | - | R3 ((minio-endpoint)) | R3 | this host | 1 |
| (resource check) | `check: pipelines` | check_every 1m (default) | - | R9 a job triggers on it | R9 | this host | 1 |
| set-pipeline | `get: pipelines` | plan | - | R5 nothing reads it | R5 | this host | 1 |
| set-pipeline | `get: source` | plan | - | R5 read here by set_pipeline: self | R5 | this host | 1 |
| set-pipeline | `set_pipeline: self` | plan | - | none | - | web node | 1 |
| pin-check | `get: source` | plan | - | R5 read here by task: check | R5 | this host | 1 |
| pin-check | `get: pipelines` | plan | - | R5 nothing reads it | R5 | this host | 1 |
| pin-check | `get: python` | plan | - | R5 read here by task: check | R5 | this host | 1 |
| pin-check | `task: check` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| unit | `get: source` | plan | - | R5 read here by task: pytest-on-this-host, task: remote-result and 1 more | R5 | this host | 1 |
| unit | `get: python` | plan | - | R5 read here by task: linux-finished, task: pytest-on-this-host and 2 more | R5 | this host | 1 |
| unit | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| unit | `task: linux-worker-probe` | plan | linux | none | - | linux | 1 |
| unit | `task: pytest` | plan | linux | none | - | linux | 1 |
| unit | `task: linux-finished` | plan | - | R6 the host side of a remote step | R6 | this host | 1 |
| unit | `task: pytest-on-this-host` | plan > on_error | - | R6 the host side of a remote step | R6 | this host | 1 |
| unit | `task: pytest-on-this-host` | plan > on_failure | - | R6 the host side of a remote step | R6 | this host | 1 |
| unit | `task: remote-result` | plan | - | R6 the host side of a remote step | R6 | this host | 1 |
| unit | `load_var: remote-result-missing-or-refused-not-a-verdict-re-run` | plan | - | none | - | web node | 1 |
| unit | `load_var: killed-for-memory-not-a-test-failure-re-run` | plan | - | none | - | web node | 1 |
| unit | `task: upload-unit` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| coverage | `get: weekly` | plan | - | R5 nothing reads it | R5 | this host | 1 |
| coverage | `get: source` | plan | - | R5 read here by task: remote-result, task: upload-coverage | R5 | this host | 1 |
| coverage | `get: python` | plan | - | R5 read here by task: remote-result, task: upload-coverage | R5 | this host | 1 |
| coverage | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| coverage | `task: linux-worker-probe` | plan | linux | none | - | linux | 1 |
| coverage | `load_var: no-linux-worker-took-this-build-re-run-when-one-is-up` | plan | - | none | - | web node | 1 |
| coverage | `task: pytest-cov` | plan | linux | none | - | linux | 1 |
| coverage | `task: remote-result` | plan | - | R6 the host side of a remote step | R6 | this host | 1 |
| coverage | `load_var: remote-result-missing-or-refused-not-a-verdict-re-run` | plan | - | none | - | web node | 1 |
| coverage | `load_var: killed-for-memory-not-a-test-failure-re-run` | plan | - | none | - | web node | 1 |
| coverage | `task: upload-coverage` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| time-travel | `get: nightly` | plan | - | R5 nothing reads it | R5 | this host | 1 |
| time-travel | `get: source` | plan | - | R5 read here by task: file-hub-story, task: remote-result | R5 | this host | 1 |
| time-travel | `get: python` | plan | - | R5 read here by task: file-hub-story, task: remote-result | R5 | this host | 1 |
| time-travel | `task: linux-worker-probe` | plan | linux | none | - | linux | 1 |
| time-travel | `load_var: no-linux-worker-took-this-build-re-run-when-one-is-up` | plan | - | none | - | web node | 1 |
| time-travel | `task: pytest-time-travel` | plan | linux | none | - | linux | 1 |
| time-travel | `task: remote-result` | plan | - | R6 the host side of a remote step | R6 | this host | 1 |
| time-travel | `load_var: remote-result-missing-or-refused-not-a-verdict-re-run` | plan | - | none | - | web node | 1 |
| time-travel | `load_var: killed-for-memory-not-a-test-failure-re-run` | plan | - | none | - | web node | 1 |
| time-travel | `task: file-hub-story` | plan | - | R3 ((thehub-url)) | R3 | this host | 1 |
| bench | `get: source` | plan | - | R5 read here by task: grade-bench | R5 | this host | 1 |
| bench | `get: python` | plan | - | R5 read here by task: grade-bench | R5 | this host | 1 |
| bench | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| bench | `task: grade-bench` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| lint-and-types | `get: source` | plan | - | R5 read here by task: ruff-and-mypy | R5 | this host | 1 |
| lint-and-types | `get: python` | plan | - | R5 read here by task: ruff-and-mypy | R5 | this host | 1 |
| lint-and-types | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| lint-and-types | `task: ruff-and-mypy` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| lint-and-types | `load_var: killed-for-memory-not-a-test-failure-re-run` | plan | - | none | - | web node | 1 |
| qa-spec-links | `get: source` | plan | - | R5 read here by task: check-links | R5 | this host | 1 |
| qa-spec-links | `get: python` | plan | - | R5 read here by task: check-links | R5 | this host | 1 |
| qa-spec-links | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| qa-spec-links | `task: check-links` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| frontend | `get: source` | plan | - | R5 read here by task: dump-openapi-on-this-host, task: lint-types-build-on-this-host and 2 more | R5 | this host | 1 |
| frontend | `get: python` | plan | - | R5 read here by task: dump-openapi-on-this-host, task: linux-finished and 2 more | R5 | this host | 1 |
| frontend | `get: node` | plan | - | R5 read here by task: lint-types-build-on-this-host | R5 | this host | 1 |
| frontend | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| frontend | `task: linux-worker-probe` | plan | linux | none | - | linux | 1 |
| frontend | `task: dump-openapi` | plan | linux | none | - | linux | 1 |
| frontend | `task: lint-types-build` | plan | linux | none | - | linux | 1 |
| frontend | `task: linux-finished` | plan | - | R6 the host side of a remote step | R6 | this host | 1 |
| frontend | `task: dump-openapi-on-this-host` | plan > on_error | - | R6 the host side of a remote step | R6 | this host | 1 |
| frontend | `task: lint-types-build-on-this-host` | plan > on_error | - | R6 the host side of a remote step | R6 | this host | 1 |
| frontend | `task: dump-openapi-on-this-host` | plan > on_failure | - | R6 the host side of a remote step | R6 | this host | 1 |
| frontend | `task: lint-types-build-on-this-host` | plan > on_failure | - | R6 the host side of a remote step | R6 | this host | 1 |
| frontend | `task: remote-result` | plan | - | R6 the host side of a remote step | R6 | this host | 1 |
| frontend | `task: report` | plan > ensure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| frontend | `load_var: remote-result-missing-or-refused-not-a-verdict-re-run` | plan | - | none | - | web node | 1 |
| secrets | `get: source` | plan | - | R5 read here by task: gitleaks | R5 | this host | 1 |
| secrets | `get: python` | plan | - | R5 read here by task: gitleaks | R5 | this host | 1 |
| secrets | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| secrets | `task: gitleaks` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| dependencies | `get: source` | plan | - | R5 read here by put: sbom, task: remote-result and 2 more | R5 | this host | 1 |
| dependencies | `get: python` | plan | - | R5 read here by put: sbom, task: remote-result and 2 more | R5 | this host | 1 |
| dependencies | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| dependencies | `task: linux-worker-probe` | plan | linux | none | - | linux | 1 |
| dependencies | `load_var: no-linux-worker-took-this-build-re-run-when-one-is-up` | plan | - | none | - | web node | 1 |
| dependencies | `task: osv-scanner` | plan | linux | none | - | linux | 1 |
| dependencies | `task: remote-result` | plan | - | R6 the host side of a remote step | R6 | this host | 1 |
| dependencies | `load_var: remote-result-missing-or-refused-not-a-verdict-re-run` | plan | - | none | - | web node | 1 |
| dependencies | `task: upload-osv` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| dependencies | `task: sbom-and-evidence` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| dependencies | `put: sbom` | plan | - | R3 ((minio-endpoint)) | R3 | this host | 1 |
| ai | `get: source` | plan | - | R5 read here by task: ai-checks | R5 | this host | 1 |
| ai | `get: python` | plan | - | R5 read here by task: ai-checks | R5 | this host | 1 |
| ai | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| ai | `task: ai-checks` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| sast | `get: source` | plan | - | R5 read here by task: psscriptanalyzer, task: remote-result and 2 more | R5 | this host | 1 |
| sast | `get: python` | plan | - | R5 read here by task: remote-result, task: upload-psscriptanalyzer and 1 more | R5 | this host | 1 |
| sast | `get: pwsh` | plan | - | R5 read here by task: psscriptanalyzer | R5 | this host | 1 |
| sast | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| sast | `task: linux-worker-probe` | plan | linux | none | - | linux | 1 |
| sast | `load_var: no-linux-worker-took-this-build-re-run-when-one-is-up` | plan | - | none | - | web node | 1 |
| sast | `task: semgrep` | plan | linux | none | - | linux | 1 |
| sast | `task: psscriptanalyzer` | plan > ensure | - | R8 not in a timed wrapper | R8 | this host | 1 |
| sast | `task: upload-psscriptanalyzer` | plan > ensure > ensure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| sast | `task: remote-result` | plan | - | R6 the host side of a remote step | R6 | this host | 1 |
| sast | `load_var: remote-result-missing-or-refused-not-a-verdict-re-run` | plan | - | none | - | web node | 1 |
| sast | `task: upload-semgrep` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| insider | `get: source` | plan | - | R5 read here by task: aegis | R5 | this host | 1 |
| insider | `get: python` | plan | - | R5 read here by task: aegis | R5 | this host | 1 |
| insider | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| insider | `task: aegis` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| iac | `get: source` | plan | - | R5 read here by task: scan-iac, task: upload | R5 | this host | 1 |
| iac | `get: python` | plan | - | R5 read here by task: upload | R5 | this host | 1 |
| iac | `get: checkov` | plan | - | R5 read here by task: scan-iac | R5 | this host | 1 |
| iac | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| iac | `task: scan-iac` | plan | - | R8 not in a timed wrapper | R8 | this host | 1 |
| iac | `task: upload` | plan > ensure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| oracle-gate | `get: source` | plan | - | R5 read here by task: evaluate | R5 | this host | 1 |
| oracle-gate | `get: python` | plan | - | R5 read here by task: evaluate | R5 | this host | 1 |
| oracle-gate | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| oracle-gate | `task: evaluate` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| promote | `get: source` | plan | - | R5 read here by task: resolve-sha | R5 | this host | 1 |
| promote | `task: resolve-sha` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| promote | `task: registry-login` | plan | - | R1 ((registry)); R1 crane | R1 | this host | 1 |
| promote | `task: promote-tags` | plan | - | R1 ((registry)); R1 crane | R1 | this host | 1 |
| promote | `task: deploy-verdict` | plan | - | R1 ((registry)); R1 crane | R1 | this host | 1 |
| build | `get: source` | plan | - | R5 read here by put: wheel, task: build-backend | R5 | this host | 1 |
| build | `get: python` | plan | - | R5 read here by put: wheel, task: build-backend | R5 | this host | 1 |
| build | `task: build-backend` | plan | - | R8 not in a timed wrapper | R8 | this host | 1 |
| build | `put: wheel` | plan | - | R3 ((minio-endpoint)) | R3 | this host | 1 |
| publish-backend | `get: source` | plan | - | R5 read here by task: kaniko, task: resolve-sha | R5 | this host | 1 |
| publish-backend | `task: resolve-sha` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| publish-backend | `task: kaniko` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| publish-backend | `task: registry-login` | plan | - | R1 ((registry)); R1 crane | R1 | this host | 1 |
| publish-backend | `task: push-image` | plan | - | R1 ((registry)); R1 crane | R1 | this host | 1 |
| publish-frontend | `get: source` | plan | - | R5 read here by task: kaniko, task: resolve-sha | R5 | this host | 1 |
| publish-frontend | `task: resolve-sha` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| publish-frontend | `task: kaniko` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| publish-frontend | `load_var: killed-for-memory-not-a-build-failure-re-run` | plan | - | none | - | web node | 1 |
| publish-frontend | `task: registry-login` | plan | - | R1 ((registry)); R1 crane | R1 | this host | 1 |
| publish-frontend | `task: push-image` | plan | - | R1 ((registry)); R1 crane | R1 | this host | 1 |
| containers | `get: source` | plan | - | R5 read here by task: build-tool-images, task: derive-estate-images and 2 more | R5 | this host | 1 |
| containers | `get: python` | plan | - | R5 read here by task: derive-estate-images, task: upload | R5 | this host | 1 |
| containers | `get: trivy` | plan | - | R5 read here by task: scan-images | R5 | this host | 1 |
| containers | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| containers | `task: resolve-sha` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| containers | `task: derive-estate-images` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| containers | `task: build-tool-images` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| containers | `task: registry-login` | plan | - | R1 ((registry)); R1 crane | R1 | this host | 1 |
| containers | `task: push-image` | plan | - | R1 ((registry)); R1 crane | R1 | this host | 1 |
| containers | `task: scan-images` | plan | - | R1 ((registry)); R1 --insecure; R1 trivy image | R1 | this host | 1 |
| containers | `task: upload` | plan > ensure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| remediate | `get: source` | plan | - | R5 read here by task: patchwork | R5 | this host | 1 |
| remediate | `get: python` | plan | - | R5 read here by task: patchwork | R5 | this host | 1 |
| remediate | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| remediate | `task: patchwork` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| image-refresh | `get: nightly` | plan | - | R5 nothing reads it | R5 | this host | 1 |
| image-refresh | `get: source` | plan | - | R5 read here by task: build, task: decide and 1 more | R5 | this host | 1 |
| image-refresh | `get: python` | plan | - | R5 read here by task: decide, task: plan | R5 | this host | 1 |
| image-refresh | `get: trivy` | plan | - | R5 read here by task: scan | R5 | this host | 1 |
| image-refresh | `task: plan` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| image-refresh | `task: build` | plan | - | R8 not in a timed wrapper | R8 | this host | 1 |
| image-refresh | `task: scan` | plan | - | R1 --insecure; R1 trivy image | R1 | this host | 1 |
| image-refresh | `task: decide` | plan | - | R8 not in a timed wrapper | R8 | this host | 1 |
| image-refresh | `task: registry-login` | plan | - | R1 ((registry)); R1 crane | R1 | this host | 1 |
| image-refresh | `task: publish` | plan | - | R1 crane | R1 | this host | 1 |
| demo-and-dast | `get: source` | plan | - | R5 read here by task: functional-and-dast | R5 | this host | 1 |
| demo-and-dast | `get: python` | plan | - | R5 read here by task: functional-and-dast | R5 | this host | 1 |
| demo-and-dast | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| demo-and-dast | `task: functional-and-dast` | plan | - | R3 ((demo-host)); R3 ((mykronos-url)) | R3 | this host | 1 |

## personal-soc

Rows that would run on `linux` say *deferred: pipeline paused by the operator*: classified, with their tags left as they are.

| job | step | where | tags | evidence | rules | placement | n |
|---|---|---|---|---|---|---|---|
| (resource type check) | `check: registry-image` | check_every 1m (default) | - | R5 its tags would also place the fetch of its image for 50 checks and steps of this type here | R5 | this host | 1 |
| (resource check) | `check: source` | check_every 1m (default) | - | R9 a job triggers on it | R9 | this host | 1 |
| (resource check) | `check: pwsh` | check_every 1m (default) | - | R9 a build waits for its check (a job gets it without passed:) | R9 | this host | 1 |
| (resource check) | `check: pwsh-git` | check_every 1m (default), version pinned | - | R9 a job resolves a new pin only once its check has recorded it | R9 | this host | 1 |
| (resource check) | `check: ci-tools` | check_every 1m (default), version pinned | - | R1 ((registry)) | R1 | this host | 1 |
| (resource check) | `check: checkov` | check_every 1m (default), version pinned | - | R9 a job resolves a new pin only once its check has recorded it | R9 | this host | 1 |
| (resource check) | `check: weekly` | check_every 1m (default) | - | R9 a job triggers on it | R9 | this host | 1 |
| (resource check) | `check: netassess-run` | check_every 1m (default) | - | R3 ((minio-endpoint)) | R3 | this host | 1 |
| (resource check) | `check: pipelines` | check_every 1m (default) | - | R9 a job triggers on it | R9 | this host | 1 |
| set-pipeline | `get: pipelines` | plan | - | R5 read here by set_pipeline: self | R5 | this host | 1 |
| set-pipeline | `set_pipeline: self` | plan | - | none | - | web node | 1 |
| guard | `get: source` | plan | - | R5 read here by task: no-personal-data, task: report-check-run | R5 | this host | 1 |
| guard | `get: pwsh-git` | plan | - | R5 read here by task: no-personal-data | R5 | this host | 1 |
| guard | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| guard | `task: report-check-run` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| guard | `task: no-personal-data` | plan | - | R8 not in a timed wrapper | R8 | this host | 1 |
| guard | `task: report-check-run` | job > on_failure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| guard | `task: report-check-run` | job > on_error | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| secrets | `get: source` | plan | - | R5 read here by task: gitleaks, task: report-check-run | R5 | this host | 1 |
| secrets | `get: checkov` | plan | - | R5 read here by task: gitleaks | R5 | this host | 1 |
| secrets | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| secrets | `task: gitleaks` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| secrets | `task: report-check-run` | job > on_failure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| secrets | `task: report-check-run` | job > on_error | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| iac | `get: source` | plan | - | R5 read here by task: checkov, task: report-check-run | R5 | this host | 1 |
| iac | `get: checkov` | plan | - | R5 read here by task: checkov | R5 | this host | 1 |
| iac | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| iac | `task: checkov` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| iac | `task: report-check-run` | job > on_failure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| iac | `task: report-check-run` | job > on_error | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| oracle | `get: source` | plan | - | R5 read here by task: evaluate, task: report-check-run | R5 | this host | 1 |
| oracle | `get: ci-tools` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| oracle | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| oracle | `task: evaluate` | plan | - | R3 ((mykronos-url)); R1 ((registry)) | R1 R3 | this host | 1 |
| oracle | `task: report-check-run` | job > on_failure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| oracle | `task: report-check-run` | job > on_error | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| lint | `get: source` | plan | - | R5 read here by task: psscriptanalyzer, task: report-check-run and 1 more | R5 | this host | 1 |
| lint | `get: pwsh` | plan | - | R5 read here by task: psscriptanalyzer | R5 | this host | 1 |
| lint | `get: checkov` | plan | - | R5 read here by task: upload | R5 | this host | 1 |
| lint | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| lint | `task: psscriptanalyzer` | plan | - | R8 not in a timed wrapper | R8 | this host | 1 |
| lint | `task: upload` | plan > ensure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| lint | `task: report-check-run` | job > on_failure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| lint | `task: report-check-run` | job > on_error | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| functional | `get: source` | plan | - | R5 read here by task: report-check-run, task: run-tests and 1 more | R5 | this host | 1 |
| functional | `get: pwsh-git` | plan | - | R5 read here by task: run-tests | R5 | this host | 1 |
| functional | `get: checkov` | plan | - | R5 read here by task: upload | R5 | this host | 1 |
| functional | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| functional | `task: run-tests` | plan | - | R8 not in a timed wrapper | R8 | this host | 1 |
| functional | `task: upload` | plan > ensure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| functional | `task: report-check-run` | job > on_failure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| functional | `task: report-check-run` | job > on_error | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| skill-integrity | `get: source` | plan | - | R5 read here by task: check-skills, task: report-check-run | R5 | this host | 1 |
| skill-integrity | `get: ci-tools` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| skill-integrity | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| skill-integrity | `task: check-skills` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| skill-integrity | `task: report-check-run` | job > on_failure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| skill-integrity | `task: report-check-run` | job > on_error | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| all-lanes | `get: source` | plan | - | R5 read here by task: report-check-run | R5 | this host | 1 |
| all-lanes | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| all-lanes | `task: report-check-run` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| all-lanes | `task: report-check-run` | job > on_failure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| all-lanes | `task: report-check-run` | job > on_error | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| package | `get: source` | plan | - | R5 read here by task: bundle-and-publish | R5 | this host | 1 |
| package | `get: ci-tools` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| package | `task: bundle-and-publish` | plan | - | R3 ((minio-endpoint)); R1 ((registry)) | R1 R3 | this host | 1 |
| doc-drift | `get: source` | plan | - | R5 read here by task: find-doc-drift | R5 | this host | 1 |
| doc-drift | `get: pwsh-git` | plan | - | R5 read here by task: find-doc-drift | R5 | this host | 1 |
| doc-drift | `task: find-doc-drift` | plan | - | R8 not in a timed wrapper | R8 | this host | 1 |
| external-exposure | `get: weekly` | plan | - | R5 nothing reads it | R5 | this host | 1 |
| external-exposure | `get: source` | plan | - | R5 read here by task: shodan-internetdb, task: upload-network-findings | R5 | this host | 1 |
| external-exposure | `get: pwsh-git` | plan | - | R5 read here by task: shodan-internetdb | R5 | this host | 1 |
| external-exposure | `get: checkov` | plan | - | R5 read here by task: upload-network-findings | R5 | this host | 1 |
| external-exposure | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| external-exposure | `task: shodan-internetdb` | plan | - | R8 not in a timed wrapper | R8 | this host | 1 |
| external-exposure | `task: upload-network-findings` | plan > ensure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| netassess-ingest | `get: netassess-run` | plan | - | R3 ((minio-endpoint)) | R3 | this host | 1 |
| netassess-ingest | `get: source` | plan | - | R5 read here by task: upload-network-findings, task: verify-and-diff | R5 | this host | 1 |
| netassess-ingest | `get: pwsh-git` | plan | - | R5 read here by task: verify-and-diff | R5 | this host | 1 |
| netassess-ingest | `get: checkov` | plan | - | R5 read here by task: upload-network-findings | R5 | this host | 1 |
| netassess-ingest | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| netassess-ingest | `task: verify-and-diff` | plan | - | R3 ((minio-endpoint)) | R3 | this host | 1 |
| netassess-ingest | `task: upload-network-findings` | plan > ensure | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| netassess-freshness | `get: weekly` | plan | - | R5 nothing reads it | R5 | this host | 1 |
| netassess-freshness | `get: pwsh-git` | plan | - | R5 read here by task: check-age | R5 | this host | 1 |
| netassess-freshness | `get: source` | plan | - | R5 read here by task: upload-network-findings | R5 | this host | 1 |
| netassess-freshness | `get: checkov` | plan | - | R5 read here by task: upload-network-findings | R5 | this host | 1 |
| netassess-freshness | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| netassess-freshness | `task: check-age` | plan | - | R3 ((minio-endpoint)) | R3 | this host | 1 |
| netassess-freshness | `task: upload-network-findings` | plan > ensure | - | R3 ((mykronos-url)) | R3 | this host | 1 |

<!-- END GENERATED -->
