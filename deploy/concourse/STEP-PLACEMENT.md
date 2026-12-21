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

TheHub #63494 moved the **checks** of the public image resources no job
triggers on: 9 in `thehub` and 5 in `mykronos`, each now `tags: [linux]`. A
resource's `tags` place its check only, so every `get` of those images still
runs where its step says. No step moved:

- every step that passes all nine rules was already on `linux` (TheHub
  #61659, #61951, #62325 and the 2026-11-16 decision);
- every other step either needs this host (R1-R4) or is held here by R5-R9.

The rows held by R7 (trust), R8 (wrapper) and R9 (trigger) are candidates,
not moves; each needs the operator's decision or its own change:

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
- **R9, trigger.** The checks of the time resources, `pr-tick`, `mykronos`'s
  `source` and both `pipelines`. Off-host they stop their lanes silently
  while the remote hosts are off. Once the web node runs on the remote host
  as well, that cost is the same as for everything else, and
  these can move.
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

**After**: to be sampled the same way over a post-merge run once the merge has
applied the change.

<details><summary>The before samples</summary>

```
23:24:20 pm#3899:started worker-1 315.94% 2.177GiB / 3GiB | worker-2 643.89% 2.935GiB / 3GiB
23:24:50 pm#3899:started worker-1 221.96% 2.183GiB / 3GiB | worker-2 575.85% 2.946GiB / 3GiB
23:25:20 pm#3899:started worker-1 250.96% 2.177GiB / 3GiB | worker-2 652.81% 2.894GiB / 3GiB
23:25:50 pm#3899:started worker-1 220.59% 2.142GiB / 3GiB | worker-2 577.83% 2.891GiB / 3GiB
23:26:20 pm#3899:started worker-1 264.35% 2.164GiB / 3GiB | worker-2 506.75% 2.912GiB / 3GiB
23:26:50 pm#3899:started worker-1 315.01% 2.15GiB / 3GiB | worker-2 479.22% 2.919GiB / 3GiB
23:27:20 pm#3899:started worker-1 234.18% 2.152GiB / 3GiB | worker-2 588.50% 2.924GiB / 3GiB
23:27:50 pm#3899:started worker-1 248.91% 2.185GiB / 3GiB | worker-2 503.68% 2.931GiB / 3GiB
23:28:20 pm#3899:started worker-1 339.52% 2.011GiB / 3GiB | worker-2 611.43% 2.919GiB / 3GiB
23:28:50 pm#3899:started worker-1 223.97% 1.966GiB / 3GiB | worker-2 651.97% 2.93GiB / 3GiB
23:29:20 pm#3899:started worker-1 250.48% 2.002GiB / 3GiB | worker-2 423.87% 2.945GiB / 3GiB
23:29:50 pm#3899:started worker-1 352.62% 2.052GiB / 3GiB | worker-2 453.17% 2.957GiB / 3GiB
23:30:20 pm#3899:started worker-1 173.71% 2.029GiB / 3GiB | worker-2 395.96% 2.96GiB / 3GiB
23:30:50 pm#3899:started worker-1 220.31% 2.064GiB / 3GiB | worker-2 309.18% 2.965GiB / 3GiB
23:31:20 pm#3899:errored worker-1 387.01% 2.132GiB / 3GiB | worker-2 132.82% 1.19GiB / 3GiB
23:31:50 pm#3899:errored worker-1 231.37% 2.099GiB / 3GiB | worker-2 142.32% 1.13GiB / 3GiB
23:32:20 pm#3899:errored worker-1 424.86% 2.106GiB / 3GiB | worker-2 199.58% 1.094GiB / 3GiB
23:32:50 pm#3899:errored worker-1 209.23% 2.267GiB / 3GiB | worker-2 185.49% 1.094GiB / 3GiB
23:33:20 pm#3899:errored worker-1 458.89% 2.288GiB / 3GiB | worker-2 87.08% 1.123GiB / 3GiB
23:33:50 pm#3899:errored worker-1 343.33% 2.312GiB / 3GiB | worker-2 268.72% 1.217GiB / 3GiB
23:34:20 pm#3899:errored worker-1 349.58% 2.348GiB / 3GiB | worker-2 205.76% 1.236GiB / 3GiB
23:34:50 pm#3899:errored worker-1 147.75% 2.23GiB / 3GiB | worker-2 65.21% 1.25GiB / 3GiB
23:35:20 pm#3899:errored worker-1 256.96% 2.239GiB / 3GiB | worker-2 110.20% 1.533GiB / 3GiB
23:35:50 pm#3899:errored worker-1 196.95% 2.279GiB / 3GiB | worker-2 224.14% 1.552GiB / 3GiB
23:36:20 pm#3899:errored worker-1 590.88% 2.302GiB / 3GiB | worker-2 63.78% 1.541GiB / 3GiB
23:36:50 pm#3899:errored worker-1 352.95% 2.058GiB / 3GiB | worker-2 123.86% 1.552GiB / 3GiB
23:37:20 pm#3899:errored worker-1 480.39% 2.111GiB / 3GiB | worker-2 86.82% 1.563GiB / 3GiB
23:37:50 pm#3899:errored worker-1 692.47% 2.123GiB / 3GiB | worker-2 224.74% 1.561GiB / 3GiB
23:38:20 pm#3899:errored worker-1 465.75% 2.096GiB / 3GiB | worker-2 161.78% 1.502GiB / 3GiB
23:38:50 pm#3899:errored worker-1 253.81% 2.163GiB / 3GiB | worker-2 358.94% 1.529GiB / 3GiB
23:39:20 pm#3899:errored worker-1 715.36% 2.158GiB / 3GiB | worker-2 244.17% 1.445GiB / 3GiB
23:39:50 pm#3899:errored worker-1 437.54% 2.164GiB / 3GiB | worker-2 249.73% 1.465GiB / 3GiB
23:40:20 pm#3899:errored worker-1 455.98% 2.192GiB / 3GiB | worker-2 79.85% 1.47GiB / 3GiB
23:40:50 pm#3899:errored worker-1 299.55% 2.242GiB / 3GiB | worker-2 172.07% 1.491GiB / 3GiB
23:41:20 pm#3899:errored worker-1 426.49% 2.281GiB / 3GiB | worker-2 182.42% 1.507GiB / 3GiB
23:41:50 pm#3899:errored worker-1 399.40% 2.3GiB / 3GiB | worker-2 42.68% 1.504GiB / 3GiB
23:42:20 pm#3899:errored worker-1 387.47% 2.323GiB / 3GiB | worker-2 147.65% 1.508GiB / 3GiB
23:42:50 pm#3899:errored worker-1 314.85% 2.334GiB / 3GiB | worker-2 156.54% 1.496GiB / 3GiB
23:43:20 pm#3900:pending worker-1 424.01% 2.329GiB / 3GiB | worker-2 130.73% 1.514GiB / 3GiB
23:43:50 pm#3900:pending worker-1 230.50% 2.123GiB / 3GiB | worker-2 122.59% 1.432GiB / 3GiB
23:44:20 pm#3900:started worker-1 512.82% 2.037GiB / 3GiB | worker-2 173.82% 1.356GiB / 3GiB
23:44:50 pm#3900:started worker-1 566.25% 2.11GiB / 3GiB | worker-2 76.30% 1.406GiB / 3GiB
23:45:20 pm#3900:started worker-1 518.90% 2.197GiB / 3GiB | worker-2 121.01% 1.501GiB / 3GiB
23:45:50 pm#3900:started worker-1 434.18% 2.176GiB / 3GiB | worker-2 133.55% 1.253GiB / 3GiB
23:46:20 pm#3900:started worker-1 577.55% 2.277GiB / 3GiB | worker-2 137.90% 1.267GiB / 3GiB
23:46:50 pm#3900:started worker-1 633.94% 2.421GiB / 3GiB | worker-2 83.14% 1.279GiB / 3GiB
23:47:20 pm#3900:started worker-1 569.21% 2.379GiB / 3GiB | worker-2 75.65% 1.257GiB / 3GiB
23:47:50 pm#3900:started worker-1 637.87% 2.443GiB / 3GiB | worker-2 85.06% 1.28GiB / 3GiB
23:48:20 pm#3900:started worker-1 648.23% 2.353GiB / 3GiB | worker-2 201.22% 1.263GiB / 3GiB
23:48:51 pm#3900:started worker-1 446.28% 2.353GiB / 3GiB | worker-2 204.68% 1.264GiB / 3GiB
23:49:21 pm#3900:started worker-1 399.95% 2.233GiB / 3GiB | worker-2 171.66% 1.272GiB / 3GiB
23:49:51 pm#3900:started worker-1 284.20% 2.304GiB / 3GiB | worker-2 77.57% 1.236GiB / 3GiB
23:50:21 pm#3900:started worker-1 290.34% 2.264GiB / 3GiB | worker-2 124.88% 1.272GiB / 3GiB
23:50:51 pm#3900:started worker-1 640.96% 2.361GiB / 3GiB | worker-2 126.04% 1.293GiB / 3GiB
23:51:21 pm#3900:started worker-1 560.49% 2.172GiB / 3GiB | worker-2 28.32% 1.295GiB / 3GiB
23:51:51 pm#3900:started worker-1 253.13% 2.189GiB / 3GiB | worker-2 358.33% 1.316GiB / 3GiB
23:52:21 pm#3900:started worker-1 149.59% 2.207GiB / 3GiB | worker-2 197.53% 1.332GiB / 3GiB
23:52:51 pm#3900:started worker-1 483.47% 2.085GiB / 3GiB | worker-2 183.31% 1.34GiB / 3GiB
23:53:21 pm#3900:started worker-1 398.87% 2.164GiB / 3GiB | worker-2 105.80% 1.311GiB / 3GiB
23:53:51 pm#3900:started worker-1 346.78% 2.172GiB / 3GiB | worker-2 163.73% 1.323GiB / 3GiB
23:54:21 pm#3900:started worker-1 539.60% 2.208GiB / 3GiB | worker-2 97.47% 1.33GiB / 3GiB
23:54:51 pm#3900:started worker-1 575.33% 2.305GiB / 3GiB | worker-2 254.61% 1.338GiB / 3GiB
23:55:21 pm#3900:started worker-1 470.34% 2.343GiB / 3GiB | worker-2 9.92% 1.352GiB / 3GiB
23:55:51 pm#3900:succeeded worker-1 354.03% 2.4GiB / 3GiB | worker-2 26.02% 1.35GiB / 3GiB
```

</details>

<!-- BEGIN GENERATED by scripts/step_placement.py: do not edit by hand -->

## The rules

A row **needs this host** (R1-R4), is **held here** (R5-R9), runs on the web node (`set_pipeline`, `load_var`: no worker, no tags), or runs on the `linux` workers, where its step, or for a check its resource, says `tags: [linux]`. A resource's `tags` place its check only; every `get` and `put` of it keeps its own step's tags (atc/builds/planner.go). No resource here sets `check_every`, so every check runs every minute (Concourse's default; the web node sets no interval). A `version:` pin is shown beside its check; it does not change where the check would run.

- **R1** registry: pulls or pushes an image or resource type at this host's registry (`((registry))`, `localhost:5000`, `host.docker.internal`), or reaches a registry by an address that arrives as data (`--insecure`, crane, skopeo, `docker push|pull`, `trivy image` without `--input`, kaniko without `--no-push`).
- **R2** docker: uses this host's Docker socket or Docker Desktop.
- **R3** host service: names Vault, SILO, TheHub, MyKronos or Concourse by a host-only address (127.0.0.1 or localhost other than a task's own Postgres or Redis, host.docker.internal, 192.168.65.x) or by a pipeline var whose value is one. A name counts: the classifier cannot tell a call from a link in a report.
- **R4** host network: names a LAN address (any other RFC 1918 address).
- **R5** consumers: a `get` whose output a step on this host or the web node reads, or that nothing reads (a trigger); or a custom resource type a check or step here uses, because a type's `tags` also place the fetch of its image for every check and step of the type that has none of its own (atc FetchImagePlan). The workers here run without `--enable-cache-streamed-volumes` or P2P streaming, so a volume a remote worker fetched is streamed back through the web node on every build: more work here, not less. A get nothing reads gains nothing by moving and makes its job wait for a remote worker.
- **R6** host side: reads a remote step's exit record (`ran`, `probed`), or runs from the `on_failure` / `on_error` of a step that holds one (the copy that runs here, `linux-worker-absent`). Operator decision 2026-11-16: this host decides a remote step's verdict.
- **R7** trust: would put a private repository's git history and deploy key (TheHub's `source`) or a Vault var on a remote worker. The 2026-11-16 decision keeps both here (only a history-free tree and the image `fetch-image` makes cross); moving them is the operator's call.
- **R8** wrapper: a step a remote worker could run that is not inside a timed `do:` or `try:`. A tagged step waits for a worker before its own `timeout:` starts, so a bare one holds its job and serial group forever while the remote hosts are off.
- **R9** trigger: the check of a resource a job triggers on. On a remote worker that is off it would stop every lane behind it with nothing reported.

Evidence is read from what each step references after anchors and merge keys are expanded, never from its name. A row's rule column lists every rule with evidence; the summary counts a row under its first.

## Summary

Rows are step occurrences (a hook that runs in three places is three) and resource or resource type checks.

| pipeline | rows | linux | linux-3 | web node | deferred | here R1 | here R2 | here R3 | here R4 | here R5 | here R6 | here R7 | here R8 | here R9 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| thehub | 371 | 24 | 2 | 5 | 0 | 144 | 0 | 70 | 0 | 44 | 19 | 52 | 7 | 6 |
| mykronos | 166 | 18 | 0 | 16 | 0 | 14 | 0 | 40 | 0 | 55 | 14 | 0 | 5 | 4 |
| personal-soc | 90 | 0 | 0 | 1 | 3 | 7 | 0 | 40 | 0 | 31 | 0 | 0 | 5 | 3 |

## What each need holds here

Rows that need this host, by evidence. *Only need* is the count that one change (that service reachable from the `linux` workers) would free from R1-R4; such a row would still have to pass R5-R9 to move.

| needs (R1-R4 evidence) | rows where it is the only need | rows that name it |
|---|---|---|
| R1 ((registry)) | 27 | 161 |
| R3 ((mykronos-url)) | 132 | 144 |
| R3 ((thehub-url)) | 1 | 115 |
| R3 ((concourse-url)) | 0 | 114 |
| R3 ((minio-endpoint)) | 12 | 14 |
| R1 --insecure | 0 | 10 |
| R1 trivy image | 0 | 5 |
| R1 crane | 2 | 4 |
| R1 kaniko push | 0 | 4 |
| R3 ((thehub-demo-url)) | 0 | 2 |
| R3 ((demo-host)) | 0 | 1 |
| R3 ((thehub-prod-url)) | 0 | 1 |
| R3 localhost | 0 | 1 |

## thehub

| job | step | where | tags | evidence | rules | placement | n |
|---|---|---|---|---|---|---|---|
| (resource type check) | `check: registry-image` | check_every 1m (default) | - | R5 its tags would also place the fetch of its image for 240 checks and steps of this type here | R5 | this host | 1 |
| (resource check) | `check: source` | check_every 1m (default) | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| (resource check) | `check: deploy-tool-source` | check_every 1m (default) | - | R7 private git history, deploy key ((source-deploy-key)) | R7 | this host | 1 |
| (resource check) | `check: ci-scan` | check_every 1m (default), version pinned | - | R1 ((registry)) | R1 | this host | 1 |
| (resource check) | `check: python` | check_every 1m (default) | linux | none | - | linux | 1 |
| (resource check) | `check: image-fetcher` | check_every 1m (default) | linux | none | - | linux | 1 |
| (resource check) | `check: pwsh` | check_every 1m (default) | linux | none | - | linux | 1 |
| (resource check) | `check: python313` | check_every 1m (default) | linux | none | - | linux | 1 |
| (resource check) | `check: checkov` | check_every 1m (default) | linux | none | - | linux | 1 |
| (resource check) | `check: sbom` | check_every 1m (default) | - | R3 ((minio-endpoint)) | R3 | this host | 1 |
| (resource check) | `check: trivy` | check_every 1m (default) | linux | none | - | linux | 1 |
| (resource check) | `check: zap` | check_every 1m (default), version pinned | linux | none | - | linux | 1 |
| (resource check) | `check: prowler` | check_every 1m (default) | linux | none | - | linux | 1 |
| (resource check) | `check: kaniko` | check_every 1m (default) | linux | none | - | linux | 1 |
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
| build | `task: kaniko` | plan | thehub | R1 ((registry)); R1 --insecure | R1 | this host | 1 |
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
| deploy-tool | `task: kaniko` | plan | thehub | R1 ((registry)); R1 --insecure; R1 kaniko push | R1 | this host | 1 |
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
| dast-staging | `task: linux-worker-absent` | plan > on_failure | - | R6 the host side of a remote step | R6 | this host | 2 |
| dast-staging | `task: linux-worker-absent` | plan > on_error | - | R6 the host side of a remote step | R6 | this host | 2 |
| dast-staging | `task: zap-baseline` | plan | small | R7 Vault ((thehub-staging-url-on-linux-3)); R7 private git history (source) | R7 | linux-3 (TheHub #62099) | 1 |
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
| (resource type check) | `check: registry-image` | check_every 1m (default) | - | R5 its tags would also place the fetch of its image for 52 checks and steps of this type here | R5 | this host | 1 |
| (resource check) | `check: weekly` | check_every 1m (default) | - | R9 a job triggers on it | R9 | this host | 1 |
| (resource check) | `check: nightly` | check_every 1m (default) | - | R9 a job triggers on it | R9 | this host | 1 |
| (resource check) | `check: source` | check_every 1m (default) | - | R9 a job triggers on it | R9 | this host | 1 |
| (resource check) | `check: python` | check_every 1m (default) | linux | none | - | linux | 1 |
| (resource check) | `check: pwsh` | check_every 1m (default) | linux | none | - | linux | 1 |
| (resource check) | `check: checkov` | check_every 1m (default) | linux | none | - | linux | 1 |
| (resource check) | `check: node` | check_every 1m (default) | linux | none | - | linux | 1 |
| (resource check) | `check: trivy` | check_every 1m (default) | linux | none | - | linux | 1 |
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
| promote | `task: promote-tags` | plan | - | R1 ((registry)); R1 crane | R1 | this host | 1 |
| promote | `task: deploy-verdict` | plan | - | R1 ((registry)); R1 crane | R1 | this host | 1 |
| build | `get: source` | plan | - | R5 read here by put: wheel, task: build-backend | R5 | this host | 1 |
| build | `get: python` | plan | - | R5 read here by put: wheel, task: build-backend | R5 | this host | 1 |
| build | `task: build-backend` | plan | - | R8 not in a timed wrapper | R8 | this host | 1 |
| build | `put: wheel` | plan | - | R3 ((minio-endpoint)) | R3 | this host | 1 |
| publish-backend | `get: source` | plan | - | R5 read here by task: kaniko, task: resolve-sha | R5 | this host | 1 |
| publish-backend | `task: resolve-sha` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| publish-backend | `task: kaniko` | plan | - | R1 ((registry)); R1 --insecure; R1 kaniko push | R1 | this host | 1 |
| publish-frontend | `get: source` | plan | - | R5 read here by task: kaniko, task: resolve-sha | R5 | this host | 1 |
| publish-frontend | `task: resolve-sha` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| publish-frontend | `task: kaniko` | plan | - | R1 ((registry)); R1 --insecure; R1 kaniko push | R1 | this host | 1 |
| publish-frontend | `load_var: killed-for-memory-not-a-build-failure-re-run` | plan | - | none | - | web node | 1 |
| containers | `get: source` | plan | - | R5 read here by task: build-tool-images, task: derive-estate-images and 2 more | R5 | this host | 1 |
| containers | `get: python` | plan | - | R5 read here by task: derive-estate-images, task: upload | R5 | this host | 1 |
| containers | `get: trivy` | plan | - | R5 read here by task: scan-images | R5 | this host | 1 |
| containers | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| containers | `task: resolve-sha` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| containers | `task: derive-estate-images` | plan | - | R1 ((registry)) | R1 | this host | 1 |
| containers | `task: build-tool-images` | plan | - | R1 ((registry)); R1 --insecure; R1 kaniko push | R1 | this host | 1 |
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
| image-refresh | `task: publish` | plan | - | R1 crane | R1 | this host | 1 |
| demo-and-dast | `get: source` | plan | - | R5 read here by task: functional-and-dast | R5 | this host | 1 |
| demo-and-dast | `get: python` | plan | - | R5 read here by task: functional-and-dast | R5 | this host | 1 |
| demo-and-dast | `task: preflight` | plan | - | R3 ((mykronos-url)) | R3 | this host | 1 |
| demo-and-dast | `task: functional-and-dast` | plan | - | R3 ((demo-host)); R3 ((mykronos-url)) | R3 | this host | 1 |

## personal-soc

Rows that would run on `linux` say *deferred: pipeline paused by the operator*: classified, with their tags left as they are.

| job | step | where | tags | evidence | rules | placement | n |
|---|---|---|---|---|---|---|---|
| (resource type check) | `check: registry-image` | check_every 1m (default) | - | R5 its tags would also place the fetch of its image for 47 checks and steps of this type here | R5 | this host | 1 |
| (resource check) | `check: source` | check_every 1m (default) | - | R9 a job triggers on it | R9 | this host | 1 |
| (resource check) | `check: pwsh` | check_every 1m (default) | - | none | - | deferred: pipeline paused by the operator | 1 |
| (resource check) | `check: pwsh-git` | check_every 1m (default), version pinned | - | none | - | deferred: pipeline paused by the operator | 1 |
| (resource check) | `check: ci-tools` | check_every 1m (default), version pinned | - | R1 ((registry)) | R1 | this host | 1 |
| (resource check) | `check: checkov` | check_every 1m (default), version pinned | - | none | - | deferred: pipeline paused by the operator | 1 |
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
