# `deploy/concourse/vars/` — the non-secret half of a pipeline's configuration

One file per pipeline, named for it. Each holds exactly the `((var))` values
that `deploy/concourse/set-*-pipeline.ps1` writes into its `--load-vars-from`
file **and that are not secrets**: host addresses, bucket names, the branch
scanned, the `mykronos-ref` pin, timeouts. Two non-secret values are left out
on purpose: see "Two that are not secrets" below.

They exist because of the `set-pipeline` job the three pipelines now carry.

## Why a pipeline cannot apply itself without them

`fly set-pipeline --load-vars-from` interpolates **client side**. The
configuration Concourse ends up holding has every var from that file already
substituted — which is the whole of D-043 and the reason VAULT.md exists. So
the running pipelines are not `pipelines/thehub.yml`; they are that file plus a
vars file that lives only in a PowerShell script on the operator's machine and
in a temp file that is deleted on the way out.

A `set_pipeline: self` step that supplied no vars would therefore not "re-apply
the same pipeline". It would apply a *different* one, with `((thehub-branch))`,
`((mykronos-ref))` and a dozen others left for the credential manager to
resolve — and Vault does not hold those, because they are not secrets. The first
casualty would be `thehub.yml`'s `source` resource, whose `branch:` is one of
them: it would stop fetching, every job would stop with it, including the
`set-pipeline` job, and the only way back would be a hand `fly set-pipeline`.

That is precisely the lockout keel documents in its own `set-pipeline` comment,
and these files are what keeps it from happening here.

## What is deliberately NOT here

Secrets. Every one of them resolves from Vault at build time
(`concourse/main/<pipeline>/<name>`, then `concourse/main/<name>`), which is
PS-9 and is what the `Add-Secret` probe in each apply script already arranges.

### Two that are not secrets: `registry` and `minio-endpoint`

This repository is public, and where these two point is not for it (TheHub
#63537). So neither this directory nor a `set-*-pipeline.ps1` carries them, and
all three pipelines resolve both from Vault at **team** level, when a step or a
resource check runs:

| var | path | shape of the value |
|---|---|---|
| `registry` | `concourse/main/registry` | `<host>:<port>`, no scheme |
| `minio-endpoint` | `concourse/main/minio-endpoint` | `http://<host>:<port>` |

Set or change one with `.\vault-secret.ps1 set registry -Scope team`; the next
build and the next check use it, with no apply and no pull request. (To
Concourse a resource with a changed `source` is a new one, so its version
history starts again.) What follows from them living there:

- **They are required, with no fallback.** A new install writes both before the
  first apply. The apply scripts say in red when either is unreadable. While
  Vault is sealed, every step and check that names one errors, including the
  image pulls and pushes that needed no Vault before.
- **Build logs show each value as `((redacted))`**, because Concourse redacts
  whatever its credential manager resolved. A line such as `pushed
  <registry>/<image>:<sha> at <digest>` reads `pushed ((redacted))/...`.
- **Use them only where Concourse resolves a var at run time**: a resource's
  `source`, a task's `image_resource`, `params` or `vars`. Not in a name, a tag
  or anything else read when the pipeline is set.
- `scripts/step_placement.py` cannot read the values, so its `STORE_HOST_VARS`
  states what each one names.

### One that is a secret, per pipeline: `registry_push`

The password for uploads to the registry, at pipeline scope for `mykronos` and
`thehub` (TheHub #63483; `VAULT.md` says how it is used). It is the one var that
may be missing: the step that reads it sits in a `try:`.

### Not here and not in Vault

Three values are neither committable nor, today, in Vault. They are named in
each pipeline's `set-pipeline` comment rather than left to be discovered:

| var | pipeline | why not |
|---|---|---|
| `hibp-api-key` | personal-soc | a secret; belongs in Vault, is not there yet |
| `monitor-emails` | personal-soc | an address list read out of `.env` |
| `azure-client-*`, `azure-tenant-id`, `azure-subscription-id` | thehub | secrets; belong in Vault, are not there yet |
| `github-token` | thehub | a GitHub App installation token, dead in an hour (CNC-2). Vault would serve a stale one, which set-thehub-pipeline.ps1 argues is worse than none |

## Keeping them true

`backend/tests/test_pipeline_conformance.py` asserts, for every pipeline, that
each value here equals what the apply script writes, and that every `((var))`
the pipeline uses is supplied by this file, by Vault, or is on the list above.
It also fails if `registry` or `minio-endpoint` comes back, here or in a script.
Change a default in a `set-*-pipeline.ps1` and the `unit` lane fails until this
file follows — which is the only thing that stops two copies of the same
configuration from drifting apart.
