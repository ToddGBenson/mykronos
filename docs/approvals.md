# Approvals: how to use them

Specs 33 and 34 made risk acceptance and pull request merge **governed
duties**: someone independent of the requester approves, the platform records
who, and the approval is of exactly the evidence the platform froze. This page
is the operator's runbook. The specs say why.

All calls go to the backend on `127.0.0.1:8100` with the perimeter header
`X-Hub-Token` and a bearer credential. A person uses the admin token; an agent
uses its own `mka_` credential (`POST /api/agents/credentials`).

The published ports bind to loopback by default. A host that serves a single named runner host (a Linux box for CI workers and builders) may set `MYKRONOS_BIND` (backend 8100, in `backend/.env`; the dashboard on 3100 stays loopback) or `CONCOURSE_BIND` (Concourse web 8080, in `deploy/concourse/.env`) to `0.0.0.0`, but only when its firewall admits that one runner host on those ports; the firewall rule is the LAN lock, not the binding (D-178). The change takes effect when the containers are next recreated.

## Who can approve what

`approval-policy-v1.yaml` is the only source. In short:

| Duty | Tier | Approver |
|---|---|---|
| `risk_acceptance` | critical | a person |
| | high | a person, or a delegated agent of a *different* model family |
| | medium, low | a person, or a delegated agent |
| `pull_request_merge` | governance | a person |
| | production, routine | a person, or a delegated agent |
| `finding_disposition` | critical | a person |
| | high | a person, or a delegated agent of a *different* model family |
| | medium, low | a person, or a delegated agent; a delegation may name a credential purpose (`constraints.approver_purposes`, e.g. `security-champion`) |
| `incident_action` | irreversible | a person |
| | reversible | a person, or a delegated agent (break-glass) |
| `deploy_override` | any | a person |
| `library_approval` | flagged | a person |
| | clean | a person, or a delegated agent of a *different* model family |
| `delegation_grant` | any | a person, requested by a person |

The requester never approves their own request. An agent's sub-agents are in
its lineage and cannot approve for it either. Under `single_operator` a person
may approve their own request after the tier's cooling-off; every such
decision is flagged `same_person`.

## Deciding a request

```
GET  /api/approvals?state=pending          what is waiting
GET  /api/approvals/{id}/evidence          the frozen bundle and its digest
POST /api/approvals/{id}/decisions         {"verdict", "rationale", "evidence_digest"}
GET  /api/approvals/{id}/chain             the hash-chained history, verified
```

`verdict` is `approve`, `reject` or `needs_info`. A rationale is required. The
digest must be the one from the evidence call: a decision about anything else
is refused. Requests expire after `request_ttl_hours` (7 days).

## Risk acceptances

`POST /api/risk-acceptances` proposes a record and opens its approval request
in one call; the tier comes from the record's residual severity. Nothing about
the findings changes until the request is approved. A rejected or expired
request closes the record as `not_approved` on the next sweep and releases its
findings.

Legacy row-level acceptances migrate as proposed records:
`POST /api/risk-acceptances/migrate-legacy` with `dry_run` (default true) and
`severities` to stage it.

## Pull requests

`POST /api/approvals/pull-requests` with `{repo, number, statement}`, and
`cites_rejection` only to ask again at a head a reviewer rejected (below). The
platform reads the diff itself, computes the tier from the files touched
(`change_classes` in the policy), and posts an `independent-review` check run
on the head commit: in progress, then success or failure. The approval covers
that commit only; a new push needs a new request.

**A rejection stands at its head** (TheHub #63158). A reviewer's rejection is
an answer, not a question to put again. Nothing the platform does on its own
asks about a rejected head again: the job below never opens a request there,
however many passes run; a void there (a retarget, a moved merge base) isn't
replaced by a new request, and the check is failed with the void's reason
instead; and no approval is carried onto it. Until something changes, the
check stays the rejection's: failure, titled "Rejected", naming the record and
the decision, and saying how to go on. Push a change and the new head is asked
about as usual. Or ask again at the same commit under your own name, as a
person or an agent but never an automation, by sending
`"cites_rejection": "<id>"` with the id of the newest rejection of that head.
Without it the request is refused with 409, and the refusal names the
rejection, who made it and when. A citation of anything else is refused too:
an older rejection that a newer one has answered, another head's or another
pull request's rejection, a record that isn't a rejection, or a citation at a
head nobody rejected. The platform takes only the id from you. It reads who
rejected and when from its own records and freezes them into the new
request's evidence (`cites_rejection: {request_id, rejected_by, decided_at}`),
so the approver decides against them and the check names them. A head once
rejected stays that way for the platform even after a cited request there is
approved: if that approval is later voided, asking again cites the rejection
again. A carry and the job read the same rejection (`_rejection_of`), so they
agree on which heads it covers.

It also covers one diff: the head against its merge base with the branch it
merges into (`base_branch`, `merge_base_sha` and the branch's tip `base_sha` in
the evidence). On each pass the job reads the tip of every base with a live
request on it. When a pull request is retargeted, or its base moves and the
merge base with it, the request becomes `superseded` (a `base_moved` event with
`carried: false` and the reason, then `superseded`) and a new request for the
same head opens at once, its tier computed from the new diff, so the check goes
back to in progress. For a draft, or if no request can be opened, the check is
failed with the reason instead. If GitHub doesn't accept that failure, or the
process stops before posting it, the job posts it again so the check doesn't
stay at the old success (TheHub #62713, #62714). The first retry is at once;
each later one waits twice as long as the one before, from two minutes. After
ten failed posts, about eight and a half hours, the job stops, records a
`stamp_abandoned` event on the request and one `approval.stamp_abandoned`
audit, and leaves the check to an operator. A head left with no request this
way is asked about on the next pass, without the ten-minute wait described
below. A base that only
moves forward, which is what every merge to `main` does to the others, leaves
the merge base and the diff as they were: the request keeps its state and gets
a `base_moved` event with `carried: true`.

When GitHub's comparison names no merge base (`merge_base_unknown`), the
request is voided too, but nothing is opened in its place: a request opened
then would name no merge base either and be voided on the next pass. The check
fails once with "Merge base unknown", and the job asks about the head again an
hour later, so a head gets at most one request an hour while GitHub can't say.
The check isn't green during that hour (TheHub #62714): the failure is posted
at once and retried as above, and an approval of a request whose diff was read
with no merge base, filed by hand in the meantime, is posted as that failure,
never as success, until the next pass voids it.

A retarget is read from the pull request as listed, so it voids without asking
GitHub anything more. The other checks need GitHub, for the base's tip and the
comparison: if GitHub doesn't answer those, nothing is voided, and the job asks
again on the next pass.

A retarget doesn't wait for the pass (TheHub #62710). When GitHub's signed
`pull_request.edited` delivery lists `base` in its `changes`, the webhook reads
the pull request from GitHub again and applies the same rule to it at once.
Edits that don't change the base do nothing, and a replayed delivery finds
nothing left to do. If that read fails, the delivery still gets a 200 and the
next pass catches the retarget.

Every live request is checked on each pass, whether or not the listing shows
its pull request (TheHub #62714). One the listing doesn't show (past its cap
of 1,000, or the listing failed) has its pull request read on its own, at most
30 a repository a pass, those read longest ago first. A pull request that has
closed or merged has its requests retired with no base check: `superseded`
with reason `pull_request_closed` or `pull_request_merged`, audited as
`approval.retired`. An approval retired this way takes its green off the
commit, as a head move does. One that has moved on has the requests for its
earlier heads retired, and the one at its head is held to its base. No
approval is left green on a pass that couldn't check it: if GitHub doesn't
list the open pull requests, or doesn't answer the read of one, or the pass
has read its 30 and the listing was cut off, the check is held in progress
with the reason, titled "Held: MyKronos could not check this approval on this
pass". The publish step, a webhook and a decision leave it held; the next
pass that lists the pull requests and holds it to its base puts it back.

It also covers one pull request (TheHub #62711). GitHub keeps the check run on
the commit, so every pull request whose head is that commit reads it, whatever
branch it merges into. An approval is posted as success only while every other
open pull request at the same head, drafts included, holds an approval of its
own there. Otherwise the check is held in progress, titled with the pull
request that has none, and the approval's stamp is recorded as `held`. It
turns green once that pull request is approved or closed. The pass checks every
open head, and a signed `pull_request` delivery for `opened`, `reopened` or
`synchronize` checks that pull request's head at once. If GitHub can't list the
open pull requests, no success is posted and the job asks again.

**What the check is bound to, machine-readably** (TheHub #62418). Every
`independent-review` summary ends with a fenced JSON block,
`"schema": "mykronos.independent-review.binding/1"`, naming the record, its
state, the repository, the pull request number, the head, the base ref and the
full 40-character merge base. A tool that merges on the check reads the block
(`read_binding`), reads the pull request and its comparison from GitHub, and
merges only when `binding_mismatch` finds nothing: the state is `approved` and
every field equals the live value. The Dependabot autopilot and the PO review
queue's "ready to merge" (`github_state: base_changed`) compare the record;
`scripts/approval-queue.ps1` reads the block and also requires it to name the
record it approved. Trust the block only on a check posted by the platform
App. The block is written last and the body before it is clipped so the
whole summary stays inside the client's 60,000-character cut; a summary
without a readable block refuses, never passes. Checks posted before this
change carry no block, so a tool reading the block refuses them until the
head is approved again. A `synchronize`, `opened` or
`reopened` delivery also holds a live request at the new head to its base, so
a head pushed back to an approved commit after a retarget is voided at once,
not on the next pass.

**Carrying an approval to a new head.** When the pass finds a pull request
moved from an approved head to a new one, the approval is carried only if all
of these hold: the approval was against the live base; the new head descends
from the approved one; the base only moved forward; nothing the base changed
since the approved merge base touches a file the pull request changes; and the
diff against the new merge base is the approved one, patch for patch. It
never carries over a rejection: a rejected request at the new head, however
old, or a rejection of any head of the pull request decided once the carried
approval had been asked for, refuses it (B1 of the #1319 review). The new
head then gets a request of its own, bound to the live base and merge base,
approved on its chain with a `carried_from` event (and `carried_to` on the
old one, audit `approval.carried`). A retarget or a moved merge base voids it
like any other. A refused carry opens nothing: the head is asked about after
the usual ten minutes and decided as usual, unless the head itself was
rejected, in which case it stays rejected (above).

The check's summary names the requesting and approving principals. That is
the record an audit cites, because every GitHub action reads as one shared
account.

**Requests nobody made.** Every two minutes `job:pull-request-requests` looks
at the open pull requests of each onboarded repository whose default branch
requires `independent-review`, and of each repository in the
`pull_request_auto_request_repos` setting, by default TheHub, whose develop
requires no check but whose merge waits on the approval at the head. The compose file does
not pass that setting, so the deployed stack reads its default. A
non-draft head that nobody has asked about for ten minutes gets a request,
filed as the job, which only asks: it never decides. A head with a rejection
counts as asked, for good (above). When a pull request moves
to a new head, every live request for an earlier head, pending or approved,
becomes `superseded` with reason `head_moved`, whoever filed it, and leaves
the pending list (TheHub #62714). An approved one keeps its decisions on the
record and is audited as `approval.retired`. Nothing is posted on the old
commit for a pending one, since that commit may be another pull request's
head. An approval whose success may still be the check there takes it off:
the check goes back to in progress, titled "No longer approved here", so no
pull request opened at that commit later reads the old approval as its own.
That is skipped when another approval covers the commit, and a post GitHub
doesn't take is retried like a base void's.

## Libraries

`POST /api/libraries/requests` with `{ecosystem, package_name, version, reason,
owner, version_policy}` vets the package (OSV, deps.dev, OpenSSF Scorecard,
typosquat and new-package checks) and opens a `library_approval` request. The
tier is computed from the report: `flagged` when any check found something or
could not be read, `clean` otherwise. Approving puts the library on its
ecosystem's allowlist; a rejection is copied back onto the request with the
approver's rationale (`GET /api/libraries/requests/{id}`).

`GET /api/libraries/managed` lists every library in use with its status, owner,
version policy and flags; `POST /api/libraries/baseline` records every
unrecorded one as `tolerated`. The `library-allowlist` check runs on every open
pull request and only reports, until a person switches a repository with
`PUT /api/libraries/repo-mode` `{repo, mode: "blocking"}`, which is refused
while any library in the repository's SBOM has no approved or tolerated entry.

`PATCH /api/libraries/managed` records a status, owner or policy by hand, within
three limits, because `tolerated` passes the pull request check unvetted:

- `tolerated` is refused for a library no repository's SBOM has. A new library
  is requested and vetted; it can only be recorded by hand as `banned`.
- Banning, lifting a ban, and changing an approved library's status or version
  policy need a person. An agent credential gets 403.
- A ban recorded while a request is pending stands when that request is
  approved: the request reads `banned`, with the reason.

The check is re-run on the same head when the entry of a library it names, or
the repository's mode, changes after it was posted, so an approval turns a
`neutral` check green without a new push. A post GitHub refuses is retried 5
times, then left until the next push. Request links in the check need
`MYKRONOS_DASHBOARD_URL`; without it the check carries no links and says so.

## A credential that only reads: `verifier`

An agent that checks the platform's answers and must never change them gets a
credential of purpose `verifier`, minted by a person:

```
POST /api/agents/credentials     {"family", "purpose": "verifier", "ttl_hours"}
```

It is deny-by-default (TheHub #62766). It may make the GETs in
`mykronos.gate.AGENT_READ` (the approvals and their evidence and chain, risk
acceptances, the briefings, triage, a finding, a repository's findings,
open findings, scan health and risk acceptances, the agent scorecard, and
`whoami`) and nothing else. Every other request is a 403 before routing,
whatever else it carries: alone, beside the perimeter token, on an exempt
path, or on a host with no gate. It is served as a viewer, so raw output is
withheld, and it cannot approve, decide, disposition, accept a risk, or mint.
Alone it reads from the host directly; through the tunnel the perimeter token
is still wanted. Every refused request is in the audit log as
`verifier.refused`, or as `perimeter.agent_refused` where the perimeter
refused it first.

The agent scorecard, `GET /api/agent/scorecard`, is on that list because it
is the record a delegation rests on (spec 36 §6): an agent checking whether a
delegate's work is trusted reads the numbers the operator reads. It is counts
per model family and instance, never an approver's rationale, a requester's
statement or a reviewer's note. It is the only path under `/api/agent` on the
list (TheHub #63161). A `security-champion` or `delivery` credential reads
the same list on its own at the perimeter (TheHub #61954).

Mint guesses nothing about a purpose, because a near miss of `verifier` would
be issued as an agent that may write. A purpose must be printable ASCII: an
invisible character, a fullwidth or mathematical form, or a Cyrillic or other
lookalike letter is refused, whatever the purpose. And a purpose whose letters
contain `verif` must be exactly `verifier`: `Verifier`, `verifiers`,
`verifier-agent` and `verification-bot` are refused. Every other printable
ASCII purpose is free text, as before.

A credential that already exists with a purpose that reads as `verifier` once
case, accents, compatibility forms, common lookalike letters and everything but
the letters are set aside (`Verifier`, `verifier-2`) is held to the verifier's
reads. No delegation makes a verifier an approver: the decision route is one
it is refused.

## Letting an agent approve

1. A person proposes a delegation: `POST /api/approvals/delegations` with the
   duty, tiers, model families and an expiry (at most 90 days).
2. A person approves that request after its one-hour cooling-off.
3. `POST /api/approvals/{id}/independent-review` then starts a
   platform-started reviewer for a request the delegation covers. It needs
   `MYKRONOS_REVIEWER_API_KEY`; without one it answers 503 and the request
   waits for a person.

Nothing starts that reviewer on its own in `live` mode: the shadow sweep runs
only in `shadow`, and the live reviewer runs when something calls step 3. The
approval queue below is what calls it. Starting a review is not choosing the
reviewer, so the queue may: the platform picks the model, the instructions and
the evidence.

Before you delegate, read the reviewer's shadow record:
`GET /api/approvals/shadow-reviews` sets each shadow verdict beside what a
person decided. `counts` and `agreement` cover only tiers an agent could be
delegated. On a human-only tier (governance) the reviewer is told to reject so
a person decides, so those verdicts are listed with `delegable: false` and
counted in `not_delegable` instead. `by_tier` gives the figures per
`duty:tier`; judge a delegation on the tiers it would cover.

`scripts/enable-agent-reviewer.ps1` does all three steps for
`pull_request_merge`, production and routine only (D-149):

- it stops first unless `MYKRONOS_REVIEWER_API_KEY` is set in `backend/.env`
  and compose passes it. `ANTHROPIC_API_KEY` in `backend/.env` does not reach
  the container;
- it proposes the delegation for the model that reviews pull requests: the
  backend's `pull_request_model` (`pull_request_reviewer_model`,
  `claude-fable-5-2`, D-184), or, from a backend older than D-184, the
  reviewer's model family (`MYKRONOS_REVIEWER_MODEL`, default
  `claude-opus-5-5`, pinned by D-167), with sampling 0.2 and a 30-day expiry.
  It says how many shadow verdicts that model has of its own. Run it again
  after the one-hour cooling-off and it shows you the proposal and approves
  it with your decision;
- it sets `MYKRONOS_REVIEWER_MODE=live`, recreates the backend on the image it
  already runs, and checks that the backend reports `live`. The recreate
  passes what `deploy.ps1` passes besides `backend/.env`: the GitHub App key
  path, and the Slack token and channel read from Vault. If either cannot be
  resolved (a sealed Vault, say) it stops before changing anything, because a
  plain `docker compose up` refuses to start without the key and silently
  drops Slack.

Fresh-context independence is not something a caller can assert: the
reviewer's credential is minted by the platform with `platform_started` set,
and `fresh_context` refuses every agent approver without that flag.

**Which model reviews a pull request (D-184).** Not `reviewer_model`: every
pull request is reviewed by `pull_request_reviewer_model`
(`claude-fable-5-2`), a model no builder is dispatched with. The evidence
records what the change says built it (`builder_models`, from every commit's
`Co-Authored-By:` trailers and the description's `Built-by:` lines). That
text can only take the agent reviewer away, never choose another model: a
change that names the reviewer's model, or does not name a builder model for
every commit of its own (`builder_models_gap` says which), goes to a person.
`engine.decide` refuses any agent's approval of a pull request by another
model, the preflight refuses before a review is paid for, and a carry to a
new head repeats only an approval that would count now. A rejection by any
agent stands. `MYKRONOS_PULL_REQUEST_REVIEWER_RULE=person` sends every pull
request to a person.

A share of delegated decisions is sampled for you to review afterwards
(`GET /api/approvals/samples`, `POST /api/approvals/samples/{decision_id}`).
A delegation is suspended when your agreement drops below 90% of recent
samples, or when samples sit unreviewed past 14 days.

Review samples with `scripts/approval-queue.ps1 -SamplesOnly`, which shows each
sampled decision and its rationale and records your agree or disagree. The
queue also offers them at the end of every run.

## The approval queue

`scripts/approval-queue.ps1` (operator-run, PowerShell 7) replaces approving
one PR at a time. Name the PRs in the order to merge, or pass `-All` for every
open PR, oldest first:

```
.\scripts\approval-queue.ps1 770 773 774
.\scripts\approval-queue.ps1 -All -DryRun     # the plan and the routing; nothing changes
```

It works in rounds. Each round:

1. **Brings every PR up to date, but only where it conflicts.** `main` does not
   require branches to be current, and a new head costs a new request, so a PR
   that is only behind is left alone. A conflicting PR is merged with
   `origin/main` in a temporary worktree, from main's side, with
   `docs/DECISIONS.md` merged by `merge=union` (`.gitattributes`). The merged
   log is read back (main's entries intact and first, no number taken twice,
   the branch's own entries ascending), the generated decision index is
   regenerated rather than trusted to union, `test_decisions_log.py` runs, and
   the result is pushed with `--force-with-lease`. It descends from the PR head, so
   the push is a fast-forward. Branches named `main`, forks and drafts are
   refused.
   Then a PR whose decision numbers repeat main's, or a PR's earlier in the
   round, is refused with `renumber D-nnn -> D-mmm` (D-158).
2. **Waits for the platform's request** on each current head, polling.
   `job:pull-request-requests` opens one about ten minutes after it first sees
   a head.
3. **Decides.** Governance requests come to you. So do production and routine
   requests unless the reviewer is `live` and a delegation covers the tier, in
   which case the queue asks the platform to start its reviewer. All of yours
   arrive in one batch: each PR's evidence summary first, then one y or n per
   PR, with a default rationale built from the evidence that you accept with
   Enter or replace.
4. **Merges** each approved PR in order once `independent-review` is green on
   its head and the check's binding block names the record the queue approved
   and the PR's live number, head, base and merge base (TheHub #62418;
   `approval_queue.py binding`, which a test keeps in step with the platform's
   `binding_mismatch`). Then `gh pr merge --squash --match-head-commit`, and it
   fast-forwards local `main`. A missing block or any difference skips the PR
   with the reason. A PR that the previous merge made conflict goes to the
   next round.

A failure skips that PR, with the engine's own message, and the queue carries
on: a conflict outside the decision log, a wrong union result, a red check, or
a refusal. Tokens come from `backend/.env` and are never printed. Every step is
logged to `~/approval-queue-logs/`.

**What still conflicts on GitHub.** GitHub's merge button runs no merge
drivers. Decisions are now one file each (`docs/decisions/`, D-149), and two new
files never conflict, but the generated index in `docs/DECISIONS.md` gains a
line for each. So two open PRs that both add a decision still conflict there,
and the merge of one re-heads the other: one more request cycle (about ten
minutes) and one more decision, unattended when the reviewer decides it. The
queue's round simulation sees this coming and leaves the second PR for the next
round instead of asking you twice. PRs that do not add a decision merge in the
same round. Until `scripts/move-decisions-to-files.py` has run, PRs opened
before D-149 still append to the log itself and conflict with each other the
old way; the union merge covers them.

## The review queue in the dashboard

The Review queue tab of `/product-owner` (`?tab=review`, D-163; the old
`/product-owner/review-queue` redirects there, TheHub #60884) lists every pending request across the
estate, soonest expiry first, with the platform's summary of its evidence,
the requester's claim labelled as a claim, and the platform reviewer's latest
verdict as advice. Beneath them it lists approved pull requests that are
still open, with whether GitHub still has them at the approved head. Each
request opens a review packet: the claim, the frozen evidence (with whether
it still hashes to its digest) and the reviewer's per-claim checks, kept
apart. A request for an onboarded repository is decided there, through the
same engine call as the repository tab; anything else is decided through
`POST /api/approvals/{id}/decisions`. The queue itself only reads.

## Recording a decision

Write `docs/decisions/D-nnn-<slug>.md` (next free number across the log and the
directory, one `## D-nnn — Title` heading, the usual entry format), then run
`python scripts/decisions_index.py` and commit both. Do not append to
`docs/DECISIONS.md`. `test_decisions_log.py` fails on a duplicate number, a
file whose heading is not its filename's number, a stale index, or an entry
with no reasoning.

