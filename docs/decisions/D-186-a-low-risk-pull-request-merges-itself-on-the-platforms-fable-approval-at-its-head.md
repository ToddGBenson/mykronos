## D-186 — A low-risk pull request merges itself on the platform's Fable approval at its head; a sensitive one stays with a person

**2026-12-06.** **Status:** Proposed (design only). Nothing is built until a Fable design review gives this and its threat model a SHIP. **Amends D-184 (pending in #1246)**: the reviewer order for `pull_request_merge` (§Q2). The lane cannot be armed before D-184 merges.
**Story:** TheHub #62972 (epic 34875, child a) · operator decision 2026-12-06: two merge lanes and a daily digest · Refs D-149, D-158, D-164, D-167, D-184 (open in #1246), [spec 34](../../specs/34-duties-delegation-and-independent-approval.md), [`../approvals.md`](../approvals.md) · Threat model: [`../threat-models/2026-12-06-merge-lane-auto-merge.md`](../threat-models/2026-12-06-merge-lane-auto-merge.md)

**The decision, as given (operator, 2026-12-06).**

> A low-risk TheHub or mykronos pull request merges with no y/n from the
> operator when Fable says SHIP at its head, every required check is green,
> and it touches no sensitive path. A sensitive pull request stays with the
> operator. A daily digest lists every auto-merge, and each one can be reverted
> with one command.

The operator also said that no gate may be lowered. CI, `independent-review`,
the library allowlist and the risk gate all still apply.

This entry decides how the lane is built. It answers the story's seven design
questions (§Q1 to §Q7 below), and it reuses what TheHub #62418 and epic 34872
already settled, so there is still only one approval path.

### What is true today (measured 2026-12-06)

- **Every merge a person makes goes through the operator's merge script.**
  The script finds the MyKronos approval for `repo#pr@head`. If the approval
  is pending, the operator approves it with the admin credential. The script
  then waits for `independent-review`, checks that the head has not moved, and
  merges with the operator's own `gh` login and `--match-head-commit`.
- **One other merge path is already on `main`: the Dependabot autopilot**
  (`backend/mykronos/dependabot_merge.py` and its job in `jobs.py`, TheHub
  #61615, operator decision 2026-11-13). In `live` mode it requests a
  `pull_request_merge` approval for an open minor or patch Dependabot group
  and, once that is approved, has the **platform App** squash-merge at the
  approved head. Its mode defaults to `dry-run` (`config.py`,
  `dependabot_autopilot_mode`), and the running backend reads `dry-run`
  (2026-12-06). So today it lists what it would do and merges nothing. The
  module itself records that its author check is **not** a control: a push to
  a `dependabot/*` branch leaves the bot as the opener, whoever wrote the
  head. Its controls are that every changed file lies inside the group's
  manifests and lockfiles (`AutopilotGroup.owns`), that the required checks
  and `library-allowlist` are green on the head, and an approval of that
  head's real diff.
- **The script keeps its own copy of TheHub's DEV-B list.** That copy has
  already drifted from TheHub's `scripts/lib/devb_gate.py` in two places:
  `backend/models/.+` against `backend/models/.+\.py`, and
  `(.+/)?deploy\.sh` against `scripts/deploy\.sh`. TheHub keeps two more
  path lists: the autonomy-scope deny-list, and the control-path list from
  #62418's review. This repository's `approval-policy-v1.yaml` has a fifth,
  its `governance` class.
- **mykronos `main` requires** `independent-review` (pinned to the platform
  App), `backend-tests`, `secret-hygiene` and `lint-and-types`.
  `library-allowlist` and `risk-decision` run on every pull request, but
  neither is required.
- **TheHub's merges are judged by its pipeline and the approval, not by a
  GitHub required-check set.** A rule that only says "every required check is
  green" would therefore pass on TheHub with nothing checked.
- **`allow_auto_merge` is off** on both repositories.
- **The platform reviewer runs `claude-opus-5-5`** (D-167). #1246 (D-184,
  open) adds `claude-fable-5-2` as a second reviewer, chosen for each pull
  request. Fable does not yet approve anything.
- **Every agent writes to GitHub as one shared account.** A PR comment that
  says "SHIP", a commit status, or a check posted under a name that account
  chooses can all be forged by any agent.
- **The approval itself cannot be forged that way.** It is a MyKronos decision
  with a hash chain. The approver is the platform-started reviewer, whose
  credential the platform mints with `platform_started` set, and only that
  credential satisfies `fresh_context`. The decision is posted as a check run
  by the platform App (id pinned in branch protection).

### Options

| | (A) MyKronos decides and merges with a dedicated merge App | (B) A scheduled Delivery job runs the merge script's mechanics with a delegated credential | (C) GitHub native auto-merge, gated by required checks plus a `merge-lane` policy check |
|---|---|---|---|
| Who decides | MyKronos, from its own approval record, in one function | The script, from what the API and GitHub return | GitHub, from the required checks; MyKronos posts the policy check |
| Who presses merge | A new merge-only GitHub App (epic 34872, story 62841). It is not the platform App that posts `independent-review` | Whatever credential the job holds | GitHub, for whoever armed auto-merge |
| Head pin | `PUT …/merge` with `sha` = the approved head. GitHub refuses with 409 if the head has moved | `--match-head-commit`, as today | Implicit: the required checks are per commit. A writer's push leaves auto-merge armed |
| Kill switch | Read in the same process right before each merge (62842) | Read by the job | Must disarm every armed PR. Turning the switch off does not stop a PR that is already armed (#62418 review, B8) |
| TheHub | Works as TheHub is today, because the lane brings its own check list | Same | Needs a required-check ruleset on TheHub's default branch first, which is a human-only change |
| Credential | The merge App's key, kept where no agent session can read it (62664) | A credential on the host where every agent runs as the operator's user | The arming identity can be any agent |
| Squash message | Built by the lane; never carries skip-ci | Built by the script, as today | GitHub's default at arm time; the #870 trailer loss is possible |
| Testable | Python, in this repository's test suite, with the clock pinned | PowerShell, against the real `gh`. #62418's review blocked exactly this (T1, T7, B4) | Mostly GitHub behaviour, which our tests cannot run |
| Cost | New code: the lane function, the merge App client, the switch and the digest | The least new code, but the most new trust in the host | The least merge code, plus two rulesets and a policy check |

**Recommendation: (A).** Of the three, it is the only one that keeps the
decision, the head pin, the kill switch and the audit row in one process,
against one record. It also separates the identity that presses merge (the
merge App) from the identity that writes the anchor (the platform App), **once
the autopilot's merge moves to the lane** (§Q1, Dependabot). Until then the
separation is not true: `dependabot_merge.py` merges with the platform App.

- **(B) is rejected.** Its credential would sit where every agent session can
  read it, which is the open problem #62418 already named (its Q1). And the
  enforcement point would be a PowerShell script whose dry run against the
  real `gh` has already failed review twice.
- **(C) is rejected for now.** It needs the TheHub ruleset first, and its kill
  switch cannot stop a PR that is already armed. In (A), the lane also posts
  its verdict as an informational `merge-lane` check run, so (C) can be
  adopted later without redesigning anything. That later step would add the
  check to the required set and let GitHub press merge.

### The rule (option A)

On each pass, the lane merges a pull request only if **all** of the following
hold at the **same head sha**. It re-reads everything immediately before the
merge call, and any read it cannot make is a refusal.

1. **The kill switch is set to armed and can be read.** If it is off, missing
   or unreadable, nothing merges (§Q6).
2. **The pull request is eligible.** It is open, not a draft, targets the
   repository's default branch, and the repository is on the lane's list
   (TheHub, mykronos). **Its head is in the base repository:** the head
   repository's numeric id equals the base repository's id. A pull request
   from a fork is never lane-eligible, whoever opened it and whatever its
   branch is called. mykronos is public, so anyone can open one.
3. **It has an approval at this exact head.** The MyKronos request for
   `repo#pr@head` is `approved`, and all of these are true:
   - the deciding principal is the platform-started reviewer, under an active
     delegation, running `claude-fable-5-2`;
   - the request is bound to the live PR's number, base ref and full merge
     base. This is #62418's remaining item (1), and the lane depends on it;
   - no rejection by a person or an agent is recorded for the PR after that
     approval.
4. **No veto is open for this PR.** A BLOCK, REWORK or FIX BEFORE MERGE
   verdict recorded for the PR at any head stops the lane until a later
   platform approval at a newer head. Vetoes only ever stop a merge, so a
   forged one costs a delay and nothing else. A force-push does not erase a
   veto (#62418's review, T3).
5. **Its change class is lane-eligible:** `routine`, `production` or `pin`
   (§Q1). It is never `governance` or `sensitive`. **The `pin` class never
   outranks `governance`:** a pin under `deploy/concourse/**`, or under any
   other governance-tier path, stays with a person. The classes are computed
   against `.sdlc/sensitive-paths.yaml` as it stands at the base branch's tip,
   re-read for this check, not against the copy the request was classed with.
6. **Every check on the lane's list is `SUCCESS` at this head.** Neutral,
   skipped or missing counts as a failure. Each check is accepted only from
   its pinned source (§Q3), and an empty list refuses. The lists are:
   - **mykronos:** `independent-review`, `backend-tests`, `secret-hygiene`,
     `lint-and-types`, `library-allowlist` and `risk-decision`;
   - **TheHub:** `independent-review`, `library-allowlist` and its Concourse
     `pr-gates` result.

   This raises the bar on both repositories and lowers nothing: the lane
   requires the library allowlist and the risk gate, and the merge script
   does not.
7. **The work is in scope.** The PR's story comes from a Hub claim that
   names **this PR's number**, recorded on the claim by the claiming agent's
   Hub credential. A branch name, a PR title or a PR body that names a story
   is never the link: any writer, or a fork, can copy one. A claim that names
   only a branch does not count until the PR number is recorded on it. That
   story is at `ready` or later. Dependabot pull requests have no story and
   take the patch-train rule instead (§Q1). The `ready` gate is a scope filter,
   not proof of authorisation; see the operator's decision at the end.

   This is a runtime read from MyKronos into the Hub, so it touches the
   product boundary (operator decision 2026-11-13: MyKronos holds DevSecOps
   facts, and the Hub holds the work). The lane reads the story's gate as an
   input and records only the story number and the gate it saw in its audit
   row. It keeps no copy of the backlog, and its only write to the Hub is the
   `tested` move below. If the Hub cannot be read, the rule refuses.
8. **The operating window is clear.** For TheHub, the lane is outside the
   backup window, no TheHub deploy is running, and the spacing since the
   previous merge has passed. If any of these is unknown, the lane skips the
   pass.

Then the merge App calls `PUT /repos/{repo}/pulls/{pr}/merge` with
`merge_method=squash` and `sha=<approved head>`. The commit message is built
by the lane: the PR title, the PR body, and a `Merged-by-lane: approval <id>`
line, with no skip-ci marker. Straight after the merge, the lane checks that
the merge commit's first parent is the base it expected. It writes an audit
row and moves the story to `tested` (the #62129 stop-gap). If the parent is
wrong (a retarget raced the merge), the lane trips its own kill switch and
says so.

### Q1. Sensitive paths: one source of truth per repository, read at the base branch's tip

**Where the list lives.** Each repository declares its sensitive paths in
`.sdlc/sensitive-paths.yaml` at its root, and that file is the source of
truth.

- TheHub's copy is in the private TheHub repository. Its contents stay there:
  a public ADR is no place to map a private repository.
- mykronos's copy is public. It lists auth (`backend/mykronos/gate.py`,
  `adminauth.py`, `agents.py`), the approvals engine and policy files,
  `deploy/**`, the pipelines, secrets files, migrations, and the test and lint
  harness the required checks run (`**/conftest.py`, `pyproject.toml`,
  `ruff.toml` and the scripts the workflows call).
- In both repositories the file lists the operator's categories: auth, the
  API gate, deploy and rollback, pipelines and CI, secrets and keys, schema
  migrations, branch-protection tooling, and governance and policy files.
- Each entry can also be marked `devb: true`. That marks the subset that needs
  a `Threat-Model-MD:` trailer.

**Who reads it.**

- **MyKronos.** It reads the file **at the tip of the PR's base branch**,
  never at the merge base and never at the head. It reads it twice:
  - when the approval engine computes the PR's tier for the request;
  - again in the lane, immediately before the merge call, from the tip as it
    stands then. If that read classes any file higher than the request's
    evidence did, the lane refuses and the PR goes to the operator.

  A PR cannot change its own classification, because its edit to the file is
  not on the tip until it merges. Nor can its author pick the list by picking
  where to branch. A branch cut from an old commit of the default branch is
  judged by today's list, not by the list as it stood at that commit. (Reading
  at the merge base would let that old list ride: `strict` is off, so nothing
  forces a rebase, and `carry()` keeps an approval while the merge base is
  unchanged.) TheHub's DEV-B gate already works this way. Its `pr-gates` job
  takes the base branch's tip from `ls-remote` and reads `devb_gate.py` and
  `deploy.sh` out of that commit's tree, never the PR's
  (`deploy/concourse/pipelines/thehub.yml`, the `BASE_SHA` lines from about
  line 3364).

  A file the list matches gets a new class, `sensitive`, with a person-only
  tier: no cooling-off, and ranked below `governance` and above `production`.
  A missing or unparseable file at the tip makes every file in the PR
  `sensitive`, so the rule fails closed.
- **The approval evidence.** The evidence already lists each file with its
  computed class. It gains each file's `sensitive` and `devb` flags.
- **The operator's merge script.** It drops `$DevbSensitive` and reads those
  flags from the evidence it already fetches. That removes the copy that has
  already drifted.
- **TheHub's DEV-B gate and autonomy deny-list.** `devb_gate.py` loads its
  `SENSITIVE` set from the file's `devb: true` entries, and the autonomy-scope
  deny-list loads the whole file. This happens in TheHub's own build, after
  this one, so that they stop being separate lists.

**What also counts as sensitive, whatever the list says.** Beyond the list
itself, these make a file or PR `sensitive`:

- `.sdlc/sensitive-paths.yaml` itself;
- a file whose old path or new path matches the list (a rename counts on both
  sides);
- a symlink or submodule change;
- a path whose lowercase form matches the list (checkouts on Windows fold
  case);
- a path matched by TheHub's live DEV-B regex, read from the base branch's
  tip, as the list is. Until
  that gate reads the file, the lane takes the **union** of the two. Drift
  can then only make the lane more careful, and when the two disagree the
  lane raises a notice;
- a PR that carries a `Threat-Model-MD:` trailer anywhere. A threat model
  means a sensitive change, so no lane merge can drop that trailer (#870).

`approval-policy-v1.yaml` keeps its `governance` class (D-164). The new class
is one more entry in its tier order, and the policy says where each
repository's list is read from.

**The `pin` class: the patch train's input.** A pull request whose every
changed line swaps one image reference for another of the **same** image and
the **same** upstream version, and differs only in the `-pYYYYMMDD` suffix or
the `@sha256:` digest, is classed `pin`. The new digest must exist in the
estate registry under that tag.

**`pin` never outranks `governance`.** A file is classed by the most
restrictive class any rule gives it, in this order: `governance`, then
`sensitive`, then `pin`, `production` and `routine`. So a pin under
`deploy/concourse/**` (the pipelines, `governance` today) or under any other
governance-tier path stays person-only, and so does a pin in any file on the
sensitive list. There is one narrow exception, and it is declared, not
inferred: an entry in `.sdlc/sensitive-paths.yaml` may carry `pins: true`
(the compose files that hold image references are the expected ones). A file
under such an entry is classed `pin` when its every changed line is a pin,
and `sensitive` otherwise. The classifier refuses a list that puts
`pins: true` on a path the policy classes `governance`, or on a `devb: true`
entry, and a refused list makes the whole PR `sensitive`. A path matched by
TheHub's live DEV-B regex is never lowered to `pin`.

- Postgres and Vault images are never `pin`. They stay with the operator,
  because of the restarts and the Vault unseal.
- A version change of any kind is not `pin`.

**Dependabot: the lane absorbs the autopilot's merge.** The two do not
coexist as two merge paths. The build moves the autopilot's merge into the
lane:

- The autopilot job keeps its selector and its approval request, and stops
  merging. A Dependabot PR it requested for is merged by the lane, under every
  rule above, by the merge App.
- `dependabot_merge.AppSquashMerger`, the platform App's merge, is deleted in
  the same build PR. After that the platform App, which posts
  `independent-review`, has no merge code, and the merge App, which writes no
  anchor, is the only identity the platform merges with.
- The platform App keeps `contents: write`, which the Workflow Installer needs
  (D-008). That permission could still merge if the platform App's key
  leaked. So the separation is in the code and in the custody of the two
  keys, not in GitHub's permissions. Taking the permission away is a change to
  D-008 and is out of scope here.
- `tests/test_dependabot_autopilot.py::test_no_other_module_sends_a_merge`
  stays. Its one allowed sender changes from `dependabot_merge.py` to the
  lane's merge App client, so it still fails if any other backend module sends
  a merge. A second assertion fails if that client authenticates with the
  platform App's credentials.
- Until that build lands, `dependabot_autopilot_mode` stays `dry-run`. The
  lane is not armed while it is `live` (§Q7).

A Dependabot pull request is lane-eligible when all of these hold:

- **every changed file lies inside one autopilot group's manifests and
  lockfiles** (`AutopilotGroup.owns`: `pyproject.toml`, `requirements*.txt`
  and `uv.lock` in `backend`; `package.json` and `package-lock.json` in
  `frontend`). This is the control. The author being the Dependabot account
  only selects the PR; it is not relied on, because anyone who can push to a
  `dependabot/*` branch leaves the bot as the opener;
- MyKronos computes the bump from the manifest and lockfile diff as patch or
  minor, never from the title or labels;
- `library-allowlist` and `risk-decision` are `SUCCESS`. `risk-decision`
  needs TheHub #62981 first;
- the head has a platform Fable approval, like every lane merge (rule 3).

GitHub Actions bumps stay out, as the autopilot already keeps them out: their
files are workflows, which are `governance`. The cooldowns (3, 14 and 30 days)
stay in `dependabot.yml`, which is `governance`. Majors stay with the
operator. The autopilot's batch limit (five merges per run) becomes one more
input to the lane's per-hour cap.

**The test (AC2).** A fixture lists at least one real path for each of these
categories: DEV-B, pipeline, deploy, auth, secrets, migration, the CI harness
and governance. The test fails if any of them classifies as `routine`,
`production` or `pin`. It also covers a rename out of a sensitive path, a
symlink, a case-folded path, a C-quoted path, and a missing or invalid
declaration file.

### Q2. Who approves, and what independence the lane claims

**The approver is the platform reviewer, and never the builder.** It runs
`claude-fable-5-2` under a delegation a person granted, and the platform
starts it on the frozen evidence bundle. The requester is the builder's agent
credential, or the platform's own request job.

**What is enforced today, and what this adds.**
- `distinct_principal`, `distinct_instance`, `outside_lineage` and
  `fresh_context` are already enforced for the `production` and `routine`
  tiers.
- The lane adds three refusals:
  - the deciding principal is not platform-started;
  - the decision is not at the head;
  - the reviewer's model is one the change names (D-184).
- Tests cover a builder credential deciding its own request (refused) and a
  missing decision (no merge).

**Which model reviews.** Under D-184's `per_pr` rule, the first eligible
reviewer is `claude-opus-5-5`. A Sonnet build would therefore get an Opus
review, which the lane does not accept. So for `pull_request_merge` the order
is swapped to Fable first. Fable then reviews every build that does not name
Fable. A Fable build is reviewed by Opus and is not lane-eligible, so it goes
to the operator. This follows the operator's "Fable SHIP" literally. It costs
more per review than Opus. The swap amends D-184, which is still open in
#1246, so the lane cannot be armed until D-184 merges with this order (§Q7).

**The independence this lane claims, plainly.**
- **It does not claim approver independence.** MyKronos maps every `claude-*`
  model to one lineage (`model_lineage`, `anthropic`), and the
  `pull_request_merge` tiers do not require `different_family`. A Fable
  verdict on an Opus or Sonnet build is **model diversity**: a different set
  of blind spots, from a reviewer that saw only the evidence.
- **It claims this and nothing more:**
  - the builder never approves its own change;
  - the approver is started by the platform, not chosen or briefed by the
    builder;
  - the approval covers one head, one PR and one merge base.

**What makes up for that,** in order of weight:
1. **Low-risk scope.** Nothing sensitive is in the lane. A wrong approval
   lands, at worst, an ordinary code change.
2. **The daily digest.** The operator sees every merge within a day.
3. **The revert.** One command per merge.
4. **The delegation's sampling.** The operator already reviews 20% of
   delegated decisions afterwards. For the lane, **every merge is sampled
   until 20 sampled lane merges have been reviewed**, not merely sampled, and
   only then does the rate drop to 20%, so the 90% rule has reviewed samples
   to act on from the start. Agreement below 90%,
   or samples left unreviewed for 14 days, suspends the delegation, and that
   stops the lane with no other action.
5. **Merging does not deploy.** Every deploy keeps its own risk gate.

### Q3. A head move after the approval

The approval covers one commit. A push makes the old approval irrelevant to
the new head:

- the lane reads the approval for the live head, finds none, and does not
  merge;
- the request job files a request for the new head after its 10-minute grace,
  and the platform reviewer reviews the **whole** diff against the merge base
  at that head.

That review is the lane's delta review. Child f's delta review for human
reviewers can read the same request. Three things close the race:

- **The merge call pins the sha,** so a push between the check and the merge
  gets a 409.
- **Base binding (#62418 item 1) closes the retarget case.** The lane compares
  the PR number, base ref and full merge base in the approval with the live PR
  and refuses on any mismatch.
- **Checks are accepted only from their pinned source.**
  - On mykronos, a GitHub Actions check comes from the Actions app and
    `independent-review` from the platform App. Both app ids are already in
    the branch protection.
  - TheHub's Concourse result is a commit status, which the shared account can
    post. So the lane also reads Concourse's own build record for that sha,
    and needs both to agree.

`carry()` (TheHub #62418: [`../approvals.md`](../approvals.md), threat model
[`../threat-models/2026-12-08-62418-review-binding.md`](../threat-models/2026-12-08-62418-review-binding.md))
may keep an approval valid across a clean merge of the base into the PR,
never over a later rejection. That is the only way an approval outlives a
push, and it requires the base binding. A carried approval does not carry its
classification: rule 5 re-reads the list at the base branch's tip before every
merge call.

### Q4. The digest

This is one digest, the one TheHub #62842 builds. The lane adds rows to it
rather than adding a second digest.

- **When:** daily at 07:00 Arizona time (14:00Z, with no DST), covering the 24
  hours before. The tests pin the clock.
- **Content, per auto-merge:**
  - repository, PR, story and title;
  - the head sha and the merge commit;
  - the approval id, the reviewer model and the decision's chain hash;
  - each lane check with its conclusion and source;
  - the change classes;
  - the revert command.
- **Content, per refusal:** the PR, the head and the rule that refused it.
- **Then:**
  - sensitive PRs waiting for the operator;
  - the kill switch's state, and every change to it;
  - every grant, extension or suspension of the Fable reviewer's delegation;
  - delegation samples waiting for review;
  - the chain head hash at the time of the digest.
- **Where:** the channel #62842 settles (34872's Q2). Until then, it goes to
  the same Slack channel MyKronos already posts to. The same document is also
  served at `GET /api/merge-lane/digest/{date}`. A copy outside MyKronos is
  what makes a later edit of history visible (see the threat model,
  Repudiation).

### Q5. Revert

**One command per merge,** printed in the digest:
`scripts/Revert-LaneMerge.ps1 -Repo <repo> -Pr <n>`, with `-DryRun`. It opens
a pull request that reverts the squash commit, then approves and merges it as
the operator. The operator is the person here, so this runs in the operator
script, not in the lane.

**What a revert does to a deployed change.** Merging deploys nothing. The
revert reaches production the way the change did: on the next deploy, through
the same risk gate. If production needs to go back sooner, use the deploy's
own rollback:
- MyKronos: `deploy.ps1 -Restore`;
- TheHub: a deploy of the previous full sha.

The command prints the rollback for the repository it reverted.

**No down-migration needed.** Schema migrations are `sensitive` (§Q1), so a
lane merge never carries one, and a lane revert never needs one.

**A revert trips the switch.** A revert of a lane merge turns the kill switch
off until the operator turns it back on. A merge bad enough to revert is a
reason to look before the next one.

### Q6. The kill switch

This is TheHub #62842's switch.

- **How it is set.** One operator command and a Hub toggle set it. It is
  stored in MyKronos and can only be changed with the operator's credential.
  It starts **off**, and the lane is armed only by the operator.
- **When it is read.** The lane reads it immediately before each merge call.
  If it is unreadable, the lane does not merge. A change takes effect within
  one pass, which is at most 60 seconds.
- **A merge call already sent completes.** The switch stops the next call,
  not one in flight: once `PUT …/merge` has gone to GitHub, turning the switch
  off does not undo it. The stop for that merge is the revert (§Q5).
- **No merge stays armed.** Option (A) holds no GitHub auto-merge, so nothing
  stays armed once the switch is off.
- **Five things turn it off:**
  - the operator;
  - a revert of a lane merge;
  - a merge whose parent was not the expected base;
  - the delegation being suspended (approvals stop on their own);
  - three lane refusals in an hour caused by an internal error rather than a
    rule.

### Q7. How this fits with #62418 and epic 34872

- **#62418 provides the anchor.** It was cut on 2026-12-05 to two things:
  - the approval bound to the PR number, base ref and merge base;
  - the per-PR Fable reviewer (D-184, plus the Fable delegation).

  The lane depends on both. It does not merge anything until both are live.
- **Arming preconditions.** The operator arms the switch only when all of
  these hold, and the arming command checks each one it can read:
  - #62418's two items are live (above);
  - D-184 has merged, with the Fable-first order for `pull_request_merge`
    (§Q2);
  - **the merge App key isolation is verified (62664).** The key's custody is
    what makes (A) better than (B), and the switch is armed with a credential
    the threat model names;
  - the Dependabot autopilot's merge identity is separated from the review
    App: its merge has moved into the lane, the platform App has no merge
    code, and `dependabot_autopilot_mode` is not `live` until then (§Q1);
  - the delegation's sampling for the lane is at 100%, and stays there until
    20 sampled lane merges have been reviewed (§Q2, item 4).
- **Epic 34872 owns the merge path.** This entry is that epic's policy for
  TheHub and mykronos:
  - the merge App is 34872's story 62841;
  - the kill switch and digest are its story 62842;
  - the lane's function and its tests are what #62972 builds.

  There is **one approval path**: the MyKronos request at `repo#pr@head`. The
  lane and the operator's merge script both consume it, and neither keeps its
  own. There is also **one platform merge path**: the lane. The Dependabot
  autopilot becomes a requester only (§Q1).
- **The routine-tier standing rule is not reused.** #62346 approves routine
  requests by a standing rule that names no reviewer. The lane does not adopt
  that. A lane merge always has a reviewer's decision.
- **The other repositories are out of scope.** keel, binnacle and
  personal-soc stay on #62342.

### What this does not change

- No branch protection is loosened.
- No tier becomes agent-approvable that is not agent-approvable today.
- Merges stay separate from deploys.
- Until the lane is built, armed and seen working, every person-made merge
  runs through the operator's script as it does now, and the Dependabot
  autopilot stays in `dry-run`.

### Rejected

- **Trusting a Fable comment on the PR as the verdict.** The shared account
  means any agent can post one.
- **Keeping the DEV-B list in the merge script.** It has drifted already.
- **Putting TheHub's sensitive paths in this public policy file.** They
  describe a private repository.
- **The routine tier only (docs and tests).** The operator named dependency
  bumps and ordinary feature code as in scope.
- **A standing rule with no reviewer (#62346 style).** Nothing would then
  judge the diff.

### Decided: what proves the operator authorised a lane merge

**Option 1 (lane 1), DECIDED 2026-12-06 by the operator.** A change the lane
merges by itself is authorised by three things the operator does:

- the operator's standing decision of 2026-12-06 (quoted at the top);
- the delegation the operator grants the Fable reviewer;
- the operator's act of arming the kill switch.

The story's `ready` gate (rule 7) stays, labelled for what it is: a
**workflow scope filter that fails closed**. It keeps work that is not ready,
or not linked to a claimed story, out of the lane. It proves nothing about
authorisation, because any agent holding a Hub token can set it.

The arming preconditions in §Q7 are unchanged by this decision.

**Option 2, the next step.** The lane moves to the signed epic approval
(34872's passkey-signed epic approval) when that work ships.

Not chosen:

- **The `ready` gate as proof.** Any Hub token holder can set it.
- **Option 2 now.** The signed epic approval is not built yet.
- **Low-risk classification alone, with no `ready` check:** fastest, but drops a free, fail-closed scope filter.
