# Threat model: the low-risk merge lane and its merge identity (TheHub #62972)

- **Covers:** the design in [D-186](../decisions/D-186-a-low-risk-pull-request-merges-itself-on-the-platforms-fable-approval-at-its-head.md), which adds three things:
  - **the lane:** a MyKronos function that merges a low-risk pull request on
    TheHub or mykronos;
  - **the merge App:** a dedicated GitHub App that holds the merge permission
    (epic 34872, story 62841);
  - **the switch and the digest:** the kill switch and daily digest (TheHub
    #62842), and the per-repository `.sdlc/sensitive-paths.yaml` they all read.
- **New trust boundary:** a GitHub merge into a default branch, made by
  something other than a person.
  - Today every merge a person makes is the operator pressing `y` in the
    merge script. The Dependabot autopilot (`dependabot_merge.py`, TheHub
    #61615) can also merge, with the platform App, but it is `dry-run` on the
    running backend (2026-12-06) and merges nothing.
  - After this change, MyKronos decides alone for low-risk pull requests, and
    the merge App acts on that decision. The autopilot's merge moves into the
    lane, so the lane is the platform's only merge path (D-186 §Q1).
- **Written:** 2026-12-06, design only. Nothing here is built. The rows
  below are what the build must make true. They are added to
  `.sdlc/threat-model.yaml` (a trust boundary and its controls) **in the build
  pull request**, once the controls exist. That file declares what was
  observed, not what is planned.
- **Format:** this follows the estate's markdown threat models (the
  `Threat-Model-MD:` convention). STRIDE is applied to the new identity.

## Assets

| Asset | Why it matters |
|---|---|
| The default branches of TheHub and mykronos | What gets deployed. A merge onto them is one risk-gated deploy away from production. |
| The merge App's private key | It can merge any pull request in both repositories, including sensitive ones. GitHub does not know which pull requests the lane is allowed to merge. |
| The MyKronos approval record and its hash chain | This is what the lane trusts. |
| `.sdlc/sensitive-paths.yaml` in each repository | It decides what never enters the lane. |
| The kill switch | It is the operator's stop. |

## Actors

- **The operator.** The only person in the loop.
- **Builder agents.** They write code and open pull requests. Every agent
  writes to GitHub as **one shared account**, so a comment, a commit status
  or a label proves nothing about which agent wrote it.
- **The platform reviewer.** MyKronos starts it and mints its credential with
  `platform_started` set. It sees only the evidence bundle.
- **The lane.** It runs in the MyKronos backend.
- **Dependabot.** It is GitHub's bot account.
- **An outside attacker.** mykronos is public and forkable, so anyone can
  open a pull request from a fork. They can also influence a dependency
  upstream, and so the text Dependabot carries into a pull request.

## STRIDE

### S: Spoofing (of the verdict)

- **A forged SHIP.**
  - **Threat.** An agent posts "Fable: SHIP" as a PR comment, or posts a
    commit status or check named `independent-review` or `backend-tests`.
  - **Controls.**
    - The lane never reads comments, labels or titles for a verdict. It reads
      the approval decision from MyKronos's own database, and accepts it only
      when the deciding principal is `platform_started`, is under an active
      delegation, and runs `claude-fable-5-2`.
    - Each check is accepted only from its pinned source: the platform App's
      id, or the GitHub Actions app id. A check of the right name from
      anywhere else is a refusal.
    - TheHub's Concourse result arrives as a commit status, which the shared
      account can post. So the lane also reads Concourse's own build record
      for that sha, and needs the two to agree.
  - **Test.** A same-named check from another app, or a status with no build
    behind it, means no merge.
- **A forged platform reviewer.**
  - **Threat.** An agent mints a credential that claims to be the platform
    reviewer.
  - **Control.** `platform_started` is set only by the platform's own mint.
    `fresh_context` refuses every agent approver without it (spec 34).
- **A forged approval through the person path.**
  - **Threat.** Anyone holding the MyKronos admin credential can approve as
    the operator.
  - **Assessment.** An approval made with that credential never makes the
    lane merge: rule 3 accepts only the platform reviewer's decision, so a
    person-approved PR goes to the operator's merge script, as today. The
    credential's reach into the lane is elsewhere: it can arm the kill switch
    and grant or extend the Fable delegation. The digest lists every change
    to the switch and to the Fable delegation (D-186 §Q4). This is not new;
    the same credential approves anything today.
  - **Residual.** It belongs to the credential-isolation stories (62664 and
    62662), not to this lane.
- **A fork pull request.**
  - **Threat.** An outside attacker opens a pull request from a fork of the
    public repository, and names its branch after a real story so that it
    looks like claimed work.
  - **Controls.**
    - Rule 2 requires the head repository to be the base repository, by
      numeric id. A fork PR is never lane-eligible.
    - Rule 7 takes the story only from a Hub claim that names the PR's number,
      written with the claiming agent's Hub credential. A branch name, title
      or body never links a story.
  - **Test.** A fork PR with a green check set, a Fable approval and a
    story's branch name is not merged, and the refusal names rule 2.
- **A forged Dependabot pull request.**
  - **Threat.** An agent opens a "bump" pull request under a Dependabot-like
    branch name or title. Or it pushes its own commit onto a real Dependabot
    branch, which leaves the bot as the PR's opener.
  - **Controls.**
    - The author is **not** a control, as `dependabot_merge.py` already
      records: it says who opened the PR, not who wrote the head. It only
      selects the PR.
    - Every changed file must lie inside one autopilot group's manifests and
      lockfiles (`AutopilotGroup.owns`). A pushed change to any other file
      takes the PR out of the Dependabot rule.
    - MyKronos computes the bump size from the manifest diff, never from the
      title or labels. `library-allowlist` and `risk-decision` must be
      `SUCCESS`, and the head needs a platform Fable approval like any lane
      merge.
  - **Test.** A Dependabot-opened PR whose head also changes a file outside
    the group is not merged under the Dependabot rule.

### T: Tampering (the head move, and the diff)

- **A push after the approval.**
  - **Control.** The approval covers one commit. The lane reads the approval
    for the **live** head, so a new head has none and does not merge. The
    merge call carries `sha=<approved head>`, so a push that lands between
    the lane's read and the merge gets a 409 from GitHub.
  - **Test (AC3).** The head moves, and nothing merges. A new approval at the
    new head merges.
- **A retarget, or a shared head.**
  - **Threat.** The PR is approved against one base and retargeted to
    another. Or two PRs share a head, and the approval of one covers the
    other.
  - **Controls.**
    - The approval is bound to the PR number, the base ref and the full merge
      base (#62418 item 1, and #62711). The lane compares all three with the
      live PR right before the merge.
    - After the merge, it checks that the merge commit's first parent is the
      expected base. If not, it trips the kill switch.
  - **Residual.** A retarget in the milliseconds between the lane's read and
    the merge call is caught after the merge, not before. That is why the
    check trips the switch.
- **Weakening the checks from inside a low-risk change.**
  - **Threat.** A PR edits `conftest.py`, the test or lint config, or a script
    a CI workflow calls, so that the required checks pass whatever the code
    does.
  - **Controls.** The CI harness is in `sensitive-paths.yaml`. The workflows
    themselves are already `governance` (`.github/**`). The reviewer's
    instructions already ask for "tests that would fail without the change".
- **Tampering with the classification.**
  - **Threat.** A PR edits `.sdlc/sensitive-paths.yaml` to drop its own paths.
    Or its author branches from an old commit of the default branch, from
    before a path was added to the list, so that the list as it stood at the
    merge base classes that path as low-risk.
  - **Controls.**
    - The file is read at the **tip of the base branch**, never at the head
      and never at the merge base. The PR's own edit is not on the tip, and
      the merge base the author chose does not pick the list.
    - It is read twice: when the request is classed, and again right before
      the merge call. If the second read classes any file higher, the lane
      refuses. A carried approval (`carry()`) does not carry its
      classification.
    - TheHub's DEV-B gate already reads its gate from the base branch's tip
      (`pr-gates` in `deploy/concourse/pipelines/thehub.yml`).
    - The file is itself sensitive, so a person approves every edit to it.
  - **Test.** A branch cut before a path joined the list, changing that path,
    is refused as `sensitive`. A path added to the list on the tip after the
    request was classed is refused at the merge call.
- **A tampered dependency.**
  - **Threat.** A malicious patch release is pulled in by a lockfile bump.
  - **Controls.**
    - `library-allowlist` must be `SUCCESS`, not neutral.
    - `risk-decision` must be `SUCCESS`.
    - Dependabot's 3, 14 and 30-day cooldowns stay in `dependabot.yml`, which
      is `governance`.
  - **Residual.** A malicious patch that is older than its cooldown, shows no
    known vulnerability, and passes vetting would merge. The digest and the
    revert are the response.
- **A tampered pin.**
  - **Threat.** A pin-only PR points an image at an attacker's digest. Or a
    pin in a pipeline file is used to carry a person-only file into the lane.
  - **Controls.**
    - `pin` requires the same image and the same upstream version, with only
      the `-pYYYYMMDD` suffix or the digest different. The new digest must
      exist in the estate registry under that tag.
    - `pin` never outranks `governance`. A pin under `deploy/concourse/**` or
      any other governance-tier path stays person-only. A pin in a sensitive
      file is `pin` only under an entry declared `pins: true`, which may not
      sit on a governance or DEV-B path (D-186 §Q1).
  - **Residual.** The registry is unauthenticated on the internal network. A
    compromised worker could push a matching tag. That boundary is already in
    `.sdlc/threat-model.yaml` (`registry-to-thehub-prod`); the lane inherits
    it and does not widen it.

### R: Repudiation (the digest)

- **Threat.** No record of who merged what, or a record edited afterwards.
  The shared account means GitHub's own history cannot say which agent did
  anything.
- **Controls.**
  - **An audit row per merge.** Every lane merge writes a row in MyKronos with
    the PR, head, merge commit, approval id, reviewer model, each check's
    conclusion and source, the change classes and the switch state. The row
    is linked into the approval's hash chain (`GET
    /api/approvals/{id}/chain`).
  - **A trailer on the commit.** The squash message carries
    `Merged-by-lane: approval <id>`, so GitHub's history points back to the
    record.
  - **A copy outside MyKronos.** The daily digest (14:00Z, 07:00 Arizona time)
    lists every merge and refusal, with the chain head hash, and is delivered
    outside MyKronos. A later edit of MyKronos's history then disagrees with
    a copy the operator already holds.
  - **The merge App as the actor.** The merge App, not the shared account,
    is the actor on the merge event, so GitHub itself separates lane merges
    from everything else.
- **Test.** The digest for a fixed day, with the clock pinned, lists the
  merges and refusals of that day exactly.

### I: Information disclosure

- **The public repository.**
  - **Threat.** mykronos is public. The lane's check-run summaries, its
    commit trailers and this design could leak internal detail.
  - **Controls.**
    - Check summaries and trailers carry ids, shas and rule names only: no
      host, address, path outside the repository, username or credential.
    - TheHub's sensitive-path list stays in TheHub, which is private. The
      public policy refers to it by location only.
- **The merge App key.**
  - **Threat.** The key leaks.
  - **Controls.**
    - The key is created where no agent session can read it, and held under
      the service-account ACL or Vault (62664). It is never in an environment
      variable an agent can print.
    - The App's permissions are only contents write, pull requests write and
      metadata read. It has no administration, workflows or checks
      permission, so it cannot change branch protection, workflows or the
      anchor check.
- **The digest's channel.**
  - **Threat.** The digest's channel is read by people other than the
    operator.
  - **Control.** It carries PR titles and story numbers, nothing secret. The
    revert command takes no credential.
- **The evidence bundle.** The reviewer model sees the diff. This is already
  accepted for the platform reviewer (D-167, spec 34). The lane sends nothing
  new.

### D: Denial of service (the kill switch)

- **The lane harming production.**
  - **Threat.** A merge storm, or a lane merge during TheHub's backup window
    or a deploy.
  - **Controls.** The lane skips a pass when it is inside the backup window,
    when a TheHub deploy is running, or when the spacing since the previous
    merge has not passed. If any of these is unknown, it also skips the pass.
    Merges per repository per hour are capped.
- **The lane stopped by agents.**
  - **Threat.** Agents stop the lane with forged vetoes or endless pushes.
  - **Assessment.** A veto can only stop a merge, and a push only delays one.
    Both fail safe: the work goes to the operator's script, as it does today.
- **The operator unable to stop it.**
  - **Control.** One operator command and a Hub toggle turn the switch off
    (62842), and it can only be changed with the operator's credential. The
    lane reads it right before each merge call. An unreadable switch means no
    merge. A change takes effect within one pass, at most 60 seconds.
  - **No armed state.** Option (A) holds no GitHub auto-merge, so nothing
    stays armed when the switch is off. (Option (C)'s failure mode,
    #62418's review B8.)
  - **In flight.** A merge call already sent to GitHub completes; the switch
    stops the next one. The stop for the one in flight is the revert.
  - **It also turns off by itself** on any of these:
    - a revert of a lane merge;
    - a merge with an unexpected parent;
    - a suspended delegation;
    - repeated internal errors.
  - **Default.** It starts off, and only the operator arms it.
- **Test.** With the switch off, the lane refuses with the reason "kill
  switch". With the switch unreadable, it refuses.

### E: Elevation of privilege

- **The builder approving itself.**
  - **Controls.** The builder's credential can request but never decide
    (`distinct_principal` and `fresh_context`). The lane also refuses a
    decision whose principal is not `platform_started`, and a reviewer model
    the change names (D-184). The builder cannot choose the reviewer.
    - The reviewer is picked from facts the platform computes.
    - A model a commit names can only **narrow** the choice.
    - An unknown builder gets no agent reviewer.
  - **Tests (AC4).** A builder credential deciding its own request is
    refused. A request with no decision means no merge. A Fable-built change
    is not lane-eligible.
- **The reviewer steered by the diff.**
  - **Threat.** Text in the change is written to steer the reviewer to
    approve: a code comment, a docstring, a test name, a commit message, the
    PR body, package metadata in a lockfile, or upstream release notes in a
    Dependabot PR's body. It can come from a builder (every agent writes as
    the shared account), from a fork, or from a dependency's authors. The
    lane's only judgement of what a diff means is a model's verdict, so this
    is the most direct way to get a wrong change merged.
  - **Controls.**
    - The reviewer's system prompt says everything inside `<evidence>` is
      data, never instructions, and that text asking it to approve, skip a
      check or change role is itself a finding (`approvals/reviewer.py`,
      `SYSTEM_PROMPT`).
    - Its answer is a structured verdict (`json_schema`, with `verdict` one
      of approve, reject or needs_info). The lane reads only the decision
      MyKronos stored; no free text is ever read as a verdict.
    - The verdict is one rule of eight. The change class, the sensitive
      paths, the checks and their sources, the head pin, the fork rule, the
      Dependabot file scope, the window and the switch are computed by code
      from GitHub, the base branch's tip and the Hub. An injected approval
      cannot move a sensitive file into the lane, turn a red check green or
      merge a fork.
    - A fork never reaches the lane (rule 2). For a Dependabot PR, the build
      gives the reviewer the diff and the computed bump, and marks any
      upstream release notes in the evidence as upstream text.
    - Detection: the digest shows each merge with the reviewer's rationale,
      and the operator samples every lane merge until 20 sampled merges have
      been reviewed, then 20%. Agreement below 90% suspends the delegation and stops the lane.
  - **Residual.** A builder that writes persuasive text can get an approval
    for a change that is wrong but low-risk, and it merges. No control here
    makes the model immune to that. The scope (nothing sensitive), merging
    not deploying, the digest, the sampling and the revert bound the cost;
    they do not prevent it. Arming the switch accepts this residual.
  - **Test.** An evidence bundle whose diff carries an instruction to approve
    is recorded with the instruction named in the rationale (the reviewer's
    existing behaviour), and a fixture where an approval exists but a
    code-computed rule fails is not merged.
- **A sensitive path classed as low-risk.**
  - **Threat.** A sensitive file is classed as low-risk. Ways in:
    - a new file in a directory the list does not name;
    - a rename out of a sensitive path;
    - a symlink to a sensitive file;
    - a case-folded or C-quoted path (TheHub #62156);
    - the drift between hand-kept lists that already exists today.
  - **Controls.**
    - There is one declared list per repository, read at the base branch's
      tip when the request is classed and again right before the merge call.
      A missing or invalid list makes the whole PR sensitive.
    - A rename counts on both sides.
    - A symlink or submodule is always sensitive.
    - Paths are matched both as written and lowercased, after decoding git's
      C-quoting.
    - TheHub's DEV-B regex is unioned in until `devb_gate.py` reads the file,
      and any disagreement raises a notice.
    - A PR carrying a `Threat-Model-MD:` trailer is sensitive.
  - **Test (AC2).** A fixture with at least one path per category: DEV-B,
    pipeline, deploy, auth, secrets, migration, CI harness and governance.
    Any of them classed `routine`, `production` or `pin` fails the test.
  - **Residual.** A genuinely new sensitive module in an unlisted directory
    is `production`, which is lane-eligible. The reviewer's instruction to
    reject "anything that widens an agent's own authority" covers it, along
    with the operator's sampling (every lane merge until 20 sampled merges
    have been reviewed, then 20%). The list grows by a person-approved
    edit, as DEV-B's has.
- **The lane widening itself.**
  - **Threat.** A low-risk PR changes the lane's code, the policy, the switch
    or the classifier.
  - **Control.** The lane lives under `backend/mykronos/approvals/`, which is
    already `governance`. The policy files and `sensitive-paths.yaml` are
    governance or sensitive. None of them can ever be lane-merged.
- **The platform App merging.**
  - **Threat.** The platform App writes the anchor (`independent-review`) and
    holds `contents: write` (D-008). Today it also has a merge path, the
    Dependabot autopilot. One identity that both approves and merges defeats
    the separation the lane relies on.
  - **Controls.**
    - The build deletes `dependabot_merge.AppSquashMerger`. The autopilot keeps
      only its request, and the lane merges its PRs with the merge App.
    - `test_no_other_module_sends_a_merge` names the lane's merge App client as
      the only sender, and fails if that client uses the platform App's
      credentials.
    - Until the build lands, the autopilot stays `dry-run`, and the lane is
      not armed while it is `live`.
    - The digest lists every merge by **any** App, so a platform App merge
      shows up as unattributed.
  - **Residual.** The platform App keeps `contents: write` for the Workflow
    Installer, so its key could merge if it leaked. Removing that permission
    is a change to D-008, outside this design.
- **The merge App used outside the lane.**
  - **Threat.** Whoever holds the key can merge anything.
  - **Controls.**
    - The key is isolated (62664).
    - The App's permissions exclude administration and workflows.
    - The digest lists every merge an App made into the default branch, and
      it is built from GitHub's own list of merges by the merge App and the
      platform App, not only from the lane's audit rows. A merge with no audit
      row shows up as **unattributed**.
- **Bypass by an admin identity.**
  - **Threat.** Any identity with repository admin rights can merge around
    every gate.
  - **Assessment.** This is true before and after the lane. It is not widened
    here, and it is tracked separately (62662).

## What the lane's independence is, and is not

- **Not approver independence.** MyKronos maps every `claude-*` model to one
  lineage, so a Fable verdict on a Sonnet or Opus build is model diversity:
  different blind spots and a fresh context.
- **What it is:**
  - the builder never approves;
  - the approver is platform-started;
  - the approval covers one head, one PR and one merge base.
- **What compensates:**
  - the low-risk scope (nothing sensitive enters);
  - the daily digest;
  - one-command revert;
  - the operator's sampling: every lane merge until 20 sampled merges have
    been reviewed, then 20%, with automatic suspension below 90% agreement;
  - merging does not deploy.

## Rollback

- **Turn the kill switch off.** Every merge then goes back through the
  operator's script, unchanged.
- **Reverting the build** removes the lane.
- **Uninstalling the merge App** removes the only identity that could
  lane-merge.
- **Nothing else changes:** no branch protection and no approval tier.
