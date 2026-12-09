## D-184 — The pull request reviewer is one model, and what the change says about its builder never picks it

**2026-12-09.** **Status:** Decided (operator, 2026-12-01, Q2(a)); implemented in TheHub #62418 PR 2. **Amends D-167**: a second pinned model, for pull requests only.
**Story:** TheHub #62418 (cut on 2026-12-05 to the reviewer anchor) · Refs D-047, D-149, D-167, D-186, [spec 34 §4.3](../../specs/34-duties-delegation-and-independent-approval.md) · Threat model: [`../threat-models/2026-12-09-62418-pull-request-reviewer.md`](../threat-models/2026-12-09-62418-pull-request-reviewer.md)

**The decision, as given (operator, 2026-12-01, Q2(a)).** Add a Fable 5.2
platform reviewer, chosen per pull request: Fable for Opus builds and
sensitive paths, Opus for Sonnet builds. It is a setting that defaults to
(a). The D-167 amendment and the Fable delegation are operator approvals.

**The problem.** The `independent-review` check is what a merge of a
protected branch rests on. The platform reviewer runs `reviewer_model`
(`claude-opus-5-5`, D-167), and most pull requests are built by Opus, so an
Opus build was approved by Opus: the same model reviewing its own work. The
12-01 review of #1246 (B5) then showed that a rule which reads the builder
from the change cannot be trusted to choose between reviewers: every
`Co-Authored-By:` trailer and `Built-by:` line is written by the builder, and
every agent writes to GitHub as one account. A Sonnet trailer on an Opus build
picked the Opus reviewer; `Claude Code` counted as naming a model; a change
made only of merge commits counted as complete.

**The rule.**

- `pull_request_reviewer_model` (`claude-fable-5-2`) reviews every pull
  request. It is not chosen from anything the change says. `reviewer_model`
  never approves a pull request; it keeps every other duty.
- What the change says can only take that reviewer away, and then a person
  decides: when the change names the reviewer's own model (a trailer or a
  `Built-by:` line naming Fable, with or without a version); when a commit of
  the change's own names no builder model; when a trailer names Claude with
  no model in it (`Claude Code`, a bare `Claude`); when the change is only
  merge commits; when GitHub listed fewer commits than the pull request has;
  and when the evidence predates this rule; and when a trailer or `Built-by:`
  line is over 500 characters or a name over 80. A merge commit needs no name
  of its own beside a named commit. A commit needs none at all when GitHub
  names `dependabot[bot]` as its author, verified its signature, and either
  committed it itself (`web-flow`) or the pull request is Dependabot's own:
  the author login is read from an email the signature does not cover.
  Any Fable, whatever version the name gives, is the reviewer's own model.
- Leaving a name out never does better than writing one: an unknown builder
  gets a person, not the reviewer. That is the line #62417's auto-review
  draws the other way (an unknown builder gets the stronger model), and it
  is drawn here this way because here the alternative is a person, and
  only a person is stronger than the one agent reviewer. It is also the order
[D-186](D-186-a-low-risk-pull-request-merges-itself-on-the-platforms-fable-approval-at-its-head.md)
§Q2 asks of `pull_request_merge`: Fable first, and a Fable build to a person.

`pull_request_reviewer_rule` (`MYKRONOS_PULL_REQUEST_REVIEWER_RULE`) is the
one setting:

- `per_pr`, **Q2(a), the decided policy**: the rule above.
- `person`: a person approves every pull request. The rollback.
- Any other value lets no agent approve one: the rule fails closed.

**Where Q2(a) is not met literally, and why.** "Opus for Sonnet builds" is
the one cell of the matrix only builder text can reach: nothing the platform
reads can tell a Sonnet build from an Opus build that says it is one, and an
Opus build that said so would get its own model as reviewer. So a Sonnet
build gets Fable too: a stronger reviewer, never a weaker one. "Fable for
sensitive paths" holds for every path. A governance-class change still waits
for a person whatever the reviewer says (the policy's human-only tier).

**It is enforced three times, each reading the settings itself.** When the
reviewer is started (`pr_reviewer.pick`, in `reviewer.run_review`, so no
model is asked about a change it may not approve); when any agent's approval
is recorded (`engine.decide` asks `pr_reviewer.approval_refusal`: the agent
must run the picked model, by the family it was started as and by the model
that answered; the preflight asks the same before a review is paid for); and
when an approval is carried to a new head (`pull_requests.carry` follows the
chain of carries back to the decision and asks the rule of the new head's
evidence). A refusal at `decide` leaves the request pending, so a person can
still decide it; a refused carry leaves the new head's request pending. A
rejection by any agent stands: a BLOCK is never refused. A person's approval
is not affected.

**This is blind-spot diversity, not approval independence.** Every `claude-*`
model is one vendor lineage (`model_lineage`), and the policy's
`different_family` rule reads lineage: Fable and Opus are the same family to
it. A second model is a second pair of eyes with different blind spots, not
an independent party. Where a tier needs `different_family`, a Claude
reviewer still cannot approve a Claude build.

**The residual.** A builder that runs the reviewer's own model and writes
another model's name is not caught: the platform cannot see which model wrote
a commit (spec 34 §1.2). It is why the reviewer model must be one no builder
is dispatched with. Today builders are dispatched as Sonnet or Opus and Fable
reviews, so that holds by the dispatcher's practice, not by anything this
repository can check. A merge commit is excused from naming a model whatever
it contains, so a conflict-resolving merge can carry code its author's model
wrote beside one honestly named commit: the same residual, by omission
instead of a false name.

**D-167, amended.** D-167 still pins `reviewer_model` to one exact id in every
place this repository configures it. `pull_request_reviewer_model` is a second
exact id on purpose, on one marked line in `config.py`
(`# D-184: the pull request reviewer`), held by
`TestThisRepositorysOwnModelIsPinned.test_the_pull_request_reviewer_is_one_other_exact_id`,
and named in `scripts/check_ai.py`'s `EXACT_IDS`. Compose does not pass it, so
`backend/.env` cannot move it: changing it is a reviewed change, as D-167
asks.

**Live or shadow.** `reviewer_mode` is one switch for both models. D-167 pins
the reviewer so its shadow-agreement numbers describe one model, and Fable has
none yet. While the mode is `shadow`, Fable's verdicts on pull requests are
recorded beside the person's (the shadow report names the model on each row).
While it is `live`, Fable's approvals count as soon as a
`pull_request_merge` delegation names `claude-fable-5-2`, with no shadow
period of its own: the delegation is the switch. Whether to hold that
delegation for a shadow period first is the operator's decision, owed.

**What the operator does when this merges and deploys.** Until a delegation
names `claude-fable-5-2`, every pull request review is refused by the
preflight and waits for a person, as it does for a model no delegation names
(D-167): the safe direction, but a stop. A delegation that names only
`claude-opus-5-5` for `pull_request_merge` stops counting, and the work queue
and the daily briefing say so. The one operator script is
`scripts/enable-agent-reviewer.ps1`: against a backend that reports
`pull_request_model` it proposes the delegation for that model, and its
second run, an hour later, approves it. An approval an agent recorded before
the deploy stays green at its head, but it is not carried to a new head: that
head is asked about again.
