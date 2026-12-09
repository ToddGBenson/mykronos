# Threat model: the pull request reviewer and whose approval counts (TheHub #62418, PR 2 of 2)

- **Covers:** which model the platform reviewer runs for a pull request
  (`pull_request_reviewer_model`, the rule `pull_request_reviewer_rule`), the
  builder claims the evidence now records, the refusal `engine.decide` and
  the reviewer's preflight make of any other agent's approval, the same
  question asked when an approval is carried to a new head, and the operator
  script that proposes the delegation
  ([D-184](../decisions/D-184-the-pull-request-reviewer-is-one-model-and-builder-text-never-picks-it.md),
  amending D-167).
- **Trust boundary:** the approvals engine's `pull_request_merge` duty. This
  changes who or what can make the `independent-review` check green: before,
  any delegated platform reviewer of `reviewer_model`; now only the pull
  request model, and only on a change that does not name it.
- **Not covered:** the binding of the approval to the pull request, base and
  merge base, and the carry itself (PR 1,
  [`2026-12-08-62418-review-binding.md`](2026-12-08-62418-review-binding.md));
  the merge queue and auto-merge (epic 34872); the App key's custody (TheHub
  62664); the builders' admin identity (TheHub 62662).
- **Written:** 2026-12-09.

## Assets

| Asset | Why it matters |
|---|---|
| An agent's `approve` decision on a `pull_request_merge` request | It is what turns the check green with no person acting. |
| The evidence's `builder_models`, `builder_models_complete`, `builder_models_gap` | Read to take the agent reviewer away. Written by the platform from GitHub, but their content is the builder's text. |
| `pull_request_reviewer_model` and `pull_request_reviewer_rule` | Which model may approve, and whether any may. |
| A `pull_request_merge` delegation naming the pull request model | The operator's switch that makes that model's approvals count. |

## STRIDE

### S: Spoofing

- **A builder claims another model to choose its reviewer (B5 of the 12-01
  review of #1246).** A Sonnet trailer on an Opus build picked the Opus
  reviewer there. **Control:** no claim chooses a model. The reviewer is the
  one setting's model for every pull request; a claim can only take it away
  (a person decides). Tested over B5's table and the omissions
  (`test_builder_text_only_ever_takes_the_reviewer_away`: no row picks
  `reviewer_model` or anything but the setting).
- **A builder leaves its name out.** **Control:** a commit of the change's own
  that names no model, a trailer naming Claude with no model (`Claude Code`,
  a bare `Claude`), a change made only of merges, a commit list GitHub cut
  short, or evidence from before the rule: each sends the request to a person.
  Omission never does better than naming the reviewer's model.
- **A builder poses as Dependabot.** A Dependabot commit needs no trailer.
  **Control:** only when GitHub reports `dependabot[bot]` as the author,
  verified the signature, and either committed it itself (`web-flow`) or the
  pull request was opened by `dependabot[bot]`. The author login alone is
  not enough: GitHub resolves it from the author email, which the signature
  does not cover, so a commit with Dependabot's email signed by another
  committer would read as Dependabot's (S1 of the #1322 review). Such a
  commit on someone else's pull request must name its model.
- **A builder blocks the event loop with a long line (B1 of the #1322
  review).** **Control:** trailers and `Built-by:` lines are read by string
  comparison, linear in the text; a line over 500 characters or a name over
  80 names no model and goes to a person (tested: a 40,000-character line
  reads in under 50 ms).
- **A merge commit carries unnamed code.** A merge is excused from naming a
  model. **Residual:** recorded in D-184.
- **An agent other than the platform reviewer approves.** **Control:**
  unchanged: every agent-approvable `pull_request_merge` tier needs
  `fresh_context`, which only a platform-started reviewer carries. New: even
  that reviewer counts only when it runs the picked model, read from the
  family it was started as and the model the API said answered.
- **Residual: a build by the reviewer's own model that names another.** Not
  detectable: GitHub cannot say which model wrote a commit. Mitigated by
  dispatch (no builder runs Fable today), not by this repository. Recorded in
  D-184.

### T: Tampering

- **A rule value or model id that does not parse.** **Control:** any rule
  other than `per_pr` or `person`, an empty model, or a model with no family
  the rule can read lets no agent approve (fails closed; tested).
- **A change to the rule after an approval.** **Control:** `decide`, the
  preflight and the carry each read the settings when they act, so `person`
  stops new agent approvals and every carry at once. An approval already
  green at its head stays green there (see R).
- **`backend/.env` moving the model.** **Control:** compose passes the rule
  (for the rollback) but not the model, so the model only moves by a reviewed
  change (D-167, D-184); one marked line, held by a test and `EXACT_IDS`.
- **The description edited after the snapshot.** The evidence is frozen with
  the request and its digest; an edit changes nothing already asked. A new
  request reads the description again, and a `Built-by:` line can only take
  the reviewer away.

### R: Repudiation

- **Which model approved.** Each decision's provenance keeps the family and
  the served model; a refusal is an `ApprovalError` naming the rule's reason,
  and the request stays pending on its chain.
- **Residual: approvals recorded before this deploys.** A `reviewer_model`
  approval already green at its head stays green there: nothing re-stamps a
  head. It is not carried to any new head (tested:
  `test_an_approval_from_before_the_rule_is_not_carried`).

### I: Information disclosure

- No new data leaves the platform. The evidence gains model names from
  commit trailers, which are already public on the pull request. The shadow
  report gains `pull_request_model`, a setting.

### D: Denial of service

- **Every pull request waits for a person after the deploy** until a
  delegation names the pull request model: the preflight refuses the review
  (D-167's direction). The work queue and daily briefing now name the
  delegation that no longer covers the pull request reviewer, and
  `enable-agent-reviewer.ps1` proposes the right one. **Accepted:** the safe
  direction; the operator runs the script.
- **A builder makes its own pull request wait for a person** by naming the
  reviewer's model. Only its own, and only delayed: a person decides.
- **A pull request that goes to a person stalled the shadow sweep (B2 of
  the #1322 review).** **Control:** the refusal is a plain `ApprovalError`
  (409 at the route, not 503), and the sweep's limit counts reviews started,
  so it skips such a request and reviews the next.
- **A refusal is never a dead end.** A refused `decide` leaves the request
  pending for a person; a refused carry leaves the new head's request pending
  for an ordinary decision (the 12-01 review's B4).

### E: Elevation of privilege

- **A model approving its own build.** The point of this change. **Control:**
  above; the residual is the one in S.
- **This is not approver independence.** Every `claude-*` model is one
  lineage (`model_lineage`). Tiers that need `different_family` still refuse
  a Claude reviewer on a Claude build. D-184 says so.
- **The delegation goes live with no Fable shadow record.** With the mode
  `live`, a delegation naming the pull request model makes its approvals count
  at once. **Control:** the delegation is a person's approval after a one-hour
  cooling-off, and the script says how many shadow verdicts that model has of
  its own before it proposes. **Owed:** the operator's decision on a shadow
  period first.

## Tests

- `backend/tests/test_pull_request_reviewer_rule.py`: the B5 table and the
  omissions; the setting and its rollback; who may approve, at `decide`
  (refused, pending, then a person approves: no dead end); a BLOCK from any
  agent stands; the reviewer is not started on a change that names it; the
  carry asks the rule (a pre-rule approval, a merge naming the reviewer, the
  rule switched to `person`), and a person's approval carries as before.
- `backend/tests/test_reviewer_preflight_matches_decide.py`: the preflight
  and `decide` refuse the same reviewer-rule cases.
- `backend/tests/test_ai_checks.py`: the pull request model is one other exact
  id on one marked line.
