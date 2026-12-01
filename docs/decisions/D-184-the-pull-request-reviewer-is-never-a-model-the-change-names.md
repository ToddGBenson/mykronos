## D-184 — The pull request reviewer is never a model the change names; one setting picks how

**2026-12-01.** **Status:** Decided (operator, 2026-12-01): option (b), a second platform reviewer model chosen per pull request. The decision is the value of one setting, `per_pr`; changing it is changing the policy.
**Story:** TheHub #62418 (the merge queue) · Refs D-167, [spec 34 §4.3](../../specs/34-duties-delegation-and-independent-approval.md), TheHub #62342, TheHub #62417

**The problem.** The `independent-review` check is what a merge rests on: a
required check pinned to the platform's App, posted only after an approval of
one commit. Agents build most pull requests with the same model the platform
reviewer runs (D-167), and the `pull_request_merge` tiers do not ask for
`different_family`. So a change built by a model could be approved by the same
model, which is not an independent review.

**The rule.** For `pull_request_merge`, the platform reads which models the
change names - every commit's `Co-Authored-By: Claude ...` trailer and a
`Built-by:` line in the description - and the reviewer is never one of them.
These names are claims (every agent writes as one account), so they only ever
narrow who may review: a commit naming no model leaves the builder unknown,
and an unknown builder gets no agent reviewer. Merge commits and Dependabot's
signed commits need no trailer.

`pull_request_reviewer_rule` (`MYKRONOS_PULL_REQUEST_REVIEWER_RULE`):

- `per_pr` - **option (b), the decided policy.** The first of `reviewer_model` and
  `reviewer_alternate_model` that is not a model the change names. With the
  defaults (`claude-opus-5-5`, `claude-fable-5-2`) an Opus build is reviewed
  by Fable, and a Fable or Sonnet build by Opus, as TheHub #62417's
  auto-review chooses.
- `different_family` - **option (a).** Only `reviewer_model`, and only for a
  builder of another vendor lineage; every Claude build waits for a person.
- Any other value picks no reviewer: the rule fails closed.

It is enforced twice: when the reviewer is picked (`reviewer_model_for`), and
when the check is posted (`independence_violation`), so a fault in the pick
cannot reach the stamp. A person's approval is not affected.

**D-167 still holds** for `reviewer_model`. `reviewer_alternate_model` is a
second exact id on purpose, on one marked line, held by its own test
(`TestThisRepositorysOwnModelIsPinned.test_the_alternate_is_one_other_exact_id`)
and listed in `scripts/check_ai.py`'s `EXACT_IDS`. A delegation must name it
before its approvals count: run `scripts/enable-agent-reviewer.ps1` for it.
Until then a review that would run on it is refused by the preflight and the
request waits for a person.

**Carrying an approval.** The same story lets an approval at one head stamp a
later head of the same pull request when the platform finds the change is the
same: the new head descends from the approved one, changes the same files the
same way against the base, and nothing between the two heads touches a file
the pull request changes - what a clean merge of the base leaves. Anything
else, or any listing GitHub cut short, waits for a new approval.

**What it does not do.** The trust in the stamp is only as good as the
isolation of the platform App's private key: an agent that can read it can
post the check itself. That key must not be readable by any session that
builds code.
