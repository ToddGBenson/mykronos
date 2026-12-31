## D-185 — While latched, a deploy must be no worse than what runs, and the deploy-gate GET is read-only

**2026-12-03.** **Status:** Decided (operator), implemented for MyKronos's deploy · amended 2026-12-31 for the `stack-deploy` target (below)
**Story:** TheHub #62760 · operator decision 2026-12-03 · amends D-183, and replaces its 2026-11-15 latch amendment (#1171)

**The decision (operator decision 2026-12-03), as given.**

> The latch becomes NO WORSE. While latched, a deploy passes if it introduces
> no critical or high AND the score does not rise past the creep tolerance.
> The GET /api/oracle/deploy-gate becomes read-only.

**What it replaces.** D-183 (b) latched a repository the first time its score
was measured below No-Go, and the 2026-11-15 amendment let a latched No-Go
candidate ship only when it LOWERED the score by more than the 0.5 tolerance
(`lowered_while_latched`); everything else was refused `latched_no_go`. The
latch was set on 2026-11-28 and nothing clears it. Since then the running
score has been well above No-Go, almost all of it estate-image findings that
both sides of the comparison carry and the scanner re-scores between deploys,
so a deploy that changed nothing was refused and every clean deploy needed
the operator's `-Force`. The rule refused the deploys it existed to let
through.

**What it means in this code.**

1. **No worse.** While latched, a candidate is allowed when it introduces no
   critical or high and its score does not exceed the running score plus what
   is left of the creep tolerance (`no_worse_while_latched`). Those are D-183
   rule (a)'s two refusals, `introduced_blocking` and `score_raised`, with the
   same creep ledger (D-183 point 7), so the latch adds no refusal of its own:
   `latched_no_go` is no longer given, and a latched deploy is refused only
   when an unlatched one would be. The latch is still recorded, never cleared
   by code, and reported in the answer.
2. **Not latched is unchanged.** `not_raised`, `lowered`,
   `unchanged_while_no_go` and `lowered_while_no_go` are as D-183 had them.
3. **It still fails closed.** A missing or unreadable score, decision,
   baseline, latch or ledger is a refusal with a named reason (D-183 (c)).
4. **The GET is read-only.** `GET /api/oracle/deploy-gate` sets no latch and
   writes nothing to the creep ledger. It reads the ledger and settles it in
   memory, so `accepted_creep` is what the next recorded deploy would see,
   and the verdict is the one the POST gives.
5. **The POST records.** `POST /api/oracle/deploy-gate`, with the same query,
   judges the same way and then writes: it latches the repository if this is
   its first measurement below No-Go, settles the creep ledger against the
   running commit, and records an allowed rise as pending. It takes the admin
   token only (`HumanDep`), as `POST /api/releases` does: the deploy host holds
   it, and an agent credential may read the gate but not move its ledger.
6. **Who asks which.** `deploy.ps1` asks the POST before it pulls anything.
   `AutoDeploy.ps1`'s watch asks the GET, as a pre-check: the deploy it then
   starts is `deploy.ps1`, which asks the POST. The Concourse `oracle-gate`
   and `promote` jobs never called this route and do not now: `oracle-gate`
   records the commit's decision with `POST /api/oracle/evaluate`, which
   latches as before (D-183 point 8), and `promote` moves tags.

**Amended 2026-12-31 (operator decision 2026-12-31, TheHub #63477): a caller
that cannot record.** As given:

> read-only now, write-only risk token as the follow-up

**Now.** When MyKronos production runs on the stack host, the caller holds no
admin token (it runs unattended, and the token opens far more than this
route), so point 6 does not hold there: `deploy.ps1` with the `stack-deploy`
target asks the GET with the viewer token and refuses every rise. The GET
judges as the POST does but records nothing: it sees the deploys since the
last confirmed commit only as one net change. After one that lowered the
score, each later one could spend the whole tolerance. The caller therefore
spends none: an allow whose score rises at all, in the two decimals the answer
carries, is a refusal on that target (`rise_unrecorded`). With no rise the two
answers are the same whatever total the ledger holds, because that total only
counts against a rise. So that target is never looser than point 5, and
stricter by the tolerance. What it gives up: a deploy with a rise of 0.5 or
less needs a person's `-Force`, the release notes (`POST /api/releases`, the
same token) are not written by the deploy, and the creep ledger's last
confirmed commit does not move. The local target is unchanged.

**Until the follow-up, a person moves the last confirmed commit.** Only a
recorded question (the POST, with the admin token) about a deploy over the
running commit moves it. Asked about the running commit itself, which must
have a recorded decision, it deploys nothing and leaves no pending rise
(TheHub #63619). It must be asked while the old commit can still be measured
against what runs. The GET measures from that commit too, so once it cannot,
every question is refused `evaluation_failed`, this one and a deploy that
raises nothing included, and only the reset in D-183 point 15 ends that.

**The follow-up** is a credential that can record a deploy and nothing else
(TheHub #63624). Point 5 rules it out as written, and this amendment does not
change point 5: its new wording needs the operator's own approval.

**Why.** A latch that refuses unchanged deploys turns every deploy into an
override, and an override recorded every time records nothing. "No worse"
keeps what the ratchet is for, that a deploy may not raise the risk of what
runs, without making the backlog the deploy's problem; lowering the backlog
is tracked as its own work (TheHub #62756). A GET that writes moves the
ledger whenever anything reads it, including a dry-run watch, and blocks a
read-only "is it ready" check.

**Rollback.** Restoring the 2026-11-15 rule is a revert of this change: the
`latched_no_go` refusal and the `lowered_while_latched` allow in
`deploy_gate.judge`, and the GET's writes. No data migrates either way; the
latch and ledger rows keep their shape.
