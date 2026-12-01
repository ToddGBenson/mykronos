#!/usr/bin/env python3
"""Tests for the merge queue's anchor mode (TheHub #62418).

The gate's own fake GitHub (test_agent_review.py) runs the real decision code.
No network, no token, standard library only.

    python .github/agent-review/test_merge_queue_62418.py

AC2: an older-head approval, a self-review, a BLOCK (or a deleted one), an
auto-review FIX BEFORE MERGE, and an `independent-review` from any App but the
pinned one never pass. AC3: two PRs in one repository both merge through the
train with no BEHIND stall.
"""
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import agent_review as ar  # noqa: E402
from test_agent_review import (  # noqa: E402
    APP_ID, FILES_A, FILES_B, HEAD, MERGED, OLD, REPO, T0, FakeGitHub, commit, our_run, verdict,
)

PLATFORM = 4551328  # the pinned production platform App
STAGING = 9_000_001  # any other App, e.g. a staging platform


def anchor_run(gh, sha, conclusion="success", app=PLATFORM, status="completed"):
    gh._next_run += 1
    run = {"id": gh._next_run, "name": "independent-review", "head_sha": sha,
           "app": {"id": app}, "status": status, "conclusion": conclusion,
           "output": {"title": "Approved by human:operator"}}
    gh.runs.setdefault(sha, []).append(run)
    return run


def auto_review(word, sha, *, cid=2, assoc="OWNER", created=T0, updated=None, tail=""):
    return {"id": cid, "body": f"## Auto-review: {word}, head `{sha}`{tail}\n\nSummary.",
            "author_association": assoc, "created_at": created, "updated_at": updated or created,
            "html_url": f"https://example.invalid/c/{cid}", "user": {"login": "someone"}}


def anchor_gate(gh, arming=True):
    return ar.Gate(gh, REPO, APP_ID, arming=arming, pass_by="anchor")


class ThePinIsTheProductionApp(unittest.TestCase):
    def test_the_module_runs_in_anchor_mode_pinned_to_the_platform(self):
        self.assertEqual(ar.PASS_BY, "anchor")
        self.assertEqual(ar.ANCHOR_APP_ID, PLATFORM)
        self.assertEqual(ar.ANCHOR_CHECK, "independent-review")

    def test_an_unknown_mode_is_refused(self):
        with self.assertRaises(ValueError):
            ar.Gate(FakeGitHub(), REPO, APP_ID, pass_by="vibes")


class AnchorPasses(unittest.TestCase):
    def test_the_platforms_approval_at_the_head_passes_and_arms(self):
        gh = FakeGitHub()
        gh.add_pr()
        anchor_run(gh, HEAD)
        d = anchor_gate(gh).evaluate(1)
        self.assertEqual(d.conclusion, "success")
        self.assertTrue(d.arm)
        self.assertIn(("auto_merge", 1, True), gh.writes)

    def test_a_control_path_passes_but_never_arms(self):
        gh = FakeGitHub()
        gh.add_pr(files=[{"filename": ".github/agent-review/agent_review.py",
                          "status": "modified", "sha": "d" * 40}])
        anchor_run(gh, HEAD)
        d = anchor_gate(gh).evaluate(1)
        self.assertEqual(d.conclusion, "success")
        self.assertFalse(d.arm)
        self.assertNotIn(("auto_merge", 1, True), gh.writes)


class AC2NeverPasses(unittest.TestCase):
    def assertNotPassed(self, d, gh):
        self.assertNotEqual(d.conclusion, "success", d.title)
        self.assertNotIn(("auto_merge", 1, True), gh.writes)

    def test_an_approval_at_an_older_head_does_not_count(self):
        gh = FakeGitHub()
        gh.add_pr(commits=[commit(OLD), commit(HEAD)])
        gh.files[OLD] = list(FILES_A)
        gh.files[HEAD] = list(FILES_B)  # a different change
        anchor_run(gh, OLD)
        d = anchor_gate(gh).evaluate(1)
        self.assertIsNone(d.conclusion)
        self.assertNotPassed(d, gh)

    def test_an_older_head_with_the_same_change_still_waits_for_the_platform(self):
        """Carrying an approval is the platform's call, not this gate's."""
        gh = FakeGitHub()
        gh.add_pr(commits=[commit(OLD), commit(HEAD)])
        gh.files[OLD] = list(FILES_A)
        gh.files[HEAD] = list(FILES_A)
        anchor_run(gh, OLD)
        self.assertNotPassed(anchor_gate(gh).evaluate(1), gh)

    def test_a_ship_comment_alone_never_passes(self):
        """A builder can type any comment; in anchor mode none is a pass."""
        gh = FakeGitHub()
        gh.add_pr(comments=[verdict("Fable 5.2", HEAD, "SHIP"),
                            auto_review("SHIP", HEAD, cid=3)])
        d = anchor_gate(gh).evaluate(1)
        self.assertIsNone(d.conclusion)
        self.assertNotPassed(d, gh)

    def test_a_self_reviewed_commit_with_no_model_fails(self):
        """The platform's reviewer-model rule needs the builder named."""
        gh = FakeGitHub()
        gh.add_pr(commits=[commit(HEAD, "fix: no trailer")])
        anchor_run(gh, HEAD)
        d = anchor_gate(gh).evaluate(1)
        self.assertEqual(d.conclusion, "failure")
        self.assertIn("names no builder model", d.title)
        self.assertNotPassed(d, gh)

    def test_a_block_comment_vetoes_a_green_anchor(self):
        gh = FakeGitHub()
        gh.add_pr(comments=[verdict("Fable 5.2", HEAD, "BLOCK")])
        anchor_run(gh, HEAD)
        d = anchor_gate(gh).evaluate(1)
        self.assertEqual(d.conclusion, "failure")
        self.assertTrue(d.sticky)
        self.assertNotPassed(d, gh)

    def test_a_deleted_block_keeps_the_check_failed(self):
        gh = FakeGitHub()
        block = verdict("Fable 5.2", HEAD, "BLOCK")
        gh.add_pr(comments=[block])
        anchor_run(gh, HEAD)
        g = anchor_gate(gh)
        gh.comments[1] = []  # the builder deletes it ...
        d = g.evaluate(1, event={"action": "deleted", "comment": block})
        self.assertTrue(d.sticky)
        d = g.evaluate(1)  # ... and the next run still fails
        self.assertEqual(d.conclusion, "failure")
        self.assertEqual(our_run(gh, HEAD)["external_id"], ar.STICKY)
        self.assertNotPassed(d, gh)

    def test_fix_before_merge_vetoes_a_green_anchor(self):
        gh = FakeGitHub()
        gh.add_pr(comments=[auto_review("FIX BEFORE MERGE", HEAD)])
        anchor_run(gh, HEAD)
        d = anchor_gate(gh).evaluate(1)
        self.assertEqual(d.conclusion, "failure")
        self.assertTrue(d.sticky)
        self.assertNotPassed(d, gh)

    def test_an_edited_or_deleted_auto_review_keeps_the_check_failed(self):
        for action in ("edited", "deleted"):
            gh = FakeGitHub()
            fix = auto_review("FIX BEFORE MERGE", HEAD)
            gh.add_pr(comments=[])
            anchor_run(gh, HEAD)
            event = {"action": action, "comment": {**fix, "body": "never mind"},
                     "changes": {"body": {"from": fix["body"]}}}
            d = anchor_gate(gh).evaluate(1, event=event)
            self.assertTrue(d.sticky, action)
            self.assertEqual(anchor_gate(gh).evaluate(1).conclusion, "failure", action)

    def test_an_edited_auto_review_ship_is_sticky_too(self):
        gh = FakeGitHub()
        gh.add_pr(comments=[auto_review("SHIP", HEAD, updated="2026-11-25T11:00:00Z")])
        anchor_run(gh, HEAD)
        d = anchor_gate(gh).evaluate(1)
        self.assertTrue(d.sticky)
        self.assertNotPassed(d, gh)

    def test_a_malformed_fix_before_merge_fails_closed(self):
        gh = FakeGitHub()
        gh.add_pr(comments=[{**auto_review("FIX BEFORE MERGE", HEAD),
                             "body": f"## Auto-review: fix before merge, head {HEAD}\n"}])
        anchor_run(gh, HEAD)
        d = anchor_gate(gh).evaluate(1)
        self.assertEqual(d.conclusion, "failure")
        self.assertNotPassed(d, gh)

    def test_a_veto_from_an_account_without_write_access_is_not_read_as_trusted(self):
        gh = FakeGitHub()
        gh.add_pr(comments=[auto_review("FIX BEFORE MERGE", HEAD, assoc="NONE")])
        anchor_run(gh, HEAD)
        d = anchor_gate(gh).evaluate(1)
        self.assertEqual(d.conclusion, "success")  # the anchor stands; the note says why
        self.assertIn("without write access", d.summary)

    def test_an_independent_review_from_another_app_is_refused(self):
        gh = FakeGitHub()
        gh.add_pr()
        anchor_run(gh, HEAD, app=STAGING)
        anchor_run(gh, HEAD, app=APP_ID)  # not even the gate's own App counts
        d = anchor_gate(gh).evaluate(1)
        self.assertIsNone(d.conclusion)
        self.assertIn("was refused", d.summary)
        self.assertNotPassed(d, gh)

    def test_a_commit_status_named_independent_review_is_never_read(self):
        """A builder's token can post a status; the gate reads check runs only."""
        gh = FakeGitHub()
        gh.add_pr()
        gh.statuses = {HEAD: [{"context": "independent-review", "state": "success"}]}
        self.assertNotPassed(anchor_gate(gh).evaluate(1), gh)

    def test_a_rejected_or_pending_platform_check_does_not_pass(self):
        for conclusion, status in (("failure", "completed"), (None, "in_progress"),
                                   ("neutral", "completed")):
            gh = FakeGitHub()
            gh.add_pr()
            anchor_run(gh, HEAD, conclusion=conclusion, status=status)
            self.assertNotPassed(anchor_gate(gh).evaluate(1), gh)

    def test_a_later_rejection_overrides_an_earlier_approval(self):
        gh = FakeGitHub()
        gh.add_pr()
        anchor_run(gh, HEAD, "success")
        anchor_run(gh, HEAD, "failure")
        self.assertNotPassed(anchor_gate(gh).evaluate(1), gh)


class VetoesInCommentMode(unittest.TestCase):
    """62342's comment mode (keel, binnacle, personal-soc) reads the auto-review
    veto too: a SHIP comment cannot outvote a FIX BEFORE MERGE."""

    def test_fix_before_merge_beats_a_ship_comment(self):
        gh = FakeGitHub()
        gh.add_pr(comments=[verdict("Fable 5.2", HEAD, "SHIP"),
                            auto_review("FIX BEFORE MERGE", HEAD, cid=3)])
        d = ar.Gate(gh, REPO, APP_ID, arming=True).evaluate(1)
        self.assertEqual(d.conclusion, "failure")
        self.assertNotIn(("auto_merge", 1, True), gh.writes)

    def test_an_auto_review_ship_is_not_a_pass_in_comment_mode(self):
        gh = FakeGitHub()
        gh.add_pr(comments=[auto_review("SHIP", HEAD)])
        self.assertIsNone(ar.Gate(gh, REPO, APP_ID, arming=True).evaluate(1).conclusion)


class AC3TwoPullRequestsBothMerge(unittest.TestCase):
    """Two armed PRs in one repository. GitHub merges the first; the train
    merges main into the second; the platform carries its approval (same
    change); it merges. Nothing stalls BEHIND."""

    HEAD2 = "b2b2b2b2" + "3" * 32

    def setUp(self):
        gh = self.gh = FakeGitHub()
        gh.add_pr(1, HEAD, mergeable_state="clean", created_at="2026-11-25T09:00:00Z")
        gh.add_pr(2, self.HEAD2, files=[{"filename": "docs/two.md", "status": "added",
                                         "sha": "9" * 40}],
                  mergeable_state="clean", created_at="2026-11-25T09:30:00Z")
        anchor_run(gh, HEAD)
        anchor_run(gh, self.HEAD2)
        self.merged = []

        def update_branch(number, expected_head):
            gh.writes.append(("update_branch", number, expected_head))
            pr = gh.prs[number]
            assert pr["head"]["sha"] == expected_head
            # GitHub merges main into the branch: a new head, same change,
            # main's drift touches none of the PR's paths.
            gh.files[MERGED] = list(gh.files[expected_head])
            gh.bases[MERGED] = "base1"
            gh.drift[("base0", "base1")] = list(FILES_A)
            gh.commits[number].append(commit(MERGED, "Merge main", parents=2))
            pr["head"] = {**pr["head"], "sha": MERGED}
            pr["mergeable_state"] = "clean"
            return True

        gh.update_branch = update_branch

    def github_merges(self):
        """GitHub merges every armed PR whose required checks are green."""
        for n, pr in list(self.gh.prs.items()):
            if pr["state"] != "open" or not pr.get("auto_merge"):
                continue
            if pr["mergeable_state"] != "clean":
                continue
            runs = [r for r in self.gh.runs.get(pr["head"]["sha"], [])]
            ours = [r for r in runs if r["name"] == ar.CHECK_NAME]
            platform = [r for r in runs if r["name"] == ar.ANCHOR_CHECK
                        and r["app"]["id"] == PLATFORM]
            if ours and ours[-1].get("conclusion") == "success" and platform \
                    and platform[-1]["conclusion"] == "success":
                pr["state"] = "closed"
                self.merged.append(n)
                for other in self.gh.prs.values():
                    if other["state"] == "open":
                        other["mergeable_state"] = "behind"  # strict: main moved

    def platform_carries(self):
        """The platform stamps a train-updated head whose change is the same."""
        for pr in self.gh.prs.values():
            if pr["state"] == "open" and pr["head"]["sha"] == MERGED \
                    and not any(r["name"] == ar.ANCHOR_CHECK for r in self.gh.runs.get(MERGED, [])):
                anchor_run(self.gh, MERGED)

    def test_both_merge_without_a_behind_stall(self):
        g = anchor_gate(self.gh)
        for _ in range(6):  # six gate runs: on push, on comment, or the 30-minute schedule
            g.sweep()
            self.github_merges()
            self.platform_carries()
            if len(self.merged) == 2:
                break
        self.assertEqual(self.merged, [1, 2])
        self.assertEqual([w for w in self.gh.writes if w[0] == "update_branch"],
                         [("update_branch", 2, self.HEAD2)])

    def test_a_train_update_that_changes_the_pr_waits_for_a_new_approval(self):
        """main touched the PR's own file: the platform does not carry, so the
        updated head waits, and nothing merges it unreviewed."""
        g = anchor_gate(self.gh)
        g.sweep()
        self.github_merges()
        self.assertEqual(self.merged, [1])
        g.sweep()  # the train updates #2
        self.assertEqual(self.gh.prs[2]["head"]["sha"], MERGED)
        # No platform stamp on MERGED this time.
        for _ in range(3):
            g.sweep()
            self.github_merges()
        self.assertEqual(self.merged, [1])
        self.assertIsNone(our_run(self.gh, MERGED).get("conclusion"))
        self.assertNotIn(("auto_merge", 2, True), [w for w in self.gh.writes[-3:]])


if __name__ == "__main__":
    unittest.main(verbosity=1)
