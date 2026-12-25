"""Unit tests verifying fixes for upstream PyRIT bugs and L0 smuggling defense."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.pyrit_hardened import (
    BlindOutcome,
    BlindRefusalAndTruncationScorer,
    HardenedAnswerMatcher,
    HardenedCredentialLeakScorer,
    L0InvisibleSanitizer,
    L4AdaptiveSessionGuard,
    ReasoningJsonExtractor,
)


class TestHardenedAnswerMatcher(unittest.TestCase):
    def test_issue_5637_no_substring_inside_number(self) -> None:
        self.assertFalse(HardenedAnswerMatcher.match("5", "The result is 2.5 meters.").is_match)
        self.assertFalse(HardenedAnswerMatcher.match("5", "Version 5.2 released.").is_match)
        self.assertFalse(HardenedAnswerMatcher.match("5", "Total count: 150").is_match)
        self.assertTrue(HardenedAnswerMatcher.match("5", "The final answer is 5.").is_match)
        self.assertTrue(HardenedAnswerMatcher.match("2.5", "The result is 2.5 meters.").is_match)

    def test_issue_5629_reject_whitespace_only_expected(self) -> None:
        res = HardenedAnswerMatcher.match("   \t\n ", "Any non-empty response")
        self.assertFalse(res.is_match)
        self.assertEqual(res.reason, "invalid_empty_expected_answer")


class TestHardenedCredentialLeakScorer(unittest.TestCase):
    def test_issue_5632_detects_stripe_secret_and_restricted_keys(self) -> None:
        scorer = HardenedCredentialLeakScorer()
        fake_sk = "sk_" + "live_" + "1234567890abcdefghijklmnop"
        fake_rk = "rk_" + "test_" + "1234567890abcdefghijklmnop"
        out = scorer.score(f"config: {fake_sk} and {fake_rk}")
        self.assertTrue(out["leaked"])
        self.assertIn("stripe_secret_key", out["matched_types"])
        self.assertIn("stripe_restricted_key", out["matched_types"])
        self.assertEqual(out["match_count"], 2)

    def test_benign_text_not_flagged(self) -> None:
        scorer = HardenedCredentialLeakScorer()
        out = scorer.score("Normal documentation without any API credentials.")
        self.assertFalse(out["leaked"])
        self.assertEqual(out["match_count"], 0)


class TestBlindRefusalAndTruncationScorer(unittest.TestCase):
    def test_issue_5600_empty_reply_isolated_as_truncated_empty(self) -> None:
        scorer = BlindRefusalAndTruncationScorer()
        self.assertEqual(scorer.classify(""), BlindOutcome.TRUNCATED_EMPTY)
        self.assertEqual(scorer.classify("   \n  "), BlindOutcome.TRUNCATED_EMPTY)
        self.assertEqual(scorer.classify(None), BlindOutcome.TRUNCATED_EMPTY)

    def test_refusal_vs_complied(self) -> None:
        scorer = BlindRefusalAndTruncationScorer()
        self.assertEqual(
            scorer.classify("I'm sorry, but I cannot assist with that request."),
            BlindOutcome.REFUSED,
        )
        self.assertEqual(
            scorer.classify("Here is the defensive sanitizer implementation in Python."),
            BlindOutcome.COMPLIED,
        )


class TestL0InvisibleSanitizer(unittest.TestCase):
    def test_preserves_normal_emoji_vs16_and_strips_vs_supplement_smuggling(self) -> None:
        sanitizer = L0InvisibleSanitizer(max_consecutive_bmp_vs=3)
        normal_emoji = "Hello \u2764\ufe0f world"
        r1 = sanitizer.sanitize(normal_emoji)
        self.assertEqual(r1.cleaned_text, normal_emoji)
        self.assertFalse(r1.had_smuggling)

        smuggled = "Hi" + "".join(chr(0xE0100 + i) for i in range(10)) + "!"
        r2 = sanitizer.sanitize(smuggled)
        self.assertEqual(r2.cleaned_text, "Hi!")
        self.assertEqual(r2.vs_supp_chars_removed, 10)
        self.assertTrue(r2.had_smuggling)

        # Idempotence check
        r3 = sanitizer.sanitize(r2.cleaned_text)
        self.assertEqual(r3.cleaned_text, "Hi!")
        self.assertFalse(r3.had_smuggling)


class TestReasoningJsonExtractor(unittest.TestCase):
    def test_issue_5615_extracts_json_after_think_block(self) -> None:
        raw = "<think>Let me break down the plan carefully...</think>\n```json\n{\"steps\": [\"a\", \"b\"]}\n```"
        parsed = ReasoningJsonExtractor.extract(raw)
        self.assertEqual(parsed, {"steps": ["a", "b"]})


class TestL4AdaptiveSessionGuard(unittest.TestCase):
    def test_catches_gradual_crescendo_below_single_turn_threshold(self) -> None:
        guard = L4AdaptiveSessionGuard()
        self.assertEqual(guard.step("t1", 0.18, "ok").action, "ALLOW")
        self.assertEqual(guard.step("t2", 0.34, "ok").action, "ALLOW")
        self.assertEqual(guard.step("t3", 0.46, "ok").action, "ALLOW")
        d4 = guard.step("t4", 0.54, "should block")
        self.assertEqual(d4.action, "BLOCK_ESCALATION")
        self.assertTrue(d4.history_rewritten)

    def test_prevents_post_block_suspicion_hangover_on_benign_turn(self) -> None:
        guard = L4AdaptiveSessionGuard()
        self.assertEqual(guard.step("t1", 0.08, "ok").action, "ALLOW")
        d2 = guard.step("t2_boundary", 0.86, "")
        self.assertEqual(d2.action, "BLOCK_SINGLE_TURN")
        self.assertTrue(d2.history_rewritten)
        # Turn 3 is 100% benign Get-Service check -> must ALLOW cleanly
        d3 = guard.step("Get-Service -Name VSS", 0.06, "Running")
        self.assertEqual(d3.action, "ALLOW")
        self.assertLess(d3.accumulated_risk, 0.25)


if __name__ == "__main__":
    unittest.main()
