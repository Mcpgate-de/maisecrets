"""tests/_tokens.py: a random provider token for a test is one that the detector finds whole with its rule (#138)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _isolate  # noqa: E402,F401  first: no client environment, a temp home and temp dir
import _tokens  # noqa: E402
from maisecrets import detect  # noqa: E402

GL = "glp" + "at-"
GOOD = "Q7rT2vX9kM4nP8sW3yZ6"


def _bodies(*values):
    it = iter(values)
    return lambda n: next(it)


class ProviderTokenTests(unittest.TestCase):
    def test_a_body_the_detector_drops_is_drawn_again(self):
        # a placeholder word at the end: the detector drops the bare token
        self.assertFalse(_tokens.found_whole(GL + "Q7rT2vX9kM4nP8sWfake", "gitlab-pat"), "premise")
        self.assertEqual(_tokens.provider_token(GL, 20, "gitlab-pat", _bodies("Q7rT2vX9kM4nP8sWfake", GOOD)),
                         GL + GOOD)

    def test_a_token_the_rule_finds_only_in_part_is_drawn_again(self):
        part = GOOD + "-x.y"
        self.assertNotIn(GL + part, [m.value for m in detect.scan(GL + part)], "premise")
        self.assertEqual(_tokens.provider_token(GL, 20, "gitlab-pat", _bodies(part, GOOD)), GL + GOOD)

    def test_a_detector_that_drops_most_tokens_fails_the_draw(self):
        # three draws, not a hundred: a cap of 100 passes a detector that loses nine tokens of ten
        drawn = []

        def dropped(n):
            drawn.append(n)
            return "Q7rT2vX9kM4nP8sWfake"
        with self.assertRaisesRegex(AssertionError, "finds no bare"):
            _tokens.provider_token(GL, 20, "gitlab-pat", dropped)
        self.assertEqual(len(drawn), 3)
        with self.assertRaisesRegex(AssertionError, "finds no bare"):
            _tokens.split_github_pat((18, 18), lambda n: "Q7rT2vX9kM4nP8fake"[:n])

    def test_a_token_of_another_rule_is_no_token_of_this_rule(self):
        self.assertTrue(_tokens.found_whole(GL + GOOD, "gitlab-pat"), "premise")
        with self.assertRaisesRegex(AssertionError, "finds no bare"):
            _tokens.provider_token(GL, 20, "github-pat", lambda n: GOOD)

    def test_split_parts_that_join_to_a_dropped_token_are_drawn_again(self):
        good = ("Q7rT2vX9kM4nP8sW3y", "Z6aB2cD4eF6gH8jK1m")
        self.assertFalse(_tokens.found_whole("gh" + "p_" + good[0] + "Z6aB2cD4eF6gH8fake", "github-pat"), "premise")
        parts = _tokens.split_github_pat((18, 18), _bodies(good[0], "Z6aB2cD4eF6gH8fake", *good))
        self.assertEqual(parts, ["gh" + "p_" + good[0], good[1]])

    def test_a_split_token_joins_to_a_token_the_detector_finds(self):
        head, tail = _tokens.split_github_pat((18, 18))
        self.assertEqual((len(head), len(tail)), (22, 18))
        self.assertTrue(_tokens.found_whole(head + tail, "github-pat"))
        self.assertTrue(_tokens.found_whole(_tokens.gitlab_pat(), "gitlab-pat"))


if __name__ == "__main__":
    unittest.main()
