import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from analyzer import analyze, generate_password, find_patterns


class TestAnalyzer(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(analyze("").rating, "Very Weak")

    def test_common_password(self):
        r = analyze("password")
        self.assertEqual(r.rating, "Very Weak")
        self.assertTrue(any("common" in i.lower() for i in r.issues))

    def test_leetspeak_common(self):
        self.assertEqual(analyze("P@ssw0rd").rating, "Very Weak")

    def test_common_base_with_suffix(self):
        self.assertIn(analyze("P@ssw0rd2024").rating, ("Very Weak", "Weak"))

    def test_patterns_detected(self):
        _, runs = find_patterns("abc111qwe")
        self.assertEqual({k for _, _, k in runs}, {"sequence", "repeat", "keyboard"})

    def test_long_random_is_strong(self):
        self.assertIn(analyze("k7#Vq!9zLm2@Xw4p").rating, ("Strong", "Very Strong"))

    def test_longer_is_stronger(self):
        self.assertGreater(analyze("tR8!mQz2vL").entropy_bits,
                           analyze("tR8!mQz").entropy_bits)

    def test_short_capped(self):
        self.assertLessEqual(analyze("aB3$x").score, 20)

    def test_generator(self):
        pw = generate_password(20)
        self.assertEqual(len(pw), 20)
        self.assertTrue(any(c.isupper() for c in pw) and any(c.isdigit() for c in pw))
        self.assertIn(analyze(pw).rating, ("Strong", "Very Strong"))


if __name__ == "__main__":
    unittest.main()
