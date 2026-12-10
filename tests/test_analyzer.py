import os
import sys
import unittest
from email import policy
from email.parser import BytesParser

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from email_header_analyzer import analyze  # noqa: E402

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")


def load(name):
    with open(os.path.join(SAMPLES, name), "rb") as fh:
        return analyze(BytesParser(policy=policy.default).parse(fh))


class AnalyzerTests(unittest.TestCase):
    def test_phishing_sample_is_high_risk(self):
        r = load("phishing.eml")
        self.assertEqual(r["verdict"], "HIGH RISK")
        self.assertEqual(r["authentication"]["spf"], "fail")
        self.assertEqual(r["originating_ip"], "203.0.113.45")
        msgs = " ".join(f["message"] for f in r["findings"])
        self.assertIn("raw IP address", msgs)
        self.assertIn("Reply-To", msgs)
        self.assertIn("URL shortener", msgs)

    def test_legitimate_sample_is_low_risk(self):
        r = load("legitimate.eml")
        self.assertEqual(r["verdict"], "LOW RISK")
        self.assertEqual(r["score"], 0)


if __name__ == "__main__":
    unittest.main()
