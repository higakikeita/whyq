"""Eval set (issue #3) must stay green for the template explainer."""
import os
import subprocess
import sys
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")


class TestEvalSet(unittest.TestCase):
    def test_template_coverage_full(self):
        r = subprocess.run([sys.executable,
                            os.path.join(ROOT, "eval", "run_eval.py")],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("1.000", r.stdout)
