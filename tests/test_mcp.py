"""Tests for the whyq MCP server (whyq_mcp.py).

Exercises the JSON-RPC handlers directly — no subprocess needed — plus the
prompt-injection guard on artifact_path.
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import whyq          # noqa: E402
import whyq_mcp      # noqa: E402

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")


def read_example(name):
    with open(os.path.join(EXAMPLES, name), encoding="utf-8") as f:
        return f.read()


class TestProtocol(unittest.TestCase):
    def test_initialize_reports_server(self):
        r = whyq_mcp.handle({"method": "initialize", "params": {}})
        self.assertEqual(r["serverInfo"]["name"], "whyq")
        self.assertEqual(r["serverInfo"]["version"], whyq.__version__)

    def test_tools_list(self):
        r = whyq_mcp.handle({"method": "tools/list"})
        names = [t["name"] for t in r["tools"]]
        self.assertEqual(names, ["explain_artifact"])
        # every supported parser is advertised as an input_format enum value
        enum = r["tools"][0]["inputSchema"]["properties"]["input_format"]["enum"]
        self.assertEqual(set(enum), set(whyq.PARSERS))

    def test_unknown_method_returns_none(self):
        self.assertIsNone(whyq_mcp.handle({"method": "resources/list"}))


class TestExplainTool(unittest.TestCase):
    def _call(self, args):
        return whyq_mcp.handle(
            {"method": "tools/call",
             "params": {"name": "explain_artifact", "arguments": args}})

    def test_explains_trivy_content_markdown(self):
        r = self._call({"artifact_content": read_example("trivy.json")})
        self.assertFalse(r["isError"])
        self.assertIn("# whyq —", r["content"][0]["text"])

    def test_json_format_is_valid_and_parseable(self):
        r = self._call({"artifact_content": read_example("terraform-plan.json"),
                        "format": "json"})
        payload = json.loads(r["content"][0]["text"])
        self.assertEqual(payload["whyq_version"], whyq.__version__)

    def test_autodetects_across_tools(self):
        for name in ("falco.json", "sysdig-events.json", "k8s-events.json",
                     "grype.json", "osv-scanner.json"):
            r = self._call({"artifact_content": read_example(name),
                            "format": "text"})
            self.assertFalse(r["isError"], name)

    def test_min_severity_filter(self):
        r = self._call({"artifact_content": read_example("trivy.json"),
                        "min_severity": "CRITICAL", "format": "json"})
        payload = json.loads(r["content"][0]["text"])
        self.assertTrue(all(e["severity"] == "CRITICAL"
                            for e in payload["explanations"]))

    def test_missing_input_is_error(self):
        r = self._call({})
        self.assertTrue(r["isError"])

    def test_artifact_path_disabled_without_allowed_dir(self):
        os.environ.pop("WHYQ_MCP_ALLOWED_DIR", None)
        r = self._call({"artifact_path": os.path.join(EXAMPLES, "trivy.json")})
        self.assertTrue(r["isError"])
        self.assertIn("disabled", r["content"][0]["text"])

    def test_artifact_path_traversal_blocked(self):
        os.environ["WHYQ_MCP_ALLOWED_DIR"] = EXAMPLES
        try:
            r = self._call({"artifact_path": os.path.join(EXAMPLES, "..", "whyq.py")})
            self.assertTrue(r["isError"])
            self.assertIn("must resolve inside", r["content"][0]["text"])
        finally:
            os.environ.pop("WHYQ_MCP_ALLOWED_DIR", None)

    def test_artifact_path_allowed_inside_dir(self):
        os.environ["WHYQ_MCP_ALLOWED_DIR"] = EXAMPLES
        try:
            r = self._call({"artifact_path": os.path.join(EXAMPLES, "trivy.json"),
                            "format": "text"})
            self.assertFalse(r["isError"])
        finally:
            os.environ.pop("WHYQ_MCP_ALLOWED_DIR", None)


if __name__ == "__main__":
    unittest.main()
