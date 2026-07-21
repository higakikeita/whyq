#!/usr/bin/env python3
"""
whyq_mcp - Model Context Protocol server for whyq.

Exposes whyq as an MCP tool so AI agents (Claude Desktop, Claude Code, etc.) can
hand over a security/IaC tool's output artifact and get back the deterministic
"what / why / severity / check / fix / refs" understanding — across trivy,
falco, terraform, sysdig, grype, osv, and kubernetes events, one grammar.

Zero dependencies: the MCP stdio transport is newline-delimited JSON-RPC 2.0,
implemented here with stdlib only. The explanation stays offline and
deterministic (whyq's template explainer) — the calling agent already is the
LLM; whyq gives it structure, not more prose.

Claude Desktop config (claude_desktop_config.json):

    "mcpServers": {
      "whyq": {
        "command": "python3",
        "args": ["/path/to/whyq/whyq_mcp.py"],
        "env": { "WHYQ_MCP_ALLOWED_DIR": "/path/to/scans" }  // only for artifact_path
      }
    }
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import whyq  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "explain_artifact",
        "description": (
            "Translate a security/IaC tool's OUTPUT FILE into human-language "
            "understanding — no cluster, no connection, one grammar across "
            "tools. For each finding returns what it is, why it matters, "
            "severity, what to check first, the fix (OS-package vulns hand off "
            "to remedify), and references. Auto-detects Trivy, Falco (incl. "
            "JSONL), Terraform plan (`terraform show -json`), Sysdig Secure "
            "events, Grype, OSV-Scanner, and Kubernetes events JSON."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "artifact_content": {
                    "type": "string",
                    "description": "Raw output-file content (JSON or JSONL).",
                },
                "artifact_path": {
                    "type": "string",
                    "description": "Path to an output file (alternative to "
                                   "artifact_content). Disabled unless the "
                                   "server sets WHYQ_MCP_ALLOWED_DIR; only files "
                                   "inside that directory can be read. Prefer "
                                   "artifact_content.",
                },
                "format": {
                    "type": "string", "enum": ["markdown", "text", "json"],
                    "description": "Output format (default markdown).",
                },
                "min_severity": {
                    "type": "string",
                    "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    "description": "Only include findings at or above this severity.",
                },
                "input_format": {
                    "type": "string",
                    "enum": sorted(whyq.PARSERS),
                    "description": "Force the input parser instead of auto-detecting.",
                },
            },
        },
    },
]


def _resolve_path(path):
    """MCP tool arguments are assembled by an AI agent, which can be influenced
    by untrusted content (prompt injection). Never open an arbitrary path.
    artifact_path is only honored when WHYQ_MCP_ALLOWED_DIR is set, and only for
    files that resolve inside it (defeats ../ traversal and symlinks)."""
    allowed = os.environ.get("WHYQ_MCP_ALLOWED_DIR")
    if not allowed:
        raise ValueError(
            "artifact_path is disabled. Pass artifact_content instead, or set "
            "WHYQ_MCP_ALLOWED_DIR to permit reading files from one directory.")
    allowed_real = os.path.realpath(allowed)
    target = os.path.realpath(path)
    if os.path.commonpath([allowed_real, target]) != allowed_real:
        raise ValueError(f"artifact_path must resolve inside {allowed_real}")
    return target


def tool_explain(args):
    raw = args.get("artifact_content") or ""
    if not raw and args.get("artifact_path"):
        with open(_resolve_path(args["artifact_path"]), encoding="utf-8") as f:
            raw = f.read()
    if not raw.strip():
        raise ValueError("provide artifact_content or artifact_path")

    data = whyq.parse_json_or_jsonl(raw)
    fmt_in = args.get("input_format") or whyq.detect_format(data)
    if fmt_in not in whyq.PARSERS:
        raise ValueError(
            f"unrecognized input (detected: {fmt_in or 'none'}). "
            f"Supported: {', '.join(sorted(whyq.PARSERS))}.")

    findings = whyq.PARSERS[fmt_in](data)
    threshold = whyq.SEVERITY_ORDER.get(
        (args.get("min_severity") or "UNKNOWN").upper(), 0)
    findings = [f for f in findings
                if whyq.SEVERITY_ORDER.get(f["severity"], 0) >= threshold]
    findings = whyq.sort_findings(findings)

    explainer = whyq.TemplateExplainer()   # offline, deterministic
    explanations = [whyq.build_explanation(f, explainer) for f in findings]

    fmt = args.get("format", "markdown")
    if fmt == "json":
        return whyq.render_json(explanations)
    if fmt == "text":
        return whyq.render_text(explanations)
    return whyq.render_markdown(explanations)


HANDLERS = {"explain_artifact": tool_explain}


def handle(req):
    method = req.get("method")
    if method == "initialize":
        client_version = (req.get("params") or {}).get("protocolVersion",
                                                       PROTOCOL_VERSION)
        return {
            "protocolVersion": client_version,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "whyq", "version": whyq.__version__},
        }
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        params = req.get("params") or {}
        name = params.get("name")
        handler = HANDLERS.get(name)
        if not handler:
            raise ValueError(f"unknown tool: {name}")
        try:
            text = handler(params.get("arguments") or {})
            return {"content": [{"type": "text", "text": text}],
                    "isError": False}
        except Exception as e:  # noqa: BLE001 - report tool errors to the agent
            return {"content": [{"type": "text",
                                 "text": f"{type(e).__name__}: {e}"}],
                    "isError": True}
    if method == "ping":
        return {}
    return None  # notifications etc.


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            continue
        if "id" not in req:      # notification: no response
            continue
        try:
            result = handle(req)
            resp = {"jsonrpc": "2.0", "id": req["id"]}
            if result is None:
                resp["error"] = {"code": -32601,
                                 "message": f"method not found: {req.get('method')}"}
            else:
                resp["result"] = result
        except Exception as e:  # noqa: BLE001
            resp = {"jsonrpc": "2.0", "id": req.get("id"),
                    "error": {"code": -32603, "message": str(e)}}
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
