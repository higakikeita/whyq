# whyq

[![CI](https://github.com/higakikeita/whyq/actions/workflows/ci.yml/badge.svg)](https://github.com/higakikeita/whyq/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)
[![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](whyq.py)
[![PyPI](https://img.shields.io/pypi/v/whyq.svg)](https://pypi.org/project/whyq/)

> **WhyQ explains the reason.** なぜその変化や脆弱性が問題なのか、なぜその修正なのかを、人間が納得できる形で説明する。
>
> You already ran the scanner — whyq explains the file it left behind, offline, one grammar across every tool.

`whyq explain <file>` reads a security/IaC tool's **output file** — Trivy, Falco, Terraform plans, Sysdig Secure events, Grype, OSV-Scanner, Kubernetes events, AWS CloudTrail, gitleaks, and Checkov today — and returns six things for every finding:

| 何が (what) | なぜ (why) | 危険度 (severity) | まず確認 (check) | 修正 (fix) | 参考 (refs) |
|---|---|---|---|---|---|

```bash
$ trivy image --format json -o scan.json app:latest
$ whyq explain scan.json
```

```
■ openssl: possible denial of service in X.509 name checks  [HIGH]  (CVE-2024-6119)
  何が:   libssl3 — vulnerability
  なぜ:   A known vulnerability affects libssl3 3.0.2-0ubuntu1.15. A fixed version
          (3.0.2-0ubuntu1.18) is available, so this is actionable now.
  確認:   Confirm libssl3 is actually reachable in your runtime path, and check
          whether the installed version is really in use.
  修正:   remedify <scan.json>   (remediation is remedify's decision)
  参考:   https://avd.aquasec.com/nvd/cve-2024-6119
```

## Where whyq sits: proof → decision → **explanation**

whyq is the *explanation* layer of a three-part story. Each tool owns one verb:

```
proof of change ──►  remediation decision ──►  explanation of the reason
(tfdrift-falco)      (remedify)               (whyq)
what changed,        what to fix,             why it matters,
with evidence        deterministically        why this fix,
                                              what to check,
                                              what is still unknown
```

- **[tfdrift-falco](https://github.com/higakikeita/tfdrift-falco)** proves the change: declared state, observed state, and runtime events, tied together as reconstructable evidence.
- **[remedify](https://github.com/higakikeita/remedify)** decides the fix: the exact, OS-specific remediation plan — and verifies afterwards whether the finding actually closed.
- **whyq** explains the reason: why a change or vulnerability is a problem, and why the chosen fix is the fix, in a form a human can accept or challenge.

### What whyq deliberately does not do

- **No new detection.** Scanners and tfdrift-falco detect; whyq reads the artifact they left behind.
- **No severity re-judgement.** Severity is quoted from the input, not recomputed here. Prioritization belongs to the detection/decision side.
- **No fix commands.** The `修正` field hands vulnerabilities off to remedify and states an acceptance condition for everything else. remedify owns vuln→fix, including post-fix verification — whyq explains any residual findings that verification leaves behind.
- **No parser land-grab.** Ten input formats are enough to prove the grammar. New parsers are frozen unless they deepen the explanation; depth of *why* (impact, preconditions, what remains unknown) is the metric now, not tool count.

Severity is quoted, not re-judged: JSON carries `severity_raw` and `severity_source` (`input` / `derived` / `absent`). Derived values (terraform action, k8s reason, CloudTrail risk, committed secret) are marked `(derived)` in text output, and a missing severity is `UNKNOWN`, never an invented default.

Every claim in an explanation must trace back to a fact in the input artifact. What the artifact cannot establish, whyq says is unknown — it does not fill the gap with plausible prose. The deterministic half (parse, quoted severity, hand-off, references) never touches the LLM; only the prose is model-generated, and only when you opt in.

## Why not k8sgpt / HolmesGPT?

The space isn't empty, but the wedge is real and narrow:

- **k8sgpt** reads a **live Kubernetes cluster**. It can't read a file you already have.
- **HolmesGPT** **connects** to your alert sources and investigates autonomously — a heavy agent.
- **whyq** reads the **artifact already sitting on your disk**. No cluster, no connection, no SaaS — and **one grammar across tools** (trivy → falco → plan JSON → …), not a single domain.

"Light / local / no-SaaS / brew" is not the flag here — k8sgpt already owns that. whyq's flag is one thing: **artifact translator, cross-tool.**

## Quick start

```bash
pip install whyq
whyq explain scan.json

# or zero-install (stdlib only, no dependencies)
git clone https://github.com/higakikeita/whyq && cd whyq
python3 whyq.py explain examples/trivy.json

# markdown to paste into an issue / PR / Slack
whyq explain scan.json --format markdown

# machine-readable (remedify-ready / CI)
whyq explain scan.json --format json
whyq explain scan.json --min-severity HIGH
```

## LLM: BYO-key, and honest about it

Turning a finding into good prose (`なぜ` / `まず確認`) benefits from an LLM — so whyq will **not** claim "no SaaS" unconditionally. Instead:

- **Default is offline.** With no flag, whyq uses deterministic templates. **Nothing leaves your machine.**
- **Opt in explicitly** with your own key/model — data goes only where you point it:

```bash
whyq explain scan.json --llm anthropic          # uses $ANTHROPIC_API_KEY
whyq explain scan.json --llm ollama:llama3.2     # fully local, no key
```

The deterministic half — parse, quoted severity, hand-off, references — never touches the LLM and is regression-tested. Only the prose is model-generated. That keeps the audit trail intact ("the deterministic tool computes, the AI explains").

## Use it from an AI agent (MCP)

whyq ships an MCP server (`whyq_mcp.py`, zero dependencies) so an agent — Claude
Desktop, Claude Code — can hand over an artifact and get the structured
understanding back. The agent is the LLM; whyq gives it the deterministic
what/why/severity/check/fix/refs, offline.

```json
{
  "mcpServers": {
    "whyq": {
      "command": "python3",
      "args": ["/path/to/whyq/whyq_mcp.py"]
    }
  }
}
```

One tool, `explain_artifact`: pass `artifact_content` (JSON/JSONL) and optionally
`format` / `min_severity`. Reading by `artifact_path` is off unless you set
`WHYQ_MCP_ALLOWED_DIR`, and then only for files inside it (prompt-injection guard).

## Supported inputs

| Tool | Status |
|---|---|
| Trivy JSON (vulnerabilities · misconfigurations · secrets) | ✅ |
| Falco JSON / JSONL (runtime events; MITRE ATT&CK tags → refs) | ✅ |
| Terraform plan JSON (`terraform show -json`: create/update/delete/replace + drift) | ✅ |
| Sysdig Secure events (events feed; runtime detections) | ✅ |
| Grype JSON (`grype -o json`) | ✅ |
| OSV-Scanner JSON (`osv-scanner --format json`) | ✅ |
| Kubernetes events (`kubectl get events -o json`) | ✅ |
| AWS CloudTrail (`{"Records": […]}`; sensitive/root/denied calls escalate) | ✅ |
| gitleaks (`gitleaks detect -f json`; committed secrets) | ✅ |
| Checkov (`checkov -o json`; failed IaC checks) | ✅ |

A scan finding and a runtime event — two different tools, two different domains — land in the **same normalized shape** and flow through the **same six-field output**. That is the cross-tool wedge, not a slogan:

```bash
whyq explain trivy.json           # vulnerabilities & misconfig
whyq explain falco.json           # runtime events (JSONL, as Falco writes it)
terraform show -json plan.tfplan | whyq explain -   # what will change, and what's dangerous
```

Adding a format is a parser plus a detector — the normalized finding and every output path stay the same.

## Development

```bash
python3 -m unittest discover tests -v
python3 eval/run_eval.py   # explanation-quality set (16 cases, offline)
```

The deterministic core is pinned by regression tests; the LLM layer is mocked. See [`tests/`](tests/).

## License

MIT — see [LICENSE](LICENSE).
