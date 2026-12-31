# Changelog

## [Unreleased]

## [0.2.0] - 2026-12-29

### Added
- Explanation-quality eval set (`eval/cases.json`, 16 cases — one representative
  per parser plus branch cases) and runner (`eval/run_eval.py`): scores why/check elements,
  fix hand-off type, severity provenance, and absence of invented
  commands. Template explainer is pinned at full coverage by tests;
  `--llm` scores LLM prose on the same cases.

### Changed
- Role redefinition: whyq explains the reason; tfdrift-falco proves the
  change, remedify decides (and verifies) the fix. The `修正` field is now
  a hand-off (`delegate: remedify` for all vulnerabilities) or an
  acceptance condition — whyq no longer emits its own fix commands
  (app-dependency pin, `terraform apply`).
- Severity provenance: `severity_raw` / `severity_source`
  (input / derived / absent) in JSON; derived values marked `(derived)`
  in text/markdown; missing severity (e.g. Checkov) is `UNKNOWN`
  instead of an invented `MEDIUM` default.

### Added
- Terraform plan parser (`terraform show -json`): translates a noisy plan into
  what will actually happen and which parts are dangerous. Actions map to
  severity (create=LOW, update=MEDIUM, delete/replace=HIGH), `resource_drift`
  surfaces out-of-band changes (the tfdrift tie-in), and destructive changes get
  a cautious fix (no blind `terraform apply`). Third tool, same normalized shape.
- Sysdig Secure events parser (events feed / single event / list): a Sysdig
  runtime detection is the same *kind* of thing as a Falco alert, so it lands in
  the shared `runtime_event` finding and reuses the same explanation path — only
  `tool` differs. Numeric severity (0-7) maps to whyq's scale, labels
  (process/container/kubernetes) and MITRE TTPs are extracted. Tolerant of label
  key variation across sources.
- Grype (`grype -o json`) and OSV-Scanner (`osv-scanner --format json`) parsers:
  both are vulnerability scanners, so they share Trivy's `vulnerability` finding
  and the same remedify hand-off. Each match is flagged OS-package (delegates to
  remedify) vs app-dependency (both hand off to remedify; see Changed above).
- Kubernetes events parser (`kubectl get events -o json`): translates the
  cluster's own event stream. Event type + reason drive severity, and known-bad
  reasons (BackOff, OOMKilling, FailedScheduling, …) escalate to HIGH with a
  reason-specific hint. Tolerant of kubectl omitting per-item `kind` in a List.

- AWS CloudTrail parser (`{"Records": [...]}` or a single event): translates an
  API call into "who did what, where, and is it worth a look." Root usage and
  sensitive/destructive calls (StopLogging, DeleteTrail, CreateAccessKey, …) go
  HIGH; denied calls (AccessDenied/UnauthorizedOperation) are MEDIUM; read-only
  stays LOW. New `audit_event` finding kind.

- gitleaks parser (`gitleaks detect -f json`): committed secrets, reusing the
  `secret` finding — subject is the file, line/commit/author in extra, fix is
  rotate-then-purge-history.
- Checkov parser (`checkov -o json`): failed IaC checks, reusing the
  `misconfiguration` finding. Only `failed_checks` become findings; the
  `guideline` URL becomes the reference; missing severity is UNKNOWN
  (see Changed above).
  Accepts a single framework result or a list of them.

With this, whyq spans ten tools across scan / runtime / IaC / cluster /
cloud-audit / secrets — all through one normalized finding and one six-field
output. New tools mostly reuse existing finding kinds (secret, misconfiguration,
vulnerability), which is the point: the grammar holds.

- MCP server (`whyq_mcp.py`, zero dependencies): exposes one tool
  `explain_artifact` over newline-delimited JSON-RPC 2.0 stdio, so an AI agent
  can hand over an artifact and get the deterministic understanding back
  (offline template explainer). `artifact_path` is gated behind
  `WHYQ_MCP_ALLOWED_DIR` with a path-traversal guard.

### Changed
- New `--format markdown` (alias `md`): GitHub-flavored output with a
  severity-summary header and one section per finding — paste straight into an
  issue, PR, or Slack. `text` and `json` unchanged.
- Improved the BYO-key LLM prompt: it now grounds the model in the finding's
  concrete facts (installed/fixed versions, Terraform action + changed fields,
  runtime output, k8s reason, …) and explicitly forbids inventing specifics, so
  the prose is about *this* finding instead of generic. Deterministic fields
  still never touch the model; template fallback is unchanged.

## [0.1.0] - 2026-07-20

First release — the understanding layer, thin but real: two tools, one grammar.

### Added
- `whyq explain <file>` — the understanding layer of detect → understand → fix.
- Trivy JSON parser (vulnerabilities, misconfigurations, secrets) with format
  auto-detection.
- Falco parser (runtime events) — accepts a single event, an array, or the
  newline-delimited JSONL Falco writes to disk; Falco priorities map to the
  shared severity scale and MITRE ATT&CK tags become reference links. Proves
  the cross-tool wedge: a scan finding and a runtime event share one
  normalized shape and one six-field output.
- Six-field output (何が/なぜ/危険度/確認/修正/参考) in human text and
  machine-readable JSON (`--format json`), shaped for remedify to consume.
- Deterministic core (parse / severity / fix / refs) separated from an
  opt-in, BYO-key LLM layer (`--llm anthropic|ollama`); offline templates by
  default so nothing leaves the machine.
- remedify hand-off for OS-package vulnerabilities (no re-implementation of
  distro-aware remediation).
- Regression tests for the deterministic half; CI on Python 3.9 & 3.12 with
  least-privilege permissions.
