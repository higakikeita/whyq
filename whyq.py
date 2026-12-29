#!/usr/bin/env python3
"""
whyq - Translate any security/IaC tool's OUTPUT FILE into human language.

    "k8sgpt reads your cluster. Holmes connects to your alerts.
     whyq reads the file already sitting on your disk."

You already ran the scanner. You have a trivy.json / falco.json / plan.json.
whyq explains it — offline, no cluster, no connection, one grammar across tools:

    what        何が       — what the finding actually is
    why         なぜ       — why it matters (LLM or template)
    severity    危険度     — quoted from the input where it has one
                             (severity_source says input / derived / absent)
    check       まず確認   — what to verify first (LLM or template)
    fix         修正       — hand-off or acceptance condition, never a
                             fix command whyq invented (vulns -> remedify)
    refs        参考URL    — authoritative advisories

Usage:
    whyq explain scan.json                     # human report (default)
    whyq explain scan.json --format markdown   # paste into an issue / PR / Slack
    whyq explain scan.json --format json       # machine-readable (remedify can eat this)
    whyq explain scan.json --min-severity HIGH

Design (mirrors remedify's "deterministic tool computes, AI explains"):
  parser (per format) -> normalized Finding -> output builder.
  The deterministic half (parse / severity / fix / refs) is regression-tested.
  The human-language half (why / check) is an LLM layer that is OFF by default:
  with no key it falls back to templates, so whyq runs fully offline and nothing
  leaves your machine unless you opt in with --llm.

Stdlib only. No dependencies.
"""

import argparse
import json
import os
import sys

__version__ = "0.1.0"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


# ---------------------------------------------------------------------------
# Normalized finding
# ---------------------------------------------------------------------------
# Every parser, whatever the source tool, lands here. This single shape is the
# "one grammar across tools" — add a parser, not a new output path.

def finding(tool, kind, ident, title, severity, subject,
            installed=None, fixed=None, refs=None, extra=None,
            severity_source="input"):
    # Role split (2026-12-29): whyq explains, it does not re-judge severity.
    # severity_source records provenance so a derived value (terraform
    # action, k8s reason, cloudtrail risk, committed secret) is never
    # mistaken for the source tool's own judgement, and an absent one is
    # UNKNOWN rather than an invented default.
    if not severity:
        severity_source = "absent"
    return {
        "tool": tool,            # source tool: "trivy", "falco", ...
        "kind": kind,            # "vulnerability" | "misconfiguration" | "secret"
        "id": ident,             # CVE-... / rule id / check id
        "title": title or "",
        "severity": normalize_severity(severity),
        "severity_raw": None if severity is None else str(severity),
        "severity_source": severity_source,  # input | derived | absent
        "subject": subject,      # package name / resource / file — what it's about
        "installed": installed,  # current version (vuln only)
        "fixed": fixed,          # fixed version (vuln only)
        "refs": refs or [],
        "extra": extra or {},
    }


def normalize_severity(sev):
    if not sev:
        return "UNKNOWN"
    s = str(sev).upper()
    # Trivy misconfig uses CRITICAL/HIGH/... already; other tools' scales are
    # mapped here. Falco priorities: Emergency>Alert>Critical>Error>Warning>
    # Notice>Informational>Debug.
    aliases = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW", "NONE": "LOW",
               "EMERGENCY": "CRITICAL", "ALERT": "CRITICAL",
               "NOTICE": "LOW", "INFORMATIONAL": "LOW", "DEBUG": "LOW"}
    s = aliases.get(s, s)
    return s if s in SEVERITY_ORDER else "UNKNOWN"


# ---------------------------------------------------------------------------
# Format detection
# ---------------------------------------------------------------------------
# Auto-detect the source tool from the file's shape (remedify's philosophy:
# you shouldn't have to tell the tool what it's already holding). Adding a
# format means adding a detector + a parser; nothing else changes.

def detect_format(data):
    if isinstance(data, dict):
        # Trivy: {"Results": [...], "SchemaVersion": N} / ArtifactName
        if "Results" in data and ("SchemaVersion" in data or "ArtifactName" in data):
            return "trivy"
        if "Results" in data and isinstance(data["Results"], list):
            return "trivy"
        # Grype: {"matches": [...], "source"/"distro"/"descriptor"}
        if isinstance(data.get("matches"), list):
            return "grype"
        # OSV-Scanner: {"results": [{"packages": [...]}]}
        res = data.get("results")
        if (isinstance(res, list) and res and isinstance(res[0], dict)
                and "packages" in res[0]):
            return "osv"
        # Checkov: {"check_type": ..., "results": {"failed_checks": [...]}}
        if _looks_checkov(data):
            return "checkov"
        # Kubernetes events: `kubectl get events -o json` (List) or single Event
        if data.get("kind") == "Event":
            return "k8s"
        if (data.get("kind") in ("List", "EventList")
                and isinstance(data.get("items"), list) and data["items"]
                and _looks_k8s_event(data["items"][0])):
            return "k8s"
        # CloudTrail: {"Records": [ {eventSource, eventName, ...} ]}
        recs = data.get("Records")
        if (isinstance(recs, list) and recs and isinstance(recs[0], dict)
                and _looks_cloudtrail(recs[0])):
            return "cloudtrail"
        if _looks_cloudtrail(data):              # single CloudTrail event
            return "cloudtrail"
        # Terraform plan: `terraform show -json <plan>`
        if "terraform_version" in data and "format_version" in data:
            return "terraform"
        if isinstance(data.get("resource_changes"), list):
            return "terraform"
        # Sysdig Secure events feed: {"data": [ {event}, ... ]}
        if (isinstance(data.get("data"), list) and data["data"]
                and _looks_sysdig(data["data"][0])):
            return "sysdig"
        if _looks_sysdig(data):                    # single Sysdig secure event
            return "sysdig"
        # Falco single event: {"rule": ..., "priority": ..., "output": ...}
        if _looks_falco(data):
            return "falco"
    if isinstance(data, list) and data:
        first = data[0]
        if isinstance(first, dict) and _looks_gitleaks(first):
            return "gitleaks"
        if isinstance(first, dict) and _looks_checkov(first):
            return "checkov"
        if isinstance(first, dict) and _looks_sysdig(first):
            return "sysdig"
        # Falco JSONL / array of events
        if isinstance(first, dict) and _looks_falco(first):
            return "falco"
        if isinstance(first, dict) and _looks_cloudtrail(first):
            return "cloudtrail"
        if isinstance(first, dict) and _looks_k8s_event(first):
            return "k8s"
    return None


def _looks_gitleaks(obj):
    return (isinstance(obj, dict) and "RuleID" in obj
            and ("File" in obj or "Secret" in obj or "Match" in obj))


def _looks_checkov(obj):
    if not isinstance(obj, dict):
        return False
    if obj.get("check_type") and isinstance(obj.get("results"), dict):
        return True
    results = obj.get("results")
    return (isinstance(results, dict)
            and ("failed_checks" in results or "passed_checks" in results))


def _looks_k8s_event(obj):
    # k8s Events have neither severity (sysdig) nor priority (falco); they carry
    # an involvedObject or a reason+message pair.
    if not isinstance(obj, dict) or "severity" in obj or "priority" in obj:
        return False
    return "involvedObject" in obj or ("reason" in obj and "message" in obj)


def _looks_cloudtrail(obj):
    return (isinstance(obj, dict) and "eventName" in obj
            and ("eventSource" in obj or "eventVersion" in obj))


def _looks_falco(obj):
    return ("rule" in obj and "priority" in obj
            and ("output" in obj or "output_fields" in obj))


def _looks_sysdig(obj):
    # Sysdig secure events use numeric-ish `severity` (Falco uses `priority`).
    if not isinstance(obj, dict) or "priority" in obj or "severity" not in obj:
        return False
    return ("sourceDetails" in obj or "engine" in obj
            or "ruleName" in (obj.get("content") or {})
            or ("labels" in obj and ("name" in obj or "description" in obj)))


PARSERS = {}


def parser(name):
    def register(fn):
        PARSERS[name] = fn
        return fn
    return register


# ---------------------------------------------------------------------------
# Trivy parser (first format — thin, extensible)
# ---------------------------------------------------------------------------

@parser("trivy")
def parse_trivy(data):
    """Trivy JSON (`trivy image|fs|rootfs ... --format json`).

    Handles the three result classes Trivy emits: vulnerabilities, OS/IaC
    misconfigurations, and secrets. Unknown classes are skipped, not guessed.
    """
    findings = []
    for result in data.get("Results", []) or []:
        target = result.get("Target") or result.get("Class") or "unknown"
        cls = result.get("Class")

        for v in result.get("Vulnerabilities", []) or []:
            refs = []
            if v.get("PrimaryURL"):
                refs.append(v["PrimaryURL"])
            refs.extend(r for r in (v.get("References") or []) if r not in refs)
            findings.append(finding(
                tool="trivy", kind="vulnerability",
                ident=v.get("VulnerabilityID", "UNKNOWN"),
                title=v.get("Title") or v.get("Description", "")[:120],
                severity=v.get("Severity"),
                subject=v.get("PkgName", target),
                installed=v.get("InstalledVersion"),
                fixed=v.get("FixedVersion"),
                refs=refs[:5],
                extra={"class": cls, "target": target,
                       "pkg_type": result.get("Type"),
                       "os_pkg": cls == "os-pkgs"},
            ))

        for m in result.get("Misconfigurations", []) or []:
            refs = [m["PrimaryURL"]] if m.get("PrimaryURL") else []
            refs.extend(r for r in (m.get("References") or []) if r not in refs)
            findings.append(finding(
                tool="trivy", kind="misconfiguration",
                ident=m.get("ID", "UNKNOWN"),
                title=m.get("Title") or m.get("Description", "")[:120],
                severity=m.get("Severity"),
                subject=target,
                refs=refs[:5],
                extra={"class": cls, "target": target,
                       "resolution": m.get("Resolution"),
                       "message": m.get("Message")},
            ))

        for s in result.get("Secrets", []) or []:
            findings.append(finding(
                tool="trivy", kind="secret",
                ident=s.get("RuleID", "UNKNOWN"),
                title=s.get("Title", "exposed secret"),
                severity=s.get("Severity"),
                subject=target,
                extra={"class": cls, "target": target,
                       "line": s.get("StartLine")},
            ))
    return findings


# ---------------------------------------------------------------------------
# Falco parser (second format — the "one grammar across tools" proof)
# ---------------------------------------------------------------------------
# A different tool, a different domain (runtime, not scan), lands in the exact
# same normalized finding and flows through the same output builder. That is
# the minimal demonstration of whyq's cross-tool wedge.

@parser("falco")
def parse_falco(data):
    """Falco JSON (`json_output: true`), as a single event, an array, or the
    newline-delimited JSONL that Falco writes to a file/stdout."""
    events = data if isinstance(data, list) else [data]
    findings = []
    for e in events:
        if not isinstance(e, dict) or "rule" not in e:
            continue
        of = e.get("output_fields") or {}
        # Pull the fields an engineer actually triages on, when present.
        proc = of.get("proc.name") or of.get("proc.cmdline")
        subject = e.get("rule", "unknown rule")
        findings.append(finding(
            tool="falco", kind="runtime_event",
            ident=e.get("rule", "UNKNOWN"),
            title=e.get("rule") or (e.get("output", "")[:120]),
            severity=e.get("priority"),
            subject=subject,
            refs=_falco_refs(e.get("tags") or []),
            extra={
                "output": e.get("output"),
                "source": e.get("source"),
                "priority": e.get("priority"),
                "proc": proc,
                "proc_cmdline": of.get("proc.cmdline"),
                "user": of.get("user.name"),
                "container": of.get("container.id") or of.get("container.name"),
                "fd_name": of.get("fd.name"),
                "tags": e.get("tags") or [],
            },
        ))
    return findings


def _falco_refs(tags):
    """Turn MITRE ATT&CK tags into authoritative links — deterministic, no
    guessing: only tags of the exact shape `mitre_*` / `T1234[.001]` map."""
    refs = []
    for t in tags:
        ts = str(t)
        if ts.upper().startswith("T") and ts[1:].split(".")[0].isdigit():
            tid = ts.upper().replace(".", "/")
            refs.append(f"https://attack.mitre.org/techniques/{tid}/")
    return refs[:3]


# ---------------------------------------------------------------------------
# Terraform plan parser (third format — widening the grammar to IaC)
# ---------------------------------------------------------------------------
# Input: `terraform show -json <plan>`. A plan is noisy; whyq translates it into
# "what will actually happen, and which parts are dangerous." Destructive
# actions (delete/replace) and out-of-band drift are the findings worth eyes on.

TF_ACTION_SEVERITY = {"create": "LOW", "update": "MEDIUM",
                      "delete": "HIGH", "replace": "HIGH"}


def _tf_action(actions):
    """Map Terraform's action list to a single verb. None means skip (no-op/read)."""
    a = list(actions or [])
    if not a or a == ["no-op"] or a == ["read"]:
        return None
    if "create" in a and "delete" in a:   # ["create","delete"] or reverse = replace
        return "replace"
    if a == ["create"]:
        return "create"
    if a == ["delete"]:
        return "delete"
    if a == ["update"]:
        return "update"
    return "update"  # unknown combo — treat conservatively as an in-place change


def _tf_changed_keys(change):
    before, after = change.get("before"), change.get("after")
    if not isinstance(before, dict) or not isinstance(after, dict):
        return []
    keys = set(before) | set(after)
    return sorted(k for k in keys if before.get(k) != after.get(k))[:8]


@parser("terraform")
def parse_terraform(data):
    findings = []
    for rc in data.get("resource_changes", []) or []:
        change = rc.get("change") or {}
        action = _tf_action(change.get("actions"))
        if action is None:
            continue
        addr = rc.get("address") or rc.get("name") or "unknown"
        findings.append(finding(
            tool="terraform", kind="change",
            ident=addr,
            title=f"{action} {rc.get('type', 'resource')}",
            severity=TF_ACTION_SEVERITY[action], severity_source="derived",
            subject=addr,
            extra={"action": action,
                   "actions": change.get("actions"),
                   "type": rc.get("type"),
                   "provider": rc.get("provider_name"),
                   "module": rc.get("module_address"),
                   "changed_keys": _tf_changed_keys(change)},
        ))
    # resource_drift: Terraform saw the real resource change outside of code —
    # the tfdrift tie-in (the same "manual change" story, surfaced from a plan).
    for rd in data.get("resource_drift", []) or []:
        addr = rd.get("address") or "unknown"
        findings.append(finding(
            tool="terraform", kind="drift",
            ident=addr,
            title=f"drift {rd.get('type', 'resource')}",
            severity="MEDIUM", severity_source="derived",
            subject=addr,
            extra={"type": rd.get("type"), "provider": rd.get("provider_name")},
        ))
    return findings


# ---------------------------------------------------------------------------
# Sysdig Secure events parser (fourth format — a detection event, like Falco)
# ---------------------------------------------------------------------------
# Input: the Sysdig Secure events feed (`{"data": [ ... ]}`), a single event, or
# a list. A Sysdig secure event is the same *kind* of thing as a Falco alert — a
# runtime detection — so it lands in the SAME `runtime_event` finding and reuses
# the same explanation path. Only `tool` differs. That is "one grammar" made
# concrete even within a single finding kind.
#
# The parser is deliberately tolerant: label key names vary across Sysdig
# sources (syscall / k8s audit / cloudtrail) and API shapes, so it probes a few
# candidate keys rather than assuming one.

def _sysdig_severity(v):
    """Sysdig severity is numeric 0-7 (0 = most severe). Map to whyq's scale;
    accept string severities ("high"/"medium"/...) too."""
    if isinstance(v, bool):
        return "UNKNOWN"
    if isinstance(v, (int, float)) or (isinstance(v, str) and v.strip().lstrip("-").isdigit()):
        n = int(v)
        if n <= 1:
            return "CRITICAL"
        if n <= 3:
            return "HIGH"
        if n <= 5:
            return "MEDIUM"
        return "LOW"
    return normalize_severity(v)


@parser("sysdig")
def parse_sysdig(data):
    if isinstance(data, dict) and isinstance(data.get("data"), list):
        events = data["data"]
    elif isinstance(data, list):
        events = data
    else:
        events = [data]

    findings = []
    for e in events:
        if not isinstance(e, dict) or "severity" not in e:
            continue
        content = e.get("content") or {}
        labels = e.get("labels") or {}
        rule = (content.get("ruleName") or e.get("name")
                or e.get("ruleName") or "unknown rule")
        proc = labels.get("proc.name") or labels.get("process.name")
        cmdline = (labels.get("proc.cmdline") or labels.get("process.cmdLine")
                   or labels.get("process.cmdline"))
        container = labels.get("container.name") or labels.get("container.id")
        src = e.get("source") or (e.get("sourceDetails") or {}).get("sourceType")
        tags = (content.get("mitreTtps") or content.get("mitreTags")
                or e.get("mitreTtps") or [])
        findings.append(finding(
            tool="sysdig", kind="runtime_event",
            ident=rule,
            title=rule,
            severity=_sysdig_severity(e.get("severity")),
            subject=rule,
            refs=_falco_refs(tags),
            extra={
                "output": content.get("output") or e.get("description"),
                "source": src,
                "engine": e.get("engine"),
                "category": e.get("category"),
                "event_id": e.get("id"),
                "proc": proc,
                "proc_cmdline": cmdline,
                "user": labels.get("user.name"),
                "container": container,
                "k8s_namespace": labels.get("kubernetes.namespace.name"),
                "k8s_pod": labels.get("kubernetes.pod.name"),
                "tags": tags,
            },
        ))
    return findings


# ---------------------------------------------------------------------------
# Grype / OSV-Scanner parsers (more vuln scanners, same vulnerability grammar)
# ---------------------------------------------------------------------------
# Both are vulnerability scanners like Trivy, so they produce the SAME
# `vulnerability` finding — and their fixes delegate to remedify exactly as
# Trivy's do. The only per-tool work is reading each scanner's JSON shape and
# marking whether a match is an OS package (remedify's turf) or an app
# dependency (whyq can suggest the version pin directly).

GRYPE_OS_TYPES = {"deb", "rpm", "apk", "dpkg", "rpmdb", "portage"}
OSV_OS_ECOSYSTEMS = {"debian", "ubuntu", "alpine", "red hat", "rocky linux",
                     "almalinux", "amazon linux", "suse", "opensuse", "wolfi",
                     "chainguard", "mageia", "photon os"}


@parser("grype")
def parse_grype(data):
    """Grype JSON (`grype -o json`). Shape: {"matches": [{"vulnerability":
    {...}, "artifact": {...}}]}."""
    findings = []
    for m in data.get("matches") or []:
        if not isinstance(m, dict):
            continue
        v = m.get("vulnerability") or {}
        a = m.get("artifact") or {}
        fix = v.get("fix") or {}
        fixed = None
        if fix.get("state") == "fixed":
            versions = [x for x in (fix.get("versions") or []) if isinstance(x, str) and x]
            fixed = versions[0] if versions else None
        a_type = (a.get("type") or "").lower()
        refs = [u for u in (v.get("urls") or []) if isinstance(u, str)]
        findings.append(finding(
            tool="grype", kind="vulnerability",
            ident=v.get("id", "UNKNOWN"),
            title=v.get("description") or v.get("id", ""),
            severity=v.get("severity"),
            subject=a.get("name", "unknown"),
            installed=a.get("version"),
            fixed=fixed,
            refs=refs[:5],
            extra={"pkg_type": a_type, "os_pkg": a_type in GRYPE_OS_TYPES},
        ))
    return findings


def _osv_fixed(v):
    for aff in v.get("affected") or []:
        for rng in (aff.get("ranges") or []):
            for ev in (rng.get("events") or []):
                if isinstance(ev, dict) and ev.get("fixed"):
                    return ev["fixed"]
    return None


def _osv_severity(v):
    ds = v.get("database_specific") or {}
    es = v.get("ecosystem_specific") or {}
    return ds.get("severity") or es.get("severity")


@parser("osv")
def parse_osv(data):
    """OSV-Scanner JSON (`osv-scanner --format json`). Shape: {"results":
    [{"source": {...}, "packages": [{"package": {...}, "vulnerabilities":
    [...]}]}]}."""
    findings = []
    for result in data.get("results") or []:
        if not isinstance(result, dict):
            continue
        for p in result.get("packages") or []:
            if not isinstance(p, dict):
                continue
            pkg = p.get("package") or {}
            eco_base = (pkg.get("ecosystem") or "").split(":")[0].strip().lower()
            os_pkg = eco_base in OSV_OS_ECOSYSTEMS
            for v in p.get("vulnerabilities") or []:
                if not isinstance(v, dict):
                    continue
                refs = [(r or {}).get("url") for r in (v.get("references") or [])]
                findings.append(finding(
                    tool="osv", kind="vulnerability",
                    ident=v.get("id", "UNKNOWN"),
                    title=v.get("summary") or v.get("id", ""),
                    severity=_osv_severity(v),
                    subject=pkg.get("name", "unknown"),
                    installed=pkg.get("version"),
                    fixed=_osv_fixed(v),
                    refs=[r for r in refs if r][:5],
                    extra={"ecosystem": pkg.get("ecosystem"), "os_pkg": os_pkg},
                ))
    return findings


# ---------------------------------------------------------------------------
# Kubernetes events parser (`kubectl get events -o json`)
# ---------------------------------------------------------------------------
# A cluster's own event stream, not a scanner — but the same job: translate
# "Warning: BackOff on Pod/web (7×)" into what it means and what to check. Event
# type + reason drive severity; known-bad reasons escalate to HIGH.

K8S_CRITICAL_REASONS = {
    "Failed", "BackOff", "CrashLoopBackOff", "OOMKilling", "OOMKilled",
    "FailedScheduling", "Unhealthy", "FailedMount", "Evicted", "ErrImagePull",
    "ImagePullBackOff", "FailedCreatePodSandBox", "NodeNotReady", "FailedSync",
}

K8S_FIX_HINTS = {
    "OOMKilling": "raise memory limits or fix the leak",
    "OOMKilled": "raise memory limits or fix the leak",
    "BackOff": "fix the crashing container / its command",
    "CrashLoopBackOff": "read the container logs and check the startup command",
    "ImagePullBackOff": "fix the image name / registry / pull credentials",
    "ErrImagePull": "fix the image name / registry / pull credentials",
    "FailedScheduling": "free resources or fix nodeSelector / taints / affinity",
    "Unhealthy": "fix the readiness/liveness probe or the app it checks",
    "FailedMount": "confirm the volume / secret / configmap exists",
    "Evicted": "free node resources (disk / memory pressure)",
}


def _k8s_severity(etype, reason):
    if etype == "Warning":
        return "HIGH" if reason in K8S_CRITICAL_REASONS else "MEDIUM"
    return "LOW"


@parser("k8s")
def parse_k8s(data):
    if isinstance(data, dict) and isinstance(data.get("items"), list):
        events = data["items"]
    elif isinstance(data, list):
        events = data
    else:
        events = [data]

    findings = []
    for e in events:
        if not isinstance(e, dict):
            continue
        # kubectl omits per-item kind inside a List; accept anything event-shaped
        if not ("involvedObject" in e or ("reason" in e and "message" in e)):
            continue
        obj = e.get("involvedObject") or {}
        reason = e.get("reason") or "Event"
        etype = e.get("type") or "Normal"
        subject = f"{obj.get('kind', '?')}/{obj.get('name', '?')}"
        src = e.get("source") or {}
        ns = obj.get("namespace") or (e.get("metadata") or {}).get("namespace")
        findings.append(finding(
            tool="k8s", kind="k8s_event",
            ident=reason,
            title=f"{reason} on {subject}",
            severity=_k8s_severity(etype, reason), severity_source="derived",
            subject=subject,
            extra={"reason": reason, "type": etype,
                   "message": e.get("message"),
                   "count": e.get("count"),
                   "object_kind": obj.get("kind"),
                   "object_name": obj.get("name"),
                   "namespace": ns,
                   "component": src.get("component"),
                   "host": src.get("host")},
        ))
    return findings


# ---------------------------------------------------------------------------
# AWS CloudTrail parser (`{"Records": [...]}`)
# ---------------------------------------------------------------------------
# An audit log, not a scanner. whyq translates one API call into "who did what,
# where, and is it worth a second look." Sensitive/destructive calls, root
# usage, and denied (errored) calls escalate; read-only calls stay LOW.

CLOUDTRAIL_HIGH_RISK = {
    "StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors",
    "DeleteBucket", "PutBucketPolicy", "PutBucketAcl", "DeleteBucketPolicy",
    "CreateUser", "CreateAccessKey", "AttachUserPolicy", "AttachRolePolicy",
    "PutUserPolicy", "PutRolePolicy", "DeactivateMFADevice",
    "DeleteVirtualMFADevice", "CreateLoginProfile", "UpdateLoginProfile",
    "AuthorizeSecurityGroupIngress", "DisableKey", "ScheduleKeyDeletion",
    "DeleteFlowLogs", "StopFlowLogs", "DeleteDetector", "DeleteMembers",
}
CLOUDTRAIL_DENIED = {"AccessDenied", "UnauthorizedOperation",
                     "Client.UnauthorizedOperation"}


def _cloudtrail_severity(e):
    if (e.get("userIdentity") or {}).get("type") == "Root":
        return "HIGH"
    if e.get("eventName") in CLOUDTRAIL_HIGH_RISK:
        return "HIGH"
    if e.get("errorCode") in CLOUDTRAIL_DENIED:
        return "MEDIUM"
    if e.get("readOnly") is True:
        return "LOW"
    return "MEDIUM"


@parser("cloudtrail")
def parse_cloudtrail(data):
    if isinstance(data, dict) and isinstance(data.get("Records"), list):
        events = data["Records"]
    elif isinstance(data, list):
        events = data
    else:
        events = [data]

    findings = []
    for e in events:
        if not isinstance(e, dict) or "eventName" not in e:
            continue
        ident = e.get("userIdentity") or {}
        actor = (ident.get("userName") or ident.get("arn")
                 or ident.get("type") or "unknown")
        name = e.get("eventName")
        src = e.get("eventSource", "aws")
        findings.append(finding(
            tool="cloudtrail", kind="audit_event",
            ident=name,
            title=f"{name} on {src}",
            severity=_cloudtrail_severity(e), severity_source="derived",
            subject=name,
            extra={"actor": actor,
                   "actor_type": ident.get("type"),
                   "is_root": ident.get("type") == "Root",
                   "source": src,
                   "region": e.get("awsRegion"),
                   "source_ip": e.get("sourceIPAddress"),
                   "error_code": e.get("errorCode"),
                   "read_only": e.get("readOnly"),
                   "high_risk": name in CLOUDTRAIL_HIGH_RISK},
        ))
    return findings


# ---------------------------------------------------------------------------
# gitleaks parser (`gitleaks detect -f json`) — reuses the `secret` grammar
# ---------------------------------------------------------------------------

@parser("gitleaks")
def parse_gitleaks(data):
    items = data if isinstance(data, list) else [data]
    findings = []
    for g in items:
        if not isinstance(g, dict) or "RuleID" not in g:
            continue
        file = g.get("File") or "unknown"
        findings.append(finding(
            tool="gitleaks", kind="secret",
            ident=g.get("RuleID", "UNKNOWN"),
            title=g.get("Description") or g.get("RuleID", ""),
            severity="HIGH", severity_source="derived",  # committed credential
            subject=file,
            extra={"line": g.get("StartLine"), "commit": g.get("Commit"),
                   "rule": g.get("RuleID"), "author": g.get("Author"),
                   "file": file},
        ))
    return findings


# ---------------------------------------------------------------------------
# Checkov parser (`checkov -o json`) — reuses the `misconfiguration` grammar
# ---------------------------------------------------------------------------
# Only failed_checks become findings; passed ones are noise. Accepts a single
# framework result or a list of them (checkov emits a list for multi-framework).

@parser("checkov")
def parse_checkov(data):
    frameworks = data if isinstance(data, list) else [data]
    findings = []
    for fw in frameworks:
        if not isinstance(fw, dict):
            continue
        results = fw.get("results") or {}
        for c in results.get("failed_checks") or []:
            if not isinstance(c, dict):
                continue
            refs = [c["guideline"]] if c.get("guideline") else []
            findings.append(finding(
                tool="checkov", kind="misconfiguration",
                ident=c.get("check_id", "UNKNOWN"),
                title=c.get("check_name") or c.get("check_id", ""),
                severity=c.get("severity"),   # often omitted -> UNKNOWN, not invented
                subject=c.get("resource") or c.get("file_path") or "resource",
                refs=refs,
                extra={"file": c.get("file_path"),
                       "resource": c.get("resource"),
                       "lines": c.get("file_line_range"),
                       "check_class": c.get("check_class"),
                       "resolution": None, "message": None},
            ))
    return findings


# ---------------------------------------------------------------------------
# LLM layer (BYO-key) — OFF by default. See module docstring.
# ---------------------------------------------------------------------------
# Contract: an explainer takes a finding and returns (why, check) as strings.
# The deterministic parts (what/severity/fix/refs) never touch this — they are
# computed and regression-tested independently, so the audit trail holds even
# when the prose is model-generated.

class TemplateExplainer:
    """Deterministic, offline fallback. No network, no key. The default."""

    name = "template"

    def explain(self, f):
        why = self._why(f)
        check = self._check(f)
        return why, check

    def _why(self, f):
        if f["kind"] == "vulnerability":
            if f["fixed"]:
                return (f"A known vulnerability ({f['id']}) affects "
                        f"{f['subject']} {f['installed'] or ''}. "
                        f"A fixed version ({f['fixed']}) is available, so this is "
                        f"actionable now.")
            return (f"A known vulnerability ({f['id']}) affects "
                    f"{f['subject']}, but no fix is published yet — mitigation, "
                    f"not patching, is the near-term lever.")
        if f["kind"] == "misconfiguration":
            msg = f["extra"].get("message")
            detail = f": {msg.rstrip('.')}." if msg else "."
            return (f"{f['subject']} is configured in a way flagged as insecure"
                    + detail
                    + " Misconfigurations are exploitable regardless of any CVE.")
        if f["kind"] == "secret":
            return (f"A secret appears to be committed in {f['subject']}"
                    + (f" (line {f['extra'].get('line')})" if f['extra'].get('line') else "")
                    + ". Treat any exposed credential as already compromised.")
        if f["kind"] == "runtime_event":
            proc = f["extra"].get("proc")
            who = f"'{proc}'" if proc else "a process"
            sensor = f["tool"].capitalize()   # Falco / Sysdig
            return (f"At runtime, {sensor} saw {who} do something the rule "
                    f"'{f['subject']}' flags as suspicious — this already happened "
                    f"on a live host, so it's a signal to investigate, not a static "
                    f"risk to schedule.")
        if f["kind"] == "change":
            act = f["extra"].get("action")
            if act == "delete":
                return (f"Terraform will DESTROY {f['subject']}. Anything tied to "
                        f"it — data, endpoints, IDs — goes away on apply.")
            if act == "replace":
                return (f"Terraform will REPLACE {f['subject']} (destroy then "
                        f"recreate). Expect downtime and a new identity (IP/ID/ARN).")
            if act == "update":
                keys = f["extra"].get("changed_keys") or []
                tail = f" (fields: {', '.join(keys)})" if keys else ""
                return f"Terraform will modify {f['subject']} in place{tail}."
            return (f"Terraform will create {f['subject']} — new infrastructure, "
                    f"low risk, but it can cost money and needs the right name/region.")
        if f["kind"] == "drift":
            return (f"Terraform detected {f['subject']} changed outside of code "
                    f"(drift): your state no longer matches reality — something "
                    f"edited it out-of-band.")
        if f["kind"] == "k8s_event":
            reason = f["extra"].get("reason")
            msg = (f["extra"].get("message") or "").rstrip(".")
            count = f["extra"].get("count")
            if f["extra"].get("type") == "Warning":
                times = f" ({count}×)" if isinstance(count, int) and count > 1 else ""
                return (f"Kubernetes flagged '{reason}' on {f['subject']}{times}: "
                        f"{msg}. A Warning means the kubelet or control plane hit a "
                        f"real problem, not just noise.")
            return (f"Kubernetes reported '{reason}' on {f['subject']} — an "
                    f"informational (Normal) event, usually fine on its own.")
        if f["kind"] == "audit_event":
            e = f["extra"]
            actor = e.get("actor")
            region = f" in {e.get('region')}" if e.get("region") else ""
            base = f"{actor} called {f['subject']} on {e.get('source')}{region}"
            if e.get("is_root"):
                return (base + " as the ROOT account — root activity is almost "
                        "never routine and is a top-tier alert.")
            if e.get("error_code"):
                return (base + f", but it was denied ({e['error_code']}) — a "
                        "denied sensitive call can be reconnaissance or a "
                        "misconfigured principal.")
            if e.get("high_risk"):
                return base + " — a sensitive or destructive control-plane action."
            return base + "."
        return "This finding was reported by the scanner; see references."

    def _check(self, f):
        if f["kind"] == "vulnerability":
            return (f"Confirm {f['subject']} is actually reachable in your "
                    f"runtime path (not just present on disk), and check whether "
                    f"the installed version {f['installed'] or ''} is really in use.")
        if f["kind"] == "misconfiguration":
            res = f["extra"].get("resolution")
            return res or ("Verify whether this resource is exposed to untrusted "
                           "networks or identities before changing it.")
        if f["kind"] == "secret":
            return ("Rotate the credential first, then purge it from history. "
                    "Assume it has already been scraped.")
        if f["kind"] == "runtime_event":
            cmd = f["extra"].get("proc_cmdline")
            container = f["extra"].get("container")
            bits = []
            if cmd:
                bits.append(f"the exact command (`{cmd}`)")
            if container:
                bits.append(f"which container it ran in ({container})")
            tail = (" — check " + ", ".join(bits)) if bits else ""
            return (f"Decide whether this was expected activity or an intrusion"
                    + tail + ". Correlate with who/what triggered it before "
                    "isolating or killing anything.")
        if f["kind"] == "change":
            act = f["extra"].get("action")
            if act in ("delete", "replace"):
                extra = (" Plan for downtime and the new identity."
                         if act == "replace" else "")
                return (f"Before apply: confirm nothing depends on {f['subject']} "
                        f"and its data is backed up.{extra}")
            if act == "update":
                return ("Review the changed fields and whether any of them force a "
                        "replacement or downtime, not just an in-place edit.")
            return "Confirm the name, region, and cost before you apply."
        if f["kind"] == "drift":
            return ("Find who/what changed it out-of-band, then decide: revert to "
                    "code, or codify the change (import/refactor).")
        if f["kind"] == "k8s_event":
            if f["extra"].get("type") == "Warning":
                obj_kind = (f["extra"].get("object_kind") or "pod").lower()
                name = f["extra"].get("object_name") or ""
                ns = f["extra"].get("namespace")
                nsflag = f" -n {ns}" if ns else ""
                return (f"Inspect it: `kubectl describe {obj_kind} {name}{nsflag}` "
                        f"and its logs. A rising count means it's ongoing, not a "
                        f"one-off.")
            return "No action usually needed; confirm it's expected."
        if f["kind"] == "audit_event":
            e = f["extra"]
            ip = f" from {e.get('source_ip')}" if e.get("source_ip") else ""
            return (f"Confirm {e.get('actor')} was authorized to do this{ip}, and "
                    f"tie it to a change ticket or known automation. If not, treat "
                    f"the credential/session as compromised.")
        return "Review the finding against your environment before acting."


# Fields worth handing the LLM as grounding, in priority order. Only those
# present on a given finding are included — this is what keeps the prose
# specific ("engine_version 13 -> 16", "fd.name /etc/shadow") instead of generic.
_LLM_FACT_KEYS = ("action", "changed_keys", "message", "output", "reason",
                  "proc", "proc_cmdline", "user", "container", "k8s_namespace",
                  "fd_name", "ecosystem", "os_pkg", "count", "source", "type")


def _llm_facts(f):
    """Compact, factual context for the LLM — deterministic fields only, so the
    model tightens the prose without a licence to hallucinate specifics."""
    facts = [f"tool={f['tool']}", f"kind={f['kind']}", f"id={f['id']}",
             f"subject={f['subject']}", f"severity={f['severity']}"]
    if f.get("installed"):
        facts.append(f"installed={f['installed']}")
    if f.get("fixed"):
        facts.append(f"fixed={f['fixed']}")
    e = f.get("extra") or {}
    for k in _LLM_FACT_KEYS:
        v = e.get(k)
        if v not in (None, "", [], {}):
            facts.append(f"{k}={v}")
    return "; ".join(facts)


class HTTPExplainer:
    """BYO-key LLM explainer over stdlib urllib. Two providers for MVP:
    Anthropic (env ANTHROPIC_API_KEY) and Ollama (local, no key).

    We are honest about egress: this method sends the finding's metadata to the
    endpoint you chose. It is never reached unless you pass --llm explicitly.
    """

    def __init__(self, provider, model=None):
        self.provider = provider
        self.name = provider
        self.model = model
        self._fallback = TemplateExplainer()

    def explain(self, f):
        prompt = (
            "You explain ONE security/IaC finding to an engineer who already ran "
            "the tool and has the raw output in front of them.\n"
            "Rules:\n"
            "- Use ONLY the facts below. Never invent CVE details, version "
            "numbers, commands, or file paths that aren't given.\n"
            "- Be specific to THIS finding; do not just restate the title.\n"
            "- Plain language, no marketing, no hedging. Two short sentences.\n\n"
            f"Title: {f['title']}\n"
            f"Facts: {_llm_facts(f)}\n\n"
            "Reply in EXACTLY two lines:\n"
            "WHY: <the concrete risk — why this specific finding matters>\n"
            "CHECK: <the single most useful thing to verify or do first>"
        )
        try:
            text = self._call(prompt)
            why = check = None
            for line in text.splitlines():
                if line.upper().startswith("WHY:"):
                    why = line.split(":", 1)[1].strip()
                elif line.upper().startswith("CHECK:"):
                    check = line.split(":", 1)[1].strip()
            if why and check:
                return why, check
        except Exception as e:  # noqa: BLE001 - never fail the report on LLM errors
            sys.stderr.write(f"whyq: LLM call failed ({e}); using template.\n")
        return self._fallback.explain(f)

    def _call(self, prompt):
        import urllib.request

        if self.provider == "anthropic":
            key = os.environ.get("ANTHROPIC_API_KEY")
            if not key:
                raise RuntimeError("ANTHROPIC_API_KEY not set")
            body = json.dumps({
                "model": self.model or "claude-haiku-4-5-20251001",
                "max_tokens": 200,
                "messages": [{"role": "user", "content": prompt}],
            }).encode()
            req = urllib.request.Request(
                "https://api.anthropic.com/v1/messages", data=body,
                headers={"content-type": "application/json",
                         "x-api-key": key,
                         "anthropic-version": "2023-06-01"})
            with urllib.request.urlopen(req, timeout=30) as r:
                out = json.load(r)
            return "".join(b.get("text", "") for b in out.get("content", []))

        if self.provider == "ollama":
            body = json.dumps({
                "model": self.model or "llama3.2",
                "prompt": prompt, "stream": False,
            }).encode()
            host = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
            req = urllib.request.Request(
                f"{host}/api/generate", data=body,
                headers={"content-type": "application/json"})
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r).get("response", "")

        raise RuntimeError(f"unknown provider: {self.provider}")


def make_explainer(spec):
    """spec: None/"template" -> offline; "anthropic[:model]" / "ollama[:model]"."""
    if not spec or spec == "template":
        return TemplateExplainer()
    provider, _, model = spec.partition(":")
    return HTTPExplainer(provider, model or None)


# ---------------------------------------------------------------------------
# Output builder (the 6 fields)
# ---------------------------------------------------------------------------

def build_fix(f):
    """Hand-off / acceptance condition — never a fix command whyq invented.

    Role split (2026-12-29): remedify decides the fix (and verifies it
    landed); tfdrift-falco proves the change; whyq explains the reason.
    So this field says who decides, or what a fix must achieve for the
    finding to count as addressed — the exact command is not whyq's call.
    """
    if f["kind"] == "vulnerability":
        acceptance = (f"{f['subject']} at {f['fixed']} or later"
                      if f["fixed"] else
                      "no fixed version published; exposure mitigated or "
                      "explicitly accepted")
        return {"type": "delegate", "delegate": "remedify",
                "command": "remedify <scan.json>",
                "acceptance": acceptance,
                "note": "Remediation is remedify's decision — it computes "
                        "the exact distro/package-aware change and verifies "
                        "it landed. whyq explains why it matters."}
    if f["kind"] == "misconfiguration":
        return {"type": "acceptance",
                "acceptance": f["extra"].get("resolution")
                or "the configuration no longer fails this check",
                "note": "Apply the resolution from the advisory below; "
                        "the exact change is the owning team's decision."}
    if f["kind"] == "secret":
        return {"type": "acceptance",
                "acceptance": "credential rotated/revoked and removed "
                              "from history",
                "note": "Rotate the credential, then remove it from history "
                        "(e.g. git filter-repo / BFG). Rotation first — "
                        "purging history does not un-leak it."}
    if f["kind"] == "runtime_event":
        return {"type": "response",
                "acceptance": "process/container triaged; malicious "
                              "activity contained",
                "note": "Runtime signal, not a patch: triage the process/"
                        "container and respond (isolate/kill) only after "
                        "confirming it's malicious."}
    if f["kind"] == "change":
        if f["extra"].get("action") in ("delete", "replace"):
            return {"type": "acceptance",
                    "acceptance": "destructive change reviewed and "
                                  "explicitly approved before apply",
                    "note": "Destructive — review carefully; consider "
                            "-target or lifecycle guards to scope the "
                            "blast radius."}
        return {"type": "acceptance",
                "acceptance": "plan reviewed; applied state matches it",
                "note": "Review the plan, then apply through your normal "
                        "change process."}
    if f["kind"] == "drift":
        return {"type": "acceptance",
                "acceptance": "real state and code agree again, either "
                              "direction recorded",
                "note": "Reconcile to code, or import/refactor to adopt "
                        "the out-of-band change — tfdrift-falco proves "
                        "which happened."}
    if f["kind"] == "k8s_event":
        hint = K8S_FIX_HINTS.get(f["extra"].get("reason"))
        base = ("Not a patch — a cluster signal; investigate the object. "
                "The fix depends on the reason")
        return {"type": "response",
                "acceptance": "object healthy; event no longer recurring",
                "note": f"{base} ({hint})." if hint else f"{base}."}
    if f["kind"] == "audit_event":
        return {"type": "response",
                "acceptance": "actor confirmed authorized, or key/session "
                              "revoked and window reviewed",
                "note": "Not a patch — an audit signal. If unauthorized: "
                        "revoke the key/session, then review what else "
                        "the actor did in the same window."}
    return {"type": "acceptance", "acceptance": "see references",
            "note": "See references."}


def build_explanation(f, explainer):
    why, check = explainer.explain(f)
    return {
        "id": f["id"],
        "subject": f["subject"],
        "kind": f["kind"],
        "tool": f["tool"],
        "what": f["title"] or f["id"],
        "why": why,
        "severity": f["severity"],
        "severity_raw": f.get("severity_raw"),
        "severity_source": f.get("severity_source", "input"),
        "check": check,
        "fix": build_fix(f),
        "refs": f["refs"],
    }


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def sort_findings(findings):
    return sorted(findings,
                  key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0), f["id"]))


SEVERITY_EMOJI = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡",
                  "LOW": "🔵", "UNKNOWN": "⚪"}


def _fix_line(fix):
    """One-line fix summary shared by the text and markdown renderers."""
    if fix.get("delegate"):
        return f"{fix['command']}  ({fix['note']})"
    return fix.get("note") or fix.get("acceptance") or "-"


def _severity_label(e):
    """Derived severity is marked, never passed off as the tool's own."""
    if e.get("severity_source") == "derived":
        return f"{e['severity']} (derived)"
    return e["severity"]


def _severity_summary(explanations):
    counts = {}
    for e in explanations:
        counts[e["severity"]] = counts.get(e["severity"], 0) + 1
    parts = [f"{counts[s]} {s}" for s in SEVERITY_ORDER
             if s != "UNKNOWN" and counts.get(s)]
    if counts.get("UNKNOWN"):
        parts.append(f"{counts['UNKNOWN']} UNKNOWN")
    return ", ".join(parts)


def render_text(explanations):
    lines = []
    for e in explanations:
        lines.append(f"■ {e['what']}  [{_severity_label(e)}]  ({e['id']})")
        lines.append(f"  何が:   {e['subject']} — {e['kind']}")
        lines.append(f"  なぜ:   {e['why']}")
        lines.append(f"  確認:   {e['check']}")
        lines.append(f"  修正:   {_fix_line(e['fix'])}")
        if e["refs"]:
            lines.append(f"  参考:   {e['refs'][0]}")
        lines.append("")
    if not explanations:
        lines.append("No findings at or above the requested severity.")
    return "\n".join(lines)


def render_markdown(explanations):
    """GitHub-flavored markdown — paste into an issue, PR, or Slack."""
    n = len(explanations)
    summary = _severity_summary(explanations)
    out = [f"# whyq — {n} finding{'s' if n != 1 else ''}"
           + (f" ({summary})" if summary else "")]
    if not explanations:
        out.append("\nNo findings at or above the requested severity.")
        return "\n".join(out)
    for e in explanations:
        emoji = SEVERITY_EMOJI.get(e["severity"], "")
        out.append(f"\n## {emoji} {_severity_label(e)} — {e['what']} (`{e['id']}`)")
        out.append(f"- **何が / What:** {e['subject']} — {e['kind']} (via {e['tool']})")
        out.append(f"- **なぜ / Why:** {e['why']}")
        out.append(f"- **まず確認 / Check:** {e['check']}")
        out.append(f"- **修正 / Fix:** {_fix_line(e['fix'])}")
        if e["refs"]:
            refs = ", ".join(f"<{u}>" for u in e["refs"][:3])
            out.append(f"- **参考 / Refs:** {refs}")
    return "\n".join(out)


def render_json(explanations):
    # Machine-readable — this is the shape remedify (and CI) can consume.
    return json.dumps({"whyq_version": __version__,
                       "explanations": explanations},
                      indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def load(path):
    if path == "-":
        raw = sys.stdin.read()
    else:
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
    return parse_json_or_jsonl(raw)


def parse_json_or_jsonl(raw):
    """Parse standard JSON, or newline-delimited JSON (JSONL) — the format Falco
    writes to a file. Falls back to JSONL only when whole-file JSON fails, so a
    normal JSON document is never misread."""
    raw = raw.strip()
    if not raw:
        raise json.JSONDecodeError("empty input", raw, 0)
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        events = []
        for line in raw.splitlines():
            line = line.strip()
            if line:
                events.append(json.loads(line))  # propagate if this isn't JSONL
        return events


def cmd_explain(args):
    try:
        data = load(args.file)
    except (OSError, json.JSONDecodeError) as e:
        sys.stderr.write(f"whyq: cannot read {args.file}: {e}\n")
        return 2

    fmt = args.input_format or detect_format(data)
    if fmt not in PARSERS:
        sys.stderr.write(
            f"whyq: unrecognized input (detected: {fmt or 'none'}). "
            f"Supported: {', '.join(sorted(PARSERS))}. "
            f"Force with --input-format.\n")
        return 2

    findings = PARSERS[fmt](data)
    threshold = SEVERITY_ORDER.get(args.min_severity.upper(), 0)
    findings = [f for f in findings
                if SEVERITY_ORDER.get(f["severity"], 0) >= threshold]
    findings = sort_findings(findings)

    explainer = make_explainer(args.llm)
    explanations = [build_explanation(f, explainer) for f in findings]

    renderers = {"json": render_json, "markdown": render_markdown,
                 "md": render_markdown, "text": render_text}
    out = renderers[args.format](explanations)
    print(out)
    return 0


def build_parser():
    p = argparse.ArgumentParser(
        prog="whyq",
        description="Translate a security/IaC tool's output file into human language.")
    p.add_argument("--version", action="version",
                   version=f"whyq {__version__}")
    sub = p.add_subparsers(dest="command")

    ex = sub.add_parser("explain", help="explain a scan/output file")
    ex.add_argument("file", help="path to the output file ('-' for stdin)")
    ex.add_argument("--format", choices=["text", "markdown", "md", "json"],
                    default="text",
                    help="output format: text (default), markdown (paste into "
                         "issue/PR/Slack), json (machine-readable / remedify-ready)")
    ex.add_argument("--input-format", choices=sorted(PARSERS) or None,
                    help="force the input parser instead of auto-detecting")
    ex.add_argument("--min-severity", default="UNKNOWN",
                    help="drop findings below this (CRITICAL/HIGH/MEDIUM/LOW)")
    ex.add_argument("--llm", default=None,
                    help="opt in to LLM explanations: 'anthropic[:model]' or "
                         "'ollama[:model]'. Default: offline templates (no egress).")
    ex.set_defaults(func=cmd_explain)
    return p


def main(argv=None):
    p = build_parser()
    args = p.parse_args(argv)
    if not getattr(args, "command", None):
        p.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
