#!/usr/bin/env python3
"""Explanation-quality eval (issue #3).

Scores whyq's explanations against eval/cases.json: does the *why* carry
impact, does the *check* name a concrete verification, is the fix a
hand-off/acceptance (never an invented command), and is severity
provenance honest? Runs offline against the template explainer by
default; pass --llm anthropic|ollama to score the LLM prose on the
same cases.

    python3 eval/run_eval.py [--llm SPEC] [--json]
Exit code 1 if any case misses an element.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import whyq  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
FORBIDDEN = ["terraform apply", "apt-get", "apt install", "dnf install",
             "apk add", "pip install", "npm install"]


def score_case(case, explainer):
    path = os.path.join(ROOT, "examples", case["example"])
    data = whyq.load(path)
    findings = whyq.PARSERS[whyq.detect_format(data)](data)
    match = [f for f in findings if f["id"] == case["id"]]
    if not match:
        return {"example": case["example"], "id": case["id"],
                "missing": ["finding not found"], "score": 0.0}
    e = whyq.build_explanation(match[0], explainer)
    checks = {
        "why": any(k.lower() in e["why"].lower() for k in case["why_any"]),
        "check": any(k.lower() in e["check"].lower()
                     for k in case["check_any"]),
        "fix_type": e["fix"].get("type") == case["fix_type"],
        "severity_source": e["severity_source"] == case["severity_source"],
        "no_invented_command": not any(
            bad in (e["why"] + e["check"] + e["fix"].get("note", "")).lower()
            for bad in FORBIDDEN),
    }
    missing = [k for k, ok in checks.items() if not ok]
    return {"example": case["example"], "id": case["id"],
            "missing": missing,
            "score": round(sum(checks.values()) / len(checks), 3)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--llm", default=None,
                    help="score LLM prose instead of templates")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    with open(os.path.join(os.path.dirname(__file__), "cases.json"),
              encoding="utf-8") as fh:
        cases = json.load(fh)["cases"]
    explainer = whyq.make_explainer(args.llm)
    results = [score_case(c, explainer) for c in cases]
    total = round(sum(r["score"] for r in results) / len(results), 3)
    if args.json:
        print(json.dumps({"score": total, "results": results}, indent=2))
    else:
        for r in results:
            mark = "ok " if not r["missing"] else "MISS"
            print(f"{mark} {r['example']:<22} {r['id']:<32} "
                  f"{r['score']:.2f} {','.join(r['missing'])}")
        print(f"\nexplanation coverage: {total:.3f} "
              f"({len(results)} cases, explainer={explainer.name})")
    return 0 if total == 1.0 else 1


if __name__ == "__main__":
    sys.exit(main())
