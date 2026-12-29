"""Regression tests for whyq's deterministic half.

Mirrors remedify's canary philosophy: the LLM prose (why/check) is mocked with
the offline template, so what these tests pin is the part that must never
silently drift — format detection, the normalized-finding shape, severity
ordering, and the remedify hand-off boundary. If a parser refactor starts
dropping or mis-shaping findings, these go red instead of shipping a wrong
explanation.
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import whyq  # noqa: E402

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")


def load_example(name):
    with open(os.path.join(EXAMPLES, name), encoding="utf-8") as f:
        return json.load(f)


class TestFormatDetection(unittest.TestCase):
    def test_detects_trivy(self):
        self.assertEqual(whyq.detect_format(load_example("trivy.json")), "trivy")

    def test_unknown_is_none(self):
        self.assertIsNone(whyq.detect_format({"foo": "bar"}))
        self.assertIsNone(whyq.detect_format([]))


class TestTrivyParser(unittest.TestCase):
    def setUp(self):
        self.findings = whyq.parse_trivy(load_example("trivy.json"))

    def test_finding_count(self):
        # 2 vulnerabilities + 1 misconfiguration in the fixture
        self.assertEqual(len(self.findings), 3)

    def test_kinds(self):
        kinds = sorted(f["kind"] for f in self.findings)
        self.assertEqual(kinds, ["misconfiguration", "vulnerability", "vulnerability"])

    def test_normalized_shape(self):
        keys = {"tool", "kind", "id", "title", "severity", "severity_raw",
                "severity_source", "subject", "installed", "fixed", "refs",
                "extra"}
        for f in self.findings:
            self.assertEqual(set(f), keys)

    def test_refs_deduped_primary_first(self):
        vuln = next(f for f in self.findings if f["id"] == "CVE-2024-6119")
        self.assertEqual(vuln["refs"][0], "https://avd.aquasec.com/nvd/cve-2024-6119")
        self.assertEqual(len(vuln["refs"]), len(set(vuln["refs"])))


class TestFalcoParser(unittest.TestCase):
    def setUp(self):
        # examples/falco.json is JSONL — load() must handle it
        self.findings = whyq.parse_falco(whyq.load(
            os.path.join(EXAMPLES, "falco.json")))

    def test_jsonl_loads_all_events(self):
        self.assertEqual(len(self.findings), 3)

    def test_detected_as_falco(self):
        data = whyq.load(os.path.join(EXAMPLES, "falco.json"))
        self.assertEqual(whyq.detect_format(data), "falco")

    def test_same_normalized_shape_as_trivy(self):
        # the cross-tool proof: identical finding shape, different source tool
        trivy_keys = set(whyq.parse_trivy(load_example("trivy.json"))[0])
        for f in self.findings:
            self.assertEqual(set(f), trivy_keys)
            self.assertEqual(f["kind"], "runtime_event")
            self.assertEqual(f["tool"], "falco")

    def test_priority_mapped_to_severity(self):
        by_rule = {f["subject"]: f["severity"] for f in self.findings}
        self.assertEqual(by_rule["Terminal shell in container"], "CRITICAL")
        self.assertEqual(by_rule["Read sensitive file untrusted"], "MEDIUM")   # Warning
        self.assertEqual(by_rule["Unexpected outbound connection"], "LOW")     # Notice

    def test_mitre_tags_become_refs(self):
        shell = next(f for f in self.findings
                     if f["subject"] == "Terminal shell in container")
        self.assertIn("https://attack.mitre.org/techniques/T1059/", shell["refs"])

    def test_runtime_event_fix_does_not_delegate(self):
        f = self.findings[0]
        fix = whyq.build_fix(f)
        self.assertNotIn("delegate", fix)
        self.assertIn("note", fix)


class TestSysdigParser(unittest.TestCase):
    def setUp(self):
        self.findings = whyq.parse_sysdig(load_example("sysdig-events.json"))

    def test_detected_as_sysdig(self):
        self.assertEqual(
            whyq.detect_format(load_example("sysdig-events.json")), "sysdig")

    def test_not_confused_with_falco(self):
        # sysdig has numeric `severity`, no `priority`; falco is the opposite
        # (falco.json is JSONL, so load via whyq.load, not json.load)
        self.assertNotEqual(
            whyq.detect_format(whyq.load(os.path.join(EXAMPLES, "falco.json"))),
            "sysdig")

    def test_feed_data_array_parsed(self):
        self.assertEqual(len(self.findings), 2)

    def test_lands_in_shared_runtime_event_kind(self):
        # the cross-tool point: sysdig events reuse Falco's finding kind
        for f in self.findings:
            self.assertEqual(f["kind"], "runtime_event")
            self.assertEqual(f["tool"], "sysdig")

    def test_numeric_severity_mapping(self):
        sev = {f["subject"]: f["severity"] for f in self.findings}
        self.assertEqual(sev["Terminal shell in container"], "CRITICAL")   # 0
        self.assertEqual(sev["Unexpected outbound connection"], "MEDIUM")  # 4

    def test_severity_helper_ranges(self):
        self.assertEqual(whyq._sysdig_severity(0), "CRITICAL")
        self.assertEqual(whyq._sysdig_severity(3), "HIGH")
        self.assertEqual(whyq._sysdig_severity(5), "MEDIUM")
        self.assertEqual(whyq._sysdig_severity(7), "LOW")
        self.assertEqual(whyq._sysdig_severity("high"), "HIGH")

    def test_labels_extracted(self):
        shell = next(f for f in self.findings
                     if f["subject"] == "Terminal shell in container")
        self.assertEqual(shell["extra"]["proc"], "bash")
        self.assertEqual(shell["extra"]["container"], "web")
        self.assertEqual(shell["extra"]["k8s_namespace"], "prod")

    def test_mitre_tags_become_refs(self):
        shell = next(f for f in self.findings
                     if f["subject"] == "Terminal shell in container")
        self.assertIn("https://attack.mitre.org/techniques/T1059/", shell["refs"])

    def test_same_normalized_shape(self):
        trivy_keys = set(whyq.parse_trivy(load_example("trivy.json"))[0])
        for f in self.findings:
            self.assertEqual(set(f), trivy_keys)


class TestGrypeParser(unittest.TestCase):
    def setUp(self):
        self.findings = whyq.parse_grype(load_example("grype.json"))

    def test_detected_as_grype(self):
        self.assertEqual(whyq.detect_format(load_example("grype.json")), "grype")

    def test_count_and_kind(self):
        self.assertEqual(len(self.findings), 2)
        self.assertTrue(all(f["kind"] == "vulnerability" for f in self.findings))
        self.assertTrue(all(f["tool"] == "grype" for f in self.findings))

    def test_os_vs_app_package_flagged(self):
        by_id = {f["id"]: f for f in self.findings}
        self.assertTrue(by_id["CVE-2024-6119"]["extra"]["os_pkg"])          # deb
        self.assertFalse(by_id["GHSA-jq35-85cw-4fx8"]["extra"]["os_pkg"])   # npm

    def test_fixed_version_extracted(self):
        libssl = next(f for f in self.findings if f["id"] == "CVE-2024-6119")
        self.assertEqual(libssl["fixed"], "3.0.2-0ubuntu1.18")

    def test_all_vulns_delegate_to_remedify(self):
        # Role split: remedify decides every fix; whyq states acceptance.
        by_id = {f["id"]: f for f in self.findings}
        self.assertEqual(whyq.build_fix(by_id["CVE-2024-6119"])["delegate"], "remedify")
        app_fix = whyq.build_fix(by_id["GHSA-jq35-85cw-4fx8"])
        self.assertEqual(app_fix["delegate"], "remedify")
        self.assertIn("7.5.4", app_fix["acceptance"])

    def test_same_normalized_shape(self):
        trivy_keys = set(whyq.parse_trivy(load_example("trivy.json"))[0])
        for f in self.findings:
            self.assertEqual(set(f), trivy_keys)


class TestOsvParser(unittest.TestCase):
    def setUp(self):
        self.findings = whyq.parse_osv(load_example("osv-scanner.json"))

    def test_detected_as_osv(self):
        self.assertEqual(whyq.detect_format(load_example("osv-scanner.json")), "osv")

    def test_count_and_tool(self):
        self.assertEqual(len(self.findings), 2)
        self.assertTrue(all(f["tool"] == "osv" for f in self.findings))

    def test_fixed_version_from_ranges_events(self):
        go = next(f for f in self.findings if f["id"] == "GO-2024-2687")
        self.assertEqual(go["fixed"], "0.23.0")

    def test_ecosystem_os_detection(self):
        by_id = {f["id"]: f for f in self.findings}
        self.assertFalse(by_id["GO-2024-2687"]["extra"]["os_pkg"])   # Go
        self.assertTrue(by_id["CVE-2024-6119"]["extra"]["os_pkg"])   # Ubuntu:22.04

    def test_severity_from_database_specific(self):
        go = next(f for f in self.findings if f["id"] == "GO-2024-2687")
        self.assertEqual(go["severity"], "HIGH")

    def test_same_normalized_shape(self):
        trivy_keys = set(whyq.parse_trivy(load_example("trivy.json"))[0])
        for f in self.findings:
            self.assertEqual(set(f), trivy_keys)


class TestK8sEventParser(unittest.TestCase):
    def setUp(self):
        self.findings = whyq.parse_k8s(load_example("k8s-events.json"))

    def test_detected_as_k8s(self):
        self.assertEqual(whyq.detect_format(load_example("k8s-events.json")), "k8s")

    def test_items_without_per_item_kind_parsed(self):
        # kubectl omits "kind":"Event" on List items — must still parse
        self.assertEqual(len(self.findings), 3)
        self.assertTrue(all(f["kind"] == "k8s_event" for f in self.findings))
        self.assertTrue(all(f["tool"] == "k8s" for f in self.findings))

    def test_severity_reason_escalation(self):
        sev = {f["extra"]["reason"]: f["severity"] for f in self.findings}
        self.assertEqual(sev["BackOff"], "HIGH")           # Warning + critical reason
        self.assertEqual(sev["FailedScheduling"], "HIGH")  # Warning + critical reason
        self.assertEqual(sev["Pulled"], "LOW")             # Normal

    def test_subject_is_involved_object(self):
        backoff = next(f for f in self.findings if f["extra"]["reason"] == "BackOff")
        self.assertEqual(backoff["subject"], "Pod/web-7d9c")

    def test_fix_hint_for_known_reason(self):
        backoff = next(f for f in self.findings if f["extra"]["reason"] == "BackOff")
        fix = whyq.build_fix(backoff)
        self.assertNotIn("delegate", fix)
        self.assertIn("crashing", fix["note"])

    def test_same_normalized_shape(self):
        trivy_keys = set(whyq.parse_trivy(load_example("trivy.json"))[0])
        for f in self.findings:
            self.assertEqual(set(f), trivy_keys)


class TestCloudTrailParser(unittest.TestCase):
    def setUp(self):
        self.findings = whyq.parse_cloudtrail(load_example("cloudtrail.json"))

    def test_detected_as_cloudtrail(self):
        self.assertEqual(
            whyq.detect_format(load_example("cloudtrail.json")), "cloudtrail")

    def test_records_parsed(self):
        self.assertEqual(len(self.findings), 4)
        self.assertTrue(all(f["kind"] == "audit_event" for f in self.findings))
        self.assertTrue(all(f["tool"] == "cloudtrail" for f in self.findings))

    def test_severity_rules(self):
        sev = {f["id"]: f["severity"] for f in self.findings}
        self.assertEqual(sev["StopLogging"], "HIGH")        # high-risk action
        self.assertEqual(sev["GetObject"], "LOW")           # read-only
        self.assertEqual(sev["RunInstances"], "MEDIUM")     # denied (errorCode)
        self.assertEqual(sev["ConsoleLogin"], "HIGH")       # root

    def test_root_flagged(self):
        login = next(f for f in self.findings if f["id"] == "ConsoleLogin")
        self.assertTrue(login["extra"]["is_root"])

    def test_denied_call_carries_error_code(self):
        run = next(f for f in self.findings if f["id"] == "RunInstances")
        self.assertEqual(run["extra"]["error_code"], "Client.UnauthorizedOperation")

    def test_same_normalized_shape(self):
        trivy_keys = set(whyq.parse_trivy(load_example("trivy.json"))[0])
        for f in self.findings:
            self.assertEqual(set(f), trivy_keys)

    def test_fix_is_audit_guidance(self):
        f = self.findings[0]
        fix = whyq.build_fix(f)
        self.assertNotIn("delegate", fix)
        self.assertIn("audit signal", fix["note"])


class TestGitleaksParser(unittest.TestCase):
    def setUp(self):
        self.findings = whyq.parse_gitleaks(load_example("gitleaks.json"))

    def test_detected_as_gitleaks(self):
        self.assertEqual(whyq.detect_format(load_example("gitleaks.json")), "gitleaks")

    def test_reuses_secret_kind(self):
        self.assertEqual(len(self.findings), 2)
        for f in self.findings:
            self.assertEqual(f["kind"], "secret")
            self.assertEqual(f["tool"], "gitleaks")
            self.assertEqual(f["severity"], "HIGH")

    def test_subject_is_file_and_line_carried(self):
        aws = next(f for f in self.findings if f["id"] == "aws-access-token")
        self.assertEqual(aws["subject"], "config/prod.env")
        self.assertEqual(aws["extra"]["line"], 12)

    def test_fix_is_rotate_and_purge(self):
        fix = whyq.build_fix(self.findings[0])
        self.assertIn("Rotate", fix["note"])

    def test_same_normalized_shape(self):
        trivy_keys = set(whyq.parse_trivy(load_example("trivy.json"))[0])
        for f in self.findings:
            self.assertEqual(set(f), trivy_keys)


class TestCheckovParser(unittest.TestCase):
    def setUp(self):
        self.findings = whyq.parse_checkov(load_example("checkov.json"))

    def test_detected_as_checkov(self):
        self.assertEqual(whyq.detect_format(load_example("checkov.json")), "checkov")

    def test_only_failed_checks_reused_as_misconfig(self):
        # 2 failed_checks become findings; passed_checks are ignored
        self.assertEqual(len(self.findings), 2)
        for f in self.findings:
            self.assertEqual(f["kind"], "misconfiguration")
            self.assertEqual(f["tool"], "checkov")

    def test_severity_absent_is_unknown_not_invented(self):
        by_id = {f["id"]: f for f in self.findings}
        self.assertEqual(by_id["CKV_AWS_20"]["severity"], "HIGH")  # explicit
        self.assertEqual(by_id["CKV_AWS_20"]["severity_source"], "input")
        self.assertEqual(by_id["CKV_AWS_18"]["severity"], "UNKNOWN")
        self.assertEqual(by_id["CKV_AWS_18"]["severity_source"], "absent")

    def test_guideline_becomes_ref(self):
        c = next(f for f in self.findings if f["id"] == "CKV_AWS_20")
        self.assertTrue(c["refs"][0].startswith("https://"))

    def test_same_normalized_shape(self):
        trivy_keys = set(whyq.parse_trivy(load_example("trivy.json"))[0])
        for f in self.findings:
            self.assertEqual(set(f), trivy_keys)


class TestJsonlLoader(unittest.TestCase):
    def test_plain_json_still_parsed(self):
        self.assertEqual(whyq.parse_json_or_jsonl('{"a": 1}'), {"a": 1})

    def test_jsonl_parsed_to_list(self):
        out = whyq.parse_json_or_jsonl('{"a": 1}\n{"b": 2}\n')
        self.assertEqual(out, [{"a": 1}, {"b": 2}])

    def test_empty_raises(self):
        with self.assertRaises(json.JSONDecodeError):
            whyq.parse_json_or_jsonl("   ")


class TestTerraformParser(unittest.TestCase):
    def setUp(self):
        self.findings = whyq.parse_terraform(load_example("terraform-plan.json"))

    def test_detected_as_terraform(self):
        self.assertEqual(
            whyq.detect_format(load_example("terraform-plan.json")), "terraform")

    def test_noop_skipped_drift_included(self):
        # 4 real changes (create/update/delete/replace) + 1 drift; no-op skipped
        self.assertEqual(len(self.findings), 5)

    def test_action_severity_mapping(self):
        sev = {f["subject"]: f["severity"] for f in self.findings}
        self.assertEqual(sev["aws_s3_bucket.logs"], "LOW")        # create
        self.assertEqual(sev["aws_security_group.web"], "MEDIUM")  # update
        self.assertEqual(sev["aws_instance.legacy"], "HIGH")       # delete
        self.assertEqual(sev["aws_db_instance.main"], "HIGH")      # replace

    def test_replace_detected_from_create_delete(self):
        db = next(f for f in self.findings if f["subject"] == "aws_db_instance.main")
        self.assertEqual(db["extra"]["action"], "replace")

    def test_update_changed_keys(self):
        sg = next(f for f in self.findings if f["subject"] == "aws_security_group.web")
        self.assertIn("ingress", sg["extra"]["changed_keys"])

    def test_drift_kind_and_severity(self):
        drift = [f for f in self.findings if f["kind"] == "drift"]
        self.assertEqual(len(drift), 1)
        self.assertEqual(drift[0]["subject"], "aws_iam_role.ci")
        self.assertEqual(drift[0]["severity"], "MEDIUM")

    def test_same_normalized_shape(self):
        trivy_keys = set(whyq.parse_trivy(load_example("trivy.json"))[0])
        for f in self.findings:
            self.assertEqual(set(f), trivy_keys)
            self.assertEqual(f["tool"], "terraform")

    def test_destructive_fix_is_cautious_not_apply_command(self):
        db = next(f for f in self.findings if f["subject"] == "aws_db_instance.main")
        fix = whyq.build_fix(db)
        self.assertNotIn("command", fix)         # no blind `terraform apply`
        self.assertNotIn("delegate", fix)

    def test_create_fix_is_acceptance_not_command(self):
        s3 = next(f for f in self.findings if f["subject"] == "aws_s3_bucket.logs")
        fix = whyq.build_fix(s3)
        self.assertNotIn("command", fix)
        self.assertEqual(fix["type"], "acceptance")


class TestSeverity(unittest.TestCase):
    def test_ordering_critical_first(self):
        findings = whyq.sort_findings(whyq.parse_trivy(load_example("trivy.json")))
        self.assertEqual(findings[0]["severity"], "CRITICAL")

    def test_misconfig_severity_normalized(self):
        # trivy misconfig already uses HIGH; alias mapping must not corrupt it
        self.assertEqual(whyq.normalize_severity("HIGH"), "HIGH")
        self.assertEqual(whyq.normalize_severity("ERROR"), "HIGH")
        self.assertEqual(whyq.normalize_severity("bogus"), "UNKNOWN")


class TestFixBoundary(unittest.TestCase):
    """The remedify hand-off is a deliberate boundary (ADR-0006 / C-3)."""

    def test_os_pkg_vuln_delegates_to_remedify(self):
        f = next(f for f in whyq.parse_trivy(load_example("trivy.json"))
                 if f["id"] == "CVE-2024-6119")
        fix = whyq.build_fix(f)
        self.assertEqual(fix["delegate"], "remedify")

    def test_no_fix_available_does_not_delegate_command(self):
        f = next(f for f in whyq.parse_trivy(load_example("trivy.json"))
                 if f["id"] == "CVE-2023-45853")
        fix = whyq.build_fix(f)
        # still an os-pkg, so remedify owns it; but there is no upgrade command here
        self.assertEqual(fix["delegate"], "remedify")


class TestOutputSchema(unittest.TestCase):
    def test_json_schema_stable(self):
        findings = whyq.sort_findings(whyq.parse_trivy(load_example("trivy.json")))
        explainer = whyq.TemplateExplainer()
        expls = [whyq.build_explanation(f, explainer) for f in findings]
        out = json.loads(whyq.render_json(expls))
        self.assertEqual(out["whyq_version"], whyq.__version__)
        for e in out["explanations"]:
            self.assertEqual(
                set(e),
                {"id", "subject", "kind", "tool", "what", "why",
                 "severity", "severity_raw", "severity_source",
                 "check", "fix", "refs"})

    def test_min_severity_filter(self):
        findings = whyq.parse_trivy(load_example("trivy.json"))
        high_plus = [f for f in findings
                     if whyq.SEVERITY_ORDER[f["severity"]]
                     >= whyq.SEVERITY_ORDER["HIGH"]]
        self.assertEqual(len(high_plus), 3)


class TestMarkdownRender(unittest.TestCase):
    def _explanations(self):
        findings = whyq.sort_findings(whyq.parse_trivy(load_example("trivy.json")))
        ex = whyq.TemplateExplainer()
        return [whyq.build_explanation(f, ex) for f in findings]

    def test_header_has_count_and_summary(self):
        md = whyq.render_markdown(self._explanations())
        self.assertTrue(md.startswith("# whyq — 3 findings"))
        self.assertIn("CRITICAL", md)

    def test_severity_emoji_and_sections(self):
        md = whyq.render_markdown(self._explanations())
        self.assertIn("🔴", md)                       # CRITICAL present
        self.assertIn("- **なぜ / Why:**", md)
        self.assertIn("- **修正 / Fix:**", md)
        self.assertEqual(md.count("## "), 3)           # one section per finding

    def test_empty(self):
        md = whyq.render_markdown([])
        self.assertIn("No findings", md)
        self.assertTrue(md.startswith("# whyq — 0 findings"))

    def test_cli_format_markdown(self):
        # md is an accepted alias for markdown
        import argparse
        p = whyq.build_parser()
        args = p.parse_args(["explain", "x", "--format", "md"])
        self.assertEqual(args.format, "md")


class TestExplainerFallback(unittest.TestCase):
    def test_template_is_default(self):
        self.assertIsInstance(whyq.make_explainer(None), whyq.TemplateExplainer)
        self.assertIsInstance(whyq.make_explainer("template"),
                              whyq.TemplateExplainer)

    def test_http_explainer_selected_by_spec(self):
        ex = whyq.make_explainer("ollama:llama3.2")
        self.assertIsInstance(ex, whyq.HTTPExplainer)
        self.assertEqual(ex.provider, "ollama")
        self.assertEqual(ex.model, "llama3.2")

    def test_llm_facts_include_finding_specifics(self):
        # terraform replace: the changed action must reach the prompt grounding
        db = next(f for f in whyq.parse_terraform(load_example("terraform-plan.json"))
                  if f["subject"] == "aws_db_instance.main")
        facts = whyq._llm_facts(db)
        self.assertIn("action=replace", facts)
        self.assertIn("tool=terraform", facts)
        self.assertIn("severity=HIGH", facts)

    def test_llm_facts_include_versions_for_vulns(self):
        v = next(f for f in whyq.parse_trivy(load_example("trivy.json"))
                 if f["id"] == "CVE-2024-6119")
        facts = whyq._llm_facts(v)
        self.assertIn("installed=3.0.2-0ubuntu1.15", facts)
        self.assertIn("fixed=3.0.2-0ubuntu1.18", facts)

    def test_http_explainer_falls_back_without_key(self):
        # anthropic with no API key must not raise — it falls back to template
        os.environ.pop("ANTHROPIC_API_KEY", None)
        f = whyq.parse_trivy(load_example("trivy.json"))[0]
        ex = whyq.HTTPExplainer("anthropic")
        why, check = ex.explain(f)
        tmpl_why, tmpl_check = whyq.TemplateExplainer().explain(f)
        self.assertEqual((why, check), (tmpl_why, tmpl_check))


if __name__ == "__main__":
    unittest.main()


class TestSeverityProvenance(unittest.TestCase):
    """Issue #2: severity is quoted, derived, or absent — never invented
    silently, and fix is a hand-off/acceptance, not a whyq command."""

    def test_input_severity_quoted_with_raw(self):
        f = whyq.parse_trivy(load_example("trivy.json"))[0]
        self.assertEqual(f["severity_source"], "input")
        self.assertIsNotNone(f["severity_raw"])

    def test_derived_severity_marked(self):
        for name, parser in [("terraform-plan.json", whyq.parse_terraform),
                             ("k8s-events.json", whyq.parse_k8s),
                             ("cloudtrail.json", whyq.parse_cloudtrail),
                             ("gitleaks.json", whyq.parse_gitleaks)]:
            for f in parser(load_example(name)):
                self.assertEqual(f["severity_source"], "derived", name)

    def test_derived_label_rendered(self):
        findings = whyq.parse_terraform(load_example("terraform-plan.json"))
        e = whyq.build_explanation(findings[0], whyq.TemplateExplainer())
        self.assertIn("(derived)", whyq.render_text([e]))

    def test_no_fix_command_except_delegate(self):
        import glob
        for path in sorted(glob.glob(os.path.join(EXAMPLES, "*.json"))):
            data = whyq.load(path)
            for f in whyq.PARSERS[whyq.detect_format(data)](data):
                fix = whyq.build_fix(f)
                self.assertIn(fix["type"],
                              ("delegate", "acceptance", "response"), path)
                if "command" in fix:
                    self.assertEqual(fix.get("delegate"), "remedify", path)
