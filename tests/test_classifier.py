"""Unit tests for rule engine, patterns, scoring consistency, enrichment, and offline safety."""

from __future__ import annotations

import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from subdomain_classifier.classifier import SubdomainClassifier
from subdomain_classifier.dictionaries import DictionaryRegistry, validate_dictionaries
from subdomain_classifier.models import AssessmentLevel, EnrichmentSignals


class ClassifierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = DictionaryRegistry.load()
        cls.classifier = SubdomainClassifier(registry=cls.registry)

    def test_exact_single_category_matches(self) -> None:
        cases = [
            ("code.example.com", ["code_repository"], AssessmentLevel.NAME_RECOGNIZED),
            ("gitlab.example.com", ["code_repository"], AssessmentLevel.PRODUCT_IDENTIFIED),
            ("grafana.example.com", ["monitoring"], AssessmentLevel.PRODUCT_IDENTIFIED),
            ("jenkins.example.com", ["cicd"], AssessmentLevel.PRODUCT_IDENTIFIED),
        ]
        for host, expected_cats, expected_level in cases:
            res = self.classifier.classify_hostname(host)
            self.assertEqual(res.categories, expected_cats, host)
            self.assertEqual(res.assessment_level, expected_level, host)
            self.assertFalse(res.requires_review, host)
            self.assertEqual(res.unknown_tokens, [], host)
            self.assertTrue(res.evidence, host)

    def test_multiple_categories_and_env_role_patterns(self) -> None:
        res = self.classifier.classify_hostname("dev-api.example.com")
        self.assertEqual(res.categories, ["api", "development"])
        self.assertEqual(res.tokens, ["dev", "api"])
        self.assertIn("environment_plus_role", res.rules_applied)
        self.assertEqual(res.unknown_tokens, [])
        self.assertFalse(res.requires_review)
        sources = {ev.value: ev.source for ev in res.evidence if ev.type == "dictionary_match"}
        self.assertEqual(sources["dev"], "environments.txt")
        self.assertEqual(sources["api"], "infra-roles.txt")

        res_rev = self.classifier.classify_hostname("api-staging.example.com")
        self.assertEqual(res_rev.categories, ["api", "development"])
        self.assertIn("role_plus_environment", res_rev.rules_applied)

    def test_env_and_product_patterns(self) -> None:
        res1 = self.classifier.classify_hostname("staging-grafana.example.com")
        self.assertEqual(res1.categories, ["monitoring", "development"])
        self.assertIn("environment_plus_product", res1.rules_applied)
        self.assertEqual(res1.assessment_level, AssessmentLevel.PRODUCT_IDENTIFIED)

        res2 = self.classifier.classify_hostname("grafana-staging.example.com")
        self.assertEqual(res2.categories, ["monitoring", "development"])
        self.assertIn("product_plus_environment", res2.rules_applied)

    def test_org_function_and_function_version_patterns(self) -> None:
        res_org = self.classifier.classify_hostname("finance-portal.example.com")
        self.assertIn("organization_plus_function", res_org.rules_applied)
        self.assertIn("business_application", res_org.categories)
        self.assertIn("customer_portal", res_org.categories)

        res_ver = self.classifier.classify_hostname("api2.example.com")
        self.assertEqual(res_ver.categories, ["api"])
        self.assertEqual(res_ver.tokens, ["api", "2"])
        self.assertIn("function_plus_version", res_ver.rules_applied)
        self.assertEqual(res_ver.unknown_tokens, [])

    def test_scope_without_function_adds_unknown_function(self) -> None:
        res = self.classifier.classify_hostname("internal.example.com")
        self.assertEqual(res.categories, ["internal", "unknown_function"])
        self.assertIn("scope_without_function", res.rules_applied)
        self.assertTrue(res.requires_review)
        self.assertIn("missing_functional_category", res.review_reasons)

    def test_unknown_names_preserved_and_flagged(self) -> None:
        res = self.classifier.classify_hostname("qzrx-blarg99.example.com")
        self.assertEqual(res.categories, ["unknown"])
        self.assertEqual(res.unknown_tokens, ["qzrx", "blarg99"])
        self.assertEqual(res.confidence, 0.0)
        self.assertEqual(res.assessment_level, AssessmentLevel.UNCLASSIFIED)
        self.assertTrue(res.requires_review)

    def test_multilevel_hostname_classification(self) -> None:
        res = self.classifier.classify_hostname("api.v2.staging.us-east-1.example.com")
        self.assertEqual(res.categories, ["api", "development"])
        self.assertIn("multi_level_hierarchy", res.rules_applied)
        self.assertIn("function_plus_version", res.rules_applied)
        # Regional tokens (us, east) and numeric instance (1) should not pollute unknown_tokens
        self.assertEqual(res.unknown_tokens, [])
        self.assertFalse(res.requires_review)

    def test_ambiguous_concatenated_name_requires_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "categories.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "categories": {
                            "api": {"kind": "functional", "description": "api"},
                            "development": {"kind": "environment", "description": "dev"},
                            "unknown": {"kind": "fallback", "description": "unknown"},
                        },
                    }
                ),
                encoding="utf-8",
            )
            (base / "compiled").mkdir()
            (base / "compiled" / "test.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "name": "test",
                        "source": "test.txt",
                        "entries": [
                            {"term": "alpha", "categories": ["development"], "semantic_role": "environment"},
                            {"term": "beta", "categories": ["api"], "semantic_role": "role"},
                            {"term": "alph", "categories": ["development"], "semantic_role": "environment"},
                            {"term": "abeta", "categories": ["api"], "semantic_role": "role"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            clf = SubdomainClassifier(registry=DictionaryRegistry.load(base))
            res = clf.classify_hostname("alphabeta.example.com")
            self.assertEqual(res.categories, ["unknown"])
            self.assertEqual(res.unknown_tokens, ["alphabeta"])
            self.assertIn("ambiguous_compound_detected", res.rules_applied)
            self.assertTrue(res.requires_review)
            self.assertIn("ambiguous_compound_token", res.review_reasons)

    def test_scoring_consistency_and_monotonicity(self) -> None:
        exact_pattern = self.classifier.classify_hostname("dev-api.example.com")
        compound_split = self.classifier.classify_hostname("devapi.example.com")
        partial_unknown = self.classifier.classify_hostname("dev-codenamexyz.example.com")
        ambiguous_only = self.classifier.classify_hostname("m.example.com")
        unknown_only = self.classifier.classify_hostname("codenamexyz.example.com")

        self.assertGreater(exact_pattern.confidence, compound_split.confidence)
        self.assertGreater(compound_split.confidence, partial_unknown.confidence)
        self.assertGreater(partial_unknown.confidence, ambiguous_only.confidence)
        self.assertGreater(ambiguous_only.confidence, unknown_only.confidence)
        self.assertEqual(unknown_only.confidence, 0.0)

        # Determinism check
        again = self.classifier.classify_hostname("dev-api.example.com")
        self.assertEqual(exact_pattern.to_dict(), again.to_dict())

    def test_optional_enrichment_signals_preserve_originals_and_never_infer_vulns(self) -> None:
        signals = EnrichmentSignals(
            cname=["d123.cloudfront.net"],
            http_status=200,
            http_title="Grafana - Production Metrics",
            technologies=["Grafana", "Nginx"],
            endpoints=["/metrics", "/api/v1/health"],
            extra={"scanner": "httpx"},
        )
        res = self.classifier.classify_hostname("titan-vuln-admin.example.com", signals=signals)
        self.assertEqual(res.assessment_level, AssessmentLevel.APPLICATION_CONFIRMED)
        self.assertNotEqual(res.assessment_level, AssessmentLevel.VULNERABILITY_CONFIRMED)
        self.assertIn("monitoring", res.categories)
        self.assertIn("static_content", res.categories)
        self.assertIn("administration", res.categories)
        # Unknown tokens must not be discarded even when external signals confirm the app
        self.assertIn("titan", res.unknown_tokens)
        self.assertIn("vuln", res.unknown_tokens)
        # Original signals preserved intact
        self.assertIsNotNone(res.input_signals)
        assert res.input_signals is not None
        self.assertEqual(res.input_signals.http_status, 200)
        self.assertEqual(res.input_signals.extra, {"scanner": "httpx"})

    def test_extensible_categories_without_modifying_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "categories.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "categories": {
                            "iot_telemetry": {
                                "kind": "functional",
                                "description": "Custom IoT telemetry category",
                            },
                            "unknown": {"kind": "fallback", "description": "unknown"},
                        },
                    }
                ),
                encoding="utf-8",
            )
            (base / "compiled").mkdir()
            (base / "compiled" / "iot.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "name": "iot",
                        "source": "iot.json",
                        "entries": [
                            {
                                "term": "mqttbroker",
                                "categories": ["iot_telemetry"],
                                "semantic_role": "role",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            report = validate_dictionaries(base)
            self.assertTrue(report.valid, report.errors)
            clf = SubdomainClassifier(registry=DictionaryRegistry.load(base))
            res = clf.classify_hostname("mqttbroker.example.com")
            self.assertEqual(res.categories, ["iot_telemetry"])
            self.assertFalse(res.requires_review)

    def test_no_network_operations_performed(self) -> None:
        with (
            mock.patch.object(socket, "socket", side_effect=AssertionError("Network socket forbidden")),
            mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS resolution forbidden")),
        ):
            res = self.classifier.classify_hostname("dev-api.example.com")
            self.assertEqual(res.categories, ["api", "development"])


if __name__ == "__main__":
    unittest.main()
