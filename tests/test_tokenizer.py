"""Unit tests for multi-layer hostname tokenization and conservative compound splitting."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from subdomain_classifier.dictionaries import DictionaryRegistry
from subdomain_classifier.tokenizer import extract_subdomain_labels, tokenize_hostname


class TokenizerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = DictionaryRegistry.load()

    def test_hyphenated_and_dot_separation(self) -> None:
        res = tokenize_hostname("dev-api.example.com", self.registry)
        self.assertEqual(res.token_values, ["dev", "api"])
        self.assertEqual(res.root_domain, "example.com")

        res2 = tokenize_hostname("grafana-staging.example.com", self.registry)
        self.assertEqual(res2.token_values, ["grafana", "staging"])

    def test_number_and_version_splitting(self) -> None:
        res = tokenize_hostname("api2.example.com", self.registry)
        self.assertEqual(res.token_values, ["api", "2"])
        self.assertEqual([t.kind for t in res.tokens], ["word", "number"])

        res_ver = tokenize_hostname("apiv2.example.com", self.registry)
        self.assertEqual(res_ver.token_values, ["api", "v2"])
        self.assertEqual([t.kind for t in res_ver.tokens], ["word", "version"])

    def test_protected_alphanumeric_tokens_not_split(self) -> None:
        for token in ("s3", "k8s", "2fa", "oauth2"):
            res = tokenize_hostname(f"{token}.example.com", self.registry)
            self.assertEqual(res.token_values, [token], f"{token} should remain intact")

    def test_conservative_compound_split_unambiguous(self) -> None:
        res = tokenize_hostname("devapi.example.com", self.registry)
        self.assertEqual(res.token_values, ["dev", "api"])
        self.assertEqual(res.compound_splits, (("devapi", ("dev", "api")),))
        self.assertEqual(res.ambiguous_compounds, ())

        res2 = tokenize_hostname("grafanastaging.example.com", self.registry)
        self.assertEqual(res2.token_values, ["grafana", "staging"])
        self.assertEqual(len(res2.compound_splits), 1)

    def test_ambiguous_compound_is_not_guessed(self) -> None:
        # Build a minimal controlled dictionary where "abcde" has two competing valid splits:
        # ("ab", "cde") vs ("abc", "de") -> Wait: use >=3 char parts: "api"+"dev"+"ops" -> "devopsapi"?
        # Easier: "star" + "gate" vs "st" + "argate" won't trigger; use two 3+ char overlapping pairs:
        # "alpha"+"beta" vs "alphab"+"eta" -> "alpha" (5) + "beta" (4) AND "alph" (4) + "abeta" (5).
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
            reg = DictionaryRegistry.load(base)
            res = tokenize_hostname("alphabeta.example.com", reg)
            self.assertEqual(res.compound_splits, ())
            self.assertEqual(res.ambiguous_compounds, ("alphabeta",))
            self.assertEqual(res.token_values, ["alphabeta"])

    def test_multilevel_and_multipart_tld(self) -> None:
        labels, root = extract_subdomain_labels("api.v2.staging.example.co.uk")
        self.assertEqual(labels, ("api", "v2", "staging"))
        self.assertEqual(root, "example.co.uk")

        res = tokenize_hostname("k8s.us-east-1.prod.example.com.ar", self.registry)
        self.assertEqual(res.root_domain, "example.com.ar")
        self.assertEqual(res.token_values, ["k8s", "us", "east", "1", "prod"])

    def test_explicit_base_domain_and_apex(self) -> None:
        labels, root = extract_subdomain_labels(
            "api.internal.corp.custom.local", base_domains=["corp.custom.local"]
        )
        self.assertEqual(labels, ("api", "internal"))
        self.assertEqual(root, "corp.custom.local")

        apex_labels, apex_root = extract_subdomain_labels("example.com")
        self.assertEqual(apex_labels, ())
        self.assertEqual(apex_root, "example.com")


if __name__ == "__main__":
    unittest.main()
