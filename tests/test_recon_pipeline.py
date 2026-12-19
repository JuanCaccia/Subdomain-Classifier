"""Integration tests covering real recon pipeline outputs (dnsx, httpx, naabu, katana/gau, ffuf, arjun)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from subdomain_classifier.classifier import SubdomainClassifier
from subdomain_classifier.cli import main as cli_main
from subdomain_classifier.input import load_hostnames_from_text
from subdomain_classifier.models import AssessmentLevel


class ReconPipelineIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.classifier = SubdomainClassifier()

    def test_dnsx_jsonl_preserves_dns_status_and_cname(self) -> None:
        line = json.dumps(
            {
                "host": "assets.example.com",
                "a": ["1.2.3.4"],
                "cname": ["d111111abcdef8.cloudfront.net"],
                "status_code": "NOERROR",
            }
        )
        records, invalids = load_hostnames_from_text(line, input_format="jsonl")
        self.assertEqual(invalids, [])
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertIsNone(rec.signals.http_status)
        self.assertEqual(rec.signals.dns_status, "NOERROR")
        self.assertEqual(rec.signals.extra.get("a"), ["1.2.3.4"])

        res = self.classifier.classify_record(rec)
        self.assertIn("static_content", res.categories)
        self.assertIn("enrichment_cname", res.rules_applied)

    def test_httpx_jsonl_handles_versioned_tech_webserver_cdn_title_and_host_port(self) -> None:
        lines = "\n".join(
            [
                json.dumps(
                    {
                        "host": "rest.vulnweb.com",
                        "url": "http://rest.vulnweb.com",
                        "host_ip": "44.228.249.3",
                        "port": "80",
                        "status_code": 200,
                        "content_length": 1024,
                        "title": "Invicti Vulnerable REST API",
                        "webserver": "Microsoft-IIS/8.5",
                        "tech": ["IIS:8.5", "Microsoft ASP.NET:2.0.50727", "Windows Server"],
                        "cdn_name": "cloudflare",
                        "cdn_type": "cdn",
                    }
                ),
                json.dumps(
                    {
                        "host": "registry-box.example.com:8443",
                        "url": "https://registry-box.example.com:8443",
                        "port": "8443",
                        "status_code": 200,
                        "tech": ["Harbor:2.10.0"],
                    }
                ),
            ]
        )
        records, invalids = load_hostnames_from_text(lines, input_format="jsonl")
        self.assertEqual(invalids, [])
        self.assertEqual(len(records), 2)

        res0 = self.classifier.classify_record(records[0])
        self.assertEqual(res0.hostname, "rest.vulnweb.com")
        self.assertIn("api", res0.categories)
        self.assertIn("business_application", res0.categories)
        self.assertIn("infrastructure", res0.categories)
        self.assertIn("static_content", res0.categories)
        self.assertEqual(res0.assessment_level, AssessmentLevel.APPLICATION_CONFIRMED)
        self.assertIn("enrichment_http_title", res0.rules_applied)
        self.assertIn("enrichment_technologies", res0.rules_applied)
        self.assertIn("enrichment_webserver", res0.rules_applied)
        self.assertIn("enrichment_cdn", res0.rules_applied)

        # Versioned product not in enrichment_rules.json ("Harbor:2.10.0") must match compiled products.json
        res1 = self.classifier.classify_record(records[1])
        self.assertEqual(res1.hostname, "registry-box.example.com")
        self.assertIn("cicd", res1.categories)
        self.assertIn("non_standard_port_exposed", res1.rules_applied)
        assert res1.input_signals is not None
        self.assertEqual(res1.input_signals.ports, [8443])

    def test_naabu_ports_jsonl_merges_ports_and_flags_non_standard(self) -> None:
        lines = "\n".join(
            [
                json.dumps({"host": "qzrx-node.example.com", "ip": "10.0.0.5", "port": 5432}),
                json.dumps({"host": "qzrx-node.example.com", "ip": "10.0.0.5", "port": 8080}),
                json.dumps({"host": "qzrx-node.example.com", "ip": "10.0.0.5", "port": 443}),
            ]
        )
        records, invalids = load_hostnames_from_text(lines, input_format="jsonl")
        self.assertEqual(invalids, [])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].signals.ports, [443, 5432, 8080])

        res = self.classifier.classify_record(records[0])
        self.assertIn("database", res.categories)
        self.assertIn("enrichment_ports", res.rules_applied)
        self.assertIn("non_standard_port_exposed", res.rules_applied)

    def test_ffuf_and_arjun_jsonl_extract_hostname_and_endpoints(self) -> None:
        ffuf_line = json.dumps(
            {
                "url": "https://mystery.example.com/swagger/index.html",
                "status": 200,
                "length": 4096,
                "words": 120,
                "lines": 40,
                "redirectlocation": "",
            }
        )
        ffuf_recs, ffuf_inv = load_hostnames_from_text(ffuf_line, input_format="jsonl")
        self.assertEqual(ffuf_inv, [])
        self.assertEqual(len(ffuf_recs), 1)
        self.assertEqual(ffuf_recs[0].hostname, "mystery.example.com")
        self.assertEqual(ffuf_recs[0].signals.endpoints, ["/swagger/index.html"])
        self.assertEqual(ffuf_recs[0].signals.http_status, 200)

        arjun_line = json.dumps(
            {
                "schema_version": 1,
                "type": "parameter_discovery",
                "value": "https://mystery.example.com/api/v1/users?debug=1",
                "source": "arjun",
                "domain": "example.com",
                "observed_at": "2026-12-18T12:00:00Z",
            }
        )
        arjun_recs, arjun_inv = load_hostnames_from_text(arjun_line, input_format="jsonl")
        self.assertEqual(arjun_inv, [])
        self.assertEqual(len(arjun_recs), 1)
        # Must resolve exact subdomain from `value` rather than apex `domain`
        self.assertEqual(arjun_recs[0].hostname, "mystery.example.com")
        self.assertEqual(arjun_recs[0].signals.endpoints, ["/api/v1/users"])

    def test_cli_full_multistage_pipeline_merge_and_scope_restriction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dns_file = root / "dns.jsonl"
            http_file = root / "http.jsonl"
            ports_file = root / "ports.jsonl"
            urls_file = root / "all_urls.txt"
            ffuf_file = root / "ffuf_results.jsonl"
            arjun_file = root / "arjun_params.jsonl"
            out_file = root / "classified.json"

            dns_file.write_text(
                json.dumps(
                    {
                        "host": "qzrx.example.com",
                        "a": ["203.0.113.10"],
                        "cname": ["qzrx.cloudfront.net"],
                        "status_code": "NOERROR",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            http_file.write_text(
                json.dumps(
                    {
                        "host": "qzrx.example.com",
                        "url": "https://qzrx.example.com",
                        "port": "443",
                        "status_code": 200,
                        "title": "Portal REST API",
                        "webserver": "nginx/1.25.0",
                        "tech": ["Nginx:1.25.0"],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            ports_file.write_text(
                json.dumps({"host": "qzrx.example.com", "ip": "203.0.113.10", "port": 8080}) + "\n",
                encoding="utf-8",
            )
            urls_file.write_text(
                "\n".join(
                    [
                        "https://qzrx.example.com/api/v1/orders?id=1",
                        "https://qzrx.example.com/api/v1/orders?id=2",
                        "https://qzrx.example.com/api/v1/users?page=3",
                        "https://dead-historical.example.com/admin",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            ffuf_file.write_text(
                json.dumps({"url": "https://qzrx.example.com/metrics", "status": 200, "length": 500})
                + "\n",
                encoding="utf-8",
            )
            arjun_file.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "type": "parameter_discovery",
                        "value": "https://qzrx.example.com/oauth/token?grant_type=client_credentials",
                        "source": "arjun",
                        "domain": "example.com",
                        "observed_at": "2026-12-18T12:00:00Z",
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                rc = cli_main(
                    [
                        "classify",
                        "-i",
                        str(dns_file),
                        "-e",
                        str(http_file),
                        "-e",
                        str(ports_file),
                        "-e",
                        str(ffuf_file),
                        "-e",
                        str(arjun_file),
                        "--urls",
                        str(urls_file),
                        "-o",
                        str(out_file),
                    ]
                )
            self.assertEqual(rc, 0, stderr_buf.getvalue())
            data = json.loads(out_file.read_text(encoding="utf-8"))
            # dead-historical.example.com from all_urls.txt must NOT leak into live scope by default
            self.assertEqual([r["hostname"] for r in data], ["qzrx.example.com"])

            entry = data[0]
            for expected_cat in ("api", "authentication", "infrastructure", "monitoring", "static_content"):
                self.assertIn(expected_cat, entry["categories"])
            self.assertEqual(entry["assessment_level"], "application_confirmed")
            self.assertEqual(entry["input_signals"]["dns_status"], "NOERROR")
            self.assertEqual(entry["input_signals"]["ports"], [443, 8080])
            # Deduplicated endpoint rules: `/api/v1/orders` + `/api/v1/users` should produce 1 API endpoint evidence
            api_ep_ev = [
                ev for ev in entry["evidence"] if ev.get("rule") == "endpoint:API path"
            ]
            self.assertEqual(len(api_ep_ev), 1)
            self.assertIn("2 distinct endpoint(s)", api_ep_ev[0].get("detail", ""))

    def test_stack_compound_splitting_and_no_false_splits(self) -> None:
        for host, expected_tokens in [
            ("testasp.vulnweb.com", ["test", "asp"]),
            ("testphp.vulnweb.com", ["test", "php"]),
            ("testhtml5.vulnweb.com", ["test", "html5"]),
            ("testaspnet.vulnweb.com", ["test", "aspnet"]),
        ]:
            res = self.classifier.classify_hostname(host)
            self.assertEqual(res.tokens, expected_tokens, host)
            self.assertEqual(res.categories, ["development"], host)
            self.assertEqual(res.unknown_tokens, [], host)
            self.assertIn("compound_word_split", res.rules_applied, host)

        # Ordinary words starting with env prefixes must NOT be falsely split
        for host in ("testament.example.com", "devote.example.com"):
            res = self.classifier.classify_hostname(host)
            self.assertEqual(res.categories, ["unknown"], host)
            self.assertTrue(res.requires_review, host)

    def test_soap_wsdl_endpoints_and_endpoint_sanitization(self) -> None:
        urls = "\n".join(
            [
                "http://testaspnet.vulnweb.com/acuservice/service.asmx?WSDL=1",
                "http://testaspnet.vulnweb.com/legacy/handler?WSDL",
                "http://testaspnet.vulnweb.com/soap/v1",
                "http://testaspnet.vulnweb.com/t/fit.txt5-Excellent" + "a" * 120,
                "http://testaspnet.vulnweb.com/t/fM11540http://evil.example/x",
                "http://testaspnet.vulnweb.com/search/%3Cscript%3Ealert(1)%3C/script%3E",
                "http://testaspnet.vulnweb.com/bad/%22quote%22",
                "http://testaspnet.vulnweb.com/bad/$var,comma",
            ]
        )
        records, invalids = load_hostnames_from_text(urls, input_format="urls")
        self.assertEqual(invalids, [])
        self.assertEqual(len(records), 1)
        endpoints = records[0].signals.endpoints
        self.assertEqual(
            endpoints,
            ["/acuservice/service.asmx", "/legacy/handler?wsdl", "/soap/v1"],
        )

        res = self.classifier.classify_record(records[0])
        self.assertIn("api", res.categories)
        self.assertIn("development", res.categories)
        self.assertIn("enrichment_endpoints", res.rules_applied)

    def test_http_title_error_disclosure_triggers_manual_review_without_vuln_inference(self) -> None:
        cases = [
            "Login failed for user 'acunetix'.",
            "Server Error in '/' Application.",
            "Unhandled Exception - Stack Trace",
            "Index of /backups",
        ]
        for title in cases:
            rec_line = json.dumps(
                {
                    "host": "testaspnet.vulnweb.com",
                    "status_code": 500,
                    "title": title,
                }
            )
            records, _ = load_hostnames_from_text(rec_line, input_format="jsonl")
            res = self.classifier.classify_record(records[0])
            self.assertTrue(res.requires_review, title)
            self.assertIn("error_disclosure_in_title", res.review_reasons, title)
            self.assertIn("http_title_error_disclosure", res.rules_applied, title)
            self.assertNotEqual(res.assessment_level, AssessmentLevel.VULNERABILITY_CONFIRMED, title)
            err_evs = [ev for ev in res.evidence if ev.type == "error_disclosure"]
            self.assertTrue(err_evs, title)


if __name__ == "__main__":
    unittest.main()
