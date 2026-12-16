"""Unit and integration tests for input parsing, deduplication, outputs, stats, and CLI."""

from __future__ import annotations

import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from subdomain_classifier.classifier import SubdomainClassifier
from subdomain_classifier.cli import main as cli_main
from subdomain_classifier.input import load_hostnames_from_file, load_hostnames_from_text
from subdomain_classifier.output import format_results
from subdomain_classifier.stats import compute_stats, format_stats_text


class InputOutputStatsCLITests(unittest.TestCase):
    def test_duplicate_domains_and_signal_merging(self) -> None:
        payload = "\n".join(
            [
                json.dumps({"hostname": "Dev-API.Example.com.", "http_status": 200, "technologies": ["Kong"]}),
                json.dumps({"hostname": "dev-api.example.com", "endpoints": ["/api/v1"], "technologies": ["Nginx"]}),
                json.dumps({"hostname": "dev-api.example.com", "cname": ["api.elb.amazonaws.com"]}),
            ]
        )
        valid, invalids = load_hostnames_from_text(payload, input_format="jsonl")
        self.assertEqual(invalids, [])
        self.assertEqual(len(valid), 1)
        rec = valid[0]
        self.assertEqual(rec.hostname, "dev-api.example.com")
        self.assertEqual(rec.duplicate_count, 3)
        self.assertEqual(rec.signals.http_status, 200)
        self.assertEqual(rec.signals.technologies, ["Kong", "Nginx"])
        self.assertEqual(rec.signals.endpoints, ["/api/v1"])
        self.assertEqual(rec.signals.cname, ["api.elb.amazonaws.com"])

    def test_invalid_inputs_rejected_without_crashing(self) -> None:
        raw = "\n".join(
            [
                "# comment line should be ignored",
                "",
                "valid-api.example.com",
                "https://api.example.com",
                "*.wildcard.example.com",
                "192.168.1.10",
                "localhost",
                "-badhyphen.example.com",
                "double..dot.example.com",
                "has space.example.com",
                "bad.tld.123",
            ]
        )
        valid, invalids = load_hostnames_from_text(raw, input_format="txt")
        self.assertEqual([v.hostname for v in valid], ["valid-api.example.com"])
        self.assertEqual(len(invalids), 8)

    def test_input_file_never_modified(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "subdomains.txt"
            original_content = "dev-api.example.com\ngrafana.example.com\n"
            p.write_text(original_content, encoding="utf-8")
            records, _ = load_hostnames_from_file(p)
            self.assertEqual(len(records), 2)
            self.assertEqual(p.read_text(encoding="utf-8"), original_content)

    def test_output_formats_json_jsonl_csv(self) -> None:
        clf = SubdomainClassifier()
        results = [
            clf.classify_hostname("dev-api.example.com"),
            clf.classify_hostname("internal.example.com"),
        ]

        json_out = json.loads(format_results(results, "json"))
        self.assertEqual(len(json_out), 2)
        self.assertEqual(json_out[0]["hostname"], "dev-api.example.com")

        jsonl_lines = [ln for ln in format_results(results, "jsonl").splitlines() if ln.strip()]
        self.assertEqual(len(jsonl_lines), 2)
        self.assertEqual(json.loads(jsonl_lines[1])["categories"], ["internal", "unknown_function"])

        csv_rows = list(csv.DictReader(io.StringIO(format_results(results, "csv"))))
        self.assertEqual(len(csv_rows), 2)
        self.assertEqual(csv_rows[0]["categories"], "api;development")
        self.assertEqual(csv_rows[1]["requires_review"], "true")

    def test_stats_distinguishes_unique_hostnames_from_category_assignments(self) -> None:
        clf = SubdomainClassifier()
        results = [
            clf.classify_hostname("dev-api.example.com"),  # 2 categories: api, development
            clf.classify_hostname("grafana-staging.example.com"),  # 2 categories: monitoring, development
            clf.classify_hostname("code.example.com"),  # 1 category: code_repository
            clf.classify_hostname("mystery-x.example.com"),  # unknown
            clf.classify_hostname("mystery-y.example.com"),  # unknown
        ]
        summary = compute_stats(results, top_unknown_limit=5)
        self.assertEqual(summary.total_hostnames, 5)
        # 2 + 2 + 1 + 1 + 1 = 7 category assignments across 5 unique hostnames
        self.assertEqual(summary.total_category_assignments, 7)
        self.assertEqual(summary.multi_category_hostnames, 2)
        self.assertEqual(summary.unclassified_hostnames, 2)
        self.assertEqual(summary.requires_review_count, 2)
        self.assertEqual(summary.category_counts["development"], 2)
        self.assertEqual(summary.top_unknown_tokens[0], ("mystery", 2))

        rendered = format_stats_text(summary)
        self.assertIn("Total unique hostnames processed : 5", rendered)
        self.assertIn("Total category assignments       : 7", rendered)

    def test_cli_end_to_end_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            in_file = tmp_dir / "subs.txt"
            out_json = tmp_dir / "classified.json"
            in_file.write_text(
                "code.example.com\ndev-api.example.com\ninternal.example.com\nxyzunk.example.com\n",
                encoding="utf-8",
            )

            # classify -> JSON file
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                rc = cli_main(["classify", "-i", str(in_file), "-o", str(out_json)])
            self.assertEqual(rc, 0)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(len(data), 4)

            # classify --show-unknown --format jsonl
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                rc = cli_main(["classify", "-i", str(in_file), "--show-unknown", "--format", "jsonl"])
            self.assertEqual(rc, 0)
            unk_lines = [json.loads(ln) for ln in stdout_buf.getvalue().splitlines() if ln.strip()]
            self.assertEqual([r["hostname"] for r in unk_lines], ["internal.example.com", "xyzunk.example.com"])

            # stats -i classified.json --format json
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                rc = cli_main(["stats", "-i", str(out_json), "--format", "json"])
            self.assertEqual(rc, 0)
            stats_obj = json.loads(stdout_buf.getvalue())
            self.assertEqual(stats_obj["total_hostnames"], 4)
            self.assertEqual(stats_obj["unclassified_hostnames"], 1)

            # dictionaries validate --format json
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                rc = cli_main(["dictionaries", "validate", "--format", "json"])
            self.assertEqual(rc, 0)
            val_obj = json.loads(stdout_buf.getvalue())
            self.assertTrue(val_obj["valid"])

            # dictionaries list --format json
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                rc = cli_main(["dictionaries", "list", "--format", "json"])
            self.assertEqual(rc, 0)
            list_obj = json.loads(stdout_buf.getvalue())
            self.assertGreaterEqual(len(list_obj["dictionaries"]), 10)


if __name__ == "__main__":
    unittest.main()
