"""Serialization of classification results to JSON, JSONL, and CSV."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Iterable, TextIO

from subdomain_classifier.models import ClassificationResult

CSV_COLUMNS = [
    "hostname",
    "categories",
    "tokens",
    "matched_terms",
    "unknown_tokens",
    "rules_applied",
    "confidence",
    "assessment_level",
    "requires_review",
    "review_reasons",
    "evidence_json",
    "duplicate_count",
]


def serialize_json(results: Iterable[ClassificationResult], pretty: bool = True) -> str:
    """Serialize results to a JSON array string."""
    payload = [res.to_dict() for res in results]
    if pretty:
        return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    return json.dumps(payload, ensure_ascii=False) + "\n"


def write_results_stream(
    results: Iterable[ClassificationResult],
    stream: TextIO,
    output_format: str = "json",
    pretty: bool = True,
) -> int:
    """Write classification results in JSON, JSONL, or CSV format to a text stream.

    Returns the number of written records.
    """
    fmt = output_format.lower()
    if fmt == "json":
        result_list = list(results)
        stream.write(serialize_json(result_list, pretty=pretty))
        return len(result_list)

    if fmt in {"jsonl", "ndjson"}:
        count = 0
        for res in results:
            stream.write(json.dumps(res.to_dict(), ensure_ascii=False) + "\n")
            count += 1
        return count

    if fmt == "csv":
        writer = csv.DictWriter(stream, fieldnames=CSV_COLUMNS, lineterminator="\n")
        writer.writeheader()
        count = 0
        for res in results:
            writer.writerow(
                {
                    "hostname": res.hostname,
                    "categories": ";".join(res.categories),
                    "tokens": ";".join(res.tokens),
                    "matched_terms": ";".join(res.matched_terms),
                    "unknown_tokens": ";".join(res.unknown_tokens),
                    "rules_applied": ";".join(res.rules_applied),
                    "confidence": f"{res.confidence:.4f}",
                    "assessment_level": res.assessment_level.value,
                    "requires_review": str(res.requires_review).lower(),
                    "review_reasons": ";".join(res.review_reasons),
                    "evidence_json": json.dumps(
                        [ev.to_dict() for ev in res.evidence], ensure_ascii=False
                    ),
                    "duplicate_count": str(res.duplicate_count),
                }
            )
            count += 1
        return count

    raise ValueError(f"Unsupported output format: {output_format}")


def format_results(
    results: Iterable[ClassificationResult],
    output_format: str = "json",
    pretty: bool = True,
) -> str:
    """Format results as a string in JSON, JSONL, or CSV."""
    buf = io.StringIO()
    write_results_stream(results, buf, output_format=output_format, pretty=pretty)
    return buf.getvalue()


def write_results_file(
    results: Iterable[ClassificationResult],
    path: Path,
    output_format: str = "json",
    pretty: bool = True,
) -> int:
    """Write classification results to a file, creating parent directories if needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        return write_results_stream(results, fh, output_format=output_format, pretty=pretty)
