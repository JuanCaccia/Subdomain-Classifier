"""Statistics computation over classified subdomain datasets (JSON and JSONL)."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, TextIO

from subdomain_classifier.models import ClassificationResult, StatsSummary


def load_classified_records_from_text(text: str) -> list[dict[str, Any]]:
    """Load classified records from either JSON array or JSONL text."""
    stripped = text.lstrip()
    if not stripped:
        return []

    if stripped.startswith("["):
        data = json.loads(text)
        if not isinstance(data, list):
            raise ValueError("Expected a JSON list of classification results.")
        return [item for item in data if isinstance(item, dict)]

    # Try full JSON object first, otherwise parse line-by-line JSONL
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) == 1:
        parsed = json.loads(lines[0])
        if isinstance(parsed, list):
            return [item for item in parsed if isinstance(item, dict)]
        if isinstance(parsed, dict):
            if "results" in parsed and isinstance(parsed["results"], list):
                return [item for item in parsed["results"] if isinstance(item, dict)]
            return [parsed]
        raise ValueError("Unsupported classified input structure.")

    records: list[dict[str, Any]] = []
    for idx, line in enumerate(lines, start=1):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSONL at line {idx}: {exc}") from exc
        if isinstance(obj, dict):
            records.append(obj)
    return records


def load_classified_records_from_file(path: Path) -> list[dict[str, Any]]:
    """Read classified records from a JSON or JSONL file without modifying it."""
    return load_classified_records_from_text(path.read_text(encoding="utf-8"))


def load_classified_records_from_stream(stream: TextIO) -> list[dict[str, Any]]:
    """Read classified records from stdin or any text stream."""
    return load_classified_records_from_text(stream.read())


def compute_stats(
    records: Iterable[ClassificationResult | dict[str, Any]],
    top_unknown_limit: int = 20,
) -> StatsSummary:
    """Compute aggregate metrics while clearly separating unique hostnames from category counts."""
    total_hostnames = 0
    total_category_assignments = 0
    category_counter: Counter[str] = Counter()
    unknown_token_counter: Counter[str] = Counter()
    assessment_counter: Counter[str] = Counter()
    multi_category_hostnames = 0
    unclassified_hostnames = 0
    requires_review_count = 0

    for item in records:
        rec = item.to_dict() if isinstance(item, ClassificationResult) else item
        total_hostnames += 1

        raw_cats = rec.get("categories") or []
        # Deduplicate categories per hostname defensively so counts reflect unique hostnames per category
        unique_cats = list(dict.fromkeys(str(c) for c in raw_cats))
        total_category_assignments += len(unique_cats)
        for cat in unique_cats:
            category_counter[cat] += 1

        effective_cats = [c for c in unique_cats if c not in {"unknown", "unknown_function"}]
        if len(effective_cats) > 1:
            multi_category_hostnames += 1

        if not unique_cats or unique_cats == ["unknown"]:
            unclassified_hostnames += 1

        if bool(rec.get("requires_review", False)):
            requires_review_count += 1

        for tok in rec.get("unknown_tokens") or []:
            tok_str = str(tok).strip().lower()
            if tok_str:
                unknown_token_counter[tok_str] += 1

        level = str(rec.get("assessment_level") or "unknown")
        assessment_counter[level] += 1

    sorted_categories = dict(
        sorted(category_counter.items(), key=lambda kv: (-kv[1], kv[0]))
    )
    sorted_levels = dict(
        sorted(assessment_counter.items(), key=lambda kv: (-kv[1], kv[0]))
    )
    top_unknown = unknown_token_counter.most_common(top_unknown_limit)

    return StatsSummary(
        total_hostnames=total_hostnames,
        total_category_assignments=total_category_assignments,
        category_counts=sorted_categories,
        multi_category_hostnames=multi_category_hostnames,
        unclassified_hostnames=unclassified_hostnames,
        requires_review_count=requires_review_count,
        top_unknown_tokens=top_unknown,
        assessment_level_counts=sorted_levels,
    )


def format_stats_text(summary: StatsSummary) -> str:
    """Render a human-readable summary clearly distinguishing hostnames from category assignments."""
    lines = [
        "Subdomain Classification Summary",
        "================================",
        f"Total unique hostnames processed : {summary.total_hostnames}",
        f"Total category assignments       : {summary.total_category_assignments} (a hostname may have multiple categories)",
        f"Multi-category hostnames         : {summary.multi_category_hostnames}",
        f"Unclassified hostnames (unknown) : {summary.unclassified_hostnames}",
        f"Requires manual review           : {summary.requires_review_count}",
        "",
        "Hostnames per category:",
    ]
    if summary.category_counts:
        width = max(len(k) for k in summary.category_counts)
        for cat, count in summary.category_counts.items():
            pct = (count / summary.total_hostnames * 100.0) if summary.total_hostnames else 0.0
            lines.append(f"  {cat:<{width}}  {count:>6}  ({pct:5.1f}%)")
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append("Assessment levels:")
    if summary.assessment_level_counts:
        width = max(len(k) for k in summary.assessment_level_counts)
        for lvl, count in summary.assessment_level_counts.items():
            lines.append(f"  {lvl:<{width}}  {count:>6}")
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append("Most frequent unknown tokens:")
    if summary.top_unknown_tokens:
        width = max(len(tok) for tok, _ in summary.top_unknown_tokens)
        for tok, count in summary.top_unknown_tokens:
            lines.append(f"  {tok:<{width}}  {count:>6}")
    else:
        lines.append("  (none)")

    return "\n".join(lines) + "\n"
