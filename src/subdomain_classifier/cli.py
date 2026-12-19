"""Command-line interface for the deterministic subdomain classifier."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from subdomain_classifier import __version__
from subdomain_classifier.classifier import SubdomainClassifier
from subdomain_classifier.dictionaries import (
    DictionaryRegistry,
    resolve_default_dictionaries_dir,
    validate_dictionaries,
)
from subdomain_classifier.input import (
    load_hostnames_from_file,
    load_hostnames_from_stream,
    merge_hostname_inputs,
)
from subdomain_classifier.models import ClassificationResult, HostnameInput, InvalidInputRecord
from subdomain_classifier.output import write_results_file, write_results_stream
from subdomain_classifier.stats import (
    compute_stats,
    format_stats_text,
    load_classified_records_from_file,
    load_classified_records_from_stream,
)


def _infer_output_format(output_path: Path | None, explicit_format: str | None) -> str:
    if explicit_format:
        return explicit_format.lower()
    if output_path is not None:
        suffix = output_path.suffix.lower()
        if suffix == ".csv":
            return "csv"
        if suffix in {".jsonl", ".ndjson"}:
            return "jsonl"
    return "json"


def _filter_results(
    results: list[ClassificationResult],
    show_unknown: bool,
    only_review: bool,
    category_filter: str | None,
) -> list[ClassificationResult]:
    filtered = results
    if show_unknown:
        filtered = [
            r
            for r in filtered
            if "unknown" in r.categories
            or "unknown_function" in r.categories
            or bool(r.unknown_tokens)
        ]
    if only_review:
        filtered = [r for r in filtered if r.requires_review]
    if category_filter:
        cat_norm = category_filter.strip().lower()
        filtered = [r for r in filtered if cat_norm in r.categories]
    return filtered


def _cmd_classify(args: argparse.Namespace) -> int:
    dict_dir = Path(args.dictionaries).expanduser() if args.dictionaries else None
    registry = DictionaryRegistry.load(dict_dir)
    classifier = SubdomainClassifier(registry=registry, base_domains=args.base_domain)

    primary_sources: list[str] = args.input or []
    enrich_sources: list[str] = args.enrich or []
    url_sources: list[str] = args.urls or []

    primary_batches: list[list[HostnameInput]] = []
    enrichment_batches: list[list[HostnameInput]] = []
    invalids: list[InvalidInputRecord] = []

    if primary_sources:
        for src in primary_sources:
            if src == "-":
                batch, inv = load_hostnames_from_stream(sys.stdin, input_format=args.input_format)
            else:
                input_path = Path(src)
                if not input_path.is_file():
                    print(f"Error: input file not found: {input_path}", file=sys.stderr)
                    return 2
                batch, inv = load_hostnames_from_file(input_path, input_format=args.input_format)
            primary_batches.append(batch)
            invalids.extend(inv)
    elif not enrich_sources and not url_sources:
        if sys.stdin.isatty():
            print(
                "Error: no input file provided and stdin is empty. Pass -i <file> or pipe data via stdin.",
                file=sys.stderr,
            )
            return 2
        batch, inv = load_hostnames_from_stream(sys.stdin, input_format=args.input_format)
        primary_batches.append(batch)
        invalids.extend(inv)

    for src in enrich_sources:
        enrich_path = Path(src)
        if not enrich_path.is_file():
            print(f"Error: enrichment file not found: {enrich_path}", file=sys.stderr)
            return 2
        batch, inv = load_hostnames_from_file(enrich_path, input_format="auto")
        enrichment_batches.append(batch)
        invalids.extend(inv)

    for src in url_sources:
        url_path = Path(src)
        if not url_path.is_file():
            print(f"Error: URL file not found: {url_path}", file=sys.stderr)
            return 2
        batch, inv = load_hostnames_from_file(url_path, input_format="urls")
        enrichment_batches.append(batch)
        invalids.extend(inv)

    records = merge_hostname_inputs(
        primary_batches=primary_batches,
        enrichment_batches=enrichment_batches,
        enrich_only_existing=not args.include_enrich_hosts,
    )

    results = classifier.classify_many(records)
    results = _filter_results(
        results,
        show_unknown=args.show_unknown,
        only_review=args.only_review,
        category_filter=args.category,
    )

    output_path = Path(args.output) if args.output and args.output != "-" else None
    out_fmt = _infer_output_format(output_path, args.format)

    if output_path is not None:
        write_results_file(results, output_path, output_format=out_fmt, pretty=not args.compact)
    else:
        write_results_stream(results, sys.stdout, output_format=out_fmt, pretty=not args.compact)

    if invalids:
        if args.invalid_output:
            inv_path = Path(args.invalid_output)
            inv_path.parent.mkdir(parents=True, exist_ok=True)
            inv_path.write_text(
                json.dumps([inv.to_dict() for inv in invalids], indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        if not args.quiet:
            print(
                f"Notice: skipped {len(invalids)} invalid input line(s).",
                file=sys.stderr,
            )

    return 0


def _cmd_dictionaries_list(args: argparse.Namespace) -> int:
    dict_dir = Path(args.dictionaries).expanduser() if args.dictionaries else resolve_default_dictionaries_dir()
    registry = DictionaryRegistry.load(dict_dir)
    infos = registry.list_dictionaries()

    if args.format == "json":
        payload = {
            "dictionaries_dir": str(registry.dictionaries_dir),
            "categories": sorted(registry.categories.keys()),
            "dictionaries": [
                {
                    "name": info.name,
                    "source": info.source,
                    "entries": info.entry_count,
                    "override": info.override,
                    "categories": list(info.categories),
                    "path": info.path,
                }
                for info in infos
            ],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    print(f"Dictionaries directory: {registry.dictionaries_dir}")
    print(f"Registered categories ({len(registry.categories)}): {', '.join(sorted(registry.categories))}")
    print("")
    print(f"{'NAME':<22} {'SOURCE':<24} {'ENTRIES':>8} {'OVERRIDE':<9} CATEGORIES")
    print("-" * 92)
    for info in infos:
        cats = ", ".join(info.categories[:6])
        if len(info.categories) > 6:
            cats += f" (+{len(info.categories) - 6} more)"
        print(
            f"{info.name:<22} {info.source:<24} {info.entry_count:>8} "
            f"{str(info.override).lower():<9} {cats or '(context-only)'}"
        )
    return 0


def _cmd_dictionaries_validate(args: argparse.Namespace) -> int:
    dict_dir = Path(args.dictionaries).expanduser() if args.dictionaries else resolve_default_dictionaries_dir()
    report = validate_dictionaries(dict_dir)
    passed = report.valid and (not args.strict or len(report.warnings) == 0)

    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
        return 0 if passed else 1

    status = "VALID" if passed else "INVALID"
    print(f"Dictionary Validation: {status}")
    print(f"  Dictionaries : {report.dictionary_count}")
    print(f"  Categories   : {report.category_count}")
    print(f"  Total entries: {report.total_entries}")
    print(f"  Unique terms : {report.unique_terms}")
    print(f"  Errors       : {len(report.errors)}")
    print(f"  Warnings     : {len(report.warnings)}")

    if report.errors:
        print("\nErrors:")
        for err in report.errors:
            print(f"  - {err}")

    if report.warnings and args.show_warnings:
        print("\nWarnings:")
        for warn in report.warnings:
            print(f"  - {warn}")
    elif report.warnings:
        print("\nTip: pass --show-warnings to inspect cross-dictionary overlap notices.")

    return 0 if passed else 1


def _cmd_stats(args: argparse.Namespace) -> int:
    if args.input and args.input != "-":
        input_path = Path(args.input)
        if not input_path.is_file():
            print(f"Error: classified file not found: {input_path}", file=sys.stderr)
            return 2
        records = load_classified_records_from_file(input_path)
    else:
        if sys.stdin.isatty() and not args.input:
            print(
                "Error: no input file provided and stdin is empty. Pass -i <classified.json> or pipe JSON/JSONL.",
                file=sys.stderr,
            )
            return 2
        records = load_classified_records_from_stream(sys.stdin)

    summary = compute_stats(records, top_unknown_limit=args.top_unknown)
    if args.format == "json":
        print(json.dumps(summary.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(format_stats_text(summary), end="")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="classifier",
        description="Deterministic rule-based CLI classifier for subdomains (offline, no network I/O).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # classify
    p_classify = subparsers.add_parser(
        "classify",
        help="Classify subdomains from a file or stdin.",
    )
    p_classify.add_argument(
        "-i",
        "--input",
        action="append",
        help="Input file path (.txt, .json, .jsonl, .csv) or '-' for stdin (repeatable; multiple files are merged by hostname).",
    )
    p_classify.add_argument(
        "-e",
        "--enrich",
        action="append",
        help="Additional recon signal file (.jsonl, .json, .csv; e.g., httpx, naabu, ffuf, arjun) merged by hostname (repeatable).",
    )
    p_classify.add_argument(
        "--urls",
        action="append",
        help="Plain-text URL list (e.g., katana, waybackurls, gau) parsed offline to extract endpoints per hostname (repeatable).",
    )
    p_classify.add_argument(
        "--include-enrich-hosts",
        action="store_true",
        help="Also emit hostnames found only in --enrich/--urls files (by default, when -i is given, --enrich/--urls only enrich primary hosts).",
    )
    p_classify.add_argument(
        "-o",
        "--output",
        help="Output file path (default: stdout).",
    )
    p_classify.add_argument(
        "--format",
        choices=["json", "jsonl", "csv"],
        default=None,
        help="Output format (default: inferred from -o extension, or json).",
    )
    p_classify.add_argument(
        "--input-format",
        choices=["auto", "txt", "json", "jsonl", "csv", "urls"],
        default="auto",
        help="Input format for -i/stdin (default: auto-detect).",
    )
    p_classify.add_argument(
        "--show-unknown",
        action="store_true",
        help="Filter output to hostnames with unknown/unknown_function categories or unrecognized tokens.",
    )
    p_classify.add_argument(
        "--only-review",
        action="store_true",
        help="Filter output to hostnames flagged with requires_review=true.",
    )
    p_classify.add_argument(
        "--category",
        help="Filter output to hostnames assigned a specific category.",
    )
    p_classify.add_argument(
        "--base-domain",
        action="append",
        help="Explicit target root domain(s) to strip when extracting subdomain labels (repeatable).",
    )
    p_classify.add_argument(
        "--dictionaries",
        help="Path to an external dictionaries directory.",
    )
    p_classify.add_argument(
        "--invalid-output",
        help="Optional JSON file path to record rejected/invalid input lines.",
    )
    p_classify.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact (non-indented) JSON output.",
    )
    p_classify.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress informational stderr notices.",
    )
    p_classify.set_defaults(func=_cmd_classify)

    # dictionaries
    p_dicts = subparsers.add_parser(
        "dictionaries",
        help="Inspect and validate external semantic dictionaries.",
    )
    dicts_sub = p_dicts.add_subparsers(dest="dict_command", required=True)

    p_dlist = dicts_sub.add_parser("list", help="List loaded dictionaries and registered categories.")
    p_dlist.add_argument("--dictionaries", help="Path to an external dictionaries directory.")
    p_dlist.add_argument("--format", choices=["text", "json"], default="text")
    p_dlist.set_defaults(func=_cmd_dictionaries_list)

    p_dval = dicts_sub.add_parser("validate", help="Validate dictionary schemas and category integrity.")
    p_dval.add_argument("--dictionaries", help="Path to an external dictionaries directory.")
    p_dval.add_argument("--format", choices=["text", "json"], default="text")
    p_dval.add_argument("--show-warnings", action="store_true", help="Print cross-dictionary overlap warnings.")
    p_dval.add_argument("--strict", action="store_true", help="Fail if any warnings are present.")
    p_dval.set_defaults(func=_cmd_dictionaries_validate)

    # stats
    p_stats = subparsers.add_parser(
        "stats",
        help="Summarize statistics from classified JSON or JSONL output.",
    )
    p_stats.add_argument(
        "-i",
        "--input",
        help="Classified JSON or JSONL file path, or '-' for stdin (default: stdin).",
    )
    p_stats.add_argument("--format", choices=["text", "json"], default="text")
    p_stats.add_argument(
        "--top-unknown",
        type=int,
        default=20,
        help="Maximum number of frequent unknown tokens to display (default: 20).",
    )
    p_stats.set_defaults(func=_cmd_stats)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
