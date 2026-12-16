"""Read-only input parsing, RFC-style hostname validation, and deduplication."""

from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path
from typing import Any, TextIO

from subdomain_classifier.models import EnrichmentSignals, HostnameInput, InvalidInputRecord

_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")

_HOSTNAME_KEYS = ("hostname", "host", "subdomain", "domain", "name", "fqdn")


def validate_hostname(raw: str) -> tuple[str | None, str | None]:
    """Validate and normalize a hostname without performing any network or DNS checks.

    Returns ``(normalized_hostname, error_reason)``.
    """
    value = raw.strip()
    if not value:
        return None, "empty hostname"

    if any(ch.isspace() for ch in value):
        return None, "contains whitespace"

    if "://" in value or "/" in value or "@" in value or ":" in value:
        return None, "contains URL scheme, path, port, or credentials"

    if "*" in value:
        return None, "contains wildcard character"

    normalized = value.rstrip(".").lower()
    if not normalized:
        return None, "empty after stripping trailing dot"

    if len(normalized) > 253:
        return None, "exceeds maximum DNS length (253)"

    if _IPV4_RE.match(normalized):
        return None, "IPv4 address is not a hostname"

    if "." not in normalized:
        return None, "missing domain separator (single label)"

    labels = normalized.split(".")
    for label in labels:
        if not label:
            return None, "contains empty label (consecutive dots)"
        if len(label) > 63:
            return None, f"label '{label[:16]}...' exceeds 63 characters"
        if not _LABEL_RE.match(label):
            return None, f"invalid characters or hyphen placement in label '{label}'"

    if not _TLD_RE.match(labels[-1]):
        return None, f"invalid top-level domain '{labels[-1]}'"

    return normalized, None


def _as_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return []
        if stripped.startswith("[") and stripped.endswith("]"):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, list):
                    return [str(v).strip() for v in parsed if str(v).strip()]
            except json.JSONDecodeError:
                pass
        if ";" in stripped:
            return [part.strip() for part in stripped.split(";") if part.strip()]
        return [stripped]
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [str(value).strip()]


def _as_optional_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (ValueError, TypeError):
        return None


def _parse_signals(obj: dict[str, Any], used_hostname_key: str) -> EnrichmentSignals:
    known_keys = {
        used_hostname_key,
        "cname",
        "cnames",
        "http_status",
        "status_code",
        "http_title",
        "title",
        "technologies",
        "tech",
        "endpoints",
        "paths",
    }
    cname = _as_str_list(obj.get("cname") if "cname" in obj else obj.get("cnames"))
    http_status = _as_optional_int(
        obj.get("http_status") if "http_status" in obj else obj.get("status_code")
    )
    raw_title = obj.get("http_title") if "http_title" in obj else obj.get("title")
    http_title = str(raw_title).strip() if raw_title is not None and str(raw_title).strip() else None
    technologies = _as_str_list(
        obj.get("technologies") if "technologies" in obj else obj.get("tech")
    )
    endpoints = _as_str_list(
        obj.get("endpoints") if "endpoints" in obj else obj.get("paths")
    )
    extra = {k: v for k, v in obj.items() if k not in known_keys and v not in (None, "", [])}
    return EnrichmentSignals(
        cname=cname,
        http_status=http_status,
        http_title=http_title,
        technologies=technologies,
        endpoints=endpoints,
        extra=extra,
    )


def _extract_record_from_dict(
    obj: dict[str, Any], line_number: int | None
) -> tuple[str | None, EnrichmentSignals, InvalidInputRecord | None]:
    hostname_key = next((k for k in _HOSTNAME_KEYS if k in obj), None)
    if hostname_key is None:
        return None, EnrichmentSignals(), InvalidInputRecord(
            raw_value=json.dumps(obj, ensure_ascii=False)[:200],
            reason="object missing hostname field",
            line_number=line_number,
        )
    raw_val = str(obj[hostname_key]) if obj[hostname_key] is not None else ""
    signals = _parse_signals(obj, hostname_key)
    return raw_val, signals, None


def _collect_records(
    raw_items: list[tuple[str, EnrichmentSignals, int | None]],
) -> tuple[list[HostnameInput], list[InvalidInputRecord]]:
    deduped: dict[str, HostnameInput] = {}
    invalids: list[InvalidInputRecord] = []

    for raw_hostname, signals, line_number in raw_items:
        normalized, error = validate_hostname(raw_hostname)
        if error or normalized is None:
            invalids.append(
                InvalidInputRecord(
                    raw_value=raw_hostname,
                    reason=error or "invalid hostname",
                    line_number=line_number,
                )
            )
            continue

        if normalized in deduped:
            existing = deduped[normalized]
            existing.duplicate_count += 1
            if signals.has_any():
                existing.signals = existing.signals.merge(signals)
        else:
            deduped[normalized] = HostnameInput(
                raw_hostname=raw_hostname.strip(),
                hostname=normalized,
                signals=signals,
                duplicate_count=1,
            )

    return list(deduped.values()), invalids


def _parse_json_content(text: str) -> tuple[list[HostnameInput], list[InvalidInputRecord]]:
    data = json.loads(text)
    if isinstance(data, dict):
        for container_key in ("subdomains", "hostnames", "items", "results", "data"):
            if container_key in data and isinstance(data[container_key], list):
                data = data[container_key]
                break
        else:
            data = [data]

    if not isinstance(data, list):
        return [], [InvalidInputRecord(raw_value=text[:120], reason="unsupported JSON root type")]

    raw_items: list[tuple[str, EnrichmentSignals, int | None]] = []
    early_invalids: list[InvalidInputRecord] = []
    for idx, item in enumerate(data, start=1):
        if isinstance(item, str):
            raw_items.append((item, EnrichmentSignals(), idx))
        elif isinstance(item, dict):
            raw_val, signals, err = _extract_record_from_dict(item, idx)
            if err is not None:
                early_invalids.append(err)
            elif raw_val is not None:
                raw_items.append((raw_val, signals, idx))
        else:
            early_invalids.append(
                InvalidInputRecord(raw_value=str(item), reason="unsupported JSON item type", line_number=idx)
            )

    valid, invalids = _collect_records(raw_items)
    return valid, [*early_invalids, *invalids]


def _parse_jsonl_lines(lines: list[str]) -> tuple[list[HostnameInput], list[InvalidInputRecord]]:
    raw_items: list[tuple[str, EnrichmentSignals, int | None]] = []
    early_invalids: list[InvalidInputRecord] = []

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            early_invalids.append(
                InvalidInputRecord(raw_value=stripped[:200], reason=f"invalid JSONL: {exc}", line_number=idx)
            )
            continue

        if isinstance(obj, str):
            raw_items.append((obj, EnrichmentSignals(), idx))
        elif isinstance(obj, dict):
            raw_val, signals, err = _extract_record_from_dict(obj, idx)
            if err is not None:
                early_invalids.append(err)
            elif raw_val is not None:
                raw_items.append((raw_val, signals, idx))
        else:
            early_invalids.append(
                InvalidInputRecord(raw_value=stripped[:200], reason="unsupported JSONL item", line_number=idx)
            )

    valid, invalids = _collect_records(raw_items)
    return valid, [*early_invalids, *invalids]


def _parse_csv_content(text: str) -> tuple[list[HostnameInput], list[InvalidInputRecord]]:
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        return [], []
    normalized_fields = {f.strip().lower(): f for f in reader.fieldnames if f}
    if not any(k in normalized_fields for k in _HOSTNAME_KEYS):
        return [], [
            InvalidInputRecord(
                raw_value=",".join(reader.fieldnames),
                reason="CSV missing hostname column (expected one of: hostname, host, subdomain, domain)",
                line_number=1,
            )
        ]

    raw_items: list[tuple[str, EnrichmentSignals, int | None]] = []
    early_invalids: list[InvalidInputRecord] = []
    for idx, row in enumerate(reader, start=2):
        lowered = {k.strip().lower(): v for k, v in row.items() if k is not None}
        raw_val, signals, err = _extract_record_from_dict(lowered, idx)
        if err is not None:
            early_invalids.append(err)
        elif raw_val is not None:
            raw_items.append((raw_val, signals, idx))

    valid, invalids = _collect_records(raw_items)
    return valid, [*early_invalids, *invalids]


def _parse_text_lines(lines: list[str]) -> tuple[list[HostnameInput], list[InvalidInputRecord]]:
    raw_items: list[tuple[str, EnrichmentSignals, int | None]] = []
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        raw_items.append((stripped, EnrichmentSignals(), idx))
    return _collect_records(raw_items)


def load_hostnames_from_text(
    text: str, input_format: str = "auto"
) -> tuple[list[HostnameInput], list[InvalidInputRecord]]:
    """Parse hostnames and optional signals from raw text (file content or stdin)."""
    fmt = input_format.lower()
    stripped = text.lstrip()
    if not stripped:
        return [], []

    if fmt == "auto":
        if stripped.startswith("["):
            fmt = "json"
        elif stripped.startswith("{"):
            lines = [ln for ln in text.splitlines() if ln.strip()]
            if len(lines) > 1:
                try:
                    json.loads(text)
                    fmt = "json"
                except json.JSONDecodeError:
                    fmt = "jsonl"
            else:
                fmt = "jsonl"
        else:
            first_line = stripped.splitlines()[0].strip().lower()
            if "," in first_line and any(
                col.strip() in _HOSTNAME_KEYS for col in first_line.split(",")
            ):
                fmt = "csv"
            else:
                fmt = "txt"

    if fmt == "json":
        return _parse_json_content(text)
    if fmt in {"jsonl", "ndjson"}:
        return _parse_jsonl_lines(text.splitlines())
    if fmt == "csv":
        return _parse_csv_content(text)
    return _parse_text_lines(text.splitlines())


def load_hostnames_from_file(
    path: Path, input_format: str = "auto"
) -> tuple[list[HostnameInput], list[InvalidInputRecord]]:
    """Read hostnames from a local file without modifying the file."""
    fmt = input_format.lower()
    if fmt == "auto":
        suffix = path.suffix.lower()
        if suffix == ".json":
            fmt = "json"
        elif suffix in {".jsonl", ".ndjson"}:
            fmt = "jsonl"
        elif suffix == ".csv":
            fmt = "csv"
        else:
            fmt = "auto"
    text = path.read_text(encoding="utf-8")
    return load_hostnames_from_text(text, input_format=fmt)


def load_hostnames_from_stream(
    stream: TextIO, input_format: str = "auto"
) -> tuple[list[HostnameInput], list[InvalidInputRecord]]:
    """Read hostnames from stdin or any text stream."""
    return load_hostnames_from_text(stream.read(), input_format=input_format)
