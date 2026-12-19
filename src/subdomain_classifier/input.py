"""Read-only input parsing, RFC-style hostname validation, URL extraction, and deduplication."""

from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path
from typing import Any, Iterable, TextIO
from urllib.parse import urlsplit

from subdomain_classifier.models import EnrichmentSignals, HostnameInput, InvalidInputRecord

_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
_HOST_PORT_RE = re.compile(r"^([^:/\s]+):(\d{1,5})$")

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


def _parse_port_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        port = int(str(value).strip())
    except (ValueError, TypeError):
        return None
    return port if 1 <= port <= 65535 else None


def _parse_ports(value: Any) -> list[int]:
    if value is None or value == "":
        return []
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        p = _parse_port_int(int(value))
        return [p] if p is not None else []
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return []
        if stripped.startswith("[") and stripped.endswith("]"):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, list):
                    return _parse_ports(parsed)
            except json.JSONDecodeError:
                pass
        parts = re.split(r"[;,\s]+", stripped)
        out: list[int] = []
        for part in parts:
            p = _parse_port_int(part)
            if p is not None and p not in out:
                out.append(p)
        return out
    if isinstance(value, list):
        out = []
        for item in value:
            p = _parse_port_int(item)
            if p is not None and p not in out:
                out.append(p)
        return out
    return []


def _extract_host_and_port(raw: str) -> tuple[str, int | None]:
    """Split ``host:port`` from structured tool outputs (e.g., httpx) while keeping host intact."""
    stripped = raw.strip()
    m = _HOST_PORT_RE.match(stripped)
    if m:
        port = _parse_port_int(m.group(2))
        if port is not None:
            return m.group(1), port
    return stripped, None


MAX_ENDPOINT_LENGTH = 120
_BAD_ENDPOINT_CHARS_RE = re.compile(r"""[\s<>"'$,{}|\\`;\x00-\x1f\x7f]""")
_BAD_ENDPOINT_ENCODED_RE = re.compile(
    r"%(?:3c|3e|22|27|00|0a|0d|60|24|7b|7d)", re.IGNORECASE
)
_WSDL_QUERY_RE = re.compile(r"(?:^|&)wsdl(?:=|$)", re.IGNORECASE)


def sanitize_endpoint(raw_path: str, max_length: int = MAX_ENDPOINT_LENGTH) -> str | None:
    """Drop overly long, corrupted, or payload-like paths (e.g. noisy Wayback dumps)."""
    path = raw_path.strip()
    if not path or path == "/":
        return None
    if not path.startswith("/"):
        path = f"/{path}"
    if len(path) > max_length:
        return None
    lower = path.lower()
    if "http://" in lower or "https://" in lower:
        return None
    if _BAD_ENDPOINT_CHARS_RE.search(path) or _BAD_ENDPOINT_ENCODED_RE.search(path):
        return None
    return path


def _parse_url_parts(raw_url: str) -> tuple[str | None, int | None, str | None]:
    """Parse an HTTP(S) URL completely offline into ``(hostname, port, sanitized_path)``."""
    value = raw_url.strip()
    if not value or "://" not in value:
        return None, None, None
    try:
        parts = urlsplit(value)
    except ValueError:
        return None, None, None
    host = parts.hostname
    if not host:
        return None, None, None
    try:
        port = parts.port
    except ValueError:
        port = None
    endpoint = sanitize_endpoint(parts.path)
    if endpoint and parts.query and _WSDL_QUERY_RE.search(parts.query):
        lower_ep = endpoint.lower()
        if not lower_ep.endswith((".wsdl", ".asmx", ".svc")) and len(endpoint) + 5 <= MAX_ENDPOINT_LENGTH:
            endpoint = f"{endpoint}?wsdl"
    return host, port, endpoint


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
    if value is None or value == "" or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (ValueError, TypeError):
        return None


def _parse_signals(
    obj: dict[str, Any],
    used_hostname_key: str | None,
    extra_ports: list[int] | None = None,
    extra_endpoints: list[str] | None = None,
) -> EnrichmentSignals:
    known_keys = {
        "cname",
        "cnames",
        "http_status",
        "status_code",
        "status",
        "http_title",
        "title",
        "technologies",
        "tech",
        "endpoints",
        "paths",
        "port",
        "ports",
        "webserver",
        "cdn_name",
        "cdn",
        "dns_status",
    }
    if used_hostname_key:
        known_keys.add(used_hostname_key)

    cname = _as_str_list(obj.get("cname") if "cname" in obj else obj.get("cnames"))

    # Distinguish numeric HTTP status codes from DNS textual status codes (e.g. dnsx "NOERROR")
    raw_status = (
        obj.get("http_status")
        if "http_status" in obj
        else obj.get("status_code")
        if "status_code" in obj
        else obj.get("status")
    )
    http_status = _as_optional_int(raw_status)
    dns_status: str | None = None
    if obj.get("dns_status"):
        dns_status = str(obj["dns_status"]).strip() or None
    elif http_status is None and isinstance(raw_status, str) and raw_status.strip():
        dns_status = raw_status.strip()

    raw_title = obj.get("http_title") if "http_title" in obj else obj.get("title")
    http_title = str(raw_title).strip() if raw_title is not None and str(raw_title).strip() else None

    technologies = _as_str_list(
        obj.get("technologies") if "technologies" in obj else obj.get("tech")
    )
    raw_endpoints = _as_str_list(
        obj.get("endpoints") if "endpoints" in obj else obj.get("paths")
    )
    endpoints = [
        cleaned
        for ep in raw_endpoints
        if (cleaned := sanitize_endpoint(ep)) is not None
    ]
    if extra_endpoints:
        endpoints = list(
            dict.fromkeys(
                [
                    *endpoints,
                    *(cleaned for ep in extra_endpoints if (cleaned := sanitize_endpoint(ep)) is not None),
                ]
            )
        )

    ports = _parse_ports(obj.get("ports") if "ports" in obj else obj.get("port"))
    if extra_ports:
        ports = sorted(set(ports) | set(extra_ports))

    raw_webserver = obj.get("webserver")
    webserver = (
        str(raw_webserver).strip()
        if raw_webserver is not None and str(raw_webserver).strip()
        else None
    )

    raw_cdn = (
        obj.get("cdn_name")
        if obj.get("cdn_name")
        else obj.get("cdn")
        if obj.get("cdn")
        else obj.get("cdn_type")
    )
    cdn = str(raw_cdn).strip() if raw_cdn is not None and str(raw_cdn).strip() else None

    extra = {k: v for k, v in obj.items() if k not in known_keys and v not in (None, "", [])}
    return EnrichmentSignals(
        cname=cname,
        http_status=http_status,
        http_title=http_title,
        technologies=technologies,
        endpoints=endpoints,
        ports=ports,
        webserver=webserver,
        cdn=cdn,
        dns_status=dns_status,
        extra=extra,
    )


def _extract_record_from_dict(
    obj: dict[str, Any], line_number: int | None
) -> tuple[str | None, EnrichmentSignals, InvalidInputRecord | None]:
    extra_ports: list[int] = []
    extra_endpoints: list[str] = []

    # Inspect embedded URL fields (httpx `url`, ffuf `url`, arjun `value`)
    url_host: str | None = None
    for url_key in ("url", "value"):
        candidate = obj.get(url_key)
        if isinstance(candidate, str) and "://" in candidate:
            parsed_host, parsed_port, parsed_ep = _parse_url_parts(candidate)
            if parsed_host and url_host is None:
                url_host = parsed_host
            if parsed_port is not None:
                extra_ports.append(parsed_port)
            if parsed_ep:
                extra_endpoints.append(parsed_ep)

    hostname_key = next((k for k in _HOSTNAME_KEYS if k in obj), None)
    raw_val: str | None = None

    if hostname_key is not None and obj[hostname_key] is not None:
        candidate_host, candidate_port = _extract_host_and_port(str(obj[hostname_key]))
        if candidate_port is not None:
            extra_ports.append(candidate_port)
        raw_val = candidate_host
        # For arjun_params.jsonl (`domain` may hold apex while `value` holds the exact subdomain URL)
        # or httpx (`host` may hold an IP while `url` holds the hostname): prefer valid URL hostname
        # if `raw_val` is invalid OR if `hostname_key == "domain"` and `url_host` is a subdomain of it.
        norm_raw, raw_err = validate_hostname(raw_val)
        if url_host:
            norm_url, url_err = validate_hostname(url_host)
            if url_err is None and norm_url is not None:
                if raw_err is not None:
                    raw_val = norm_url
                elif (
                    hostname_key == "domain"
                    and norm_raw is not None
                    and norm_url.endswith(f".{norm_raw}")
                ):
                    raw_val = norm_url
    elif url_host is not None:
        # ffuf_results.jsonl and URL-only JSONL objects without an explicit `host` key
        raw_val = url_host
    else:
        return None, EnrichmentSignals(), InvalidInputRecord(
            raw_value=json.dumps(obj, ensure_ascii=False)[:200],
            reason="object missing hostname field",
            line_number=line_number,
        )

    signals = _parse_signals(
        obj,
        hostname_key,
        extra_ports=extra_ports,
        extra_endpoints=extra_endpoints,
    )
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


def merge_hostname_inputs(
    primary_batches: Iterable[list[HostnameInput]],
    enrichment_batches: Iterable[list[HostnameInput]] = (),
    enrich_only_existing: bool = False,
) -> list[HostnameInput]:
    """Merge multiple input/enrichment batches by normalized hostname without losing signals.

    If ``enrich_only_existing`` is True and at least one primary hostname exists,
    enrichment batches only attach signals to hostnames already present in the
    primary batches (useful for merging historical URLs into live DNS/HTTP hosts).
    """
    merged: dict[str, HostnameInput] = {}

    for batch in primary_batches:
        for rec in batch:
            if rec.hostname in merged:
                existing = merged[rec.hostname]
                existing.duplicate_count += rec.duplicate_count
                if rec.signals.has_any():
                    existing.signals = existing.signals.merge(rec.signals)
            else:
                merged[rec.hostname] = HostnameInput(
                    raw_hostname=rec.raw_hostname,
                    hostname=rec.hostname,
                    signals=rec.signals,
                    duplicate_count=rec.duplicate_count,
                )

    restrict = enrich_only_existing and bool(merged)
    for batch in enrichment_batches:
        for rec in batch:
            if rec.hostname in merged:
                existing = merged[rec.hostname]
                if rec.signals.has_any():
                    existing.signals = existing.signals.merge(rec.signals)
            elif not restrict:
                merged[rec.hostname] = HostnameInput(
                    raw_hostname=rec.raw_hostname,
                    hostname=rec.hostname,
                    signals=rec.signals,
                    duplicate_count=rec.duplicate_count,
                )

    return list(merged.values())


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
    if not any(k in normalized_fields for k in (*_HOSTNAME_KEYS, "url")):
        return [], [
            InvalidInputRecord(
                raw_value=",".join(reader.fieldnames),
                reason="CSV missing hostname column (expected one of: hostname, host, subdomain, domain, url)",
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


def _parse_url_lines(lines: list[str]) -> tuple[list[HostnameInput], list[InvalidInputRecord]]:
    """Parse plain-text URL lists (katana, waybackurls, gau) offline into HostnameInput records."""
    raw_items: list[tuple[str, EnrichmentSignals, int | None]] = []
    early_invalids: list[InvalidInputRecord] = []

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "://" in stripped:
            host, port, endpoint = _parse_url_parts(stripped)
            if not host:
                early_invalids.append(
                    InvalidInputRecord(raw_value=stripped[:200], reason="could not parse URL hostname", line_number=idx)
                )
                continue
            signals = EnrichmentSignals(
                ports=[port] if port is not None else [],
                endpoints=[endpoint] if endpoint else [],
            )
            raw_items.append((host, signals, idx))
        else:
            raw_items.append((stripped, EnrichmentSignals(), idx))

    valid, invalids = _collect_records(raw_items)
    return valid, [*early_invalids, *invalids]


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
                col.strip() in (*_HOSTNAME_KEYS, "url") for col in first_line.split(",")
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
    if fmt == "urls":
        return _parse_url_lines(text.splitlines())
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
