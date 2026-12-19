"""Typed data models for the deterministic subdomain classifier."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class AssessmentLevel(str, Enum):
    """Distinguishes heuristic naming matches from confirmed applications.

    VULNERABILITY_CONFIRMED is defined explicitly in the taxonomy so downstream
    consumers can rely on a shared vocabulary, but this classifier NEVER infers
    a vulnerability from a subdomain name or passive metadata.
    """

    UNCLASSIFIED = "unclassified"
    NAME_RECOGNIZED = "name_recognized"
    PRODUCT_IDENTIFIED = "product_identified"
    APPLICATION_CONFIRMED = "application_confirmed"
    VULNERABILITY_CONFIRMED = "vulnerability_confirmed"


@dataclass(frozen=True)
class CategoryDefinition:
    """Metadata describing an extensible semantic category."""

    name: str
    kind: str  # functional | environment | scope | modifier | fallback
    description: str


@dataclass(frozen=True)
class DictionaryEntry:
    """Single semantic dictionary entry with full provenance."""

    term: str
    categories: tuple[str, ...]
    source: str
    dictionary_name: str
    semantic_role: str  # environment | role | product | function | org | qualifier | geo | protocol | cloud | cicd
    is_product: bool = False
    subcategory: str = ""
    description: str = ""
    ambiguous: bool = False
    priority: int = 10


@dataclass
class EnrichmentSignals:
    """Optional passive signals supplied by external reconnaissance tools.

    The classifier never performs network requests and preserves original
    signals without overwriting them.
    """

    cname: list[str] = field(default_factory=list)
    http_status: int | None = None
    http_title: str | None = None
    technologies: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)
    webserver: str | None = None
    cdn: str | None = None
    dns_status: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def has_any(self) -> bool:
        return bool(
            self.cname
            or self.http_status is not None
            or (self.http_title is not None and self.http_title.strip())
            or self.technologies
            or self.endpoints
            or self.ports
            or (self.webserver is not None and self.webserver.strip())
            or (self.cdn is not None and self.cdn.strip())
            or (self.dns_status is not None and self.dns_status.strip())
            or self.extra
        )

    def merge(self, other: EnrichmentSignals) -> EnrichmentSignals:
        """Merge two signal sets without overwriting or losing original evidence."""
        merged_cname = list(dict.fromkeys([*self.cname, *other.cname]))
        merged_tech = list(dict.fromkeys([*self.technologies, *other.technologies]))
        merged_endpoints = list(dict.fromkeys([*self.endpoints, *other.endpoints]))
        merged_ports = sorted(set(self.ports) | set(other.ports))

        merged_extra = dict(self.extra)
        for key, value in other.extra.items():
            if key not in merged_extra:
                merged_extra[key] = value
            elif merged_extra[key] != value:
                existing = merged_extra[key]
                if isinstance(existing, list):
                    if value not in existing:
                        merged_extra[key] = [*existing, value]
                else:
                    merged_extra[key] = [existing, value]

        http_status = self.http_status if self.http_status is not None else other.http_status
        if (
            self.http_status is not None
            and other.http_status is not None
            and self.http_status != other.http_status
        ):
            merged_extra.setdefault("additional_http_statuses", [])
            if other.http_status not in merged_extra["additional_http_statuses"]:
                merged_extra["additional_http_statuses"].append(other.http_status)

        http_title = self.http_title if self.http_title else other.http_title
        if self.http_title and other.http_title and self.http_title != other.http_title:
            merged_extra.setdefault("additional_http_titles", [])
            if other.http_title not in merged_extra["additional_http_titles"]:
                merged_extra["additional_http_titles"].append(other.http_title)

        webserver = self.webserver if self.webserver else other.webserver
        if self.webserver and other.webserver and self.webserver != other.webserver:
            merged_extra.setdefault("additional_webservers", [])
            if other.webserver not in merged_extra["additional_webservers"]:
                merged_extra["additional_webservers"].append(other.webserver)

        cdn = self.cdn if self.cdn else other.cdn
        if self.cdn and other.cdn and self.cdn != other.cdn:
            merged_extra.setdefault("additional_cdns", [])
            if other.cdn not in merged_extra["additional_cdns"]:
                merged_extra["additional_cdns"].append(other.cdn)

        dns_status = self.dns_status if self.dns_status else other.dns_status
        if self.dns_status and other.dns_status and self.dns_status != other.dns_status:
            merged_extra.setdefault("additional_dns_statuses", [])
            if other.dns_status not in merged_extra["additional_dns_statuses"]:
                merged_extra["additional_dns_statuses"].append(other.dns_status)

        return EnrichmentSignals(
            cname=merged_cname,
            http_status=http_status,
            http_title=http_title,
            technologies=merged_tech,
            endpoints=merged_endpoints,
            ports=merged_ports,
            webserver=webserver,
            cdn=cdn,
            dns_status=dns_status,
            extra=merged_extra,
        )

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {}
        if self.cname:
            data["cname"] = list(self.cname)
        if self.dns_status is not None:
            data["dns_status"] = self.dns_status
        if self.http_status is not None:
            data["http_status"] = self.http_status
        if self.http_title is not None:
            data["http_title"] = self.http_title
        if self.webserver is not None:
            data["webserver"] = self.webserver
        if self.cdn is not None:
            data["cdn"] = self.cdn
        if self.ports:
            data["ports"] = list(self.ports)
        if self.technologies:
            data["technologies"] = list(self.technologies)
        if self.endpoints:
            data["endpoints"] = list(self.endpoints)
        if self.extra:
            data["extra"] = dict(self.extra)
        return data


@dataclass
class HostnameInput:
    """Validated and normalized hostname input record."""

    raw_hostname: str
    hostname: str
    signals: EnrichmentSignals = field(default_factory=EnrichmentSignals)
    duplicate_count: int = 1


@dataclass(frozen=True)
class InvalidInputRecord:
    """Record describing an invalid input entry that could not be classified."""

    raw_value: str
    reason: str
    line_number: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw_value": self.raw_value,
            "reason": self.reason,
            "line_number": self.line_number,
        }


@dataclass(frozen=True)
class TokenInfo:
    """Normalized token extracted from a subdomain label."""

    value: str
    original: str
    label_index: int
    position: int
    kind: str = "word"  # word | number | version | compound_part
    from_compound: str | None = None


@dataclass(frozen=True)
class TokenizationResult:
    """Full tokenization breakdown for a hostname."""

    hostname: str
    subdomain_labels: tuple[str, ...]
    root_domain: str
    tokens: tuple[TokenInfo, ...]
    compound_splits: tuple[tuple[str, tuple[str, ...]], ...] = ()
    ambiguous_compounds: tuple[str, ...] = ()

    @property
    def token_values(self) -> list[str]:
        return [t.value for t in self.tokens]


@dataclass(frozen=True)
class Evidence:
    """Concrete, explainable piece of evidence supporting a classification."""

    type: str  # dictionary_match | compound_match | pattern_match | external_signal | context_match | ambiguity_flag
    value: str
    category: str | None
    source: str
    original_token: str | None = None
    rule: str | None = None
    detail: str | None = None
    is_product: bool = False
    ambiguous: bool = False

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "type": self.type,
            "value": self.value,
            "category": self.category,
            "source": self.source,
        }
        if self.original_token is not None and self.original_token != self.value:
            payload["original_token"] = self.original_token
        if self.rule is not None:
            payload["rule"] = self.rule
        if self.detail is not None:
            payload["detail"] = self.detail
        if self.is_product:
            payload["is_product"] = True
        if self.ambiguous:
            payload["ambiguous"] = True
        return payload


@dataclass
class ClassificationResult:
    """Complete explainable classification output for a single hostname."""

    hostname: str
    categories: list[str]
    tokens: list[str]
    matched_terms: list[str]
    evidence: list[Evidence]
    rules_applied: list[str]
    unknown_tokens: list[str]
    confidence: float
    assessment_level: AssessmentLevel
    requires_review: bool
    review_reasons: list[str] = field(default_factory=list)
    input_signals: EnrichmentSignals | None = None
    duplicate_count: int = 1

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "hostname": self.hostname,
            "categories": list(self.categories),
            "tokens": list(self.tokens),
            "matched_terms": list(self.matched_terms),
            "evidence": [ev.to_dict() for ev in self.evidence],
            "rules_applied": list(self.rules_applied),
            "unknown_tokens": list(self.unknown_tokens),
            "confidence": round(self.confidence, 4),
            "assessment_level": self.assessment_level.value,
            "requires_review": self.requires_review,
        }
        if self.review_reasons:
            payload["review_reasons"] = list(self.review_reasons)
        if self.input_signals is not None and self.input_signals.has_any():
            payload["input_signals"] = self.input_signals.to_dict()
        if self.duplicate_count > 1:
            payload["duplicate_count"] = self.duplicate_count
        return payload


@dataclass
class StatsSummary:
    """Aggregate summary separating unique hostnames from category assignments."""

    total_hostnames: int
    total_category_assignments: int
    category_counts: dict[str, int]
    multi_category_hostnames: int
    unclassified_hostnames: int
    requires_review_count: int
    top_unknown_tokens: list[tuple[str, int]]
    assessment_level_counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_hostnames": self.total_hostnames,
            "total_category_assignments": self.total_category_assignments,
            "category_counts": dict(self.category_counts),
            "multi_category_hostnames": self.multi_category_hostnames,
            "unclassified_hostnames": self.unclassified_hostnames,
            "requires_review_count": self.requires_review_count,
            "top_unknown_tokens": [
                {"token": token, "count": count} for token, count in self.top_unknown_tokens
            ],
            "assessment_level_counts": dict(self.assessment_level_counts),
        }
