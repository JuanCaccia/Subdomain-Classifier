"""Multi-layer deterministic hostname tokenizer with conservative compound splitting."""

from __future__ import annotations

import re
from typing import Iterable

from subdomain_classifier.dictionaries import DictionaryRegistry
from subdomain_classifier.models import TokenInfo, TokenizationResult

# Common multi-part public suffixes handled locally without network or PSL dependencies.
MULTI_PART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "me.uk",
        "net.uk",
        "com.ar",
        "org.ar",
        "gov.ar",
        "gob.ar",
        "edu.ar",
        "net.ar",
        "com.br",
        "org.br",
        "gov.br",
        "edu.br",
        "net.br",
        "com.au",
        "org.au",
        "net.au",
        "gov.au",
        "edu.au",
        "co.nz",
        "org.nz",
        "govt.nz",
        "co.jp",
        "ne.jp",
        "or.jp",
        "go.jp",
        "co.in",
        "org.in",
        "gov.in",
        "co.za",
        "org.za",
        "gov.za",
        "com.mx",
        "org.mx",
        "gob.mx",
        "com.cn",
        "org.cn",
        "gov.cn",
        "com.sg",
        "com.tr",
        "com.co",
        "com.pe",
        "com.es",
        "com.hk",
        "com.tw",
        "co.kr",
        "co.id",
        "co.il",
    }
)

# Tokens where digits are part of the canonical technical identifier and should NOT be split.
PROTECTED_ALNUM_TOKENS: frozenset[str] = frozenset(
    {
        "s3",
        "k8s",
        "ec2",
        "r2",
        "2fa",
        "o365",
        "m365",
        "pop3",
        "oauth2",
        "ipv4",
        "ipv6",
        "w3",
        "n8n",
        "b2b",
        "b2c",
        "p2p",
        "e2e",
        "l10n",
        "i18n",
        "http2",
        "web3",
        "html5",
        "c2",
        "g2",
        "s2s",
    }
)

# Short 2-character tokens allowed as one side of a fused compound split.
ALLOWED_SHORT_COMPOUND_PARTS: frozenset[str] = frozenset(
    {"db", "ci", "qa", "bi", "gw", "lb", "mq", "s3"}
)

_SPLIT_DELIM_RE = re.compile(r"[-_]+")
_VERSION_ONLY_RE = re.compile(r"^v(\d{1,3})$")
_FUSED_VERSION_RE = re.compile(r"^([a-z]{2,})(v\d{1,3})$")
_TRAILING_DIGITS_RE = re.compile(r"^([a-z]{2,})(\d+)$")
_LEADING_DIGITS_RE = re.compile(r"^(\d+)([a-z]{2,})$")
_DIGITS_ONLY_RE = re.compile(r"^\d+$")


def extract_subdomain_labels(
    hostname: str, base_domains: Iterable[str] | None = None
) -> tuple[tuple[str, ...], str]:
    """Split a normalized hostname into ``(subdomain_labels, root_domain)``."""
    normalized = hostname.strip().rstrip(".").lower()
    if base_domains:
        sorted_bases = sorted(
            (b.strip().rstrip(".").lower() for b in base_domains if b.strip()),
            key=len,
            reverse=True,
        )
        for base in sorted_bases:
            if normalized == base:
                return (), base
            suffix = f".{base}"
            if normalized.endswith(suffix):
                sub_part = normalized[: -len(suffix)]
                return tuple(p for p in sub_part.split(".") if p), base

    labels = [lbl for lbl in normalized.split(".") if lbl]
    if len(labels) <= 2:
        return (), normalized

    last_two = f"{labels[-2]}.{labels[-1]}"
    if last_two in MULTI_PART_PUBLIC_SUFFIXES:
        if len(labels) <= 3:
            return (), normalized
        return tuple(labels[:-3]), ".".join(labels[-3:])

    return tuple(labels[:-2]), ".".join(labels[-2:])


def _split_compound_conservative(
    token: str, registry: DictionaryRegistry
) -> tuple[tuple[str, ...] | None, bool]:
    """Attempt a conservative 2-part split on a concatenated alphabetic/alphanumeric token.

    Returns ``(parts_or_none, is_ambiguous)``.
    Only splits when there is a UNIQUE high-signal dictionary decomposition.
    If multiple decompositions compete, returns ``(None, True)`` so the caller
    preserves the original token and flags manual review.
    """
    if len(token) < 5 or not token.isalnum():
        return None, False

    vocab = registry.compound_vocab
    candidates: list[tuple[str, str]] = []

    for idx in range(2, len(token) - 1):
        left = token[:idx]
        right = token[idx:]
        if len(left) < 3 and left not in ALLOWED_SHORT_COMPOUND_PARTS:
            continue
        if len(right) < 3 and right not in ALLOWED_SHORT_COMPOUND_PARTS:
            continue
        left_entry = vocab.get(left)
        right_entry = vocab.get(right)
        if left_entry is None or right_entry is None:
            continue
        # At least one side must carry a semantic category (or form an explicit environment+stack pair)
        if (
            not left_entry.categories
            and not right_entry.categories
            and {left_entry.semantic_role, right_entry.semantic_role} != {"environment", "stack"}
        ):
            continue
        # Both sides should be reasonably informative (avoid splitting a single word into unrelated tiny fragments)
        if len(left) == 2 and len(right) == 2:
            continue
        candidates.append((left, right))

    if len(candidates) == 1:
        return candidates[0], False
    if len(candidates) > 1:
        return None, True
    return None, False


def tokenize_hostname(
    hostname: str,
    registry: DictionaryRegistry,
    base_domains: Iterable[str] | None = None,
) -> TokenizationResult:
    """Tokenize a normalized hostname across dots, hyphens, numbers/versions, and safe compounds."""
    sub_labels, root_domain = extract_subdomain_labels(hostname, base_domains=base_domains)
    tokens: list[TokenInfo] = []
    compound_splits: list[tuple[str, tuple[str, ...]]] = []
    ambiguous_compounds: list[str] = []
    pos = 0

    for label_index, label in enumerate(sub_labels):
        # Preserve hyphenated dictionary terms as a single token when directly indexed (e.g. `mta-sts`, `pre-prod`, `uptime-kuma`).
        if "-" in label and registry.is_known_term(label):
            tokens.append(
                TokenInfo(
                    value=label,
                    original=label,
                    label_index=label_index,
                    position=pos,
                    kind="word",
                )
            )
            pos += 1
            continue

        raw_parts = [p for p in _SPLIT_DELIM_RE.split(label) if p]
        for part in raw_parts:
            # 1. Pure digits
            if _DIGITS_ONLY_RE.match(part):
                tokens.append(
                    TokenInfo(
                        value=part,
                        original=part,
                        label_index=label_index,
                        position=pos,
                        kind="number",
                    )
                )
                pos += 1
                continue

            # 2. Standalone version marker (v1, v2, ...)
            if _VERSION_ONLY_RE.match(part):
                tokens.append(
                    TokenInfo(
                        value=part,
                        original=part,
                        label_index=label_index,
                        position=pos,
                        kind="version",
                    )
                )
                pos += 1
                continue

            # 3. Protected alphanumeric identifiers (s3, k8s, oauth2, 2fa, ...)
            if part in PROTECTED_ALNUM_TOKENS:
                tokens.append(
                    TokenInfo(
                        value=part,
                        original=part,
                        label_index=label_index,
                        position=pos,
                        kind="word",
                    )
                )
                pos += 1
                continue

            # 4. Fused word + version (e.g., apiv2 -> api, v2)
            m_ver = _FUSED_VERSION_RE.match(part)
            if m_ver and not registry.is_known_term(part):
                prefix, ver = m_ver.group(1), m_ver.group(2)
                if registry.is_known_term(prefix):
                    tokens.append(
                        TokenInfo(
                            value=prefix,
                            original=part,
                            label_index=label_index,
                            position=pos,
                            kind="word",
                        )
                    )
                    pos += 1
                    tokens.append(
                        TokenInfo(
                            value=ver,
                            original=part,
                            label_index=label_index,
                            position=pos,
                            kind="version",
                        )
                    )
                    pos += 1
                    continue

            # 5. Trailing number separation (e.g., api2 -> api, 2; web01 -> web, 01)
            m_trail = _TRAILING_DIGITS_RE.match(part)
            if m_trail:
                prefix, digits = m_trail.group(1), m_trail.group(2)
                # Prefer splitting when prefix is known (even if e.g. `mail2` or `api2`)
                # unless the full token is a known product (like `s3` handled above) or AWS/geo region (`ap1`, `us1`).
                entries_full = registry.lookup(part)
                is_geo_or_product = any(
                    e.semantic_role == "geo" or e.is_product for e in entries_full
                )
                if not is_geo_or_product and registry.is_known_term(prefix):
                    tokens.append(
                        TokenInfo(
                            value=prefix,
                            original=part,
                            label_index=label_index,
                            position=pos,
                            kind="word",
                        )
                    )
                    pos += 1
                    tokens.append(
                        TokenInfo(
                            value=digits,
                            original=part,
                            label_index=label_index,
                            position=pos,
                            kind="number",
                        )
                    )
                    pos += 1
                    continue

            # 6. Direct dictionary match (exact word/role/product/env)
            if registry.is_known_term(part):
                tokens.append(
                    TokenInfo(
                        value=part,
                        original=part,
                        label_index=label_index,
                        position=pos,
                        kind="word",
                    )
                )
                pos += 1
                continue

            # 7. Leading digits + known word (e.g., 01api -> 01, api)
            m_lead = _LEADING_DIGITS_RE.match(part)
            if m_lead:
                digits, suffix = m_lead.group(1), m_lead.group(2)
                if registry.is_known_term(suffix):
                    tokens.append(
                        TokenInfo(
                            value=digits,
                            original=part,
                            label_index=label_index,
                            position=pos,
                            kind="number",
                        )
                    )
                    pos += 1
                    tokens.append(
                        TokenInfo(
                            value=suffix,
                            original=part,
                            label_index=label_index,
                            position=pos,
                            kind="word",
                        )
                    )
                    pos += 1
                    continue

            # 8. Conservative compound split for unknown concatenated tokens (e.g. devapi -> dev, api)
            split_parts, is_ambiguous = _split_compound_conservative(part, registry)
            if split_parts is not None:
                compound_splits.append((part, split_parts))
                for sub_tok in split_parts:
                    tokens.append(
                        TokenInfo(
                            value=sub_tok,
                            original=part,
                            label_index=label_index,
                            position=pos,
                            kind="compound_part",
                            from_compound=part,
                        )
                    )
                    pos += 1
                continue

            if is_ambiguous:
                ambiguous_compounds.append(part)

            # 9. Preserve unknown token intact (never discard unknown tokens)
            tokens.append(
                TokenInfo(
                    value=part,
                    original=part,
                    label_index=label_index,
                    position=pos,
                    kind="word",
                )
            )
            pos += 1

    return TokenizationResult(
        hostname=hostname,
        subdomain_labels=sub_labels,
        root_domain=root_domain,
        tokens=tuple(tokens),
        compound_splits=tuple(compound_splits),
        ambiguous_compounds=tuple(ambiguous_compounds),
    )
