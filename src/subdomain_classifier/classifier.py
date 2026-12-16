"""Deterministic multi-layer rule engine for subdomain classification."""

from __future__ import annotations

import re
from typing import Iterable

from subdomain_classifier.dictionaries import DictionaryRegistry
from subdomain_classifier.models import (
    ClassificationResult,
    EnrichmentSignals,
    Evidence,
    HostnameInput,
    TokenInfo,
)
from subdomain_classifier.scoring import evaluate_score
from subdomain_classifier.tokenizer import tokenize_hostname

_ROLE_LIKE = {"role", "function", "protocol", "cloud", "cicd"}
_ENV_LIKE = {"environment"}
_PRODUCT_LIKE = {"product"}
_ORG_LIKE = {"org"}


class SubdomainClassifier:
    """Rule-based, offline, deterministic classifier for subdomains."""

    def __init__(
        self,
        registry: DictionaryRegistry | None = None,
        base_domains: Iterable[str] | None = None,
    ) -> None:
        self.registry = registry or DictionaryRegistry.load()
        self.base_domains = tuple(base_domains) if base_domains else None

    def classify_hostname(
        self,
        hostname: str,
        signals: EnrichmentSignals | None = None,
        duplicate_count: int = 1,
    ) -> ClassificationResult:
        """Classify a single normalized hostname with optional passive signals."""
        normalized = hostname.strip().rstrip(".").lower()
        return self.classify_record(
            HostnameInput(
                raw_hostname=hostname,
                hostname=normalized,
                signals=signals or EnrichmentSignals(),
                duplicate_count=duplicate_count,
            )
        )

    def classify_many(self, records: Iterable[HostnameInput]) -> list[ClassificationResult]:
        """Classify an iterable of validated HostnameInput records."""
        return [self.classify_record(rec) for rec in records]

    def classify_record(self, record: HostnameInput) -> ClassificationResult:
        """Run all four classification layers on a validated HostnameInput."""
        tok_result = tokenize_hostname(
            record.hostname,
            self.registry,
            base_domains=self.base_domains,
        )

        categories_set: set[str] = set()
        evidence: list[Evidence] = []
        rules_applied: list[str] = []
        matched_terms: list[str] = []
        unknown_tokens: list[str] = []

        # Track semantic role per token position for Layer C pattern recognition
        token_roles: list[tuple[TokenInfo, set[str]]] = []

        # ------------------------------------------------------------------
        # Layer B: Dictionary Matching
        # ------------------------------------------------------------------
        for tok in tok_result.tokens:
            if tok.kind == "number":
                token_roles.append((tok, {"number"}))
                continue

            if tok.kind == "version":
                token_roles.append((tok, {"version"}))
                evidence.append(
                    Evidence(
                        type="context_match",
                        value=tok.value,
                        category=None,
                        source="tokenizer",
                        original_token=tok.original,
                        detail="version_marker",
                    )
                )
                continue

            entries = self.registry.lookup(tok.value)
            if not entries:
                unknown_tokens.append(tok.value)
                token_roles.append((tok, {"unknown"}))
                continue

            matched_terms.append(tok.value)
            roles_for_tok: set[str] = set()
            ev_type = "compound_match" if tok.kind == "compound_part" else "dictionary_match"
            seen_cat_for_token: set[str] = set()
            emitted_any_category = False

            # Primary entries determine canonical categories; deduplicate across overlapping dicts
            primary_priority = entries[0].priority
            for entry in entries:
                # Only include secondary entries within close priority band to avoid low-priority noise
                if entry.priority < primary_priority - 5 and emitted_any_category:
                    continue
                roles_for_tok.add(entry.semantic_role)
                if entry.is_product:
                    roles_for_tok.add("product")
                if entry.categories:
                    for cat in entry.categories:
                        if cat in seen_cat_for_token:
                            continue
                        seen_cat_for_token.add(cat)
                        categories_set.add(cat)
                        emitted_any_category = True
                        evidence.append(
                            Evidence(
                                type=ev_type,
                                value=tok.value,
                                category=cat,
                                source=entry.source,
                                original_token=tok.original,
                                detail=entry.description or entry.subcategory or None,
                                is_product=entry.is_product,
                                ambiguous=entry.ambiguous,
                            )
                        )
                elif not emitted_any_category:
                    # Context-only known term (geo region, production marker, generic qualifier)
                    evidence.append(
                        Evidence(
                            type="context_match",
                            value=tok.value,
                            category=None,
                            source=entry.source,
                            original_token=tok.original,
                            detail=f"{entry.semantic_role}: {entry.description or entry.subcategory}",
                            ambiguous=entry.ambiguous,
                        )
                    )

            token_roles.append((tok, roles_for_tok))

        # Record compound splits and ambiguous compound flags explicitly
        for raw_compound, parts in tok_result.compound_splits:
            rules_applied.append("compound_word_split")
            evidence.append(
                Evidence(
                    type="pattern_match",
                    value=f"{raw_compound} -> {' + '.join(parts)}",
                    category=None,
                    source="rule_engine",
                    original_token=raw_compound,
                    rule="compound_word_split",
                    detail="Conservative decomposition of concatenated dictionary terms",
                )
            )

        for amb_compound in tok_result.ambiguous_compounds:
            rules_applied.append("ambiguous_compound_detected")
            evidence.append(
                Evidence(
                    type="ambiguity_flag",
                    value=amb_compound,
                    category=None,
                    source="tokenizer",
                    rule="ambiguous_compound_detected",
                    detail="Multiple competing compound splits detected; preserved intact for review",
                    ambiguous=True,
                )
            )

        # ------------------------------------------------------------------
        # Layer C: Structural Pattern Recognition
        # ------------------------------------------------------------------
        self._apply_pattern_rules(
            token_roles=token_roles,
            subdomain_labels=tok_result.subdomain_labels,
            evidence=evidence,
            rules_applied=rules_applied,
        )

        # ------------------------------------------------------------------
        # Layer D: Optional Passive External Signals (never performs network I/O)
        # ------------------------------------------------------------------
        if record.signals.has_any():
            self._apply_enrichment_signals(
                signals=record.signals,
                categories_set=categories_set,
                evidence=evidence,
                rules_applied=rules_applied,
            )

        # ------------------------------------------------------------------
        # Fallback & Scope-Only Rules (`unknown_function` / `unknown`)
        # ------------------------------------------------------------------
        if not categories_set:
            categories_set.add("unknown")
            rules_applied.append("fallback_unknown")
        else:
            has_functional_or_env = any(
                self.registry.category_kind(c) in {"functional", "environment"}
                for c in categories_set
            )
            if not has_functional_or_env and "unknown_function" in self.registry.categories:
                categories_set.add("unknown_function")
                rules_applied.append("scope_without_function")
                evidence.append(
                    Evidence(
                        type="pattern_match",
                        value="+".join(sorted(c for c in categories_set if c != "unknown_function")),
                        category="unknown_function",
                        source="rule_engine",
                        rule="scope_without_function",
                        detail="Scope or modifier detected without an identified functional role",
                    )
                )

        # Sort categories deterministically (functional first alphabetically, then others, fallbacks last)
        kind_order = {
            "functional": 0,
            "environment": 1,
            "scope": 2,
            "modifier": 3,
            "fallback": 4,
        }
        sorted_categories = sorted(
            categories_set,
            key=lambda c: (kind_order.get(self.registry.category_kind(c), 0), c),
        )
        deduped_rules = list(dict.fromkeys(rules_applied))
        deduped_matched = list(dict.fromkeys(matched_terms))
        deduped_unknown = list(dict.fromkeys(unknown_tokens))

        meaningful_token_count = sum(
            1 for tok in tok_result.tokens if tok.kind not in {"number", "version"}
        )

        score_eval = evaluate_score(
            categories=sorted_categories,
            evidence=evidence,
            rules_applied=deduped_rules,
            unknown_tokens=deduped_unknown,
            total_meaningful_tokens=meaningful_token_count,
            has_ambiguous_compounds=bool(tok_result.ambiguous_compounds),
            registry=self.registry,
        )

        return ClassificationResult(
            hostname=record.hostname,
            categories=sorted_categories,
            tokens=tok_result.token_values,
            matched_terms=deduped_matched,
            evidence=evidence,
            rules_applied=deduped_rules,
            unknown_tokens=deduped_unknown,
            confidence=score_eval.confidence,
            assessment_level=score_eval.assessment_level,
            requires_review=score_eval.requires_review,
            review_reasons=score_eval.review_reasons,
            input_signals=record.signals if record.signals.has_any() else None,
            duplicate_count=record.duplicate_count,
        )

    def _apply_pattern_rules(
        self,
        token_roles: list[tuple[TokenInfo, set[str]]],
        subdomain_labels: tuple[str, ...],
        evidence: list[Evidence],
        rules_applied: list[str],
    ) -> None:
        """Detect structural naming patterns across adjacent and multi-level tokens."""
        for idx in range(len(token_roles) - 1):
            tok_a, roles_a = token_roles[idx]
            tok_b, roles_b = token_roles[idx + 1]

            # environment + product
            if (roles_a & _ENV_LIKE) and (roles_b & _PRODUCT_LIKE):
                self._record_pattern(
                    "environment_plus_product",
                    f"{tok_a.value} + {tok_b.value}",
                    evidence,
                    rules_applied,
                )
            # product + environment
            elif (roles_a & _PRODUCT_LIKE) and (roles_b & _ENV_LIKE):
                self._record_pattern(
                    "product_plus_environment",
                    f"{tok_a.value} + {tok_b.value}",
                    evidence,
                    rules_applied,
                )
            # environment + role/function
            elif (roles_a & _ENV_LIKE) and (roles_b & _ROLE_LIKE):
                self._record_pattern(
                    "environment_plus_role",
                    f"{tok_a.value} + {tok_b.value}",
                    evidence,
                    rules_applied,
                )
            # role/function + environment
            elif (roles_a & _ROLE_LIKE) and (roles_b & _ENV_LIKE):
                self._record_pattern(
                    "role_plus_environment",
                    f"{tok_a.value} + {tok_b.value}",
                    evidence,
                    rules_applied,
                )
            # organization + function/role/product
            elif (roles_a & _ORG_LIKE) and (roles_b & (_ROLE_LIKE | _PRODUCT_LIKE)):
                self._record_pattern(
                    "organization_plus_function",
                    f"{tok_a.value} + {tok_b.value}",
                    evidence,
                    rules_applied,
                )
            # function/role/product + version/number
            elif (roles_a & (_ROLE_LIKE | _PRODUCT_LIKE)) and (roles_b & {"version", "number"}):
                self._record_pattern(
                    "function_plus_version",
                    f"{tok_a.value} + {tok_b.value}",
                    evidence,
                    rules_applied,
                )

        # Multi-level hierarchy: known tokens present across >= 2 distinct DNS labels
        if len(subdomain_labels) >= 2:
            matched_labels = {
                tok.label_index
                for tok, roles in token_roles
                if roles and not roles.issubset({"unknown", "number"})
            }
            if len(matched_labels) >= 2:
                self._record_pattern(
                    "multi_level_hierarchy",
                    ".".join(subdomain_labels),
                    evidence,
                    rules_applied,
                )

    @staticmethod
    def _record_pattern(
        rule_name: str,
        expression: str,
        evidence: list[Evidence],
        rules_applied: list[str],
    ) -> None:
        rules_applied.append(rule_name)
        evidence.append(
            Evidence(
                type="pattern_match",
                value=expression,
                category=None,
                source="rule_engine",
                rule=rule_name,
            )
        )

    def _apply_enrichment_signals(
        self,
        signals: EnrichmentSignals,
        categories_set: set[str],
        evidence: list[Evidence],
        rules_applied: list[str],
    ) -> None:
        rules = self.registry.enrichment_rules

        # 1. CNAME targets
        for cname in signals.cname:
            cname_norm = cname.strip().rstrip(".").lower()
            for rule in rules.cname_rules:
                if rule.pattern.search(cname_norm):
                    categories_set.add(rule.category)
                    rules_applied.append("enrichment_cname")
                    evidence.append(
                        Evidence(
                            type="external_signal",
                            value=cname_norm,
                            category=rule.category,
                            source="enrichment:cname",
                            rule=f"cname:{rule.label}",
                            detail=f"Matched CNAME pattern '{rule.raw_pattern}'",
                            is_product=rule.is_product,
                        )
                    )

        # 2. HTTP title
        if signals.http_title:
            title_lower = signals.http_title.lower()
            for kw_rule in rules.http_title_rules:
                if re.search(rf"(?<![a-z0-9]){re.escape(kw_rule.keyword)}(?![a-z0-9])", title_lower):
                    categories_set.add(kw_rule.category)
                    rules_applied.append("enrichment_http_title")
                    evidence.append(
                        Evidence(
                            type="external_signal",
                            value=signals.http_title,
                            category=kw_rule.category,
                            source="enrichment:http_title",
                            rule=f"http_title:{kw_rule.label}",
                            is_product=kw_rule.is_product,
                        )
                    )

        # 3. Detected technologies
        for tech in signals.technologies:
            tech_lower = tech.strip().lower()
            matched_tech = False
            for kw_rule in rules.technology_rules:
                if kw_rule.keyword == tech_lower or re.search(
                    rf"(?<![a-z0-9]){re.escape(kw_rule.keyword)}(?![a-z0-9])", tech_lower
                ):
                    categories_set.add(kw_rule.category)
                    rules_applied.append("enrichment_technologies")
                    evidence.append(
                        Evidence(
                            type="external_signal",
                            value=tech,
                            category=kw_rule.category,
                            source="enrichment:technologies",
                            rule=f"tech:{kw_rule.label}",
                            is_product=kw_rule.is_product,
                        )
                    )
                    matched_tech = True
            if not matched_tech:
                # Fallback to exact product dictionary match for detected technology names
                for entry in self.registry.lookup(tech_lower):
                    if entry.is_product and entry.categories:
                        for cat in entry.categories:
                            categories_set.add(cat)
                            rules_applied.append("enrichment_technologies")
                            evidence.append(
                                Evidence(
                                    type="external_signal",
                                    value=tech,
                                    category=cat,
                                    source="enrichment:technologies",
                                    rule=f"tech_product:{entry.term}",
                                    is_product=True,
                                )
                            )
                        break

        # 4. Known endpoints
        for endpoint in signals.endpoints:
            ep = endpoint.strip()
            for ep_rule in rules.endpoint_rules:
                if ep_rule.pattern.search(ep):
                    categories_set.add(ep_rule.category)
                    rules_applied.append("enrichment_endpoints")
                    evidence.append(
                        Evidence(
                            type="external_signal",
                            value=ep,
                            category=ep_rule.category,
                            source="enrichment:endpoints",
                            rule=f"endpoint:{ep_rule.label}",
                        )
                    )
