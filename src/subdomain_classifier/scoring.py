"""Deterministic heuristic confidence scoring and assessment-level evaluation.

Scores are transparent heuristics in [0.0, 1.0], NOT statistical probabilities.
The scorer strictly separates name-based recognition, product identification,
and externally confirmed applications, and NEVER infers vulnerabilities.
"""

from __future__ import annotations

from dataclasses import dataclass

from subdomain_classifier.dictionaries import DictionaryRegistry
from subdomain_classifier.models import AssessmentLevel, Evidence


@dataclass(frozen=True)
class ScoreEvaluation:
    """Output of the heuristic scoring stage."""

    confidence: float
    assessment_level: AssessmentLevel
    requires_review: bool
    review_reasons: list[str]


def evaluate_score(
    categories: list[str],
    evidence: list[Evidence],
    rules_applied: list[str],
    unknown_tokens: list[str],
    total_meaningful_tokens: int,
    has_ambiguous_compounds: bool,
    registry: DictionaryRegistry,
) -> ScoreEvaluation:
    """Compute a deterministic, explainable heuristic confidence score."""
    review_reasons: list[str] = []
    has_error_disclosure = any(ev.type == "error_disclosure" for ev in evidence)

    if not categories or categories == ["unknown"]:
        review_reasons.append("no_known_semantic_signal")
        if has_ambiguous_compounds:
            review_reasons.append("ambiguous_compound_token")
        if has_error_disclosure:
            review_reasons.append("error_disclosure_in_title")
        return ScoreEvaluation(
            confidence=0.0,
            assessment_level=AssessmentLevel.UNCLASSIFIED,
            requires_review=True,
            review_reasons=list(dict.fromkeys(review_reasons)),
        )

    dict_matches = [ev for ev in evidence if ev.type == "dictionary_match" and ev.category]
    compound_matches = [ev for ev in evidence if ev.type == "compound_match" and ev.category]
    pattern_matches = [ev for ev in evidence if ev.type == "pattern_match"]
    external_signals = [ev for ev in evidence if ev.type == "external_signal" and ev.category]

    non_ambiguous_dict = [ev for ev in dict_matches if not ev.ambiguous]
    ambiguous_dict = [ev for ev in dict_matches if ev.ambiguous]
    product_evidences = [ev for ev in evidence if ev.is_product]

    # Determine assessment level (strictly never VULNERABILITY_CONFIRMED)
    has_app_confirmation_signal = any(
        ev.source
        in {
            "enrichment:http_title",
            "enrichment:technologies",
            "enrichment:endpoints",
            "enrichment:webserver",
            "enrichment:ports",
        }
        for ev in external_signals
    )
    if has_app_confirmation_signal:
        assessment_level = AssessmentLevel.APPLICATION_CONFIRMED
    elif product_evidences:
        assessment_level = AssessmentLevel.PRODUCT_IDENTIFIED
    else:
        assessment_level = AssessmentLevel.NAME_RECOGNIZED

    # Special case: scope/modifier only (e.g. internal.example.com -> internal, unknown_function)
    if "unknown_function" in categories:
        base = 0.55 if non_ambiguous_dict else 0.40
        review_reasons.append("missing_functional_category")
        if unknown_tokens:
            base -= min(0.15, 0.05 * len(unknown_tokens))
            review_reasons.append("unknown_tokens_present")
        if has_ambiguous_compounds:
            base -= 0.15
            review_reasons.append("ambiguous_compound_token")
        if has_error_disclosure:
            review_reasons.append("error_disclosure_in_title")
        confidence = max(0.10, min(0.65, round(base, 4)))
        return ScoreEvaluation(
            confidence=confidence,
            assessment_level=assessment_level,
            requires_review=True,
            review_reasons=list(dict.fromkeys(review_reasons)),
        )

    # Compute base heuristic confidence from the strongest available evidence class
    if non_ambiguous_dict:
        if any(ev.is_product for ev in non_ambiguous_dict):
            score = 0.90
        else:
            score = 0.85
    elif compound_matches:
        if any(ev.is_product for ev in compound_matches):
            score = 0.82
        else:
            score = 0.78
    elif external_signals:
        score = 0.82 if has_app_confirmation_signal else 0.76
    elif ambiguous_dict:
        score = 0.45
        review_reasons.append("ambiguous_term_match")
    else:
        score = 0.40
        review_reasons.append("weak_signal_only")

    # Corroboration bonuses
    distinct_matched_values = {
        ev.value for ev in (*non_ambiguous_dict, *compound_matches)
    }
    if len(distinct_matched_values) >= 2:
        score += 0.03

    structural_patterns = [
        r
        for r in rules_applied
        if r
        in {
            "environment_plus_role",
            "role_plus_environment",
            "environment_plus_product",
            "product_plus_environment",
            "organization_plus_function",
            "function_plus_version",
            "multi_level_hierarchy",
        }
    ]
    if structural_patterns:
        score += 0.07 if non_ambiguous_dict else 0.05

    if external_signals:
        # External signals strengthen confidence up to heuristic cap
        score += min(0.10, 0.05 * len(external_signals))

    # Penalties for unknowns, ambiguity, and lack of functional clarity
    if unknown_tokens:
        denom = max(1, total_meaningful_tokens)
        unknown_ratio = len(unknown_tokens) / denom
        penalty_weight = 0.08 if has_app_confirmation_signal else 0.22
        score -= penalty_weight * unknown_ratio
        has_functional = any(
            registry.category_kind(c) == "functional" for c in categories
        )
        if not has_app_confirmation_signal and (not has_functional or unknown_ratio >= 0.5):
            review_reasons.append("unknown_tokens_present")

    if has_ambiguous_compounds:
        score -= 0.20
        review_reasons.append("ambiguous_compound_token")

    if ambiguous_dict and not non_ambiguous_dict and not external_signals:
        review_reasons.append("ambiguous_term_match")

    if has_error_disclosure:
        review_reasons.append("error_disclosure_in_title")

    # Heuristic cap: never report 1.00 as absolute certainty
    confidence = max(0.05, min(0.98, round(score, 4)))

    if confidence < 0.60 and "low_confidence" not in review_reasons:
        review_reasons.append("low_confidence")

    requires_review = bool(review_reasons)
    return ScoreEvaluation(
        confidence=confidence,
        assessment_level=assessment_level,
        requires_review=requires_review,
        review_reasons=list(dict.fromkeys(review_reasons)),
    )
