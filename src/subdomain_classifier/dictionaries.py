"""External dictionary loading, O(1) indexing, and validation."""

from __future__ import annotations

import importlib.resources
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from subdomain_classifier.models import CategoryDefinition, DictionaryEntry

VALID_CATEGORY_KINDS = {"functional", "environment", "scope", "modifier", "fallback"}


@dataclass(frozen=True)
class CompiledPatternRule:
    """Precompiled regex rule for CNAME or endpoint enrichment signals."""

    pattern: re.Pattern[str]
    raw_pattern: str
    category: str
    label: str
    is_product: bool = False


@dataclass(frozen=True)
class KeywordRule:
    """Case-insensitive substring/word rule for HTTP title or technology signals."""

    keyword: str
    category: str
    label: str
    is_product: bool = False


@dataclass(frozen=True)
class PortRule:
    """Declarative rule mapping a well-known TCP service port to a semantic category."""

    port: int
    category: str
    label: str
    is_product: bool = False


@dataclass(frozen=True)
class ErrorDisclosureRule:
    """Precompiled regex rule flagging error/debug disclosures in HTTP titles for manual review."""

    pattern: re.Pattern[str]
    raw_pattern: str
    label: str


@dataclass
class EnrichmentRuleSet:
    """Declarative rules for matching optional passive signals."""

    cname_rules: list[CompiledPatternRule] = field(default_factory=list)
    http_title_rules: list[KeywordRule] = field(default_factory=list)
    http_title_error_rules: list[ErrorDisclosureRule] = field(default_factory=list)
    technology_rules: list[KeywordRule] = field(default_factory=list)
    webserver_rules: list[KeywordRule] = field(default_factory=list)
    cdn_rules: list[KeywordRule] = field(default_factory=list)
    port_rules: dict[int, PortRule] = field(default_factory=dict)
    endpoint_rules: list[CompiledPatternRule] = field(default_factory=list)


@dataclass(frozen=True)
class DictionaryInfo:
    """Summary metadata for a loaded dictionary file."""

    name: str
    source: str
    path: str
    entry_count: int
    override: bool
    categories: tuple[str, ...]


@dataclass
class ValidationReport:
    """Result of validating all external dictionary and rule files."""

    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    dictionary_count: int = 0
    category_count: int = 0
    total_entries: int = 0
    unique_terms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "dictionary_count": self.dictionary_count,
            "category_count": self.category_count,
            "total_entries": self.total_entries,
            "unique_terms": self.unique_terms,
        }


def resolve_default_dictionaries_dir() -> Path:
    """Locate bundled or user-overridden dictionaries without requiring --dictionaries."""
    env_dir = os.environ.get("SUBDOMAIN_CLASSIFIER_DICTS")
    if env_dir:
        return Path(env_dir).expanduser().resolve()

    # Primary: bundled package data loaded via importlib.resources (works across wheel/editable installs)
    try:
        pkg_resource = importlib.resources.files("subdomain_classifier").joinpath("dictionaries")
        pkg_path = Path(str(pkg_resource))
        if pkg_path.is_dir():
            return pkg_path.resolve()
    except (ModuleNotFoundError, TypeError, OSError):
        pass

    # Fallback: sibling directory next to this module
    local_pkg_dir = Path(__file__).resolve().parent / "dictionaries"
    if local_pkg_dir.is_dir():
        return local_pkg_dir

    # Legacy fallback: repo root or cwd
    repo_candidate = Path(__file__).resolve().parents[2] / "dictionaries"
    if repo_candidate.is_dir():
        return repo_candidate

    cwd_candidate = Path.cwd() / "dictionaries"
    if cwd_candidate.is_dir():
        return cwd_candidate

    return local_pkg_dir


class DictionaryRegistry:
    """In-memory index of external semantic dictionaries, categories, and enrichment rules."""

    def __init__(
        self,
        dictionaries_dir: Path,
        categories: dict[str, CategoryDefinition],
        term_index: dict[str, list[DictionaryEntry]],
        override_terms: set[str],
        ambiguous_terms: dict[str, str],
        enrichment_rules: EnrichmentRuleSet,
        dictionary_infos: list[DictionaryInfo],
    ) -> None:
        self.dictionaries_dir = dictionaries_dir
        self.categories = categories
        self._term_index = term_index
        self._override_terms = override_terms
        self.ambiguous_terms = ambiguous_terms
        self.enrichment_rules = enrichment_rules
        self.dictionary_infos = dictionary_infos

        # Precompute high-signal compound vocabulary for conservative compound splitting.
        self.compound_vocab: dict[str, DictionaryEntry] = {}
        for term, entries in self._term_index.items():
            if len(term) < 2 or not term.isalnum():
                continue
            best = entries[0]
            # Only allow non-ambiguous high-signal roles/envs/products/functions/stacks into compound splitting
            if best.ambiguous or term in self.ambiguous_terms:
                continue
            if best.semantic_role in {
                "environment",
                "role",
                "product",
                "function",
                "cicd",
                "cloud",
                "scope",
                "stack",
            }:
                if best.categories or best.semantic_role in {"environment", "stack"}:
                    self.compound_vocab[term] = best

    @classmethod
    def load(cls, dictionaries_dir: Path | None = None) -> DictionaryRegistry:
        """Load all external dictionaries and rules from disk into O(1) indexes."""
        base_dir = (dictionaries_dir or resolve_default_dictionaries_dir()).resolve()
        if not base_dir.is_dir():
            raise FileNotFoundError(f"Dictionaries directory not found: {base_dir}")

        categories = _load_categories(base_dir / "categories.json")
        ambiguous_terms = _load_ambiguous_terms(base_dir / "ambiguous_terms.json")
        enrichment_rules = _load_enrichment_rules(base_dir / "enrichment_rules.json")

        dict_files = _discover_dictionary_files(base_dir)
        raw_index: dict[str, list[DictionaryEntry]] = {}
        override_terms: set[str] = set()
        infos: list[DictionaryInfo] = []

        for path in dict_files:
            data = json.loads(path.read_text(encoding="utf-8"))
            name = str(data.get("name") or path.stem)
            source = str(data.get("source") or path.name)
            is_override = bool(data.get("override", False))
            entries_raw = data.get("entries", [])
            covered_cats: set[str] = set()

            for item in entries_raw:
                term = str(item["term"]).strip().lower()
                cats = tuple(str(c) for c in item.get("categories", []))
                covered_cats.update(cats)
                entry = DictionaryEntry(
                    term=term,
                    categories=cats,
                    source=source,
                    dictionary_name=name,
                    semantic_role=str(item.get("semantic_role", "function")),
                    is_product=bool(item.get("is_product", False)),
                    subcategory=str(item.get("subcategory", "")),
                    description=str(item.get("description", "")),
                    ambiguous=bool(item.get("ambiguous", False)) or term in ambiguous_terms,
                    priority=int(item.get("priority", 10)) + (100 if is_override else 0),
                )
                raw_index.setdefault(term, []).append(entry)
                if is_override:
                    override_terms.add(term)

            infos.append(
                DictionaryInfo(
                    name=name,
                    source=source,
                    path=str(path),
                    entry_count=len(entries_raw),
                    override=is_override,
                    categories=tuple(sorted(covered_cats)),
                )
            )

        # Sort entries per term by descending priority; if override exists, keep override entries first.
        term_index: dict[str, list[DictionaryEntry]] = {}
        for term, entries in raw_index.items():
            entries.sort(key=lambda e: (-e.priority, e.source))
            if term in override_terms:
                override_only = [e for e in entries if e.priority >= 100]
                term_index[term] = override_only
            else:
                term_index[term] = entries

        return cls(
            dictionaries_dir=base_dir,
            categories=categories,
            term_index=term_index,
            override_terms=override_terms,
            ambiguous_terms=ambiguous_terms,
            enrichment_rules=enrichment_rules,
            dictionary_infos=infos,
        )

    def lookup(self, term: str) -> list[DictionaryEntry]:
        """Return all active dictionary entries for a normalized token."""
        return self._term_index.get(term.lower(), [])

    def is_known_term(self, term: str) -> bool:
        return term.lower() in self._term_index

    def is_ambiguous(self, term: str) -> bool:
        lower = term.lower()
        if lower in self.ambiguous_terms:
            return True
        entries = self._term_index.get(lower, [])
        return bool(entries) and all(e.ambiguous for e in entries)

    def category_kind(self, category: str) -> str:
        defn = self.categories.get(category)
        return defn.kind if defn else "functional"

    def list_dictionaries(self) -> list[DictionaryInfo]:
        return list(self.dictionary_infos)


def _discover_dictionary_files(base_dir: Path) -> list[Path]:
    """Find compiled, override, and optional custom JSON dictionary files in deterministic order."""
    files: list[Path] = []
    compiled_dir = base_dir / "compiled"
    if compiled_dir.is_dir():
        files.extend(sorted(compiled_dir.glob("*.json")))

    overrides_file = base_dir / "curated_overrides.json"
    if overrides_file.is_file():
        files.append(overrides_file)

    custom_dir = base_dir / "custom"
    if custom_dir.is_dir():
        files.extend(sorted(custom_dir.glob("*.json")))

    return files


def _load_categories(path: Path) -> dict[str, CategoryDefinition]:
    data = json.loads(path.read_text(encoding="utf-8"))
    raw = data.get("categories", {})
    result: dict[str, CategoryDefinition] = {}
    for name, meta in raw.items():
        result[name] = CategoryDefinition(
            name=name,
            kind=str(meta.get("kind", "functional")),
            description=str(meta.get("description", "")),
        )
    return result


def _load_ambiguous_terms(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    raw = data.get("ambiguous_terms", {})
    return {str(k).strip().lower(): str(v) for k, v in raw.items()}


def _load_enrichment_rules(path: Path) -> EnrichmentRuleSet:
    if not path.is_file():
        return EnrichmentRuleSet()
    data = json.loads(path.read_text(encoding="utf-8"))

    cname_rules = [
        CompiledPatternRule(
            pattern=re.compile(item["pattern"], re.IGNORECASE),
            raw_pattern=str(item["pattern"]),
            category=str(item["category"]),
            label=str(item.get("label", item["pattern"])),
            is_product=bool(item.get("is_product", False)),
        )
        for item in data.get("cname_patterns", [])
    ]
    http_title_rules = [
        KeywordRule(
            keyword=str(item["keyword"]).lower(),
            category=str(item["category"]),
            label=str(item.get("label", item["keyword"])),
            is_product=bool(item.get("is_product", False)),
        )
        for item in data.get("http_title_keywords", [])
    ]
    http_title_error_rules = [
        ErrorDisclosureRule(
            pattern=re.compile(item["pattern"], re.IGNORECASE),
            raw_pattern=str(item["pattern"]),
            label=str(item.get("label", item["pattern"])),
        )
        for item in data.get("http_title_error_patterns", [])
    ]
    tech_rules = [
        KeywordRule(
            keyword=str(item["keyword"]).lower(),
            category=str(item["category"]),
            label=str(item.get("label", item["keyword"])),
            is_product=bool(item.get("is_product", False)),
        )
        for item in data.get("technology_keywords", [])
    ]
    webserver_rules = [
        KeywordRule(
            keyword=str(item["keyword"]).lower(),
            category=str(item["category"]),
            label=str(item.get("label", item["keyword"])),
            is_product=bool(item.get("is_product", False)),
        )
        for item in data.get("webserver_keywords", [])
    ]
    cdn_rules = [
        KeywordRule(
            keyword=str(item["keyword"]).lower(),
            category=str(item["category"]),
            label=str(item.get("label", item["keyword"])),
            is_product=bool(item.get("is_product", False)),
        )
        for item in data.get("cdn_keywords", [])
    ]
    port_rules: dict[int, PortRule] = {}
    for item in data.get("port_rules", []):
        port_num = int(item["port"])
        port_rules[port_num] = PortRule(
            port=port_num,
            category=str(item["category"]),
            label=str(item.get("label", str(port_num))),
            is_product=bool(item.get("is_product", False)),
        )
    endpoint_rules = [
        CompiledPatternRule(
            pattern=re.compile(item["pattern"], re.IGNORECASE),
            raw_pattern=str(item["pattern"]),
            category=str(item["category"]),
            label=str(item.get("label", item["pattern"])),
            is_product=bool(item.get("is_product", False)),
        )
        for item in data.get("endpoint_patterns", [])
    ]
    return EnrichmentRuleSet(
        cname_rules=cname_rules,
        http_title_rules=http_title_rules,
        http_title_error_rules=http_title_error_rules,
        technology_rules=tech_rules,
        webserver_rules=webserver_rules,
        cdn_rules=cdn_rules,
        port_rules=port_rules,
        endpoint_rules=endpoint_rules,
    )


def validate_dictionaries(dictionaries_dir: Path | None = None) -> ValidationReport:
    """Thoroughly validate external category catalog, dictionaries, and enrichment rules."""
    base_dir = (dictionaries_dir or resolve_default_dictionaries_dir()).resolve()
    errors: list[str] = []
    warnings: list[str] = []

    if not base_dir.is_dir():
        return ValidationReport(valid=False, errors=[f"Dictionaries directory not found: {base_dir}"])

    # 1. Validate categories.json
    cat_path = base_dir / "categories.json"
    categories: dict[str, CategoryDefinition] = {}
    if not cat_path.is_file():
        errors.append(f"Missing required categories catalog: {cat_path}")
    else:
        try:
            cat_data = json.loads(cat_path.read_text(encoding="utf-8"))
            raw_cats = cat_data.get("categories")
            if not isinstance(raw_cats, dict) or not raw_cats:
                errors.append("categories.json must contain a non-empty 'categories' object.")
            else:
                for cname, cmeta in raw_cats.items():
                    if not isinstance(cmeta, dict):
                        errors.append(f"Category '{cname}' metadata must be an object.")
                        continue
                    kind = cmeta.get("kind", "")
                    if kind not in VALID_CATEGORY_KINDS:
                        errors.append(
                            f"Category '{cname}' has invalid kind '{kind}' "
                            f"(expected one of {sorted(VALID_CATEGORY_KINDS)})."
                        )
                    categories[cname] = CategoryDefinition(
                        name=cname,
                        kind=str(kind),
                        description=str(cmeta.get("description", "")),
                    )
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"Failed to parse {cat_path}: {exc}")

    # 2. Validate enrichment_rules.json
    enrich_path = base_dir / "enrichment_rules.json"
    if enrich_path.is_file():
        try:
            edata = json.loads(enrich_path.read_text(encoding="utf-8"))
            for section in ("cname_patterns", "endpoint_patterns"):
                for idx, item in enumerate(edata.get(section, [])):
                    cat = item.get("category")
                    if categories and cat not in categories:
                        errors.append(f"enrichment_rules.json:{section}[{idx}] references unknown category '{cat}'.")
                    try:
                        re.compile(item["pattern"])
                    except (KeyError, re.error) as exc:
                        errors.append(f"enrichment_rules.json:{section}[{idx}] invalid regex: {exc}")
            for idx, item in enumerate(edata.get("http_title_error_patterns", [])):
                try:
                    re.compile(item["pattern"])
                except (KeyError, re.error) as exc:
                    errors.append(
                        f"enrichment_rules.json:http_title_error_patterns[{idx}] invalid regex: {exc}"
                    )
            for section in (
                "http_title_keywords",
                "technology_keywords",
                "webserver_keywords",
                "cdn_keywords",
            ):
                for idx, item in enumerate(edata.get(section, [])):
                    cat = item.get("category")
                    if categories and cat not in categories:
                        errors.append(f"enrichment_rules.json:{section}[{idx}] references unknown category '{cat}'.")
                    if not str(item.get("keyword", "")).strip():
                        errors.append(f"enrichment_rules.json:{section}[{idx}] has empty keyword.")
            seen_ports: set[int] = set()
            for idx, item in enumerate(edata.get("port_rules", [])):
                cat = item.get("category")
                if categories and cat not in categories:
                    errors.append(f"enrichment_rules.json:port_rules[{idx}] references unknown category '{cat}'.")
                try:
                    pnum = int(item["port"])
                    if not (1 <= pnum <= 65535):
                        errors.append(f"enrichment_rules.json:port_rules[{idx}] port out of range: {pnum}.")
                    elif pnum in seen_ports:
                        errors.append(f"enrichment_rules.json:port_rules[{idx}] duplicate port: {pnum}.")
                    seen_ports.add(pnum)
                except (KeyError, TypeError, ValueError):
                    errors.append(f"enrichment_rules.json:port_rules[{idx}] invalid port value.")
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"Failed to parse {enrich_path}: {exc}")

    # 3. Validate ambiguous_terms.json
    amb_path = base_dir / "ambiguous_terms.json"
    if amb_path.is_file():
        try:
            adata = json.loads(amb_path.read_text(encoding="utf-8"))
            if not isinstance(adata.get("ambiguous_terms"), dict):
                errors.append("ambiguous_terms.json must define an 'ambiguous_terms' object.")
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"Failed to parse {amb_path}: {exc}")

    # 4. Validate dictionary files
    dict_files = _discover_dictionary_files(base_dir)
    if not dict_files:
        errors.append(f"No dictionary JSON files found under {base_dir}.")

    total_entries = 0
    seen_across: dict[str, list[tuple[str, tuple[str, ...]]]] = {}

    for path in dict_files:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"Failed to parse {path.name}: {exc}")
            continue

        if not isinstance(data.get("entries"), list):
            errors.append(f"{path.name}: missing 'entries' list.")
            continue

        is_override = bool(data.get("override", False))
        local_seen: set[str] = set()
        for idx, item in enumerate(data["entries"]):
            if not isinstance(item, dict):
                errors.append(f"{path.name}[{idx}]: entry must be an object.")
                continue
            raw_term = str(item.get("term", ""))
            term = raw_term.strip().lower()
            if not term:
                errors.append(f"{path.name}[{idx}]: empty term.")
                continue
            if raw_term != term:
                warnings.append(f"{path.name}[{idx}]: term '{raw_term}' is not normalized lowercase.")
            if term in local_seen:
                errors.append(f"{path.name}[{idx}]: duplicate term '{term}' in same dictionary.")
            local_seen.add(term)

            cats = item.get("categories", [])
            if not isinstance(cats, list):
                errors.append(f"{path.name}[{idx}] ({term}): 'categories' must be a list.")
                continue
            for c in cats:
                if categories and c not in categories:
                    errors.append(f"{path.name}[{idx}] ({term}): unknown category '{c}'.")

            total_entries += 1
            if not is_override:
                seen_across.setdefault(term, []).append((path.name, tuple(cats)))

    # Check cross-dictionary category disagreements (non-fatal warnings for maintainers)
    for term, occurrences in sorted(seen_across.items()):
        if len(occurrences) > 1:
            distinct_cat_sets = {cats for _, cats in occurrences if cats}
            if len(distinct_cat_sets) > 1:
                sources_str = ", ".join(f"{src}:{list(cats)}" for src, cats in occurrences)
                warnings.append(f"Cross-dictionary overlap for '{term}': {sources_str}")

    return ValidationReport(
        valid=len(errors) == 0,
        errors=errors,
        warnings=warnings,
        dictionary_count=len(dict_files),
        category_count=len(categories),
        total_entries=total_entries,
        unique_terms=len(seen_across),
    )
