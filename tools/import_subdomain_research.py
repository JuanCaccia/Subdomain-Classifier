#!/usr/bin/env python3
"""Offline, reproducible importer for r2qa/subdomain-research CSV datasets.

Supports the three real schemas observed in r2qa/subdomain-research/data/:
  1. 4-column CSV: term,count,subcategory,description
  2. 3-column CSV: env_name,count,category (environments-ranked.csv)
                   product,count,category (products-ranked.csv)
  3. Section-headed CSV: `# Group Name` + 3-column rows (used for enriching descriptions)

Usage:
  python3 tools/import_subdomain_research.py --source /path/to/subdomain-research --output src/subdomain_classifier/dictionaries/compiled
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any

# Explicit exclusion list for overly generic English words or high-collision short names
# present in products-ranked.csv that would cause false positives as standalone product names.
PRODUCT_BLOCKLIST: set[str] = {
    "actual",
    "answer",
    "any",
    "app",
    "apps",
    "art",
    "base",
    "black",
    "bore",
    "bro",
    "cal",
    "canal",
    "cargo",
    "chat",
    "cloud",
    "code",
    "connect",
    "core",
    "cosmos",
    "current",
    "data",
    "dashboard",
    "davis",
    "dev",
    "direct",
    "docs",
    "domain",
    "dub",
    "eda",
    "edge",
    "element",
    "engine",
    "ente",
    "event",
    "flame",
    "fleet",
    "flux",
    "free",
    "garage",
    "ghost",
    "go",
    "google",
    "group",
    "growth",
    "health",
    "help",
    "home",
    "homepage",
    "homer",
    "hub",
    "info",
    "insight",
    "ise",
    "isso",
    "jan",
    "join",
    "kimai",
    "known",
    "kuma",
    "link",
    "links",
    "list",
    "live",
    "local",
    "mail",
    "main",
    "manage",
    "matrix",
    "maybe",
    "meet",
    "memos",
    "mesh",
    "mirror",
    "mobile",
    "monica",
    "monitor",
    "my",
    "net",
    "new",
    "next",
    "node",
    "old",
    "open",
    "order",
    "origin",
    "outline",
    "panel",
    "plane",
    "pod",
    "port",
    "portal",
    "preview",
    "primary",
    "private",
    "pro",
    "product",
    "proxy",
    "public",
    "puter",
    "queue",
    "ralph",
    "ray",
    "relay",
    "release",
    "remote",
    "render",
    "repo",
    "report",
    "rest",
    "rook",
    "rust",
    "sample",
    "score",
    "search",
    "secure",
    "server",
    "service",
    "share",
    "shop",
    "site",
    "sonic",
    "source",
    "spark",
    "stable",
    "stage",
    "stash",
    "static",
    "status",
    "store",
    "stream",
    "support",
    "surfer",
    "swift",
    "sync",
    "task",
    "team",
    "teller",
    "temp",
    "tempo",
    "test",
    "tine",
    "token",
    "trac",
    "track",
    "tree",
    "trial",
    "trust",
    "try",
    "tunnel",
    "twenty",
    "unified",
    "universe",
    "user",
    "users",
    "vector",
    "verify",
    "view",
    "vigil",
    "walle",
    "web",
    "wiki",
    "worker",
    "www",
}

# Product category -> semantic categories mapping (76 valid categories; Other / Uncategorized excluded)
PRODUCT_CATEGORY_MAP: dict[str, list[str]] = {
    "AI / LLM": ["analytics", "business_application"],
    "API Documentation / Development": ["documentation", "api"],
    "API Gateway": ["api", "infrastructure"],
    "Analytics": ["analytics"],
    "Analytics / BI": ["analytics"],
    "Antivirus / Endpoint Security": ["security"],
    "Authentication / SSO": ["authentication"],
    "Automation / Workflow": ["cicd", "business_application"],
    "Backup": ["storage", "infrastructure"],
    "Blockchain / Crypto": ["business_application"],
    "Bookmarks / Link Management": ["business_application"],
    "CI/CD": ["cicd"],
    "CMS / Blogging": ["business_application"],
    "CMS / Website Builder": ["business_application"],
    "Cloud": ["cloud"],
    "Cloud Panel / Server Management": ["administration", "infrastructure"],
    "Cloud Providers / Hosting": ["cloud"],
    "Communication / Chat": ["communication"],
    "DNS / Ad Blocking": ["infrastructure"],
    "Dashboard / Homepage": ["administration"],
    "Data / ML / AI": ["analytics"],
    "Data Integration / ETL": ["analytics", "database"],
    "Database": ["database"],
    "Database Management": ["database", "administration"],
    "Deployment / Operations Tools": ["cicd", "infrastructure"],
    "Dev Environment / IDE": ["development"],
    "Document Management / Office": ["business_application", "documentation"],
    "Download / Torrent": ["storage"],
    "E-Commerce": ["payments", "business_application"],
    "ERP / CRM / Business": ["business_application"],
    "Email": ["communication"],
    "Feature Flags": ["development"],
    "File Storage / Cloud Drive": ["storage"],
    "Finance / Budgeting": ["payments", "business_application"],
    "Firewall / Network Security": ["security"],
    "Forms / Surveys": ["business_application"],
    "Game Server": ["infrastructure"],
    "Git / Source Control": ["code_repository"],
    "Groupware / Collaboration": ["communication", "business_application"],
    "Helpdesk / Ticketing": ["customer_portal"],
    "ITSM / IT Management": ["administration", "business_application"],
    "Infrastructure as Code": ["cloud", "cicd"],
    "Kubernetes": ["cloud"],
    "LMS / Education": ["business_application"],
    "Logging": ["monitoring"],
    "Logging / Monitoring": ["monitoring"],
    "Low-Code / No-Code": ["business_application"],
    "ML / Data Science": ["analytics"],
    "Media Automation / *arr Stack": ["static_content"],
    "Media Server / Streaming": ["static_content"],
    "Message Queue / Streaming": ["infrastructure"],
    "Mobile": ["mobile"],
    "Monitoring / Observability": ["monitoring"],
    "Network Monitoring": ["monitoring", "infrastructure"],
    "Notes / Personal Knowledge": ["documentation"],
    "PaaS / Container Management": ["cloud"],
    "Password Manager": ["security", "authentication"],
    "Photo Management": ["static_content", "storage"],
    "Project Management": ["business_application"],
    "RSS / Feed Reader": ["communication"],
    "Recipe / Meal Management": ["business_application"],
    "Scheduling / Booking": ["business_application"],
    "Search Engine": ["database", "infrastructure"],
    "Secrets Management": ["security"],
    "Security / Scanning": ["security"],
    "Serverless / FaaS": ["cloud"],
    "Service Mesh": ["cloud", "infrastructure"],
    "Smart Home / IoT": ["infrastructure"],
    "Social / Fediverse / Forum": ["communication"],
    "Status Page / Uptime": ["monitoring"],
    "Testing": ["development"],
    "Testing / QA": ["development"],
    "VPN / Zero Trust / Tunneling": ["security", "infrastructure"],
    "Virtualization": ["infrastructure"],
    "Web Server / Reverse Proxy": ["infrastructure"],
    "Wiki / Knowledge Base": ["documentation"],
}


def load_group_descriptions(path: Path) -> dict[str, str]:
    """Parse section-headed CSV (`# Section` + `term,count,description`) into descriptions."""
    descriptions: dict[str, str] = {}
    if not path.exists():
        return descriptions
    with path.open(encoding="utf-8") as fh:
        reader = csv.reader(fh)
        for row in reader:
            if not row:
                continue
            first = row[0].strip()
            if not first or first.startswith("#"):
                continue
            if len(row) >= 3:
                descriptions[first.lower()] = row[2].strip()
    return descriptions


def import_environments(data_dir: Path) -> dict[str, Any]:
    """Import environments-ranked.csv (schema: env_name,count,category)."""
    descriptions = load_group_descriptions(data_dir / "environments-group-ranked.csv")
    entries: list[dict[str, Any]] = []
    with (data_dir / "environments-ranked.csv").open(encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            term = row["env_name"].strip().lower()
            subcat = row["category"].strip()
            if not term:
                continue

            categories: list[str]
            role = "environment"
            ambiguous = False

            if term in {"old", "legacy", "deprecated", "archive"}:
                categories = ["legacy"]
                role = "qualifier"
            elif term in {"internal", "intranet", "corp", "private"}:
                categories = ["internal"]
                role = "scope"
            elif term in {"backup"}:
                categories = ["storage", "infrastructure"]
                role = "role"
            elif term in {"dr", "mirror", "secondary", "standby", "failover", "replica"}:
                categories = ["infrastructure"]
                role = "environment"
            elif term in {"ci", "cd", "build", "release", "rollout"}:
                categories = ["cicd"]
                role = "cicd"
            elif term in {"prod", "production", "live", "prd", "dprd", "bprod", "stable", "latest", "mainnet"}:
                # Production markers provide environment context without tagging as `development`.
                categories = []
                role = "environment"
            elif term in {"edu", "training", "learn", "academy", "tutorial"}:
                categories = ["documentation"]
                role = "function"
            elif term in {"edge"}:
                categories = ["infrastructure"]
                role = "role"
            else:
                categories = ["development"]
                role = "environment"

            if term in {"st", "np", "dr", "rc", "qa", "ci", "cd", "int", "pre"} and len(term) <= 2:
                ambiguous = term in {"st", "dr", "np"}

            entries.append(
                {
                    "term": term,
                    "categories": categories,
                    "semantic_role": role,
                    "is_product": False,
                    "subcategory": subcat,
                    "description": descriptions.get(term, subcat),
                    "ambiguous": ambiguous,
                    "priority": 15,
                }
            )

    return {
        "schema_version": 1,
        "name": "environments",
        "source": "environments.txt",
        "origin_file": "data/environments-ranked.csv",
        "entries": entries,
    }


def import_infra_roles(data_dir: Path) -> dict[str, Any]:
    """Import infra-roles-ranked.csv (schema: term,count,subcategory,description)."""
    entries: list[dict[str, Any]] = []
    with (data_dir / "infra-roles-ranked.csv").open(encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            term = row["term"].strip().lower()
            subcat = row["subcategory"].strip()
            desc = row["description"].strip()
            if not term:
                continue

            if subcat == "Database":
                categories = ["database"]
                is_product = term in {
                    "mysql",
                    "redis",
                    "mongo",
                    "influxdb",
                    "postgres",
                    "mssql",
                    "postgresql",
                    "mariadb",
                    "etcd",
                    "memcached",
                }
            elif subcat == "Mail / Email":
                categories = ["communication"]
                is_product = False
            elif subcat == "Web / API":
                if term in {"swagger", "openapi"}:
                    categories = ["documentation", "api"]
                    is_product = term == "swagger"
                elif term in {"app", "apps"}:
                    categories = ["business_application"]
                    is_product = False
                elif term in {"www", "www1", "www2", "www3", "www4", "web", "fe", "frontend", "be", "backend"}:
                    categories = ["infrastructure"]
                    is_product = False
                else:
                    categories = ["api"]
                    is_product = False
            elif subcat == "Load Balancing / Proxy":
                if term == "cdn":
                    categories = ["static_content", "infrastructure"]
                elif term in {"origin", "cache"}:
                    categories = ["infrastructure", "static_content"]
                else:
                    categories = ["infrastructure"]
                is_product = False
            elif subcat == "Networking / Remote Access":
                if term in {"vpn", "vpn1", "vpn2", "sslvpn", "tunnel"}:
                    categories = ["security", "infrastructure"]
                elif term in {"ftp", "sftp", "nas"}:
                    categories = ["storage", "infrastructure"]
                elif term == "sip":
                    categories = ["communication", "infrastructure"]
                else:
                    categories = ["infrastructure"]
                is_product = term == "citrix"
            elif subcat == "Message Queue":
                categories = ["infrastructure"]
                is_product = term in {"kafka", "rabbitmq", "nats"}
            else:
                categories = ["infrastructure"]
                is_product = False

            ambiguous = term in {"be", "fe", "cm", "ws", "mx", "ns", "lb"}

            entries.append(
                {
                    "term": term,
                    "categories": categories,
                    "semantic_role": "product" if is_product else "role",
                    "is_product": is_product,
                    "subcategory": subcat,
                    "description": desc,
                    "ambiguous": ambiguous,
                    "priority": 18,
                }
            )

    return {
        "schema_version": 1,
        "name": "infra_roles",
        "source": "infra-roles.txt",
        "origin_file": "data/infra-roles-ranked.csv",
        "entries": entries,
    }


def import_cicd_devops(data_dir: Path) -> dict[str, Any]:
    """Import cicd-devops-ranked.csv (schema: term,count,subcategory,description)."""
    entries: list[dict[str, Any]] = []
    product_terms = {
        "gitlab",
        "argo",
        "jenkins",
        "argocd",
        "drone",
        "travis",
        "woodpecker",
        "tekton",
        "circleci",
        "concourse",
        "sonarqube",
        "sonar",
        "nexus",
        "harbor",
        "artifactory",
        "gitea",
        "bitbucket",
        "forgejo",
    }
    with (data_dir / "cicd-devops-ranked.csv").open(encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            term = row["term"].strip().lower()
            subcat = row["subcategory"].strip()
            desc = row["description"].strip()
            if not term:
                continue

            if subcat == "Version Control" or term == "gitlab":
                categories = ["code_repository"]
            elif subcat == "Code Quality":
                categories = ["cicd", "security"]
            else:
                categories = ["cicd"]

            is_product = term in product_terms
            entries.append(
                {
                    "term": term,
                    "categories": categories,
                    "semantic_role": "product" if is_product else "cicd",
                    "is_product": is_product,
                    "subcategory": subcat,
                    "description": desc,
                    "ambiguous": term in {"cd"},
                    "priority": 20,
                }
            )

    return {
        "schema_version": 1,
        "name": "cicd_devops",
        "source": "cicd-devops.txt",
        "origin_file": "data/cicd-devops-ranked.csv",
        "entries": entries,
    }


def import_cloud_platform(data_dir: Path) -> dict[str, Any]:
    """Import cloud-platform-ranked.csv (schema: term,count,subcategory,description)."""
    entries: list[dict[str, Any]] = []
    product_terms = {
        "aws",
        "gcp",
        "azure",
        "ovh",
        "hetzner",
        "linode",
        "digitalocean",
        "vultr",
        "codespace",
        "vault",
        "consul",
        "ansible",
        "nomad",
        "puppet",
        "terraform",
        "k8s",
        "docker",
        "aks",
        "eks",
        "gke",
        "ecs",
        "rancher",
        "kubernetes",
        "helm",
        "openshift",
        "lambda",
        "envoy",
        "istio",
    }
    with (data_dir / "cloud-platform-ranked.csv").open(encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            term = row["term"].strip().lower()
            subcat = row["subcategory"].strip()
            desc = row["description"].strip()
            if not term:
                continue

            if term == "vault":
                categories = ["security", "cloud"]
            elif term == "codespace":
                categories = ["development", "cloud"]
            elif term == "registry":
                categories = ["cicd", "cloud"]
            elif subcat == "IaC / Config":
                categories = ["cloud", "infrastructure"]
            else:
                categories = ["cloud"]

            is_product = term in product_terms
            entries.append(
                {
                    "term": term,
                    "categories": categories,
                    "semantic_role": "product" if is_product else "cloud",
                    "is_product": is_product,
                    "subcategory": subcat,
                    "description": desc,
                    "ambiguous": False,
                    "priority": 18,
                }
            )

    return {
        "schema_version": 1,
        "name": "cloud_platform",
        "source": "cloud-platform.txt",
        "origin_file": "data/cloud-platform-ranked.csv",
        "entries": entries,
    }


def import_functional_terms(data_dir: Path) -> dict[str, Any]:
    """Import functional-terms-ranked.csv with explicit subcategory/term disambiguation."""
    entries: list[dict[str, Any]] = []
    with (data_dir / "functional-terms-ranked.csv").open(encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            term = row["term"].strip().lower()
            subcat = row["subcategory"].strip()
            desc = row["description"].strip()
            if not term:
                continue

            categories: list[str]
            role = "function"
            ambiguous = False

            if subcat in {"Auth", "Auth / Access"}:
                if term in {"account", "accounts"}:
                    categories = ["customer_portal", "authentication"]
                else:
                    categories = ["authentication"]
            elif subcat == "Admin / Management":
                categories = ["administration"]
            elif subcat == "Commerce":
                if term in {"crm", "erp"}:
                    categories = ["business_application"]
                elif term in {"shop", "store", "eshop", "storefront"}:
                    categories = ["business_application", "payments"]
                else:
                    categories = ["payments"]
            elif subcat == "Finance":
                if term in {"paynow", "card", "transaction", "due", "order"}:
                    categories = ["payments"]
                else:
                    categories = ["business_application"]
                ambiguous = term in {"mm", "due", "option"}
            elif subcat == "Media / Static":
                if term in {"files", "upload", "uploads", "download", "downloads"}:
                    categories = ["storage", "static_content"]
                else:
                    categories = ["static_content"]
            elif subcat in {"Docs", "Education"}:
                categories = ["documentation"]
            elif subcat == "Content / Web":
                if term in {"wiki", "docs", "doc", "kb", "faq", "documentation"}:
                    categories = ["documentation"]
                elif term in {"support", "help", "portal", "community", "forum", "forums", "bbs"}:
                    categories = ["customer_portal"]
                elif term in {"blog", "blogs", "news", "landing", "website", "site", "home", "info"}:
                    categories = ["static_content"]
                else:
                    categories = ["business_application"]
            elif subcat == "Data / Analytics":
                if term in {"monitor", "monitoring", "status", "health", "logs", "logging"}:
                    categories = ["monitoring"]
                else:
                    categories = ["analytics"]
            elif subcat in {"Analytics", "Data", "AI", "AI / ML"}:
                categories = ["analytics"]
                ambiguous = term in {"arena", "universe", "tree", "click"}
            elif subcat == "Monitoring":
                categories = ["monitoring"]
            elif subcat == "Mobile":
                categories = ["mobile"]
            elif subcat == "Development":
                categories = ["development"]
            elif subcat == "Config / Internal":
                if term == "internal":
                    categories = ["internal"]
                    role = "scope"
                else:
                    categories = ["infrastructure"]
            elif subcat == "Email":
                categories = ["communication"]
            elif subcat == "Messaging":
                categories = ["communication"]
            elif subcat == "Support":
                categories = ["customer_portal"]
            elif subcat == "Security":
                categories = ["security"]
            elif subcat == "Integration":
                categories = ["api"]
            elif subcat == "User-facing":
                if term in {"m", "mobile", "wap"}:
                    categories = ["mobile"]
                    ambiguous = term == "m"
                elif term in {"chat", "bot"}:
                    categories = ["communication"]
                elif term in {"user", "users", "members", "my"}:
                    categories = ["customer_portal"]
                    ambiguous = term == "my"
                else:
                    categories = ["business_application"]
                    ambiguous = term in {"go", "link", "links"}
            elif subcat == "User":
                categories = ["customer_portal"]
                ambiguous = term in {"try", "join"}
            elif subcat in {"Marketing", "Loyalty", "Business", "Compliance", "Health", "Legal", "Services", "Blockchain"}:
                categories = ["business_application"]
                ambiguous = term in {"por", "w3", "dao", "cafe"}
            elif subcat == "Content":
                if term in {"documents", "glossary", "library", "annualreport"}:
                    categories = ["documentation"]
                elif term in {"videos", "podcasts", "art"}:
                    categories = ["static_content"]
                else:
                    categories = ["business_application"]
                ambiguous = term in {"art", "view"}
            elif subcat == "Streaming":
                categories = ["static_content"]
            elif subcat in {"Testing", "Research"}:
                categories = ["development"]
            elif subcat in {"Recovery", "Distribution", "Access"}:
                categories = ["infrastructure"]
                ambiguous = term in {"direct"}
            elif subcat in {"Core", "HTTP", "Logic", "Search", "Social"}:
                # Overly generic nouns such as `get`, `date`, `rule` are marked ambiguous
                categories = ["business_application"]
                ambiguous = term in {"get", "date", "rule", "hub", "share"}
            else:
                categories = ["business_application"]

            entries.append(
                {
                    "term": term,
                    "categories": categories,
                    "semantic_role": role,
                    "is_product": False,
                    "subcategory": subcat,
                    "description": desc,
                    "ambiguous": ambiguous,
                    "priority": 14,
                }
            )

    return {
        "schema_version": 1,
        "name": "functional_terms",
        "source": "functional-terms.txt",
        "origin_file": "data/functional-terms-ranked.csv",
        "entries": entries,
    }


def import_org_terms(data_dir: Path) -> dict[str, Any]:
    """Import org-terms-ranked.csv (schema: term,count,subcategory,description)."""
    entries: list[dict[str, Any]] = []
    with (data_dir / "org-terms-ranked.csv").open(encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            term = row["term"].strip().lower()
            subcat = row["subcategory"].strip()
            desc = row["description"].strip()
            if not term:
                continue

            if term in {"customer", "customers", "client", "clients", "partner", "partners", "vendor", "cs"}:
                categories = ["customer_portal"]
            elif term in {"corp", "corporate", "office", "hq", "employee", "staff", "contractor"}:
                categories = ["internal"]
            elif term in {"security", "sec", "infosec"}:
                categories = ["security"]
            elif term in {"devops", "sre", "itops", "ops"}:
                categories = ["infrastructure"]
            elif term in {"data", "ai", "ml"}:
                categories = ["analytics"]
            elif term in {"finance", "hr", "legal", "compliance", "sales", "marketing"}:
                categories = ["business_application"]
            else:
                categories = []

            ambiguous = term in {"cs", "rd", "ui", "ux", "ai", "ml", "hr", "eng", "sec"}

            entries.append(
                {
                    "term": term,
                    "categories": categories,
                    "semantic_role": "org",
                    "is_product": False,
                    "subcategory": subcat,
                    "description": desc,
                    "ambiguous": ambiguous,
                    "priority": 10,
                }
            )

    return {
        "schema_version": 1,
        "name": "org_terms",
        "source": "org-terms.txt",
        "origin_file": "data/org-terms-ranked.csv",
        "entries": entries,
    }


def import_protocols(data_dir: Path) -> dict[str, Any]:
    """Import protocols-discovery-ranked.csv (schema: term,count,subcategory,description)."""
    entries: list[dict[str, Any]] = []
    with (data_dir / "protocols-discovery-ranked.csv").open(encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            term = row["term"].strip().lower()
            subcat = row["subcategory"].strip()
            desc = row["description"].strip()
            if not term:
                continue

            if subcat == "Hosting Panel":
                categories = ["administration"]
                is_product = term in {"cpanel", "whm"}
            elif subcat in {"MS Exchange / Autodiscovery", "Email Standards"}:
                categories = ["communication"]
                is_product = term in {"exchange", "outlook", "owa"}
            elif subcat == "Auth" or term in {"ad", "ldap", "radius", "kerberos"}:
                categories = ["authentication"]
                is_product = False
            elif subcat == "Certificate / Security":
                categories = ["security"]
                is_product = False
            elif subcat == "API":
                categories = ["api"]
                is_product = False
            elif subcat == "Streaming":
                categories = ["api"]
                is_product = False
            elif subcat == "SEO / Discovery":
                categories = ["static_content"]
                is_product = False
            elif subcat == "Finance":
                categories = ["payments"]
                is_product = False
            else:
                categories = ["infrastructure"]
                is_product = False

            ambiguous = term in {"ad", "fix", "random", "wildcard"}

            entries.append(
                {
                    "term": term,
                    "categories": categories,
                    "semantic_role": "product" if is_product else "protocol",
                    "is_product": is_product,
                    "subcategory": subcat,
                    "description": desc,
                    "ambiguous": ambiguous,
                    "priority": 16,
                }
            )

    return {
        "schema_version": 1,
        "name": "protocols",
        "source": "protocols.txt",
        "origin_file": "data/protocols-discovery-ranked.csv",
        "entries": entries,
    }


def import_qualifiers(data_dir: Path) -> dict[str, Any]:
    """Import qualifiers-ranked.csv (schema: term,count,subcategory,description)."""
    entries: list[dict[str, Any]] = []
    with (data_dir / "qualifiers-ranked.csv").open(encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            term = row["term"].strip().lower()
            subcat = row["subcategory"].strip()
            desc = row["description"].strip()
            if not term:
                continue

            role = "qualifier"
            if term in {"old"}:
                categories = ["legacy"]
            elif term in {"intranet", "private", "inner", "local"}:
                categories = ["internal"]
                role = "scope"
            elif term in {"secure", "ssl", "restricted", "trusted"}:
                categories = ["security"]
            else:
                # Non-categorical modifiers (new, main, default, primary, v1..v4, global, public, etc.)
                categories = []

            ambiguous = term in {"x", "wl", "ext", "pro"}

            entries.append(
                {
                    "term": term,
                    "categories": categories,
                    "semantic_role": role,
                    "is_product": False,
                    "subcategory": subcat,
                    "description": desc,
                    "ambiguous": ambiguous,
                    "priority": 8,
                }
            )

    return {
        "schema_version": 1,
        "name": "qualifiers",
        "source": "qualifiers.txt",
        "origin_file": "data/qualifiers-ranked.csv",
        "entries": entries,
    }


def import_geo_regions(data_dir: Path) -> dict[str, Any]:
    """Import geo-regions-ranked.csv as contextual geographic markers (no functional category)."""
    entries: list[dict[str, Any]] = []
    # Exclude terms that collide with strong functional/infra meanings (e.g., `pop` = POP3 mail)
    geo_exclusions = {"pop"}
    with (data_dir / "geo-regions-ranked.csv").open(encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            term = row["term"].strip().lower()
            subcat = row["subcategory"].strip()
            desc = row["description"].strip()
            if not term or term in geo_exclusions:
                continue

            entries.append(
                {
                    "term": term,
                    "categories": [],
                    "semantic_role": "geo",
                    "is_product": False,
                    "subcategory": subcat,
                    "description": desc,
                    "ambiguous": False,
                    "priority": 5,
                }
            )

    return {
        "schema_version": 1,
        "name": "geo_regions",
        "source": "geo-regions.txt",
        "origin_file": "data/geo-regions-ranked.csv",
        "entries": entries,
    }


def import_products(data_dir: Path) -> dict[str, Any]:
    """Import products-ranked.csv (schema: product,count,category), excluding Uncategorized & noise."""
    descriptions = load_group_descriptions(data_dir / "products-group-ranked.csv")
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()

    with (data_dir / "products-ranked.csv").open(encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            term = row["product"].strip().lower()
            subcat = row["category"].strip()
            if not term or term in seen:
                continue
            if subcat == "Other / Uncategorized":
                continue
            if term in PRODUCT_BLOCKLIST:
                continue
            # Skip ultra-short 1-2 character product codes except well-known ones
            if len(term) <= 2 and term not in {"wp", "k8"}:
                continue

            categories = PRODUCT_CATEGORY_MAP.get(subcat)
            if not categories:
                continue

            seen.add(term)
            ambiguous = len(term) == 3 and term not in {
                "k8s",
                "aws",
                "gcp",
                "npm",
                "git",
                "svn",
                "n8n",
                "opa",
                "zap",
                "apm",
                "dbt",
                "eks",
                "aks",
                "gke",
                "ecs",
                "ovh",
                "fcm",
                "lms",
                "gtm",
                "bbb",
                "frp",
                "kvm",
                "xen",
                "srs",
                "avg",
                "edb",
            }

            entries.append(
                {
                    "term": term,
                    "categories": categories,
                    "semantic_role": "product",
                    "is_product": True,
                    "subcategory": subcat,
                    "description": descriptions.get(term, subcat),
                    "ambiguous": ambiguous,
                    "priority": 22,
                }
            )

    return {
        "schema_version": 1,
        "name": "products",
        "source": "products.txt",
        "origin_file": "data/products-ranked.csv",
        "entries": entries,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compile external JSON dictionaries from r2qa/subdomain-research CSVs."
    )
    parser.add_argument(
        "--source",
        required=True,
        type=Path,
        help="Path to local clone of r2qa/subdomain-research",
    )
    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="Output directory for compiled JSON dictionaries",
    )
    args = parser.parse_args()

    data_dir = args.source / "data"
    if not data_dir.is_dir():
        raise SystemExit(f"Error: data directory not found at {data_dir}")

    args.output.mkdir(parents=True, exist_ok=True)

    importers = [
        ("environments.json", import_environments),
        ("infra_roles.json", import_infra_roles),
        ("cicd_devops.json", import_cicd_devops),
        ("cloud_platform.json", import_cloud_platform),
        ("functional_terms.json", import_functional_terms),
        ("org_terms.json", import_org_terms),
        ("protocols.json", import_protocols),
        ("qualifiers.json", import_qualifiers),
        ("geo_regions.json", import_geo_regions),
        ("products.json", import_products),
    ]

    total = 0
    for filename, fn in importers:
        payload = fn(data_dir)
        out_path = args.output / filename
        out_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        count = len(payload["entries"])
        total += count
        print(f"Wrote {out_path} ({count} entries)")

    print(f"Total compiled entries: {total}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
