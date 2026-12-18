"""
Module 4: Malicious Package Detection

Checks parsed dependencies against:
1. Local SQLite detection database of known malicious / compromised packages
   (distinguishing documented real-world incidents from simulated test signatures).
2. Unverified heuristic suspicious indicators (typosquatting proximity to
   popular packages, homoglyphs, direct URL/VCS installs, suspicious naming).
"""

import re
from typing import Any, Dict, List, Optional
from database import get_db_connection
from scanner import canonicalize_name

# Curated reference list of widely used PyPI and npm packages for typosquatting heuristics
POPULAR_PYPI_PACKAGES = [
    "requests", "flask", "django", "numpy", "pandas", "scipy", "matplotlib",
    "urllib3", "cryptography", "colorama", "beautifulsoup4", "pillow",
    "pytest", "sqlalchemy", "fastapi", "uvicorn", "pydantic", "boto3",
    "scikit-learn", "tensorflow", "torch", "pyyaml", "jinja2", "werkzeug",
    "click", "setuptools", "certifi", "chardet", "idna", "packaging",
    "reportlab", "celery", "redis", "psycopg2", "pymongo", "aiohttp",
    "httpx", "selenium", "playwright", "jellyfish", "python-dateutil",
]

POPULAR_NPM_PACKAGES = [
    "express", "lodash", "react", "react-dom", "axios", "chalk", "moment",
    "webpack", "typescript", "eslint", "prettier", "dotenv", "cors",
    "body-parser", "mongoose", "sequelize", "uuid", "debug", "commander",
    "yargs", "async", "bluebird", "underscore", "jquery", "next", "vue",
    "angular", "rxjs", "socket.io", "nodemon", "jest", "mocha", "chai",
    "tailwindcss", "postcss", "autoprefixer", "jsonwebtoken", "bcrypt",
]

SUSPICIOUS_NAME_KEYWORDS = (
    "backdoor", "stealer", "keylog", "trojan", "ransom", "exploit",
    "reverse-shell", "exfil", "pwned", "malware",
)

DETECTION_LIMITATIONS = [
    "The local malicious package database contains a curated set of documented historical supply-chain incidents plus clearly labeled simulated test signatures; it does not cover every newly published malicious package (zero-day threats).",
    "Heuristic checks (such as typosquatting edit-distance or unpinned version warnings) are unverified suspicious indicators and may produce false positives that require manual security review.",
    "Static manifest analysis inspects declared dependencies only; it does not download, unpack, or execute package source code or transitive install scripts.",
]


def _damerau_levenshtein_distance(s1: str, s2: str) -> int:
    """
    Compute the Damerau-Levenshtein (Optimal String Alignment) distance,
    treating adjacent character transpositions (e.g., 'flsak' vs 'flask') as cost 1.
    """
    len1, len2 = len(s1), len(s2)
    dp = [[0] * (len2 + 1) for _ in range(len1 + 1)]

    for i in range(len1 + 1):
        dp[i][0] = i
    for j in range(len2 + 1):
        dp[0][j] = j

    for i in range(1, len1 + 1):
        for j in range(1, len2 + 1):
            cost = 0 if s1[i - 1] == s2[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,      # deletion
                dp[i][j - 1] + 1,      # insertion
                dp[i - 1][j - 1] + cost,  # substitution
            )
            if (
                i > 1
                and j > 1
                and s1[i - 1] == s2[j - 2]
                and s1[i - 2] == s2[j - 1]
            ):
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)  # transposition

    return dp[len1][len2]


def _version_matches_affected(
    declared_version: str, normalized_version: str, affected_versions: str
) -> bool:
    """Check whether the dependency version matches the affected version specification."""
    affected = [v.strip() for v in affected_versions.split(",") if v.strip()]
    if "*" in affected:
        return True

    candidate = (normalized_version or declared_version or "").lstrip("=<>~^v ").strip()
    if candidate in affected:
        return True

    # If the dependency is unpinned or uses a broad range containing an affected version token
    for ver in affected:
        if re.search(rf"(?<![\d.]){re.escape(ver)}(?![\d.])", declared_version or ""):
            return True
    return False


def _check_typosquatting(package_name: str, ecosystem: str) -> Optional[str]:
    """
    Compare package_name against popular packages in the same ecosystem.
    Returns a warning message if edit distance is 1 (or 2 for longer names),
    excluding exact canonical matches.
    """
    popular_list = POPULAR_PYPI_PACKAGES if ecosystem == "pypi" else POPULAR_NPM_PACKAGES
    canon_input = canonicalize_name(package_name, ecosystem)

    if len(canon_input) < 4:
        return None

    for popular in popular_list:
        canon_pop = canonicalize_name(popular, ecosystem)
        if canon_input == canon_pop:
            return None

    for popular in popular_list:
        canon_pop = canonicalize_name(popular, ecosystem)
        dist = _damerau_levenshtein_distance(canon_input, canon_pop)
        threshold = 1 if len(canon_pop) <= 6 else 2
        if 1 <= dist <= threshold:
            return (
                f"Unverified Indicator: Name '{package_name}' closely resembles popular "
                f"package '{popular}' (edit distance {dist}). Verify it is not a typosquatting package."
            )
    return None


def analyze_package(
    dep: Dict[str, Any], db_path: Optional[str] = None
) -> Dict[str, Any]:
    """
    Evaluate a single dependency for:
    1) Known malicious database matches (real or simulated)
    2) Unverified suspicious heuristic indicators
    """
    package_name = dep["package_name"]
    ecosystem = dep["ecosystem"]
    declared_version = dep.get("declared_version", "")
    normalized_version = dep.get("normalized_version", "")

    conn = get_db_connection(db_path)
    try:
        cursor = conn.cursor()
        # Check exact case-insensitive name OR canonical name match
        canon_name = canonicalize_name(package_name, ecosystem)
        cursor.execute(
            """
            SELECT * FROM known_malicious_packages
            WHERE ecosystem = ? AND (LOWER(package_name) = LOWER(?) OR LOWER(package_name) = LOWER(?));
            """,
            (ecosystem, package_name, canon_name),
        )
        rows = cursor.fetchall()
    finally:
        conn.close()

    # Tier 1: Known Malicious Database Match
    for row in rows:
        if _version_matches_affected(declared_version, normalized_version, row["affected_versions"]):
            is_sim = bool(row["is_simulated"])
            tag = "[Simulated Test Case]" if is_sim else f"[{row['source']}]"
            return {
                "match_type": "Known Malicious",
                "is_simulated": is_sim,
                "source": row["source"],
                "details": f"{tag} {row['description']} Affected versions: {row['affected_versions']}. Remediation: {row['remediation']}",
                "remediation": row["remediation"],
            }

    # Tier 2: Unverified Suspicious Indicators
    indicators: List[str] = []

    if dep.get("is_url_or_directive"):
        indicators.append(
            "Unverified Indicator: Direct URL, VCS reference, or pip option detected. "
            "Bypassing official package registries increases supply chain risk."
        )

    lower_pkg = package_name.lower()
    for kw in SUSPICIOUS_NAME_KEYWORDS:
        if kw in lower_pkg:
            indicators.append(
                f"Unverified Indicator: Package name contains suspicious keyword '{kw}'."
            )
            break

    typo_msg = _check_typosquatting(package_name, ecosystem)
    if typo_msg:
        indicators.append(typo_msg)

    # Homoglyph check (e.g., uppercase I inside lowercase letters)
    if re.search(r"[a-z]I[a-z]", package_name):
        indicators.append(
            "Unverified Indicator: Package name contains mixed-case homoglyph pattern ('I' inside lowercase text), "
            "commonly used in typosquatting attacks."
        )

    if declared_version in ("Unpinned", "*"):
        indicators.append(
            "Unverified Indicator: Dependency version is unpinned or wildcard ('*'), "
            "allowing automatic installation of untested or compromised future releases."
        )

    # If package had historical malicious versions in DB, but current version didn't match
    if rows and not indicators:
        affected_list = ", ".join(r["affected_versions"] for r in rows)
        indicators.append(
            f"Informational / Unverified Indicator: Other version(s) ({affected_list}) of '{package_name}' "
            f"have documented security incidents. Current declared version '{declared_version}' did not match affected list; verify lockfile."
        )

    if indicators:
        return {
            "match_type": "Suspicious Indicator",
            "is_simulated": False,
            "source": "Local Heuristic Analyzer (Unverified)",
            "details": " | ".join(indicators),
            "remediation": "Manually verify package publisher, repository URL, and pin a trusted version.",
        }

    return {
        "match_type": "None",
        "is_simulated": False,
        "source": "None",
        "details": "No known malicious matches or suspicious indicators detected.",
        "remediation": "",
    }


def get_all_malicious_records(db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Return all entries in the known_malicious_packages database for transparency."""
    conn = get_db_connection(db_path)
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM known_malicious_packages ORDER BY is_simulated ASC, ecosystem ASC, package_name ASC;"
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()
