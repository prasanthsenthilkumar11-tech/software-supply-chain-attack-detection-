"""
Module 3: Dependency Scanner

Parses requirements.txt and package.json files safely (never executing code
or installing packages), detects duplicate dependencies, and checks for
outdated versions against PyPI / npm registries when online.
"""

import json
import re
from typing import Any, Dict, List, Optional, Tuple
import requests
from packaging.version import InvalidVersion, Version

# Regex for standard PEP 508-style lines in requirements.txt
REQ_LINE_PATTERN = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[([^\]]+)\])?\s*(.*)$"
)
# Extract exact or primary version number from a specifier string
EXACT_VER_PATTERN = re.compile(r"^==\s*([A-Za-z0-9.+!_-]+)")
ANY_VER_PATTERN = re.compile(r"(\d+(?:\.\d+)+(?:[A-Za-z0-9._-]*)?)")


def canonicalize_name(package_name: str, ecosystem: str) -> str:
    """Normalize package name for duplicate and database comparison."""
    name = package_name.strip().lower()
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name)
    return name


def validate_dependency_file(file_path: str, filename: str) -> Tuple[bool, str, str]:
    """
    Validate that an uploaded file is a supported dependency manifest
    (requirements.txt / .txt or package.json / .json).

    Returns: (is_valid, ecosystem, error_message)
    """
    lower_name = filename.lower()
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            content = f.read()
    except UnicodeDecodeError:
        return False, "", "File must be valid UTF-8 plain text."
    except OSError as exc:
        return False, "", f"Unable to read uploaded file: {exc}"

    if not content.strip():
        return False, "", "Uploaded dependency file is empty."

    if lower_name.endswith(".json") or lower_name == "package.json":
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            return False, "", f"Invalid JSON syntax in package.json: {exc}"

        if not isinstance(data, dict):
            return False, "", "package.json root element must be a JSON object."

        dep_keys = {
            "dependencies",
            "devDependencies",
            "peerDependencies",
            "optionalDependencies",
        }
        if not any(key in data for key in dep_keys):
            return (
                False,
                "",
                "JSON file does not contain standard dependency fields "
                "(dependencies, devDependencies, peerDependencies, optionalDependencies).",
            )
        return True, "npm", ""

    if lower_name.endswith(".txt") or lower_name == "requirements.txt":
        # Ensure file contains at least one non-comment line
        meaningful_lines = [
            line.strip()
            for line in content.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        if not meaningful_lines:
            return False, "", "requirements.txt contains only comments or blank lines."
        return True, "pypi", ""

    return False, "", "Unsupported file type. Upload requirements.txt (.txt) or package.json (.json)."


def parse_requirements_txt(file_path: str) -> List[Dict[str, Any]]:
    """Safely parse a requirements.txt file without executing commands."""
    dependencies: List[Dict[str, Any]] = []
    with open(file_path, "r", encoding="utf-8") as f:
        lines = f.readlines()

    for idx, raw_line in enumerate(lines, start=1):
        # Strip inline comments preceded by whitespace
        line = re.sub(r"\s+#.*$", "", raw_line).strip()
        if not line or line.startswith("#"):
            continue

        # Flag pip options or direct VCS/URL installs safely without executing
        if line.startswith(("-", "--")):
            # Handle -e or --editable or -r lines safely as flagged entries
            dependencies.append(
                {
                    "package_name": line[:80],
                    "declared_version": "Directive/URL",
                    "normalized_version": "",
                    "ecosystem": "pypi",
                    "line_number": idx,
                    "is_url_or_directive": True,
                    "raw_line": raw_line.strip(),
                }
            )
            continue

        if "://" in line or line.startswith("git+"):
            pkg_guess = line.split("#egg=")[-1] if "#egg=" in line else line[:60]
            dependencies.append(
                {
                    "package_name": pkg_guess.strip(),
                    "declared_version": "Direct URL/VCS",
                    "normalized_version": "",
                    "ecosystem": "pypi",
                    "line_number": idx,
                    "is_url_or_directive": True,
                    "raw_line": raw_line.strip(),
                }
            )
            continue

        # Remove environment markers (e.g., ; python_version >= "3.8")
        spec_part = line.split(";", 1)[0].strip()
        match = REQ_LINE_PATTERN.match(spec_part)
        if not match:
            continue

        pkg_name = match.group(1).strip()
        version_spec = match.group(3).strip()

        if not version_spec:
            declared_version = "Unpinned"
            normalized_version = ""
        else:
            declared_version = version_spec
            exact_match = EXACT_VER_PATTERN.match(version_spec)
            if exact_match:
                normalized_version = exact_match.group(1)
            else:
                # Range specifier (e.g. >=1.2.0): keep normalized_version empty for exact CVE match,
                # or extract primary version for comparison
                normalized_version = ""

        dependencies.append(
            {
                "package_name": pkg_name,
                "declared_version": declared_version,
                "normalized_version": normalized_version,
                "ecosystem": "pypi",
                "line_number": idx,
                "is_url_or_directive": False,
                "raw_line": raw_line.strip(),
            }
        )

    return dependencies


def parse_package_json(file_path: str) -> List[Dict[str, Any]]:
    """Safely parse a package.json file using json.loads."""
    with open(file_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    dependencies: List[Dict[str, Any]] = []
    dep_sections = [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ]

    entry_counter = 0
    for section in dep_sections:
        section_deps = data.get(section)
        if not isinstance(section_deps, dict):
            continue

        for pkg_name, raw_ver in section_deps.items():
            entry_counter += 1
            ver_str = str(raw_ver).strip()
            is_url = "://" in ver_str or ver_str.startswith(("git+", "file:", "github:"))

            # Exact version if purely digits/dots (e.g. "4.17.21" or "=4.17.21")
            cleaned_exact = ver_str.lstrip("=v ").strip()
            is_exact = bool(re.match(r"^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$", cleaned_exact))

            normalized_version = cleaned_exact if is_exact else ""

            dependencies.append(
                {
                    "package_name": str(pkg_name).strip(),
                    "declared_version": ver_str if ver_str else "Unpinned",
                    "normalized_version": normalized_version,
                    "ecosystem": "npm",
                    "line_number": entry_counter,
                    "section": section,
                    "is_url_or_directive": is_url,
                    "raw_line": f'"{pkg_name}": "{ver_str}" ({section})',
                }
            )

    return dependencies


def mark_duplicates(dependencies: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Identify duplicate dependency declarations across the manifest."""
    counts: Dict[str, int] = {}
    for dep in dependencies:
        canon = canonicalize_name(dep["package_name"], dep["ecosystem"])
        counts[canon] = counts.get(canon, 0) + 1

    for dep in dependencies:
        canon = canonicalize_name(dep["package_name"], dep["ecosystem"])
        dep["duplicate_count"] = counts[canon]
        dep["is_duplicate"] = counts[canon] > 1

    return dependencies


def _extract_comparable_version(declared_version: str, normalized_version: str) -> str:
    """Extract a version string suitable for outdated comparison."""
    if normalized_version:
        return normalized_version
    match = ANY_VER_PATTERN.search(declared_version or "")
    return match.group(1) if match else ""


def _compare_versions(current_ver: str, latest_ver: str) -> Optional[bool]:
    """
    Compare current_ver against latest_ver.
    Returns True if outdated, False if up-to-date, None if comparison is not possible.
    """
    if not current_ver or not latest_ver:
        return None
    try:
        return Version(current_ver) < Version(latest_ver)
    except InvalidVersion:
        # Fallback numeric tuple comparison for simple semver with pre-release suffixes
        try:
            c_parts = [int(x) for x in re.findall(r"\d+", current_ver)[:3]]
            l_parts = [int(x) for x in re.findall(r"\d+", latest_ver)[:3]]
            if c_parts and l_parts:
                while len(c_parts) < 3:
                    c_parts.append(0)
                while len(l_parts) < 3:
                    l_parts.append(0)
                return tuple(c_parts) < tuple(l_parts)
        except ValueError:
            return None
    return None


def _fetch_latest_version(package_name: str, ecosystem: str, timeout: float = 3.0) -> Tuple[str, bool]:
    """
    Query PyPI or npm registry for the latest released version.
    Returns (latest_version_or_status, online_ok).
    """
    try:
        if ecosystem == "pypi":
            url = f"https://pypi.org/pypi/{package_name}/json"
            resp = requests.get(url, timeout=timeout)
            if resp.status_code == 200:
                data = resp.json()
                return str(data.get("info", {}).get("version", "Unknown")), True
            if resp.status_code == 404:
                return "Not Found on PyPI", True
            return f"Registry HTTP {resp.status_code}", True

        if ecosystem == "npm":
            url = f"https://registry.npmjs.org/{package_name}/latest"
            resp = requests.get(url, timeout=timeout)
            if resp.status_code == 200:
                data = resp.json()
                return str(data.get("version", "Unknown")), True
            if resp.status_code == 404:
                return "Not Found on npm", True
            return f"Registry HTTP {resp.status_code}", True

    except requests.RequestException:
        return "Unavailable (Offline)", False

    return "Unknown", True


def scan_dependencies(
    file_path: str, ecosystem: str, check_online: bool = True
) -> Dict[str, Any]:
    """
    Parse dependency file, flag duplicates, and optionally check latest versions online.
    """
    if ecosystem == "pypi":
        deps = parse_requirements_txt(file_path)
    elif ecosystem == "npm":
        deps = parse_package_json(file_path)
    else:
        raise ValueError(f"Unsupported ecosystem: {ecosystem}")

    deps = mark_duplicates(deps)

    online_available = check_online
    for dep in deps:
        if dep.get("is_url_or_directive"):
            dep["latest_version"] = "N/A (URL/Directive)"
            dep["is_outdated"] = None
            continue

        if not online_available:
            dep["latest_version"] = "Unavailable (Offline)"
            dep["is_outdated"] = None
            continue

        latest_ver, ok = _fetch_latest_version(dep["package_name"], ecosystem)
        if not ok:
            # Stop repeated network timeouts if environment is offline
            online_available = False
            dep["latest_version"] = "Unavailable (Offline)"
            dep["is_outdated"] = None
        else:
            dep["latest_version"] = latest_ver
            comparable = _extract_comparable_version(
                dep["declared_version"], dep["normalized_version"]
            )
            if latest_ver.startswith(("Not Found", "Registry HTTP", "Unknown")):
                dep["is_outdated"] = None
            else:
                dep["is_outdated"] = _compare_versions(comparable, latest_ver)

    return {
        "dependencies": deps,
        "registry_online": online_available,
        "total_count": len(deps),
        "duplicate_count": sum(1 for d in deps if d["is_duplicate"]),
        "outdated_count": sum(1 for d in deps if d["is_outdated"] is True),
    }
