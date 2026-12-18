"""
Feature 2: Behaviour-Based Anomaly Detection (Manifest History Analysis)

Compares current scan dependencies and manifest SHA-256 hash against the
project's previous recorded scans in SQLite, tracking added/removed packages,
version jumps, downgrades, and manifest modifications, and scores changes
using Scikit-learn IsolationForest.

IMPORTANT: This module performs static manifest-change behaviour analysis
across scan history; it does NOT perform live OS/runtime syscall monitoring.
"""

import re
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from packaging.version import InvalidVersion, Version
from sklearn.ensemble import IsolationForest

from database import get_db_connection
from scanner import canonicalize_name

ANALYSIS_SCOPE_NOTE = (
    "Manifest-Based Static Comparison (Not Runtime Monitoring): Compares dependency "
    "manifests, versions, and SHA-256 hashes across historical scans without executing packages."
)

# Baseline normal manifest transition profiles so IsolationForest has a stable
# reference distribution even on early user scans.
_BASELINE_NORMAL_VECTORS = np.array(
    [
        [0, 0, 0, 0, 0, 0, 0],  # unchanged pinned package
        [0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0],
        [0, 0, 1, 0, 1, 0, 0],  # routine patch update
        [0, 0, 1, 0, 1, 0, 0],
        [0, 0, 2, 0, 1, 0, 0],  # routine minor update
        [1, 0, 0, 0, 1, 0, 0],  # normal new pinned dependency added
        [0, 0, 0, 0, 0, 0, 1],  # existing unpinned package
        [0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0],
        [0, 0, 1, 0, 1, 0, 0],
    ],
    dtype=float,
)


def _parse_version_tuple(ver_str: str) -> Optional[Tuple[int, int, int]]:
    """Extract (major, minor, patch) tuple from a version string if possible."""
    if not ver_str or ver_str in ("Unpinned", "Direct URL/VCS", "Directive/URL"):
        return None
    cleaned = re.sub(r"^[=<>~^v!\s]+", "", ver_str.strip())
    match = re.match(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?", cleaned)
    if not match:
        return None
    return (
        int(match.group(1)),
        int(match.group(2) or 0),
        int(match.group(3) or 0),
    )


def _classify_version_change(
    prev_ver: str, curr_ver: str
) -> Tuple[str, int, str]:
    """
    Compare previous and current declared versions.
    Returns (change_type, jump_magnitude 0..3, description).
    """
    if prev_ver == curr_ver:
        return "Unchanged", 0, f"Version remained '{curr_ver}'."

    prev_tup = _parse_version_tuple(prev_ver)
    curr_tup = _parse_version_tuple(curr_ver)

    if prev_tup and curr_tup:
        try:
            v_prev = Version(".".join(map(str, prev_tup)))
            v_curr = Version(".".join(map(str, curr_tup)))
            if v_curr < v_prev:
                return (
                    "Version Downgrade",
                    3,
                    f"Unexpected downgrade from '{prev_ver}' to '{curr_ver}'.",
                )
        except InvalidVersion:
            if curr_tup < prev_tup:
                return (
                    "Version Downgrade",
                    3,
                    f"Unexpected downgrade from '{prev_ver}' to '{curr_ver}'.",
                )

        if curr_tup[0] != prev_tup[0]:
            return (
                "Major Version Jump",
                3,
                f"Major version jump from '{prev_ver}' to '{curr_ver}'.",
            )
        if curr_tup[1] != prev_tup[1]:
            return (
                "Version Changed",
                2,
                f"Minor version update from '{prev_ver}' to '{curr_ver}'.",
            )
        return (
            "Version Changed",
            1,
            f"Patch version update from '{prev_ver}' to '{curr_ver}'.",
        )

    return (
        "Version Changed",
        2,
        f"Version specification changed from '{prev_ver}' to '{curr_ver}'.",
    )


def detect_scan_anomalies(
    user_id: int,
    project_name: str,
    filename: str,
    current_hash: str,
    ecosystem: str,
    dependencies: List[Dict[str, Any]],
    malicious_findings: List[Dict[str, Any]],
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Compare current scan against the previous scan of the same project/filename,
    score change vectors using IsolationForest, and return structured anomaly results.
    """
    conn = get_db_connection(db_path)
    previous_scan = None
    previous_deps_map: Dict[str, Dict[str, Any]] = {}

    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT sh.id AS scan_id, up.file_hash, sh.scanned_at
            FROM scan_history sh
            JOIN uploaded_projects up ON sh.project_id = up.id
            WHERE sh.user_id = ?
              AND LOWER(up.project_name) = LOWER(?)
              AND LOWER(up.original_filename) = LOWER(?)
            ORDER BY sh.id DESC
            LIMIT 1;
            """,
            (user_id, project_name, filename),
        )
        previous_scan = cursor.fetchone()

        if previous_scan is not None:
            cursor.execute(
                """
                SELECT package_name, declared_version, normalized_version, ecosystem
                FROM dependencies
                WHERE scan_id = ?;
                """,
                (previous_scan["scan_id"],),
            )
            for row in cursor.fetchall():
                canon = canonicalize_name(row["package_name"], row["ecosystem"])
                previous_deps_map[canon] = dict(row)
    finally:
        conn.close()

    is_baseline = previous_scan is None
    previous_scan_id = int(previous_scan["scan_id"]) if previous_scan else None
    manifest_hash_changed = (
        0 if is_baseline else int(previous_scan["file_hash"] != current_hash)
    )

    records: List[Dict[str, Any]] = []
    feature_vectors: List[List[float]] = []
    version_change_risks: List[int] = []
    current_canon_set = set()

    for idx, dep in enumerate(dependencies):
        pkg_name = dep["package_name"]
        curr_ver = dep["declared_version"]
        canon = canonicalize_name(pkg_name, ecosystem)
        current_canon_set.add(canon)

        mal_flag = int(malicious_findings[idx]["match_type"] != "None")
        is_unpinned = int(curr_ver in ("Unpinned", "*") or not dep.get("normalized_version"))

        if is_baseline:
            change_type = "Baseline"
            jump_mag = 0
            detected_changes = f"Initial baseline dependency '{pkg_name}' ({curr_ver})."
            is_added = 0
            v_risk = 1 if (mal_flag or is_unpinned) else 0
        elif canon not in previous_deps_map:
            change_type = "Added"
            jump_mag = 2
            detected_changes = f"New dependency '{pkg_name}' ({curr_ver}) added since Scan #{previous_scan_id}."
            is_added = 1
            v_risk = 2 if (mal_flag or manifest_hash_changed) else 1
        else:
            prev_ver = previous_deps_map[canon]["declared_version"]
            change_type, jump_mag, detected_changes = _classify_version_change(
                prev_ver, curr_ver
            )
            is_added = 0
            v_risk = 2 if jump_mag >= 3 else (1 if jump_mag >= 1 else 0)

        if manifest_hash_changed and change_type == "Unchanged":
            detected_changes += " Note: Manifest SHA-256 hash changed elsewhere in file."

        version_change_risks.append(v_risk)
        fvec = [
            float(is_added),
            0.0,  # is_removed
            float(jump_mag),
            float(manifest_hash_changed),
            float(jump_mag > 0 or is_added),
            float(mal_flag),
            float(is_unpinned),
        ]
        feature_vectors.append(fvec)
        records.append(
            {
                "package_name": pkg_name,
                "change_type": change_type,
                "detected_changes": detected_changes,
                "is_baseline": is_baseline,
                "jump_mag": jump_mag,
                "is_added": is_added,
                "mal_flag": mal_flag,
                "manifest_hash_changed": manifest_hash_changed,
            }
        )

    # Track removed packages from previous scan
    if not is_baseline:
        for canon_prev, prev_info in previous_deps_map.items():
            if canon_prev not in current_canon_set:
                fvec = [0.0, 1.0, 2.0, float(manifest_hash_changed), 1.0, 0.0, 0.0]
                feature_vectors.append(fvec)
                records.append(
                    {
                        "package_name": prev_info["package_name"],
                        "change_type": "Removed",
                        "detected_changes": (
                            f"Dependency '{prev_info['package_name']}' ({prev_info['declared_version']}) "
                            f"was removed since Scan #{previous_scan_id}."
                        ),
                        "is_baseline": False,
                        "jump_mag": 2,
                        "is_added": 0,
                        "mal_flag": 0,
                        "manifest_hash_changed": manifest_hash_changed,
                    }
                )

    # Score with IsolationForest against baseline normal distribution
    if feature_vectors:
        X_curr = np.array(feature_vectors, dtype=float)
        X_fit = np.vstack([_BASELINE_NORMAL_VECTORS, X_curr])
        iso = IsolationForest(
            n_estimators=100,
            contamination=0.18,
            random_state=42,
        )
        iso.fit(X_fit)
        raw_scores = iso.decision_function(X_curr)  # higher = more normal, negative = outlier
        iso_preds = iso.predict(X_curr)  # -1 = anomaly, 1 = normal

        for i, rec in enumerate(records):
            # Convert decision_function roughly [-0.35, +0.25] into 0.00..1.00 anomaly score
            norm_score = float(np.clip(0.5 - raw_scores[i] * 1.4, 0.02, 0.99))
            # Rule corroboration: major jumps, downgrades, removals, or risky additions
            rule_unusual = (
                rec["change_type"] in ("Major Version Jump", "Version Downgrade", "Removed")
                or (rec["change_type"] == "Added" and (rec["mal_flag"] or rec["manifest_hash_changed"]))
                or (iso_preds[i] == -1 and not rec["is_baseline"])
            )

            if rec["is_baseline"] and not rec["mal_flag"]:
                behaviour_status = "Normal Behaviour"
                norm_score = min(norm_score, 0.25)
                warning = "Initial baseline recorded; future scans will compare dependency drift against this snapshot."
            elif rule_unusual:
                behaviour_status = "Unusual Behaviour"
                norm_score = max(norm_score, 0.62)
                warning = (
                    f"Manifest Anomaly Alert ({rec['change_type']}): {rec['detected_changes']} "
                    "Review this manifest change to verify it was intentional."
                )
            else:
                behaviour_status = "Normal Behaviour"
                warning = "No unusual manifest transition behaviour detected."

            rec["behaviour_status"] = behaviour_status
            rec["anomaly_score"] = round(norm_score, 3)
            rec["security_warning"] = warning

    unusual_count = sum(1 for r in records if r["behaviour_status"] == "Unusual Behaviour")
    return {
        "previous_scan_id": previous_scan_id,
        "is_baseline": is_baseline,
        "manifest_hash_changed": bool(manifest_hash_changed),
        "anomaly_records": records,
        "unusual_count": unusual_count,
        "normal_count": len(records) - unusual_count,
        "version_change_risks": version_change_risks,
        "analysis_scope": ANALYSIS_SCOPE_NOTE,
    }
