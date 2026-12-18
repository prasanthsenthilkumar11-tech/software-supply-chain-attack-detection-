"""
Feature 5: Continuous Dependency Trust Scoring

Computes a transparent 0-100 Trust Score for each dependency based on:
1. Known malicious database matches
2. Known vulnerabilities (OSV.dev severities)
3. Heuristic suspicious indicators
4. Manifest SHA-256 integrity status
5. Unusual version/behaviour anomalies, outdatedness, duplicates
6. Unverified AI threat prediction flags

IMPORTANT: A high trust score does NOT prove a package is safe; it only
reflects the absence of currently known static risk factors.
"""

from typing import Any, Dict, List, Optional
from database import get_db_connection

TRUST_FORMULA_DESCRIPTION = (
    "Trust Score = 100 - Malicious_Penalty(65-75) - Vulnerability_Penalty(8-55) "
    "- Heuristic_Penalty(10-22) - Integrity_Mismatch_Penalty(20) "
    "- Behaviour_Anomaly_Penalty(15) - Outdated_Penalty(8) - Duplicate_Penalty(5) "
    "- Unverified_AI_Risk_Penalty(0-12), clamped to [0, 100]. "
    "Note: A high trust score does NOT prove a package is safe; it indicates no known risks were detected in current static checks."
)


def categorize_trust_score(score: float) -> str:
    """Map numeric 0-100 score to required Trust Category."""
    if score >= 80.0:
        return "High Trust"
    if score >= 60.0:
        return "Moderate Trust"
    if score >= 40.0:
        return "Low Trust"
    return "Very Low Trust"


def compute_dependency_trust_score(
    user_id: int,
    project_name: str,
    dep: Dict[str, Any],
    mal_info: Dict[str, Any],
    vuln_info: Dict[str, Any],
    integrity_status: str,
    anomaly_info: Dict[str, Any],
    ai_pred: Dict[str, Any],
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Calculate the 0-100 trust score and compare against the previous recorded score."""
    score = 100.0
    penalties: List[str] = []

    # 1. Known malicious database match
    if mal_info.get("match_type") == "Known Malicious":
        penalty = 65.0 if mal_info.get("is_simulated") else 75.0
        score -= penalty
        label = "Simulated malicious match" if mal_info.get("is_simulated") else "Known malicious advisory match"
        penalties.append(f"-{int(penalty)} ({label})")
    elif mal_info.get("match_type") == "Suspicious Indicator":
        penalty = 22.0
        score -= penalty
        penalties.append("-22 (Unverified suspicious heuristic indicator)")

    # 2. Vulnerability severity
    vuln_count = int(vuln_info.get("vuln_count", 0))
    highest_sev = str(vuln_info.get("highest_severity", "None"))
    if vuln_count > 0:
        sev_penalties = {"Critical": 45.0, "High": 32.0, "Medium": 18.0, "Low": 8.0}
        base_v_pen = sev_penalties.get(highest_sev, 15.0)
        extra_v_pen = min((vuln_count - 1) * 4.0, 12.0)
        total_v_pen = min(base_v_pen + extra_v_pen, 55.0)
        score -= total_v_pen
        penalties.append(f"-{int(total_v_pen)} ({vuln_count} vulnerability/advisory, highest {highest_sev})")

    # 3. Dependency integrity
    if "Modified" in (integrity_status or ""):
        score -= 20.0
        penalties.append("-20 (Manifest SHA-256 hash mismatch)")

    # 4. Behaviour / version anomaly
    if anomaly_info.get("behaviour_status") == "Unusual Behaviour":
        score -= 15.0
        penalties.append(f"-15 (Unusual manifest behaviour: {anomaly_info.get('change_type')})")

    # 5. Outdated / duplicate / unpinned
    if dep.get("is_outdated") is True:
        score -= 8.0
        penalties.append("-8 (Outdated package version)")
    if dep.get("is_duplicate"):
        score -= 5.0
        penalties.append("-5 (Duplicate declaration)")
    if dep.get("declared_version") in ("Unpinned", "*"):
        score -= 10.0
        penalties.append("-10 (Unpinned / wildcard version)")

    # 6. AI unverified threat prediction penalty (avoid double-counting confirmed matches)
    ai_level = ai_pred.get("risk_level", "Low")
    if ai_pred.get("is_unverified_prediction"):
        if ai_level in ("Critical", "High"):
            score -= 12.0
            penalties.append(f"-12 (AI predicted {ai_level} unverified risk)")
        elif ai_level == "Medium":
            score -= 5.0
            penalties.append("-5 (AI predicted Medium unverified risk)")

    final_score = round(max(0.0, min(100.0, score)), 1)
    category = categorize_trust_score(final_score)

    # Fetch previous score for trend comparison
    previous_score: Optional[float] = None
    score_delta: Optional[float] = None
    conn = get_db_connection(db_path)
    try:
        row = conn.execute(
            """
            SELECT trust_score
            FROM trust_scores
            WHERE user_id = ? AND LOWER(project_name) = LOWER(?) AND LOWER(package_name) = LOWER(?)
            ORDER BY id DESC
            LIMIT 1;
            """,
            (user_id, project_name, dep["package_name"]),
        ).fetchone()
        if row is not None:
            previous_score = float(row["trust_score"])
            score_delta = round(final_score - previous_score, 1)
    finally:
        conn.close()

    risk_factors = "; ".join(penalties) if penalties else "No static risk deductions applied."
    breakdown = f"Start: 100 | Deductions: {risk_factors} | Final: {final_score}/100 ({category})"

    return {
        "package_name": dep["package_name"],
        "version": dep["declared_version"],
        "trust_score": final_score,
        "trust_category": category,
        "previous_score": previous_score,
        "score_delta": score_delta,
        "risk_factors": risk_factors,
        "formula_breakdown": breakdown,
    }
