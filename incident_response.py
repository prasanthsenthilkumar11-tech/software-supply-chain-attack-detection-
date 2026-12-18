"""
Feature 6: Automated Incident Response

Detects high-risk supply-chain threats during scans, records structured
security incidents in SQLite, executes strictly safe automated actions
(controlled quarantine copy & workflow approval block—never deleting user
files, installing packages, or modifying production apps), and supports
administrator review, status updates, audit history, and PDF incident reports.
"""

import os
import secrets
import shutil
from datetime import datetime
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from database import DATA_DIR, get_db_connection

QUARANTINE_DIR = os.path.join(DATA_DIR, "quarantine")


def _quarantine_manifest_copy(
    source_file_path: str, scan_id: int, original_filename: str
) -> str:
    """
    Create a safe copy of the flagged manifest inside the application's
    controlled quarantine/ directory without deleting or altering the original.
    """
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    safe_name = f"quarantine_scan_{scan_id}_{secrets.token_hex(4)}_{os.path.basename(original_filename)}"
    dest_path = os.path.join(QUARANTINE_DIR, safe_name)
    if os.path.exists(source_file_path):
        shutil.copy2(source_file_path, dest_path)
        return safe_name
    return ""


def evaluate_and_record_incidents(
    user_id: int,
    scan_id: int,
    project_id: int,
    project_name: str,
    original_filename: str,
    source_file_path: str,
    integrity_info: Dict[str, Any],
    dep_records: List[Dict[str, Any]],
    actor_username: str = "Automated Security Engine",
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Inspect scan findings and automatically generate security incidents for:
    - Known Malicious packages (Critical / High)
    - Critical or High vulnerabilities (OSV.dev)
    - Manifest integrity hash mismatches (High)
    - High/Critical AI threat predictions or unusual risky anomalies (High / Medium)
    """
    candidate_incidents: List[Dict[str, Any]] = []
    quarantined_file_name = ""

    def get_quarantine_file() -> str:
        nonlocal quarantined_file_name
        if not quarantined_file_name:
            quarantined_file_name = _quarantine_manifest_copy(
                source_file_path, scan_id, original_filename
            )
        return quarantined_file_name

    # 1. Integrity hash mismatch incident
    if "Modified" in integrity_info.get("integrity_status", ""):
        q_file = get_quarantine_file()
        candidate_incidents.append(
            {
                "dependency_id": None,
                "detected_threat": f"Unexpected Manifest Modification (SHA-256 Mismatch) in {project_name}",
                "severity": "High",
                "affected_dependency": original_filename,
                "recommended_action": (
                    "Review diff against previous manifest baseline, confirm authorized commit, "
                    "and block deployment approval until verified."
                ),
                "automated_safe_action": (
                    f"Manifest copied to controlled quarantine ({q_file}) and approval blocked in review workflow."
                    if q_file
                    else "Approval blocked in review workflow."
                ),
                "is_quarantined": 1 if q_file else 0,
                "approval_blocked": 1,
                "quarantine_path": q_file,
            }
        )

    # 2. Per-dependency high/critical risk incidents
    for rec in dep_records:
        pkg = rec["package_name"]
        ver = rec["version"]
        dep_id = rec["dependency_id"]
        mal = rec["malicious"]
        vuln = rec["vuln"]
        ai_pred = rec["ai_pred"]
        anomaly = rec["anomaly"]

        if mal.get("match_type") == "Known Malicious":
            is_sim = bool(mal.get("is_simulated"))
            q_file = get_quarantine_file()
            sim_tag = " [Simulated Test Case]" if is_sim else ""
            candidate_incidents.append(
                {
                    "dependency_id": dep_id,
                    "detected_threat": f"Known Malicious Package Detected{sim_tag}: {pkg} ({ver})",
                    "severity": "Critical",
                    "affected_dependency": f"{pkg}=={ver}",
                    "recommended_action": mal.get("remediation")
                    or f"Remove '{pkg}' immediately and audit credentials.",
                    "automated_safe_action": (
                        f"Scan record & manifest quarantined ({q_file}); dependency blocked from approval in review workflow."
                        if q_file
                        else "Dependency blocked from approval in review workflow."
                    ),
                    "is_quarantined": 1 if q_file else 0,
                    "approval_blocked": 1,
                    "quarantine_path": q_file,
                }
            )
            continue

        highest_sev = vuln.get("highest_severity", "None")
        if vuln.get("vuln_count", 0) > 0 and highest_sev in ("Critical", "High"):
            q_file = get_quarantine_file() if highest_sev == "Critical" else ""
            first_rem = (
                vuln["vulns"][0].get("remediation", "")
                if vuln.get("vulns")
                else f"Upgrade '{pkg}' to a patched release."
            )
            candidate_incidents.append(
                {
                    "dependency_id": dep_id,
                    "detected_threat": f"{highest_sev} Security Vulnerability ({vuln['vuln_count']} CVE/Advisory) in {pkg}",
                    "severity": highest_sev,
                    "affected_dependency": f"{pkg}=={ver}",
                    "recommended_action": first_rem,
                    "automated_safe_action": (
                        "Flagged dependency blocked from approval in review workflow; security alert generated."
                        + (f" Manifest copy quarantined ({q_file})." if q_file else "")
                    ),
                    "is_quarantined": 1 if q_file else 0,
                    "approval_blocked": 1,
                    "quarantine_path": q_file,
                }
            )
            continue

        if ai_pred.get("risk_level") in ("Critical", "High") or (
            mal.get("match_type") == "Suspicious Indicator"
            and anomaly.get("behaviour_status") == "Unusual Behaviour"
        ):
            sev = "High" if ai_pred.get("risk_level") in ("Critical", "High") else "Medium"
            candidate_incidents.append(
                {
                    "dependency_id": dep_id,
                    "detected_threat": (
                        f"Potential Supply Chain Risk Flagged (Unverified AI/Heuristic): {pkg} ({ver})"
                    ),
                    "severity": sev,
                    "affected_dependency": f"{pkg} ({ver})",
                    "recommended_action": (
                        "Verify package publisher, check for typosquatting, and confirm dependency source before approving."
                    ),
                    "automated_safe_action": (
                        "Security alert generated and dependency held for administrator review (approval blocked)."
                    ),
                    "is_quarantined": 0,
                    "approval_blocked": 1,
                    "quarantine_path": "",
                }
            )

    if not candidate_incidents:
        return []

    created_incidents: List[Dict[str, Any]] = []
    conn = get_db_connection(db_path)
    try:
        cursor = conn.cursor()
        date_tag = datetime.now().strftime("%Y%m%d")
        for idx, inc in enumerate(candidate_incidents, start=1):
            code = f"INC-{date_tag}-{scan_id:03d}-{idx:02d}-{secrets.token_hex(2).upper()}"
            cursor.execute(
                """
                INSERT INTO incidents
                (user_id, scan_id, project_id, dependency_id, incident_code,
                 detected_threat, severity, affected_dependency, recommended_action,
                 automated_safe_action, is_quarantined, approval_blocked, quarantine_path,
                 incident_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open');
                """,
                (
                    user_id,
                    scan_id,
                    project_id,
                    inc["dependency_id"],
                    code,
                    inc["detected_threat"],
                    inc["severity"],
                    inc["affected_dependency"],
                    inc["recommended_action"],
                    inc["automated_safe_action"],
                    inc["is_quarantined"],
                    inc["approval_blocked"],
                    inc["quarantine_path"],
                ),
            )
            inc_id = cursor.lastrowid
            cursor.execute(
                """
                INSERT INTO incident_history
                (incident_id, action_taken, actor, previous_status, new_status, notes)
                VALUES (?, ?, ?, '', 'Open', ?);
                """,
                (
                    inc_id,
                    "Automated Incident Created",
                    actor_username,
                    inc["automated_safe_action"],
                ),
            )
            inc["id"] = inc_id
            inc["incident_code"] = code
            inc["incident_status"] = "Open"
            created_incidents.append(inc)
        conn.commit()
    finally:
        conn.close()

    return created_incidents


def update_incident_status(
    incident_id: int,
    user_id: int,
    new_status: str,
    actor: str,
    notes: str = "",
    db_path: Optional[str] = None,
) -> bool:
    """Transition an incident status under administrator control and log history."""
    allowed = {"Open", "Under Review", "Resolved", "Dismissed"}
    if new_status not in allowed:
        return False

    conn = get_db_connection(db_path)
    try:
        cursor = conn.cursor()
        row = cursor.execute(
            "SELECT * FROM incidents WHERE id = ? AND user_id = ?;",
            (incident_id, user_id),
        ).fetchone()
        if row is None:
            return False

        prev_status = row["incident_status"]
        resolved_by = actor if new_status in ("Resolved", "Dismissed") else row["resolved_by"]
        resolved_at_sql = "datetime('now')" if new_status in ("Resolved", "Dismissed") else "''"

        cursor.execute(
            f"""
            UPDATE incidents
            SET incident_status = ?,
                resolution_notes = ?,
                resolved_by = ?,
                resolved_at = {resolved_at_sql},
                approval_blocked = CASE WHEN ? IN ('Resolved', 'Dismissed') THEN 0 ELSE 1 END
            WHERE id = ? AND user_id = ?;
            """,
            (new_status, notes.strip(), resolved_by, new_status, incident_id, user_id),
        )

        cursor.execute(
            """
            INSERT INTO incident_history
            (incident_id, action_taken, actor, previous_status, new_status, notes)
            VALUES (?, ?, ?, ?, ?, ?);
            """,
            (
                incident_id,
                f"Status updated to {new_status}",
                actor,
                prev_status,
                new_status,
                notes.strip() or "Administrator review action.",
            ),
        )
        conn.commit()
        return True
    finally:
        conn.close()


def build_incident_pdf_report(
    report_path: str, incident: Dict[str, Any], history_rows: List[Dict[str, Any]]
) -> None:
    """Generate a PDF Incident Response Report for an individual incident."""
    doc = SimpleDocTemplate(
        report_path,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=42,
        bottomMargin=36,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "IncTitle", parent=styles["Title"], fontSize=17, textColor=colors.HexColor("#7f1d1d")
    )
    h2_style = ParagraphStyle(
        "IncH2", parent=styles["Heading2"], fontSize=12, textColor=colors.HexColor("#1e3a8a"), spaceBefore=10
    )
    cell_style = ParagraphStyle("IncCell", parent=styles["Normal"], fontSize=9, leading=12)

    elements: List[Any] = [
        Paragraph("Security Incident Response Report", title_style),
        Paragraph(
            f"<b>Incident ID:</b> {incident['incident_code']} | <b>Generated:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            cell_style,
        ),
        Spacer(1, 10),
        Paragraph("1. Incident Overview", h2_style),
    ]

    overview_table = Table(
        [
            ["Incident Code", Paragraph(incident["incident_code"], cell_style)],
            ["Status", Paragraph(f"<b>{incident['incident_status']}</b>", cell_style)],
            ["Severity", Paragraph(f"<b>{incident['severity']}</b>", cell_style)],
            ["Project / Scan", Paragraph(f"{incident.get('project_name', '')} (Scan #{incident['scan_id']})", cell_style)],
            ["Affected Dependency", Paragraph(incident["affected_dependency"], cell_style)],
            ["Detected Threat", Paragraph(incident["detected_threat"], cell_style)],
            ["Automated Safe Action", Paragraph(incident["automated_safe_action"], cell_style)],
            ["Recommended Remediation", Paragraph(incident["recommended_action"], cell_style)],
            ["Resolution Notes", Paragraph(incident.get("resolution_notes") or "Pending administrator review.", cell_style)],
        ],
        colWidths=[1.8 * inch, 5.4 * inch],
    )
    overview_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#94a3b8")),
                ("PADDING", (0, 0), (-1, -1), 5),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    elements.append(overview_table)

    elements.append(Paragraph("2. Response Audit History", h2_style))
    hist_data = [
        [
            Paragraph("<b>Timestamp</b>", cell_style),
            Paragraph("<b>Actor</b>", cell_style),
            Paragraph("<b>Action</b>", cell_style),
            Paragraph("<b>Transition</b>", cell_style),
            Paragraph("<b>Notes</b>", cell_style),
        ]
    ]
    for h in history_rows:
        hist_data.append(
            [
                Paragraph(h["created_at"], cell_style),
                Paragraph(h["actor"], cell_style),
                Paragraph(h["action_taken"], cell_style),
                Paragraph(f"{h['previous_status'] or 'New'} -> {h['new_status']}", cell_style),
                Paragraph(h.get("notes", ""), cell_style),
            ]
        )

    hist_table = Table(
        hist_data,
        colWidths=[1.3 * inch, 1.1 * inch, 1.4 * inch, 1.2 * inch, 2.2 * inch],
        repeatRows=1,
    )
    hist_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#94a3b8")),
                ("PADDING", (0, 0), (-1, -1), 4),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    elements.append(hist_table)
    doc.build(elements)
