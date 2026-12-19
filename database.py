"""
Database initialization and helper functions for the
Software Supply Chain Attack Detection System.

Uses SQLite with parameterized queries and foreign key enforcement.
"""

import logging
import os
import sqlite3
from typing import Optional

logger = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def resolve_data_dir() -> str:
    """
    Resolve the directory used for SQLite and runtime artifacts.
    Priority:
    1. Explicit DATA_DIR or RENDER_DISK_PATH environment variable
    2. Auto-detected Render Persistent Disk mount at /var/data (if writable)
    3. Local project directory (BASE_DIR)
    """
    env_dir = (
        os.environ.get("DATA_DIR") or os.environ.get("RENDER_DISK_PATH") or ""
    ).strip()
    if env_dir:
        return env_dir

    render_default_disk = "/var/data"
    if os.path.isdir(render_default_disk) and os.access(render_default_disk, os.W_OK):
        return render_default_disk

    return BASE_DIR


DATA_DIR = resolve_data_dir()
os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(DATA_DIR, "security_scans.db")


def is_persistent_storage_configured() -> bool:
    """Return True if running locally or backed by an explicit/mounted persistent disk."""
    if not os.environ.get("RENDER"):
        return True
    return os.path.abspath(DATA_DIR) != os.path.abspath(BASE_DIR)


def get_db_connection(db_path: Optional[str] = None) -> sqlite3.Connection:
    """
    Create and return a SQLite database connection with Row factory,
    extended busy timeout, WAL journaling, and foreign key enforcement.
    """
    target_path = db_path or DB_PATH
    parent_dir = os.path.dirname(os.path.abspath(target_path))
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)

    conn = sqlite3.connect(target_path, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        conn.execute("PRAGMA journal_mode = WAL;")
    except sqlite3.DatabaseError:
        pass
    return conn


def init_db(db_path: Optional[str] = None) -> None:
    """Create all required tables safely (never dropping existing data) and seed defaults."""
    target_path = db_path or DB_PATH
    db_existed = os.path.exists(target_path) and os.path.getsize(target_path) > 0
    conn = get_db_connection(target_path)
    try:
        cursor = conn.cursor()

        # 1. Users table (Module 1)
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                full_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            """
        )

        # 2. Uploaded Projects table (Module 2)
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS uploaded_projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                project_name TEXT NOT NULL,
                ecosystem TEXT NOT NULL CHECK (ecosystem IN ('pypi', 'npm')),
                original_filename TEXT NOT NULL,
                stored_filename TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                file_hash TEXT NOT NULL,
                uploaded_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );
            """
        )

        # 3. Scan History table (Module 7 & 8)
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                project_id INTEGER NOT NULL,
                scan_status TEXT NOT NULL,
                total_dependencies INTEGER NOT NULL DEFAULT 0,
                safe_count INTEGER NOT NULL DEFAULT 0,
                suspicious_count INTEGER NOT NULL DEFAULT 0,
                malicious_count INTEGER NOT NULL DEFAULT 0,
                vulnerable_count INTEGER NOT NULL DEFAULT 0,
                outdated_count INTEGER NOT NULL DEFAULT 0,
                duplicate_count INTEGER NOT NULL DEFAULT 0,
                integrity_status TEXT NOT NULL,
                vuln_check_completed INTEGER NOT NULL DEFAULT 0,
                vuln_check_note TEXT NOT NULL DEFAULT '',
                report_filename TEXT DEFAULT '',
                scanned_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
                FOREIGN KEY (project_id) REFERENCES uploaded_projects (id) ON DELETE CASCADE
            );
            """
        )

        # 4. Dependencies table (Module 3)
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS dependencies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                scan_id INTEGER NOT NULL,
                package_name TEXT NOT NULL,
                declared_version TEXT NOT NULL,
                normalized_version TEXT NOT NULL,
                latest_version TEXT NOT NULL DEFAULT 'Unavailable',
                ecosystem TEXT NOT NULL CHECK (ecosystem IN ('pypi', 'npm')),
                is_outdated INTEGER,
                is_duplicate INTEGER NOT NULL DEFAULT 0,
                duplicate_count INTEGER NOT NULL DEFAULT 1,
                line_number INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (project_id) REFERENCES uploaded_projects (id) ON DELETE CASCADE,
                FOREIGN KEY (scan_id) REFERENCES scan_history (id) ON DELETE CASCADE
            );
            """
        )

        # 5. Scan Results table (Module 4 & 6)
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                dependency_id INTEGER NOT NULL,
                package_name TEXT NOT NULL,
                version TEXT NOT NULL,
                risk_status TEXT NOT NULL,
                malicious_match_type TEXT NOT NULL DEFAULT 'None',
                malicious_details TEXT NOT NULL DEFAULT '',
                is_simulated_match INTEGER NOT NULL DEFAULT 0,
                vuln_status TEXT NOT NULL DEFAULT 'Not Completed',
                vuln_count INTEGER NOT NULL DEFAULT 0,
                highest_severity TEXT NOT NULL DEFAULT 'None',
                vulnerability_details TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY (scan_id) REFERENCES scan_history (id) ON DELETE CASCADE,
                FOREIGN KEY (dependency_id) REFERENCES dependencies (id) ON DELETE CASCADE
            );
            """
        )

        # 6. Integrity Records table (Module 5)
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS integrity_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                project_id INTEGER NOT NULL,
                project_name TEXT NOT NULL,
                filename TEXT NOT NULL,
                sha256_hash TEXT NOT NULL,
                previous_hash TEXT DEFAULT '',
                integrity_status TEXT NOT NULL,
                details TEXT NOT NULL DEFAULT '',
                recorded_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
                FOREIGN KEY (project_id) REFERENCES uploaded_projects (id) ON DELETE CASCADE
            );
            """
        )

        # 7. Known Malicious / Suspicious Package Database (Module 4)
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS known_malicious_packages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                package_name TEXT NOT NULL,
                ecosystem TEXT NOT NULL CHECK (ecosystem IN ('pypi', 'npm')),
                affected_versions TEXT NOT NULL,
                classification TEXT NOT NULL,
                source TEXT NOT NULL,
                description TEXT NOT NULL,
                remediation TEXT NOT NULL,
                is_simulated INTEGER NOT NULL DEFAULT 0,
                UNIQUE (package_name, ecosystem, affected_versions)
            );
            """
        )

        _seed_known_malicious_packages(cursor)

        # ------------------------------------------------------------------
        # Upgraded Tables for AI/ML, Anomaly, Graph, XAI, Trust & Incident Response
        # (Additive only — preserves all existing tables and records)
        # ------------------------------------------------------------------

        # 8. ML Model Metadata table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS model_metadata (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                model_name TEXT NOT NULL UNIQUE,
                algorithm TEXT NOT NULL,
                version TEXT NOT NULL,
                dataset_description TEXT NOT NULL,
                dataset_size INTEGER NOT NULL DEFAULT 0,
                training_accuracy REAL NOT NULL DEFAULT 0.0,
                feature_names_json TEXT NOT NULL DEFAULT '[]',
                feature_importances_json TEXT NOT NULL DEFAULT '{}',
                trained_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            """
        )

        # 9. AI Threat Predictions & XAI SHAP Explanations table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS threat_predictions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                dependency_id INTEGER NOT NULL,
                package_name TEXT NOT NULL,
                version TEXT NOT NULL,
                threat_prediction TEXT NOT NULL,
                risk_level TEXT NOT NULL CHECK (risk_level IN ('Low', 'Medium', 'High', 'Critical')),
                confidence_score REAL NOT NULL DEFAULT 0.0,
                prediction_explanation TEXT NOT NULL DEFAULT '',
                is_unverified_prediction INTEGER NOT NULL DEFAULT 1,
                feature_vector_json TEXT NOT NULL DEFAULT '{}',
                shap_values_json TEXT NOT NULL DEFAULT '{}',
                base_value REAL NOT NULL DEFAULT 0.0,
                top_reasons_json TEXT NOT NULL DEFAULT '[]',
                model_name TEXT NOT NULL DEFAULT 'RandomForestThreatClassifier',
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY (scan_id) REFERENCES scan_history (id) ON DELETE CASCADE,
                FOREIGN KEY (dependency_id) REFERENCES dependencies (id) ON DELETE CASCADE
            );
            """
        )

        # 10. Behaviour-Based Anomaly Detection Results table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS anomaly_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                scan_id INTEGER NOT NULL,
                project_id INTEGER NOT NULL,
                previous_scan_id INTEGER,
                package_name TEXT NOT NULL,
                behaviour_status TEXT NOT NULL CHECK (behaviour_status IN ('Normal Behaviour', 'Unusual Behaviour')),
                anomaly_score REAL NOT NULL DEFAULT 0.0,
                change_type TEXT NOT NULL DEFAULT 'Baseline',
                detected_changes TEXT NOT NULL DEFAULT '',
                security_warning TEXT NOT NULL DEFAULT '',
                analysis_scope TEXT NOT NULL DEFAULT 'Manifest-Based Static Comparison (Not Runtime Monitoring)',
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
                FOREIGN KEY (scan_id) REFERENCES scan_history (id) ON DELETE CASCADE,
                FOREIGN KEY (project_id) REFERENCES uploaded_projects (id) ON DELETE CASCADE
            );
            """
        )

        # 11. Dependency Relationships table (for Attack Chain Visualization)
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS dependency_relationships (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                project_id INTEGER NOT NULL,
                source_node TEXT NOT NULL,
                target_node TEXT NOT NULL,
                relationship_type TEXT NOT NULL,
                edge_evidence TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY (scan_id) REFERENCES scan_history (id) ON DELETE CASCADE,
                FOREIGN KEY (project_id) REFERENCES uploaded_projects (id) ON DELETE CASCADE
            );
            """
        )

        # 12. Continuous Dependency Trust Scores table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS trust_scores (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                scan_id INTEGER NOT NULL,
                dependency_id INTEGER NOT NULL,
                project_name TEXT NOT NULL,
                package_name TEXT NOT NULL,
                version TEXT NOT NULL,
                trust_score REAL NOT NULL DEFAULT 0.0,
                trust_category TEXT NOT NULL,
                previous_score REAL,
                score_delta REAL,
                risk_factors TEXT NOT NULL DEFAULT '',
                formula_breakdown TEXT NOT NULL DEFAULT '',
                recorded_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
                FOREIGN KEY (scan_id) REFERENCES scan_history (id) ON DELETE CASCADE,
                FOREIGN KEY (dependency_id) REFERENCES dependencies (id) ON DELETE CASCADE
            );
            """
        )

        # 13. Automated Incident Response table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                scan_id INTEGER NOT NULL,
                project_id INTEGER NOT NULL,
                dependency_id INTEGER,
                incident_code TEXT NOT NULL UNIQUE,
                detected_threat TEXT NOT NULL,
                severity TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
                affected_dependency TEXT NOT NULL,
                recommended_action TEXT NOT NULL,
                automated_safe_action TEXT NOT NULL DEFAULT '',
                is_quarantined INTEGER NOT NULL DEFAULT 0,
                approval_blocked INTEGER NOT NULL DEFAULT 0,
                quarantine_path TEXT NOT NULL DEFAULT '',
                incident_status TEXT NOT NULL DEFAULT 'Open' CHECK (incident_status IN ('Open', 'Under Review', 'Resolved', 'Dismissed')),
                resolution_notes TEXT NOT NULL DEFAULT '',
                resolved_by TEXT NOT NULL DEFAULT '',
                resolved_at TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
                FOREIGN KEY (scan_id) REFERENCES scan_history (id) ON DELETE CASCADE,
                FOREIGN KEY (project_id) REFERENCES uploaded_projects (id) ON DELETE CASCADE
            );
            """
        )

        # 14. Incident Response History Audit Trail table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS incident_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                action_taken TEXT NOT NULL,
                actor TEXT NOT NULL,
                previous_status TEXT NOT NULL DEFAULT '',
                new_status TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY (incident_id) REFERENCES incidents (id) ON DELETE CASCADE
            );
            """
        )

        conn.commit()
        user_count = cursor.execute("SELECT COUNT(*) FROM users;").fetchone()[0]
        logger.info(
            "SQLite database ready at '%s' (existing_db=%s, registered_users=%d, persistent_storage=%s)",
            target_path,
            db_existed,
            user_count,
            is_persistent_storage_configured(),
        )
        if not is_persistent_storage_configured():
            logger.warning(
                "EPHEMERAL STORAGE WARNING: Running on Render without a Persistent Disk (DATA_DIR='%s'). "
                "User accounts and scan history will be reset when the free instance sleeps or redeploys. "
                "Attach a Render Persistent Disk at /var/data (or set DATA_DIR) to preserve SQLite data.",
                DATA_DIR,
            )
    finally:
        conn.close()


def _seed_known_malicious_packages(cursor: sqlite3.Cursor) -> None:
    """
    Seed the detection database with:
    1) Documented historical supply-chain incidents (is_simulated = 0)
    2) Safe simulated test signatures for academic testing (is_simulated = 1)
    """
    records = [
        # --- Documented Real Historical Supply Chain Incidents ---
        (
            "event-stream",
            "npm",
            "3.3.6",
            "Known Malicious",
            "Documented Incident (2018)",
            "Compromised maintainer release injected encrypted flatmap-stream payload targeting Copay cryptocurrency wallets.",
            "Remove version 3.3.6 immediately; pin 3.3.4 or replace with a maintained stream alternative.",
            0,
        ),
        (
            "flatmap-stream",
            "npm",
            "0.1.1",
            "Known Malicious",
            "Documented Incident (2018)",
            "Malicious dependency introduced in the event-stream supply chain attack containing credential/wallet stealer.",
            "Remove flatmap-stream and audit lockfiles and build artifacts.",
            0,
        ),
        (
            "ua-parser-js",
            "npm",
            "0.7.29,0.8.0,1.0.0",
            "Known Malicious",
            "Documented Incident (2021 / GHSA-pjwm-rvh2-c87w)",
            "Hijacked npm releases executing preinstall scripts to drop cryptominer and password-stealing malware.",
            "Upgrade to patched versions 0.7.30+, 0.8.1+, or 1.0.1+ and rotate exposed credentials.",
            0,
        ),
        (
            "coa",
            "npm",
            "2.0.3,2.0.4,2.1.1,2.1.3,3.0.1,3.1.3",
            "Known Malicious",
            "Documented Incident (2021 / GHSA-73rg-g38g-r876)",
            "Compromised npm package versions containing malicious preinstall credential-harvesting script.",
            "Pin coa to 2.0.2 or verified clean release and inspect CI/CD secrets.",
            0,
        ),
        (
            "rc",
            "npm",
            "1.2.9,1.3.9,2.3.9",
            "Known Malicious",
            "Documented Incident (2021 / GHSA-g2q5-5433-rhrf)",
            "Compromised npm package versions executing malicious preinstall script.",
            "Pin rc to 1.2.8 or verified clean release.",
            0,
        ),
        (
            "colors",
            "npm",
            "1.4.1,1.4.2,1.4.44-liberty-2",
            "Known Malicious",
            "Documented Incident (2022)",
            "Sabotaged protestware versions introducing an intentional infinite loop that causes Denial of Service.",
            "Pin colors to 1.4.0 or migrate to an actively maintained library such as picocolors.",
            0,
        ),
        (
            "node-ipc",
            "npm",
            "10.1.1,10.1.2,10.1.3",
            "Known Malicious",
            "Documented Incident (2022 / CVE-2022-23812)",
            "Sabotaged versions containing destructive file-overwriting payload (peacenotwar).",
            "Pin node-ipc to 9.2.1 or 10.1.0, or replace the dependency.",
            0,
        ),
        (
            "ctx",
            "pypi",
            "0.2.2,0.2.6",
            "Known Malicious",
            "Documented Incident (2022)",
            "Hijacked PyPI package modified to exfiltrate environment variables (including AWS keys) over HTTP.",
            "Remove affected versions, pin 0.1.2 or remove dependency, and rotate all environment secrets.",
            0,
        ),
        (
            "colourama",
            "pypi",
            "*",
            "Known Malicious",
            "Documented Typosquatting Campaign",
            "Known PyPI typosquatting package impersonating 'colorama' to execute malicious install scripts.",
            "Uninstall 'colourama' and use the official 'colorama' package.",
            0,
        ),
        (
            "reqeusts",
            "pypi",
            "*",
            "Known Malicious",
            "Documented Typosquatting Campaign",
            "Known PyPI typosquatting package impersonating 'requests'.",
            "Uninstall 'reqeusts' and use the official 'requests' package.",
            0,
        ),
        (
            "jeIlyfish",
            "pypi",
            "*",
            "Known Malicious",
            "Documented Incident (2019)",
            "Homoglyph typosquatting package (uppercase 'I' instead of 'l') impersonating 'jellyfish' to steal SSH/GPG keys.",
            "Remove 'jeIlyfish' immediately, rotate SSH/GPG keys, and install genuine 'jellyfish'.",
            0,
        ),
        (
            "python3-dateutil",
            "pypi",
            "*",
            "Known Malicious",
            "Documented Incident (2019)",
            "Malicious typosquatting package targeting users of 'python-dateutil'.",
            "Remove 'python3-dateutil' and install official 'python-dateutil'.",
            0,
        ),
        (
            "urllib",
            "pypi",
            "1.21.1",
            "Known Malicious",
            "Documented Incident (2017)",
            "Unauthorized PyPI package imitating Python's stdlib urllib / urllib3 to exfiltrate host metadata on setup.",
            "Remove 'urllib' from requirements and use Python's built-in urllib or 'urllib3'.",
            0,
        ),
        # --- Simulated Academic Test Cases (Safe to Test Locally) ---
        (
            "evil-demo-pkg",
            "pypi",
            "*",
            "Known Malicious",
            "Simulated Test Signature",
            "Simulated test dependency signature used to verify malicious package detection safely without real malware.",
            "Remove 'evil-demo-pkg' (simulated test entry).",
            1,
        ),
        (
            "supply-chain-test-malware",
            "pypi",
            "0.0.1,1.0.0",
            "Known Malicious",
            "Simulated Test Signature",
            "Simulated version-specific malicious test package for academic demonstration.",
            "Upgrade away from 0.0.1/1.0.0 or remove simulated test package.",
            1,
        ),
        (
            "demo-trojan-js",
            "npm",
            "*",
            "Known Malicious",
            "Simulated Test Signature",
            "Simulated npm malicious package signature for academic testing.",
            "Remove 'demo-trojan-js' (simulated test entry).",
            1,
        ),
    ]

    cursor.executemany(
        """
        INSERT OR IGNORE INTO known_malicious_packages
        (package_name, ecosystem, affected_versions, classification, source, description, remediation, is_simulated)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?);
        """,
        records,
    )


if __name__ == "__main__":
    init_db()
    print(f"Database initialized successfully at: {DB_PATH}")
