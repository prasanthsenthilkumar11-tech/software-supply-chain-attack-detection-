"""
Module 5: Dependency Integrity Verification

Generates SHA-256 hashes for uploaded dependency files, compares them
against previously stored hashes for the same project/file, and detects
unexpected modifications.
"""

import hashlib
from typing import Dict, Optional
from database import get_db_connection


def compute_sha256(file_path: str) -> str:
    """Compute the SHA-256 hex digest of a file using chunked binary reads."""
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as file_obj:
        for chunk in iter(lambda: file_obj.read(65536), b""):
            sha256_hash.update(chunk)
    return sha256_hash.hexdigest()


def verify_and_record_integrity(
    user_id: int,
    project_id: int,
    project_name: str,
    filename: str,
    current_hash: str,
    db_path: Optional[str] = None,
) -> Dict[str, str]:
    """
    Compare current_hash against the most recent recorded hash for the same
    user, project_name, and filename, then store the new integrity record.
    """
    conn = get_db_connection(db_path)
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT sha256_hash, recorded_at
            FROM integrity_records
            WHERE user_id = ? AND LOWER(project_name) = LOWER(?) AND LOWER(filename) = LOWER(?)
            ORDER BY id DESC
            LIMIT 1;
            """,
            (user_id, project_name, filename),
        )
        previous = cursor.fetchone()

        if previous is None:
            previous_hash = ""
            status = "Baseline Recorded"
            details = (
                f"Initial SHA-256 baseline recorded for '{filename}' in project '{project_name}'. "
                "Future uploads with the same project and filename will be verified against this hash."
            )
        elif previous["sha256_hash"] == current_hash:
            previous_hash = previous["sha256_hash"]
            status = "Verified (Unchanged)"
            details = (
                f"SHA-256 hash matches the previously recorded baseline from {previous['recorded_at']}. "
                "No unexpected dependency file modifications detected."
            )
        else:
            previous_hash = previous["sha256_hash"]
            status = "Modified (Hash Mismatch)"
            details = (
                f"WARNING: File SHA-256 hash changed compared to the previous record from {previous['recorded_at']}. "
                "Review dependency changes carefully to confirm they were authorized."
            )

        cursor.execute(
            """
            INSERT INTO integrity_records
            (user_id, project_id, project_name, filename, sha256_hash, previous_hash, integrity_status, details)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                user_id,
                project_id,
                project_name,
                filename,
                current_hash,
                previous_hash,
                status,
                details,
            ),
        )
        conn.commit()

        return {
            "sha256_hash": current_hash,
            "previous_hash": previous_hash,
            "integrity_status": status,
            "details": details,
        }
    finally:
        conn.close()
