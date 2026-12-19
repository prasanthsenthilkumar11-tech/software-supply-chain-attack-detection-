"""
Main Flask Application for the
Software Supply Chain Attack Detection System.

Connects all 8 modules:
1. User Authentication
2. Project Upload & Validation
3. Dependency Scanner
4. Malicious Package Detection
5. Dependency Integrity Verification (SHA-256)
6. Vulnerability Analysis (OSV.dev)
7. Security Dashboard
8. Security Report Generation (PDF)
"""

import json
import logging
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime
from functools import wraps
from typing import Any, Dict, List, Optional

from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from ai_prediction import FEATURE_LABELS, get_model_metadata, predict_dependency_threats
from anomaly_detection import ANALYSIS_SCOPE_NOTE, detect_scan_anomalies
from attack_visualization import (
    build_dependency_relationships,
    generate_attack_chain_plotly,
)
import database
from database import (
    DATA_DIR,
    get_db_connection,
    init_db,
    is_persistent_storage_configured,
)
from detector import (
    DETECTION_LIMITATIONS,
    analyze_package,
    get_all_malicious_records,
)
from explainable_ai import explain_predictions, generate_shap_bar_chart_base64
from incident_response import (
    build_incident_pdf_report,
    evaluate_and_record_incidents,
    update_incident_status,
)
from integrity import compute_sha256, verify_and_record_integrity
from scanner import (
    parse_package_json,
    parse_requirements_txt,
    scan_dependencies,
    validate_dependency_file,
)
from trust_scoring import TRUST_FORMULA_DESCRIPTION, compute_dependency_trust_score
from vulnerability import analyze_vulnerabilities

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("supply_chain_app")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(DATA_DIR, "uploads")
REPORT_FOLDER = os.path.join(DATA_DIR, "reports")
SECRET_FILE = os.path.join(DATA_DIR, ".flask_secret")

ALLOWED_EXTENSIONS = {"txt", "json"}
MAX_UPLOAD_BYTES = 2 * 1024 * 1024  # 2 MB
SESSION_IDLE_TIMEOUT_SECONDS = 1800  # 30 minutes idle session timeout


def _get_secret_key() -> str:
    """
    Load or atomically generate a persistent cryptographic secret key for Flask sessions.
    Never logs or exposes the key value.
    """
    env_key = (
        os.environ.get("FLASK_SECRET_KEY") or os.environ.get("SECRET_KEY") or ""
    ).strip()
    if env_key:
        logger.info("Flask SECRET_KEY loaded from environment variable.")
        return env_key

    if os.path.exists(SECRET_FILE):
        with open(SECRET_FILE, "r", encoding="utf-8") as f:
            key = f.read().strip()
            if key:
                logger.info("Flask SECRET_KEY loaded from persistent file '%s'.", SECRET_FILE)
                return key

    key = secrets.token_hex(32)
    try:
        # Atomic exclusive create prevents multi-process race conditions
        fd = os.open(SECRET_FILE, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(key)
        logger.info("Generated new Flask SECRET_KEY file at '%s'.", SECRET_FILE)
    except FileExistsError:
        with open(SECRET_FILE, "r", encoding="utf-8") as f:
            existing = f.read().strip()
            if existing:
                return existing

    if os.environ.get("RENDER"):
        logger.warning(
            "FLASK_SECRET_KEY env var is not set; using file-backed secret at '%s'. "
            "Set FLASK_SECRET_KEY in Render Environment Variables for consistency across redeploys.",
            SECRET_FILE,
        )
    return key


def create_app() -> Flask:
    """Application factory creating and configuring the Flask app."""
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    os.makedirs(REPORT_FOLDER, exist_ok=True)
    logger.info("Starting app with DATA_DIR='%s', DB_PATH='%s'", DATA_DIR, database.DB_PATH)
    init_db()

    app = Flask(__name__)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
    app.config["SECRET_KEY"] = _get_secret_key()
    app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
    app.config["REPORT_FOLDER"] = REPORT_FOLDER
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_NAME"] = "ssc_session"
    if os.environ.get("RENDER") or os.environ.get("RAILWAY_ENVIRONMENT"):
        app.config["SESSION_COOKIE_SECURE"] = True

    @app.route("/health")
    def health_check():
        """Health check endpoint verifying app and SQLite database connectivity."""
        try:
            conn = get_db_connection()
            try:
                conn.execute("SELECT 1;").fetchone()
            finally:
                conn.close()
            return jsonify(
                {
                    "status": "ok",
                    "database": "connected",
                    "persistent_storage": is_persistent_storage_configured(),
                }
            ), 200
        except sqlite3.Error as exc:
            logger.error("Health check database failure: %s", exc)
            return jsonify({"status": "error", "database": "unavailable"}), 503

    def _safe_join(directory: str, filename: str) -> str:
        """Prevent path traversal by ensuring resolved path stays inside directory."""
        base_real = os.path.realpath(directory)
        target_real = os.path.realpath(os.path.join(base_real, filename))
        if not target_real.startswith(base_real + os.sep):
            raise ValueError("Invalid file path detected (path traversal blocked).")
        return target_real

    def _get_authenticated_user() -> Optional[Dict[str, Any]]:
        """
        Validate that the current Flask session has a valid, non-expired user_id
        that still exists in the SQLite users table. Clears invalid/ghost sessions.
        """
        user_id = session.get("user_id")
        if not user_id:
            return None

        now_ts = int(time.time())
        last_active = session.get("last_active")
        if last_active is None or (now_ts - int(last_active)) > SESSION_IDLE_TIMEOUT_SECONDS:
            logger.info("Session expired due to inactivity; clearing session.")
            session.clear()
            return None

        conn = get_db_connection()
        try:
            row = conn.execute(
                "SELECT id, username, full_name FROM users WHERE id = ?;",
                (user_id,),
            ).fetchone()
        except sqlite3.Error as exc:
            logger.error("Database error validating active session: %s", exc)
            return None
        finally:
            conn.close()

        if row is None:
            logger.warning(
                "Cleared stale/ghost session for missing user_id=%s (DB may have reset).",
                user_id,
            )
            session.clear()
            return None

        session["last_active"] = now_ts
        return dict(row)

    def login_required(view_func):
        """Decorator protecting routes that require an authenticated user session."""

        @wraps(view_func)
        def wrapped_view(*args, **kwargs):
            if _get_authenticated_user() is None:
                flash("Please log in to access the security platform.", "warning")
                return redirect(url_for("login"))
            return view_func(*args, **kwargs)

        return wrapped_view

    @app.before_request
    def enforce_authentication():
        """Defense-in-depth guard ensuring no non-public route bypasses authentication."""
        public_endpoints = {"index", "login", "register", "logout", "health_check", "static"}
        if request.endpoint is None or request.endpoint in public_endpoints:
            return None
        if _get_authenticated_user() is None:
            flash("Please log in to access the security platform.", "warning")
            return redirect(url_for("login"))
        return None

    @app.after_request
    def add_security_cache_headers(response):
        """Prevent caching of authenticated pages so browser Back cannot expose them after logout."""
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0, private"
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        return response

    @app.errorhandler(RequestEntityTooLarge)
    def handle_file_too_large(_error):
        flash("Uploaded file exceeds the maximum allowed size of 2 MB.", "danger")
        return redirect(url_for("upload"))

    # ------------------------------------------------------------------
    # Module 1: User Authentication
    # ------------------------------------------------------------------
    @app.route("/")
    def index():
        if _get_authenticated_user() is not None:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if _get_authenticated_user() is not None:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            full_name = request.form.get("full_name", "").strip()
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")

            if not all([full_name, username, email, password, confirm_password]):
                flash("All registration fields are required.", "danger")
                return render_template("register.html")

            if not re.match(r"^[A-Za-z0-9_.-]{3,30}$", username):
                flash(
                    "Username must be 3-30 characters (letters, numbers, _, ., - only).",
                    "danger",
                )
                return render_template("register.html")

            if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
                flash("Please enter a valid email address.", "danger")
                return render_template("register.html")

            if len(password) < 8:
                flash("Password must be at least 8 characters long.", "danger")
                return render_template("register.html")

            if password != confirm_password:
                flash("Passwords do not match.", "danger")
                return render_template("register.html")

            password_hash = generate_password_hash(password)
            conn = get_db_connection()
            try:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT id FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?);",
                    (username, email),
                )
                if cursor.fetchone() is not None:
                    logger.info("Registration rejected: duplicate username or email.")
                    flash("Username or email is already registered.", "danger")
                    return render_template("register.html")

                cursor.execute(
                    """
                    INSERT INTO users (username, email, full_name, password_hash)
                    VALUES (?, ?, ?, ?);
                    """,
                    (username, email, full_name, password_hash),
                )
                conn.commit()
                new_user_id = cursor.lastrowid
                logger.info(
                    "New user registered successfully (user_id=%s, db_path='%s').",
                    new_user_id,
                    database.DB_PATH,
                )
                flash("Account created successfully! Please sign in.", "success")
                return redirect(url_for("login"))
            except sqlite3.Error as exc:
                logger.error("Database error during registration: %s", exc)
                flash("Unable to complete registration due to a database error. Please try again.", "danger")
                return render_template("register.html")
            finally:
                conn.close()

        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if _get_authenticated_user() is not None:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username_or_email = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            if not username_or_email or not password:
                flash("Please enter both username/email and password.", "danger")
                return render_template("login.html")

            conn = get_db_connection()
            user = None
            total_users = 0
            try:
                cursor = conn.cursor()
                total_users = cursor.execute("SELECT COUNT(*) FROM users;").fetchone()[0]
                cursor.execute(
                    """
                    SELECT id, username, full_name, email, password_hash
                    FROM users
                    WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?);
                    """,
                    (username_or_email, username_or_email),
                )
                user = cursor.fetchone()
            except sqlite3.Error as exc:
                logger.error("Database error during login lookup: %s", exc)
                flash("Login failed due to a temporary database error. Please try again.", "danger")
                return render_template("login.html")
            finally:
                conn.close()

            if user is None:
                logger.warning(
                    "Login failed: no matching account found (registered_users_in_db=%d, db_path='%s', persistent=%s).",
                    total_users,
                    database.DB_PATH,
                    is_persistent_storage_configured(),
                )
                if total_users == 0 and not is_persistent_storage_configured():
                    flash(
                        "Invalid username or password. Note: No user accounts exist in the current database because the server restarted on ephemeral storage—please register again or configure a Render Persistent Disk.",
                        "danger",
                    )
                else:
                    flash("Invalid username or password. Please try again.", "danger")
                return render_template("login.html")

            if not check_password_hash(user["password_hash"], password):
                logger.warning(
                    "Login failed: password hash verification failed for user_id=%s.",
                    user["id"],
                )
                flash("Invalid username or password. Please try again.", "danger")
                return render_template("login.html")

            session.clear()
            session.permanent = False
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["full_name"] = user["full_name"]
            session["last_active"] = int(time.time())
            logger.info("Login succeeded for user_id=%s.", user["id"])
            flash(f"Welcome back, {user['full_name']}!", "success")
            return redirect(url_for("dashboard"))

        return render_template("login.html")

    @app.route("/logout", methods=["POST", "GET"])
    def logout():
        user_id = session.get("user_id")
        session.clear()
        if user_id:
            logger.info("User logged out cleanly (user_id=%s).", user_id)
        flash("You have been securely logged out.", "info")
        response = redirect(url_for("login"))
        response.delete_cookie(
            app.config.get("SESSION_COOKIE_NAME", "ssc_session"),
            path="/",
            httponly=True,
            samesite="Lax",
        )
        return response

    # ------------------------------------------------------------------
    # Module 7: Security Dashboard
    # ------------------------------------------------------------------
    @app.route("/dashboard")
    @login_required
    def dashboard():
        user_id = session["user_id"]
        conn = get_db_connection()
        try:
            cursor = conn.cursor()

            cursor.execute(
                """
                SELECT
                    COUNT(*) AS total_scans,
                    COALESCE(SUM(total_dependencies), 0) AS total_deps,
                    COALESCE(SUM(safe_count), 0) AS safe_deps,
                    COALESCE(SUM(suspicious_count), 0) AS suspicious_deps,
                    COALESCE(SUM(malicious_count), 0) AS malicious_deps,
                    COALESCE(SUM(vulnerable_count), 0) AS vulnerable_deps,
                    COALESCE(SUM(outdated_count), 0) AS outdated_deps
                FROM scan_history
                WHERE user_id = ?;
                """,
                (user_id,),
            )
            totals = dict(cursor.fetchone())

            cursor.execute(
                """
                SELECT sh.*, up.project_name, up.original_filename, up.ecosystem, up.file_hash
                FROM scan_history sh
                JOIN uploaded_projects up ON sh.project_id = up.id
                WHERE sh.user_id = ?
                ORDER BY sh.id DESC
                LIMIT 8;
                """,
                (user_id,),
            )
            recent_scans = [dict(row) for row in cursor.fetchall()]

            cursor.execute(
                """
                SELECT integrity_status, recorded_at, project_name, filename
                FROM integrity_records
                WHERE user_id = ?
                ORDER BY id DESC
                LIMIT 1;
                """,
                (user_id,),
            )
            latest_integrity_row = cursor.fetchone()
            latest_integrity = dict(latest_integrity_row) if latest_integrity_row else None

            # Vulnerability severity breakdown across user's scans
            cursor.execute(
                """
                SELECT sr.highest_severity, COUNT(*) AS cnt
                FROM scan_results sr
                JOIN scan_history sh ON sr.scan_id = sh.id
                WHERE sh.user_id = ? AND sr.vuln_count > 0
                GROUP BY sr.highest_severity;
                """,
                (user_id,),
            )
            sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
            for row in cursor.fetchall():
                sev = row["highest_severity"]
                if sev in sev_counts:
                    sev_counts[sev] = row["cnt"]

            # --- Advanced Dashboard Aggregations (Features 1-6) ---
            # 1. AI Threat Prediction distribution
            cursor.execute(
                """
                SELECT tp.risk_level, COUNT(*) AS cnt
                FROM threat_predictions tp
                JOIN scan_history sh ON tp.scan_id = sh.id
                WHERE sh.user_id = ?
                GROUP BY tp.risk_level;
                """,
                (user_id,),
            )
            ai_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
            for row in cursor.fetchall():
                if row["risk_level"] in ai_counts:
                    ai_counts[row["risk_level"]] = row["cnt"]
            ai_flagged_count = ai_counts["Medium"] + ai_counts["High"] + ai_counts["Critical"]

            # 2. Anomaly Detection counts
            cursor.execute(
                """
                SELECT behaviour_status, COUNT(*) AS cnt
                FROM anomaly_results
                WHERE user_id = ?
                GROUP BY behaviour_status;
                """,
                (user_id,),
            )
            anomaly_counts = {"Normal Behaviour": 0, "Unusual Behaviour": 0}
            for row in cursor.fetchall():
                if row["behaviour_status"] in anomaly_counts:
                    anomaly_counts[row["behaviour_status"]] = row["cnt"]

            # 3. Trust Score metrics & categories
            cursor.execute(
                """
                SELECT AVG(trust_score) AS avg_trust, COUNT(*) AS total_scored
                FROM trust_scores
                WHERE user_id = ?;
                """,
                (user_id,),
            )
            trust_agg = cursor.fetchone()
            avg_trust_score = (
                round(float(trust_agg["avg_trust"]), 1)
                if trust_agg and trust_agg["avg_trust"] is not None
                else None
            )

            cursor.execute(
                """
                SELECT trust_category, COUNT(*) AS cnt
                FROM trust_scores
                WHERE user_id = ?
                GROUP BY trust_category;
                """,
                (user_id,),
            )
            trust_cat_counts = {
                "High Trust": 0,
                "Moderate Trust": 0,
                "Low Trust": 0,
                "Very Low Trust": 0,
            }
            for row in cursor.fetchall():
                if row["trust_category"] in trust_cat_counts:
                    trust_cat_counts[row["trust_category"]] = row["cnt"]

            # 4. Open Security Incidents & Recent Alerts / History
            cursor.execute(
                """
                SELECT COUNT(*) AS open_incidents
                FROM incidents
                WHERE user_id = ? AND incident_status IN ('Open', 'Under Review');
                """,
                (user_id,),
            )
            open_incidents_count = cursor.fetchone()["open_incidents"]

            cursor.execute(
                """
                SELECT i.*, up.project_name
                FROM incidents i
                JOIN uploaded_projects up ON i.project_id = up.id
                WHERE i.user_id = ?
                ORDER BY i.id DESC
                LIMIT 6;
                """,
                (user_id,),
            )
            recent_alerts = [dict(row) for row in cursor.fetchall()]

            cursor.execute(
                """
                SELECT ih.*, i.incident_code, i.affected_dependency, i.severity
                FROM incident_history ih
                JOIN incidents i ON ih.incident_id = i.id
                WHERE i.user_id = ?
                ORDER BY ih.id DESC
                LIMIT 6;
                """,
                (user_id,),
            )
            recent_incident_history = [dict(row) for row in cursor.fetchall()]

            # 5. Latest Scan Attack Chain Graph (NetworkX + Plotly)
            attack_graph = None
            if recent_scans:
                latest_scan = recent_scans[0]
                cursor.execute(
                    "SELECT * FROM dependency_relationships WHERE scan_id = ?;",
                    (latest_scan["id"],),
                )
                rels = [dict(r) for r in cursor.fetchall()]
                cursor.execute(
                    "SELECT * FROM scan_results WHERE scan_id = ?;",
                    (latest_scan["id"],),
                )
                sr_rows = [dict(r) for r in cursor.fetchall()]
                if not rels and sr_rows:
                    # Fallback for legacy pre-upgrade scans: show direct manifest nodes safely
                    rels = [
                        {
                            "source_node": f"Project: {latest_scan['project_name']}",
                            "target_node": r["package_name"],
                            "relationship_type": "direct_dependency",
                            "edge_evidence": "Legacy scan manifest record",
                        }
                        for r in sr_rows
                    ]
                if rels:
                    attack_graph = generate_attack_chain_plotly(
                        latest_scan["project_name"], rels, sr_rows
                    )
        finally:
            conn.close()

        totals["ai_flagged_deps"] = ai_flagged_count
        totals["ai_total_preds"] = sum(ai_counts.values())
        totals["anomalies_detected"] = anomaly_counts["Unusual Behaviour"]
        totals["avg_trust_score"] = avg_trust_score
        totals["open_incidents"] = open_incidents_count

        chart_data = {
            "risk_labels": ["Safe", "Suspicious Indicators", "Known Malicious", "Vulnerable"],
            "risk_values": [
                totals["safe_deps"],
                totals["suspicious_deps"],
                totals["malicious_deps"],
                totals["vulnerable_deps"],
            ],
            "severity_labels": ["Critical", "High", "Medium", "Low"],
            "severity_values": [
                sev_counts["Critical"],
                sev_counts["High"],
                sev_counts["Medium"],
                sev_counts["Low"],
            ],
            "recent_labels": [
                f"{s['project_name'][:14]} (#{s['id']})" for s in reversed(recent_scans[:6])
            ],
            "recent_safe": [s["safe_count"] for s in reversed(recent_scans[:6])],
            "recent_risk": [
                s["suspicious_count"] + s["malicious_count"] + s["vulnerable_count"]
                for s in reversed(recent_scans[:6])
            ],
            "ai_labels": ["Low", "Medium", "High", "Critical"],
            "ai_values": [
                ai_counts["Low"],
                ai_counts["Medium"],
                ai_counts["High"],
                ai_counts["Critical"],
            ],
            "trust_labels": ["High Trust", "Moderate Trust", "Low Trust", "Very Low Trust"],
            "trust_values": [
                trust_cat_counts["High Trust"],
                trust_cat_counts["Moderate Trust"],
                trust_cat_counts["Low Trust"],
                trust_cat_counts["Very Low Trust"],
            ],
            "anomaly_labels": ["Normal Behaviour", "Unusual Behaviour"],
            "anomaly_values": [
                anomaly_counts["Normal Behaviour"],
                anomaly_counts["Unusual Behaviour"],
            ],
        }

        return render_template(
            "dashboard.html",
            totals=totals,
            recent_scans=recent_scans,
            latest_integrity=latest_integrity,
            chart_data=chart_data,
            attack_graph=attack_graph,
            recent_alerts=recent_alerts,
            recent_incident_history=recent_incident_history,
        )

    # ------------------------------------------------------------------
    # Module 2: Project Upload & Validation
    # ------------------------------------------------------------------
    @app.route("/upload", methods=["GET", "POST"])
    @login_required
    def upload():
        uploaded_project = None
        preview_deps: List[Dict[str, Any]] = []

        if request.method == "POST":
            project_name = request.form.get("project_name", "").strip()
            file_obj = request.files.get("dependency_file")

            if not project_name:
                flash("Please provide a project name.", "danger")
                return render_template("upload.html", uploaded_project=None, preview_deps=[])

            if file_obj is None or not file_obj.filename:
                flash("Please select a dependency file to upload.", "danger")
                return render_template("upload.html", uploaded_project=None, preview_deps=[])

            original_filename = secure_filename(file_obj.filename)
            if not original_filename or "." not in original_filename:
                flash("Invalid filename. Upload requirements.txt or package.json.", "danger")
                return render_template("upload.html", uploaded_project=None, preview_deps=[])

            ext = original_filename.rsplit(".", 1)[1].lower()
            if ext not in ALLOWED_EXTENSIONS:
                flash(
                    "Unsupported file extension. Only .txt (requirements.txt) and .json (package.json) are allowed.",
                    "danger",
                )
                return render_template("upload.html", uploaded_project=None, preview_deps=[])

            stored_filename = f"{secrets.token_hex(12)}_{original_filename}"
            try:
                safe_path = _safe_join(app.config["UPLOAD_FOLDER"], stored_filename)
            except ValueError as exc:
                flash(str(exc), "danger")
                return render_template("upload.html", uploaded_project=None, preview_deps=[])

            file_obj.save(safe_path)
            file_size = os.path.getsize(safe_path)

            if file_size == 0 or file_size > MAX_UPLOAD_BYTES:
                os.remove(safe_path)
                flash("Uploaded file is empty or exceeds size limit.", "danger")
                return render_template("upload.html", uploaded_project=None, preview_deps=[])

            is_valid, ecosystem, err_msg = validate_dependency_file(
                safe_path, original_filename
            )
            if not is_valid:
                os.remove(safe_path)
                flash(f"Validation failed: {err_msg}", "danger")
                return render_template("upload.html", uploaded_project=None, preview_deps=[])

            file_hash = compute_sha256(safe_path)

            # Parse preview safely without executing anything
            if ecosystem == "pypi":
                preview_deps = parse_requirements_txt(safe_path)
            else:
                preview_deps = parse_package_json(safe_path)

            if not preview_deps:
                os.remove(safe_path)
                flash("No dependencies were found in the uploaded file.", "warning")
                return render_template("upload.html", uploaded_project=None, preview_deps=[])

            conn = get_db_connection()
            try:
                cursor = conn.cursor()
                cursor.execute(
                    """
                    INSERT INTO uploaded_projects
                    (user_id, project_name, ecosystem, original_filename, stored_filename, file_size, file_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        session["user_id"],
                        project_name,
                        ecosystem,
                        original_filename,
                        stored_filename,
                        file_size,
                        file_hash,
                    ),
                )
                conn.commit()
                project_id = cursor.lastrowid
                cursor.execute(
                    "SELECT * FROM uploaded_projects WHERE id = ?;", (project_id,)
                )
                uploaded_project = dict(cursor.fetchone())
            finally:
                conn.close()

            flash(
                "Dependency file validated and uploaded successfully. Review the project details below and confirm to start the security scan.",
                "success",
            )

        return render_template(
            "upload.html",
            uploaded_project=uploaded_project,
            preview_deps=preview_deps,
        )

    # ------------------------------------------------------------------
    # Orchestrate Modules 3, 4, 5, 6 after User Confirmation
    # ------------------------------------------------------------------
    @app.route("/scan/<int:project_id>", methods=["POST"])
    @login_required
    def run_scan(project_id: int):
        user_id = session["user_id"]
        check_online = request.form.get("check_online", "1") == "1"

        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM uploaded_projects WHERE id = ? AND user_id = ?;",
                (project_id, user_id),
            )
            project = cursor.fetchone()
        finally:
            conn.close()

        if project is None:
            flash("Uploaded project not found or access denied.", "danger")
            return redirect(url_for("upload"))

        try:
            file_path = _safe_join(
                app.config["UPLOAD_FOLDER"], project["stored_filename"]
            )
        except ValueError:
            flash("Invalid project file path.", "danger")
            return redirect(url_for("upload"))

        if not os.path.exists(file_path):
            flash("Uploaded dependency file is no longer available on disk.", "danger")
            return redirect(url_for("upload"))

        # Module 5: Integrity Verification
        current_hash = compute_sha256(file_path)
        integrity_info = verify_and_record_integrity(
            user_id=user_id,
            project_id=project_id,
            project_name=project["project_name"],
            filename=project["original_filename"],
            current_hash=current_hash,
        )

        # Module 3: Dependency Scanner
        scan_output = scan_dependencies(
            file_path=file_path,
            ecosystem=project["ecosystem"],
            check_online=check_online,
        )
        dependencies = scan_output["dependencies"]

        # Module 4: Malicious Package & Heuristic Detection
        malicious_findings = [analyze_package(dep) for dep in dependencies]

        # Module 6: Vulnerability Analysis (OSV.dev)
        if check_online:
            vuln_output = analyze_vulnerabilities(dependencies)
        else:
            vuln_output = {
                "check_completed": False,
                "note": "Online vulnerability checking was skipped by user selection (Offline Scan Mode).",
                "results_by_index": {
                    idx: {
                        "vuln_status": "Not Completed",
                        "vuln_count": 0,
                        "highest_severity": "None",
                        "vulns": [],
                    }
                    for idx in range(len(dependencies))
                },
            }

        # Feature 2: Behaviour-Based Anomaly Detection (Manifest History)
        anomaly_output = detect_scan_anomalies(
            user_id=user_id,
            project_name=project["project_name"],
            filename=project["original_filename"],
            current_hash=current_hash,
            ecosystem=project["ecosystem"],
            dependencies=dependencies,
            malicious_findings=malicious_findings,
        )

        # Feature 1: AI-Based Threat Prediction (RandomForest)
        ai_output = predict_dependency_threats(
            dependencies=dependencies,
            malicious_findings=malicious_findings,
            vuln_results_by_index=vuln_output["results_by_index"],
            version_change_risks=anomaly_output["version_change_risks"],
        )

        # Feature 4: Explainable AI (SHAP TreeExplainer)
        explained_preds = explain_predictions(
            ai_output["model"], ai_output["predictions"]
        )

        # Feature 3: Dependency Relationships for Attack Chain Visualization
        rel_output = build_dependency_relationships(
            project_name=project["project_name"],
            ecosystem=project["ecosystem"],
            dependencies=dependencies,
            check_online=check_online,
        )

        # Aggregate counts
        total_deps = len(dependencies)
        safe_count = 0
        suspicious_count = 0
        malicious_count = 0
        vulnerable_count = 0
        outdated_count = scan_output["outdated_count"]
        duplicate_count = scan_output["duplicate_count"]

        for idx, dep in enumerate(dependencies):
            mal = malicious_findings[idx]
            vuln = vuln_output["results_by_index"].get(
                idx,
                {
                    "vuln_status": "Not Completed",
                    "vuln_count": 0,
                    "highest_severity": "None",
                    "vulns": [],
                },
            )

            is_known_malicious = mal["match_type"] == "Known Malicious"
            is_suspicious_ind = mal["match_type"] == "Suspicious Indicator"
            has_vulns = vuln["vuln_count"] > 0

            if is_known_malicious:
                malicious_count += 1
            elif is_suspicious_ind:
                suspicious_count += 1

            if has_vulns:
                vulnerable_count += 1

            if not is_known_malicious and not is_suspicious_ind and not has_vulns:
                safe_count += 1

        scan_status = (
            "Completed"
            if vuln_output["check_completed"]
            else "Completed (Vulnerability Check Not Completed)"
        )

        # Persist scan_history, dependencies, and scan_results
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO scan_history
                (user_id, project_id, scan_status, total_dependencies, safe_count,
                 suspicious_count, malicious_count, vulnerable_count, outdated_count,
                 duplicate_count, integrity_status, vuln_check_completed, vuln_check_note)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    user_id,
                    project_id,
                    scan_status,
                    total_deps,
                    safe_count,
                    suspicious_count,
                    malicious_count,
                    vulnerable_count,
                    outdated_count,
                    duplicate_count,
                    integrity_info["integrity_status"],
                    1 if vuln_output["check_completed"] else 0,
                    vuln_output["note"],
                ),
            )
            scan_id = cursor.lastrowid
            incident_dep_inputs: List[Dict[str, Any]] = []

            for idx, dep in enumerate(dependencies):
                mal = malicious_findings[idx]
                vuln = vuln_output["results_by_index"].get(
                    idx,
                    {
                        "vuln_status": "Not Completed",
                        "vuln_count": 0,
                        "highest_severity": "None",
                        "vulns": [],
                    },
                )
                ai_pred = explained_preds[idx] if idx < len(explained_preds) else {}
                anomaly_rec = (
                    anomaly_output["anomaly_records"][idx]
                    if idx < len(anomaly_output["anomaly_records"])
                    else {"behaviour_status": "Normal Behaviour", "change_type": "Baseline"}
                )

                is_outdated_db = (
                    1 if dep["is_outdated"] is True else (0 if dep["is_outdated"] is False else None)
                )

                cursor.execute(
                    """
                    INSERT INTO dependencies
                    (project_id, scan_id, package_name, declared_version, normalized_version,
                     latest_version, ecosystem, is_outdated, is_duplicate, duplicate_count, line_number)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        project_id,
                        scan_id,
                        dep["package_name"],
                        dep["declared_version"],
                        dep["normalized_version"],
                        dep["latest_version"],
                        dep["ecosystem"],
                        is_outdated_db,
                        1 if dep["is_duplicate"] else 0,
                        dep["duplicate_count"],
                        dep["line_number"],
                    ),
                )
                dependency_id = cursor.lastrowid

                if mal["match_type"] == "Known Malicious":
                    risk_status = "Malicious"
                elif vuln["vuln_count"] > 0:
                    risk_status = "Vulnerable"
                elif mal["match_type"] == "Suspicious Indicator":
                    risk_status = "Suspicious"
                else:
                    risk_status = "Safe"

                cursor.execute(
                    """
                    INSERT INTO scan_results
                    (scan_id, dependency_id, package_name, version, risk_status,
                     malicious_match_type, malicious_details, is_simulated_match,
                     vuln_status, vuln_count, highest_severity, vulnerability_details)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        scan_id,
                        dependency_id,
                        dep["package_name"],
                        dep["declared_version"],
                        risk_status,
                        mal["match_type"],
                        mal["details"],
                        1 if mal["is_simulated"] else 0,
                        vuln["vuln_status"],
                        vuln["vuln_count"],
                        vuln["highest_severity"],
                        json.dumps(vuln["vulns"]),
                    ),
                )

                # Feature 1 & 4: Store AI Threat Prediction + XAI SHAP explanation
                if ai_pred:
                    cursor.execute(
                        """
                        INSERT INTO threat_predictions
                        (scan_id, dependency_id, package_name, version, threat_prediction,
                         risk_level, confidence_score, prediction_explanation,
                         is_unverified_prediction, feature_vector_json, shap_values_json,
                         base_value, top_reasons_json, model_name)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        (
                            scan_id,
                            dependency_id,
                            dep["package_name"],
                            dep["declared_version"],
                            ai_pred["threat_prediction"],
                            ai_pred["risk_level"],
                            ai_pred["confidence_score"],
                            ai_pred["prediction_explanation"],
                            1 if ai_pred["is_unverified_prediction"] else 0,
                            json.dumps(ai_pred["feature_vector"]),
                            json.dumps(ai_pred.get("shap_values", {})),
                            ai_pred.get("base_value", 0.0),
                            json.dumps(ai_pred.get("top_reasons", [])),
                            ai_output["model_metadata"]["model_name"],
                        ),
                    )

                # Feature 5: Compute & store Continuous Trust Score
                trust_info = compute_dependency_trust_score(
                    user_id=user_id,
                    project_name=project["project_name"],
                    dep=dep,
                    mal_info=mal,
                    vuln_info=vuln,
                    integrity_status=integrity_info["integrity_status"],
                    anomaly_info=anomaly_rec,
                    ai_pred=ai_pred,
                )
                cursor.execute(
                    """
                    INSERT INTO trust_scores
                    (user_id, scan_id, dependency_id, project_name, package_name, version,
                     trust_score, trust_category, previous_score, score_delta,
                     risk_factors, formula_breakdown)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        user_id,
                        scan_id,
                        dependency_id,
                        project["project_name"],
                        dep["package_name"],
                        dep["declared_version"],
                        trust_info["trust_score"],
                        trust_info["trust_category"],
                        trust_info["previous_score"],
                        trust_info["score_delta"],
                        trust_info["risk_factors"],
                        trust_info["formula_breakdown"],
                    ),
                )

                incident_dep_inputs.append(
                    {
                        "dependency_id": dependency_id,
                        "package_name": dep["package_name"],
                        "version": dep["declared_version"],
                        "malicious": mal,
                        "vuln": vuln,
                        "ai_pred": ai_pred,
                        "anomaly": anomaly_rec,
                    }
                )

            # Feature 2: Persist Anomaly Results (including removed packages)
            for anom in anomaly_output["anomaly_records"]:
                cursor.execute(
                    """
                    INSERT INTO anomaly_results
                    (user_id, scan_id, project_id, previous_scan_id, package_name,
                     behaviour_status, anomaly_score, change_type, detected_changes,
                     security_warning, analysis_scope)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        user_id,
                        scan_id,
                        project_id,
                        anomaly_output["previous_scan_id"],
                        anom["package_name"],
                        anom["behaviour_status"],
                        anom["anomaly_score"],
                        anom["change_type"],
                        anom["detected_changes"],
                        anom["security_warning"],
                        anomaly_output["analysis_scope"],
                    ),
                )

            # Feature 3: Persist Dependency Relationships
            for edge in rel_output["edges"]:
                cursor.execute(
                    """
                    INSERT INTO dependency_relationships
                    (scan_id, project_id, source_node, target_node, relationship_type, edge_evidence)
                    VALUES (?, ?, ?, ?, ?, ?);
                    """,
                    (
                        scan_id,
                        project_id,
                        edge["source_node"],
                        edge["target_node"],
                        edge["relationship_type"],
                        edge["edge_evidence"],
                    ),
                )

            conn.commit()
        finally:
            conn.close()

        # Feature 6: Automated Safe Incident Response
        created_incidents = evaluate_and_record_incidents(
            user_id=user_id,
            scan_id=scan_id,
            project_id=project_id,
            project_name=project["project_name"],
            original_filename=project["original_filename"],
            source_file_path=file_path,
            integrity_info=integrity_info,
            dep_records=incident_dep_inputs,
            actor_username=f"Automated Engine (triggered by @{session.get('username', 'user')})",
        )

        if created_incidents:
            flash(
                f"Security scan completed. {len(created_incidents)} automated security incident(s) were recorded for review.",
                "warning",
            )
        else:
            flash("Security scan completed successfully.", "success")
        return redirect(url_for("scan_results", scan_id=scan_id))

    # ------------------------------------------------------------------
    # Results View & History
    # ------------------------------------------------------------------
    def _load_scan_context(scan_id: int, user_id: int):
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT sh.*, up.project_name, up.original_filename, up.ecosystem, up.file_size, up.file_hash
                FROM scan_history sh
                JOIN uploaded_projects up ON sh.project_id = up.id
                WHERE sh.id = ? AND sh.user_id = ?;
                """,
                (scan_id, user_id),
            )
            scan_row = cursor.fetchone()
            if scan_row is None:
                return None, [], None

            scan_info = dict(scan_row)

            cursor.execute(
                """
                SELECT sr.*, d.latest_version, d.is_outdated, d.is_duplicate,
                       d.duplicate_count, d.line_number, d.normalized_version
                FROM scan_results sr
                JOIN dependencies d ON sr.dependency_id = d.id
                WHERE sr.scan_id = ?
                ORDER BY
                    CASE sr.risk_status
                        WHEN 'Malicious' THEN 1
                        WHEN 'Vulnerable' THEN 2
                        WHEN 'Suspicious' THEN 3
                        ELSE 4
                    END,
                    sr.id ASC;
                """,
                (scan_id,),
            )
            results = []
            for row in cursor.fetchall():
                item = dict(row)
                try:
                    item["vulns"] = json.loads(item["vulnerability_details"] or "[]")
                except json.JSONDecodeError:
                    item["vulns"] = []
                results.append(item)

            cursor.execute(
                """
                SELECT * FROM integrity_records
                WHERE project_id = ? AND user_id = ?
                ORDER BY id DESC
                LIMIT 1;
                """,
                (scan_info["project_id"], user_id),
            )
            integrity_row = cursor.fetchone()
            integrity_info = dict(integrity_row) if integrity_row else None
            return scan_info, results, integrity_info
        finally:
            conn.close()

    @app.route("/results/<int:scan_id>")
    @login_required
    def scan_results(scan_id: int):
        user_id = session["user_id"]
        scan_info, results, integrity_info = _load_scan_context(scan_id, user_id)
        if scan_info is None:
            flash("Scan record not found.", "danger")
            return redirect(url_for("dashboard"))

        conn = get_db_connection()
        try:
            tp_rows = conn.execute(
                "SELECT * FROM threat_predictions WHERE scan_id = ?;", (scan_id,)
            ).fetchall()
            tp_by_dep = {r["dependency_id"]: dict(r) for r in tp_rows}

            ts_rows = conn.execute(
                "SELECT * FROM trust_scores WHERE scan_id = ?;", (scan_id,)
            ).fetchall()
            ts_by_dep = {r["dependency_id"]: dict(r) for r in ts_rows}

            anom_count = conn.execute(
                "SELECT COUNT(*) AS cnt FROM anomaly_results WHERE scan_id = ? AND behaviour_status = 'Unusual Behaviour';",
                (scan_id,),
            ).fetchone()["cnt"]

            inc_count = conn.execute(
                "SELECT COUNT(*) AS cnt FROM incidents WHERE scan_id = ?;",
                (scan_id,),
            ).fetchone()["cnt"]
        finally:
            conn.close()

        for r in results:
            dep_id = r["dependency_id"]
            r["ai_prediction"] = tp_by_dep.get(dep_id)
            r["trust_info"] = ts_by_dep.get(dep_id)

        return render_template(
            "results.html",
            scan=scan_info,
            results=results,
            integrity=integrity_info,
            limitations=DETECTION_LIMITATIONS,
            anom_count=anom_count,
            inc_count=inc_count,
        )

    @app.route("/history")
    @login_required
    def history():
        user_id = session["user_id"]
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT sh.*, up.project_name, up.original_filename, up.ecosystem, up.file_hash
                FROM scan_history sh
                JOIN uploaded_projects up ON sh.project_id = up.id
                WHERE sh.user_id = ?
                ORDER BY sh.id DESC;
                """,
                (user_id,),
            )
            scans = [dict(row) for row in cursor.fetchall()]

            cursor.execute(
                """
                SELECT * FROM integrity_records
                WHERE user_id = ?
                ORDER BY id DESC
                LIMIT 30;
                """,
                (user_id,),
            )
            integrity_logs = [dict(row) for row in cursor.fetchall()]
        finally:
            conn.close()

        return render_template(
            "history.html", scans=scans, integrity_logs=integrity_logs
        )

    @app.route("/threat-db")
    @login_required
    def threat_db():
        records = get_all_malicious_records()
        return render_template(
            "threat_db.html",
            records=records,
            limitations=DETECTION_LIMITATIONS,
        )

    # ------------------------------------------------------------------
    # Advanced Feature 1: AI-Based Threat Prediction
    # ------------------------------------------------------------------
    @app.route("/ai-predictions")
    @login_required
    def ai_predictions():
        user_id = session["user_id"]
        selected_scan_id = request.args.get("scan_id", type=int)
        risk_filter = request.args.get("risk", "ALL")

        conn = get_db_connection()
        try:
            scans = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT sh.id, sh.scanned_at, up.project_name, up.original_filename
                    FROM scan_history sh
                    JOIN uploaded_projects up ON sh.project_id = up.id
                    WHERE sh.user_id = ?
                    ORDER BY sh.id DESC;
                    """,
                    (user_id,),
                ).fetchall()
            ]

            query = """
                SELECT tp.*, sh.scanned_at, up.project_name, up.ecosystem
                FROM threat_predictions tp
                JOIN scan_history sh ON tp.scan_id = sh.id
                JOIN uploaded_projects up ON sh.project_id = up.id
                WHERE sh.user_id = ?
            """
            params: List[Any] = [user_id]
            if selected_scan_id:
                query += " AND tp.scan_id = ?"
                params.append(selected_scan_id)
            if risk_filter in ("Low", "Medium", "High", "Critical"):
                query += " AND tp.risk_level = ?"
                params.append(risk_filter)
            query += " ORDER BY tp.id DESC LIMIT 200;"

            predictions = [dict(r) for r in conn.execute(query, params).fetchall()]
        finally:
            conn.close()

        model_meta = get_model_metadata()
        summary = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
        for p in predictions:
            if p["risk_level"] in summary:
                summary[p["risk_level"]] += 1

        return render_template(
            "ai_predictions.html",
            predictions=predictions,
            scans=scans,
            selected_scan_id=selected_scan_id,
            risk_filter=risk_filter,
            model_meta=model_meta,
            summary=summary,
        )

    # ------------------------------------------------------------------
    # Advanced Feature 2: Behaviour-Based Anomaly Detection
    # ------------------------------------------------------------------
    @app.route("/anomaly-detection")
    @login_required
    def anomaly_detection():
        user_id = session["user_id"]
        selected_scan_id = request.args.get("scan_id", type=int)

        conn = get_db_connection()
        try:
            scans = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT sh.id, sh.scanned_at, up.project_name, up.original_filename
                    FROM scan_history sh
                    JOIN uploaded_projects up ON sh.project_id = up.id
                    WHERE sh.user_id = ?
                    ORDER BY sh.id DESC;
                    """,
                    (user_id,),
                ).fetchall()
            ]

            query = """
                SELECT ar.*, up.project_name, up.original_filename, sh.scanned_at
                FROM anomaly_results ar
                JOIN uploaded_projects up ON ar.project_id = up.id
                JOIN scan_history sh ON ar.scan_id = sh.id
                WHERE ar.user_id = ?
            """
            params: List[Any] = [user_id]
            if selected_scan_id:
                query += " AND ar.scan_id = ?"
                params.append(selected_scan_id)
            query += " ORDER BY ar.id DESC LIMIT 200;"

            anomalies = [dict(r) for r in conn.execute(query, params).fetchall()]
        finally:
            conn.close()

        unusual_count = sum(1 for a in anomalies if a["behaviour_status"] == "Unusual Behaviour")
        normal_count = len(anomalies) - unusual_count

        return render_template(
            "anomaly_detection.html",
            anomalies=anomalies,
            scans=scans,
            selected_scan_id=selected_scan_id,
            unusual_count=unusual_count,
            normal_count=normal_count,
            analysis_scope=ANALYSIS_SCOPE_NOTE,
        )

    # ------------------------------------------------------------------
    # Advanced Feature 3: Attack Chain Visualization (NetworkX + Plotly)
    # ------------------------------------------------------------------
    @app.route("/attack-chain")
    @login_required
    def attack_chain():
        user_id = session["user_id"]
        selected_scan_id = request.args.get("scan_id", type=int)

        conn = get_db_connection()
        try:
            scans = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT sh.id, sh.scanned_at, up.project_name, up.original_filename, up.ecosystem
                    FROM scan_history sh
                    JOIN uploaded_projects up ON sh.project_id = up.id
                    WHERE sh.user_id = ?
                    ORDER BY sh.id DESC;
                    """,
                    (user_id,),
                ).fetchall()
            ]

            active_scan = None
            if scans:
                if selected_scan_id:
                    active_scan = next((s for s in scans if s["id"] == selected_scan_id), scans[0])
                else:
                    active_scan = scans[0]

            graph_data = None
            relationships = []
            if active_scan:
                relationships = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM dependency_relationships WHERE scan_id = ?;",
                        (active_scan["id"],),
                    ).fetchall()
                ]
                sr_rows = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM scan_results WHERE scan_id = ?;",
                        (active_scan["id"],),
                    ).fetchall()
                ]
                if not relationships and sr_rows:
                    relationships = [
                        {
                            "source_node": f"Project: {active_scan['project_name']}",
                            "target_node": r["package_name"],
                            "relationship_type": "direct_dependency",
                            "edge_evidence": "Legacy scan manifest declaration",
                        }
                        for r in sr_rows
                    ]
                if relationships:
                    graph_data = generate_attack_chain_plotly(
                        active_scan["project_name"], relationships, sr_rows
                    )
        finally:
            conn.close()

        return render_template(
            "attack_chain.html",
            scans=scans,
            active_scan=active_scan,
            graph_data=graph_data,
            relationships=relationships,
        )

    # ------------------------------------------------------------------
    # Advanced Feature 4: Explainable AI (XAI - SHAP)
    # ------------------------------------------------------------------
    @app.route("/explainable-ai")
    @login_required
    def explainable_ai():
        user_id = session["user_id"]
        selected_scan_id = request.args.get("scan_id", type=int)
        selected_pred_id = request.args.get("pred_id", type=int)

        conn = get_db_connection()
        try:
            scans = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT sh.id, sh.scanned_at, up.project_name, up.original_filename
                    FROM scan_history sh
                    JOIN uploaded_projects up ON sh.project_id = up.id
                    WHERE sh.user_id = ?
                    ORDER BY sh.id DESC;
                    """,
                    (user_id,),
                ).fetchall()
            ]

            query = """
                SELECT tp.*, up.project_name, sh.scanned_at
                FROM threat_predictions tp
                JOIN scan_history sh ON tp.scan_id = sh.id
                JOIN uploaded_projects up ON sh.project_id = up.id
                WHERE sh.user_id = ?
            """
            params: List[Any] = [user_id]
            if selected_scan_id:
                query += " AND tp.scan_id = ?"
                params.append(selected_scan_id)
            query += " ORDER BY CASE tp.risk_level WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END, tp.id DESC LIMIT 100;"

            predictions = []
            for row in conn.execute(query, params).fetchall():
                item = dict(row)
                item["shap_values"] = json.loads(item.get("shap_values_json") or "{}")
                item["top_reasons"] = json.loads(item.get("top_reasons_json") or "[]")
                item["feature_vector"] = json.loads(item.get("feature_vector_json") or "{}")
                predictions.append(item)
        finally:
            conn.close()

        active_pred = None
        shap_chart_uri = ""
        if predictions:
            if selected_pred_id:
                active_pred = next((p for p in predictions if p["id"] == selected_pred_id), predictions[0])
            else:
                active_pred = predictions[0]
            if active_pred.get("shap_values"):
                shap_chart_uri = generate_shap_bar_chart_base64(
                    active_pred["package_name"],
                    active_pred["shap_values"],
                    active_pred["risk_level"],
                )

        model_meta = get_model_metadata()
        global_importances = []
        if model_meta and model_meta.get("feature_importances"):
            for k, v in sorted(
                model_meta["feature_importances"].items(), key=lambda kv: kv[1], reverse=True
            ):
                global_importances.append(
                    {"key": k, "label": FEATURE_LABELS.get(k, k), "importance": round(v * 100.0, 2)}
                )

        return render_template(
            "explainable_ai.html",
            scans=scans,
            selected_scan_id=selected_scan_id,
            predictions=predictions,
            active_pred=active_pred,
            shap_chart_uri=shap_chart_uri,
            global_importances=global_importances,
            model_meta=model_meta,
        )

    # ------------------------------------------------------------------
    # Advanced Feature 5: Continuous Dependency Trust Scoring
    # ------------------------------------------------------------------
    @app.route("/trust-scores")
    @login_required
    def trust_scores():
        user_id = session["user_id"]
        selected_scan_id = request.args.get("scan_id", type=int)

        conn = get_db_connection()
        try:
            scans = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT sh.id, sh.scanned_at, up.project_name, up.original_filename
                    FROM scan_history sh
                    JOIN uploaded_projects up ON sh.project_id = up.id
                    WHERE sh.user_id = ?
                    ORDER BY sh.id DESC;
                    """,
                    (user_id,),
                ).fetchall()
            ]

            query = """
                SELECT ts.*, sh.scanned_at
                FROM trust_scores ts
                JOIN scan_history sh ON ts.scan_id = sh.id
                WHERE ts.user_id = ?
            """
            params: List[Any] = [user_id]
            if selected_scan_id:
                query += " AND ts.scan_id = ?"
                params.append(selected_scan_id)
            query += " ORDER BY ts.id DESC LIMIT 200;"

            scores = [dict(r) for r in conn.execute(query, params).fetchall()]

            # Historical average trust trend per scan
            trend_rows = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT ts.scan_id, ts.project_name, ROUND(AVG(ts.trust_score), 1) AS avg_score
                    FROM trust_scores ts
                    WHERE ts.user_id = ?
                    GROUP BY ts.scan_id, ts.project_name
                    ORDER BY ts.scan_id ASC
                    LIMIT 15;
                    """,
                    (user_id,),
                ).fetchall()
            ]
        finally:
            conn.close()

        cat_counts = {"High Trust": 0, "Moderate Trust": 0, "Low Trust": 0, "Very Low Trust": 0}
        for s in scores:
            if s["trust_category"] in cat_counts:
                cat_counts[s["trust_category"]] += 1

        avg_score = round(sum(s["trust_score"] for s in scores) / len(scores), 1) if scores else None
        trend_chart = {
            "labels": [f"{r['project_name'][:12]} (#{r['scan_id']})" for r in trend_rows],
            "values": [r["avg_score"] for r in trend_rows],
        }

        return render_template(
            "trust_scores.html",
            scores=scores,
            scans=scans,
            selected_scan_id=selected_scan_id,
            cat_counts=cat_counts,
            avg_score=avg_score,
            trend_chart=trend_chart,
            formula_description=TRUST_FORMULA_DESCRIPTION,
        )

    # ------------------------------------------------------------------
    # Advanced Feature 6: Automated Incident Response
    # ------------------------------------------------------------------
    @app.route("/incident-response")
    @login_required
    def incident_response():
        user_id = session["user_id"]
        status_filter = request.args.get("status", "ALL")

        conn = get_db_connection()
        try:
            query = """
                SELECT i.*, up.project_name, up.original_filename
                FROM incidents i
                JOIN uploaded_projects up ON i.project_id = up.id
                WHERE i.user_id = ?
            """
            params: List[Any] = [user_id]
            if status_filter in ("Open", "Under Review", "Resolved", "Dismissed"):
                query += " AND i.incident_status = ?"
                params.append(status_filter)
            query += " ORDER BY i.id DESC;"

            incidents = [dict(r) for r in conn.execute(query, params).fetchall()]

            history_rows = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT ih.*, i.incident_code, i.affected_dependency
                    FROM incident_history ih
                    JOIN incidents i ON ih.incident_id = i.id
                    WHERE i.user_id = ?
                    ORDER BY ih.id DESC
                    LIMIT 50;
                    """,
                    (user_id,),
                ).fetchall()
            ]
        finally:
            conn.close()

        counts = {
            "Open": sum(1 for i in incidents if i["incident_status"] == "Open"),
            "Under Review": sum(1 for i in incidents if i["incident_status"] == "Under Review"),
            "Resolved": sum(1 for i in incidents if i["incident_status"] == "Resolved"),
            "Quarantined": sum(1 for i in incidents if i["is_quarantined"]),
        }

        return render_template(
            "incident_response.html",
            incidents=incidents,
            history_rows=history_rows,
            status_filter=status_filter,
            counts=counts,
        )

    @app.route("/incidents/<int:incident_id>/update", methods=["POST"])
    @login_required
    def incident_update(incident_id: int):
        new_status = request.form.get("new_status", "").strip()
        notes = request.form.get("notes", "").strip()
        actor = f"@{session.get('username', 'admin')}"

        ok = update_incident_status(
            incident_id=incident_id,
            user_id=session["user_id"],
            new_status=new_status,
            actor=actor,
            notes=notes,
        )
        if ok:
            flash(f"Incident updated to '{new_status}'. Action logged in audit history.", "success")
        else:
            flash("Unable to update incident (invalid status or unauthorized).", "danger")
        return redirect(url_for("incident_response"))

    @app.route("/incidents/<int:incident_id>/pdf")
    @login_required
    def download_incident_pdf(incident_id: int):
        user_id = session["user_id"]
        conn = get_db_connection()
        try:
            inc_row = conn.execute(
                """
                SELECT i.*, up.project_name
                FROM incidents i
                JOIN uploaded_projects up ON i.project_id = up.id
                WHERE i.id = ? AND i.user_id = ?;
                """,
                (incident_id, user_id),
            ).fetchone()
            if inc_row is None:
                flash("Incident record not found.", "danger")
                return redirect(url_for("incident_response"))

            incident = dict(inc_row)
            hist_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM incident_history WHERE incident_id = ? ORDER BY id ASC;",
                    (incident_id,),
                ).fetchall()
            ]
        finally:
            conn.close()

        report_filename = f"incident_report_{incident_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        report_path = _safe_join(app.config["REPORT_FOLDER"], report_filename)
        build_incident_pdf_report(report_path, incident, hist_rows)

        return send_file(
            report_path,
            as_attachment=True,
            download_name=f"{secure_filename(incident['incident_code'])}_report.pdf",
            mimetype="application/pdf",
        )

    # ------------------------------------------------------------------
    # Module 8: PDF Security Report Generation
    # ------------------------------------------------------------------
    @app.route("/report/<int:scan_id>/pdf")
    @login_required
    def download_pdf_report(scan_id: int):
        user_id = session["user_id"]
        scan_info, results, integrity_info = _load_scan_context(scan_id, user_id)
        if scan_info is None:
            flash("Scan record not found.", "danger")
            return redirect(url_for("dashboard"))

        report_filename = f"security_report_scan_{scan_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        report_path = _safe_join(app.config["REPORT_FOLDER"], report_filename)

        _build_pdf_report(report_path, scan_info, results, integrity_info)

        conn = get_db_connection()
        try:
            conn.execute(
                "UPDATE scan_history SET report_filename = ? WHERE id = ? AND user_id = ?;",
                (report_filename, scan_id, user_id),
            )
            conn.commit()
        finally:
            conn.close()

        return send_file(
            report_path,
            as_attachment=True,
            download_name=f"{secure_filename(scan_info['project_name'])}_security_report_#{scan_id}.pdf",
            mimetype="application/pdf",
        )

    return app


def _build_pdf_report(
    report_path: str,
    scan_info: Dict[str, Any],
    results: List[Dict[str, Any]],
    integrity_info: Dict[str, Any],
) -> None:
    """Generate a structured PDF cybersecurity report using ReportLab."""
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
        "ReportTitle",
        parent=styles["Title"],
        fontSize=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "SectionHeader",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#1e3a8a"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "BodySmall",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
    )
    cell_style = ParagraphStyle(
        "CellText",
        parent=styles["Normal"],
        fontSize=8,
        leading=10,
    )

    elements: List[Any] = []

    # Header
    elements.append(
        Paragraph("Software Supply Chain Attack Detection System", title_style)
    )
    elements.append(
        Paragraph(
            f"<b>Security Assessment Report — Scan #{scan_info['id']}</b> | Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            body_style,
        )
    )
    elements.append(Spacer(1, 10))

    # 1. Project & Scan Summary
    elements.append(Paragraph("1. Project & Scan Summary", h2_style))
    summary_data = [
        ["Project Name", scan_info["project_name"], "Ecosystem", scan_info["ecosystem"].upper()],
        ["Dependency File", scan_info["original_filename"], "Scan Timestamp", scan_info["scanned_at"]],
        ["Scan Status", scan_info["scan_status"], "Total Dependencies", str(scan_info["total_dependencies"])],
        ["Safe Packages", str(scan_info["safe_count"]), "Suspicious Indicators", str(scan_info["suspicious_count"])],
        ["Known Malicious", str(scan_info["malicious_count"]), "Vulnerable Packages", str(scan_info["vulnerable_count"])],
        ["Outdated Packages", str(scan_info["outdated_count"]), "Duplicate Entries", str(scan_info["duplicate_count"])],
    ]
    summary_table = Table(summary_data, colWidths=[1.4 * inch, 2.2 * inch, 1.5 * inch, 2.1 * inch])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#e2e8f0")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0f172a")),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#94a3b8")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    elements.append(summary_table)

    # 2. Integrity Verification
    elements.append(Paragraph("2. Dependency Integrity Verification (SHA-256)", h2_style))
    cur_hash = integrity_info["sha256_hash"] if integrity_info else scan_info["file_hash"]
    prev_hash = (integrity_info.get("previous_hash") or "None (Initial Baseline)") if integrity_info else "N/A"
    int_status = integrity_info["integrity_status"] if integrity_info else scan_info["integrity_status"]
    int_details = integrity_info["details"] if integrity_info else ""

    int_table = Table(
        [
            ["Integrity Status", Paragraph(f"<b>{int_status}</b>", cell_style)],
            ["Current SHA-256", Paragraph(cur_hash, cell_style)],
            ["Previous SHA-256", Paragraph(prev_hash, cell_style)],
            ["Verification Note", Paragraph(int_details, cell_style)],
        ],
        colWidths=[1.5 * inch, 5.7 * inch],
    )
    int_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#94a3b8")),
                ("PADDING", (0, 0), (-1, -1), 5),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ]
        )
    )
    elements.append(int_table)

    # 3. Vulnerability Check Status Notice
    elements.append(Paragraph("3. Vulnerability Analysis Status", h2_style))
    elements.append(Paragraph(scan_info["vuln_check_note"], body_style))

    # 4. Detailed Dependency Findings
    elements.append(Paragraph("4. Detailed Dependency Findings", h2_style))
    dep_rows = [
        [
            Paragraph("<b>Package</b>", cell_style),
            Paragraph("<b>Version</b>", cell_style),
            Paragraph("<b>Latest</b>", cell_style),
            Paragraph("<b>Risk Status</b>", cell_style),
            Paragraph("<b>Detection & Vulnerability Details</b>", cell_style),
        ]
    ]
    for r in results:
        detail_parts = []
        if r["malicious_match_type"] != "None":
            sim_label = " [SIMULATED TEST]" if r.get("is_simulated_match") else ""
            detail_parts.append(f"<b>{r['malicious_match_type']}{sim_label}:</b> {r['malicious_details']}")
        if r["is_duplicate"]:
            detail_parts.append(f"<b>Duplicate:</b> Declared {r['duplicate_count']} times.")
        if r["vuln_count"] > 0:
            for v in r["vulns"][:3]:
                detail_parts.append(
                    f"<b>{v['id']} ({v['severity']}):</b> {v['summary']} <i>Remediation:</i> {v['remediation']}"
                )
        elif r["vuln_status"] == "Not Completed":
            detail_parts.append("<i>Online vulnerability check was not completed.</i>")
        if not detail_parts:
            detail_parts.append("No malicious signatures, suspicious indicators, or vulnerabilities detected.")

        dep_rows.append(
            [
                Paragraph(r["package_name"], cell_style),
                Paragraph(r["version"], cell_style),
                Paragraph(str(r["latest_version"]), cell_style),
                Paragraph(f"<b>{r['risk_status']}</b><br/>Sev: {r['highest_severity']}", cell_style),
                Paragraph("<br/>".join(detail_parts), cell_style),
            ]
        )

    dep_table = Table(
        dep_rows,
        colWidths=[1.15 * inch, 0.85 * inch, 0.9 * inch, 0.95 * inch, 3.35 * inch],
        repeatRows=1,
    )
    dep_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#94a3b8")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    elements.append(dep_table)

    # 5. Limitations
    elements.append(Paragraph("5. Detection Scope & Limitations", h2_style))
    for lim in DETECTION_LIMITATIONS:
        elements.append(Paragraph(f"• {lim}", body_style))

    doc.build(elements)


if __name__ == "__main__":
    application = create_app()
    port = int(os.environ.get("PORT", 5000))
    host = os.environ.get("HOST", "127.0.0.1")
    debug_mode = os.environ.get("FLASK_DEBUG", "1") == "1"
    application.run(host=host, port=port, debug=debug_mode)
