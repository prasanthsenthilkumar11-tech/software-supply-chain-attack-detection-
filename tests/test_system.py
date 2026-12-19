"""
End-to-end automated verification tests for the
Software Supply Chain Attack Detection System.
"""

import io
import os
import sys
import tempfile
import unittest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import app as app_module
import incident_response
from ai_prediction import predict_dependency_threats
from anomaly_detection import detect_scan_anomalies
from attack_visualization import build_dependency_relationships, generate_attack_chain_plotly
from database import get_db_connection, init_db
from detector import analyze_package
from explainable_ai import explain_predictions, generate_shap_bar_chart_base64
from integrity import compute_sha256, verify_and_record_integrity
from scanner import parse_package_json, parse_requirements_txt, mark_duplicates, validate_dependency_file
from trust_scoring import categorize_trust_score, compute_dependency_trust_score
from vulnerability import analyze_vulnerabilities


class TestSupplyChainSystem(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.test_db = os.path.join(self.temp_dir.name, "test_scans.db")
        app_module.database_path_backup = None

        # Patch DB_PATH across modules for isolated testing
        import database
        import detector
        import integrity

        self._orig_db_path = database.DB_PATH
        self._orig_quarantine_dir = incident_response.QUARANTINE_DIR
        database.DB_PATH = self.test_db
        incident_response.QUARANTINE_DIR = os.path.join(self.temp_dir.name, "quarantine")

        app_module.UPLOAD_FOLDER = os.path.join(self.temp_dir.name, "uploads")
        app_module.REPORT_FOLDER = os.path.join(self.temp_dir.name, "reports")
        init_db(self.test_db)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

    def tearDown(self):
        import database
        database.DB_PATH = self._orig_db_path
        incident_response.QUARANTINE_DIR = self._orig_quarantine_dir
        self.temp_dir.cleanup()

    def test_scanner_and_detector(self):
        req_path = os.path.join(PROJECT_ROOT, "samples", "sample_risky_requirements.txt")
        valid, eco, err = validate_dependency_file(req_path, "requirements.txt")
        self.assertTrue(valid, err)
        self.assertEqual(eco, "pypi")

        deps = mark_duplicates(parse_requirements_txt(req_path))
        names = [d["package_name"] for d in deps]
        self.assertIn("Flask", names)
        self.assertIn("ctx", names)
        self.assertIn("evil-demo-pkg", names)

        # Duplicate detection (Flask and flask)
        flask_entries = [d for d in deps if d["package_name"].lower() == "flask"]
        self.assertEqual(len(flask_entries), 2)
        self.assertTrue(all(d["is_duplicate"] for d in flask_entries))

        # Detector checks
        ctx_dep = next(d for d in deps if d["package_name"] == "ctx")
        ctx_res = analyze_package(ctx_dep, self.test_db)
        self.assertEqual(ctx_res["match_type"], "Known Malicious")
        self.assertFalse(ctx_res["is_simulated"])

        sim_dep = next(d for d in deps if d["package_name"] == "evil-demo-pkg")
        sim_res = analyze_package(sim_dep, self.test_db)
        self.assertEqual(sim_res["match_type"], "Known Malicious")
        self.assertTrue(sim_res["is_simulated"])

        typo_dep = next(d for d in deps if d["package_name"] == "flsak")
        typo_res = analyze_package(typo_dep, self.test_db)
        self.assertEqual(typo_res["match_type"], "Suspicious Indicator")

    def test_package_json_parser(self):
        pkg_path = os.path.join(PROJECT_ROOT, "samples", "sample_risky_package.json")
        valid, eco, err = validate_dependency_file(pkg_path, "package.json")
        self.assertTrue(valid, err)
        self.assertEqual(eco, "npm")

        deps = mark_duplicates(parse_package_json(pkg_path))
        event_stream = next(d for d in deps if d["package_name"] == "event-stream")
        res = analyze_package(event_stream, self.test_db)
        self.assertEqual(res["match_type"], "Known Malicious")
        self.assertFalse(res["is_simulated"])

        axois_dep = next(d for d in deps if d["package_name"] == "axois")
        axois_res = analyze_package(axois_dep, self.test_db)
        self.assertEqual(axois_res["match_type"], "Suspicious Indicator")

    def test_vulnerability_offline_graceful_fallback(self):
        # In sandboxed mode (no network), analyze_vulnerabilities must cleanly report Not Completed
        deps = [
            {
                "package_name": "Flask",
                "declared_version": "==2.0.1",
                "normalized_version": "2.0.1",
                "ecosystem": "pypi",
                "is_url_or_directive": False,
            }
        ]
        res = analyze_vulnerabilities(deps, timeout=1.0)
        self.assertFalse(res["check_completed"])
        self.assertEqual(res["results_by_index"][0]["vuln_status"], "Not Completed")

    def test_integrity_verification_lifecycle(self):
        conn = get_db_connection(self.test_db)
        conn.execute(
            "INSERT INTO users (username, email, full_name, password_hash) VALUES (?, ?, ?, ?);",
            ("alice", "alice@example.com", "Alice", "hash"),
        )
        conn.execute(
            """
            INSERT INTO uploaded_projects
            (user_id, project_name, ecosystem, original_filename, stored_filename, file_size, file_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?);
            """,
            (1, "DemoProj", "pypi", "requirements.txt", "f1.txt", 10, "hash1"),
        )
        conn.commit()
        conn.close()

        r1 = verify_and_record_integrity(1, 1, "DemoProj", "requirements.txt", "abc123", self.test_db)
        self.assertEqual(r1["integrity_status"], "Baseline Recorded")

        r2 = verify_and_record_integrity(1, 1, "DemoProj", "requirements.txt", "abc123", self.test_db)
        self.assertEqual(r2["integrity_status"], "Verified (Unchanged)")

        r3 = verify_and_record_integrity(1, 1, "DemoProj", "requirements.txt", "def456", self.test_db)
        self.assertEqual(r3["integrity_status"], "Modified (Hash Mismatch)")

    def test_full_flask_workflow_and_pdf_generation(self):
        # 0. Health check endpoint & WSGI app import
        health_resp = self.client.get("/health")
        self.assertEqual(health_resp.status_code, 200)
        health_json = health_resp.get_json()
        self.assertEqual(health_json["status"], "ok")
        self.assertEqual(health_json["database"], "connected")

        import wsgi
        self.assertIsNotNone(wsgi.app)

        # 1. Register
        resp = self.client.post(
            "/register",
            data={
                "full_name": "Test Analyst",
                "username": "analyst1",
                "email": "analyst1@example.com",
                "password": "StrongPassword123",
                "confirm_password": "StrongPassword123",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Account created successfully", resp.data)

        # 2. Login (username) and verify browser-session cookie + re-init DB preserves user
        resp = self.client.post(
            "/login",
            data={"username": "analyst1", "password": "StrongPassword123"},
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Security Overview Dashboard", resp.data)
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
        with self.client.session_transaction() as sess:
            self.assertFalse(sess.permanent)
            self.assertEqual(sess["username"], "analyst1")
            self.assertIn("last_active", sess)

        # Simulate app restart / repeated init_db() — user must still exist & log in by email
        init_db(self.test_db)
        restarted_app = app_module.create_app()
        restarted_app.config["TESTING"] = True
        new_client = restarted_app.test_client()
        login_email_resp = new_client.post(
            "/login",
            data={"username": "ANALYST1@example.com", "password": "StrongPassword123"},
            follow_redirects=True,
        )
        self.assertEqual(login_email_resp.status_code, 200)
        self.assertIn(b"Security Overview Dashboard", login_email_resp.data)

        # 3. Reject invalid extension
        bad_resp = self.client.post(
            "/upload",
            data={
                "project_name": "BadProj",
                "dependency_file": (io.BytesIO(b"print('hi')"), "malware.py"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"Unsupported file extension", bad_resp.data)

        # 4. Upload valid requirements.txt
        req_sample_path = os.path.join(PROJECT_ROOT, "samples", "sample_risky_requirements.txt")
        with open(req_sample_path, "rb") as req_f:
            req_bytes = req_f.read()
        up_resp = self.client.post(
            "/upload",
            data={
                "project_name": "RiskyPythonApp",
                "dependency_file": (io.BytesIO(req_bytes), "requirements.txt"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(up_resp.status_code, 200)
        self.assertIn(b"Confirm &amp; Run Supply Chain Security Scan", up_resp.data)

        # 5. Confirm & run scan (offline mode for deterministic fast test)
        scan_resp = self.client.post(
            "/scan/1",
            data={"check_online": "0"},
            follow_redirects=True,
        )
        self.assertEqual(scan_resp.status_code, 200)
        self.assertIn(b"Online Vulnerability Check Not Completed", scan_resp.data)
        self.assertIn(b"Known Malicious", scan_resp.data)
        self.assertIn(b"evil-demo-pkg", scan_resp.data)

        # 6. Dashboard, History, Threat DB
        self.assertEqual(self.client.get("/dashboard").status_code, 200)
        self.assertEqual(self.client.get("/history").status_code, 200)
        self.assertEqual(self.client.get("/threat-db").status_code, 200)

        # 7. Download PDF Report
        pdf_resp = self.client.get("/report/1/pdf")
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertEqual(pdf_resp.mimetype, "application/pdf")
        self.assertTrue(pdf_resp.data.startswith(b"%PDF-"))
        pdf_resp.close()

        # 8. Verify all 6 Advanced Feature Pages & Incident Workflow
        for route in [
            "/ai-predictions",
            "/anomaly-detection",
            "/attack-chain",
            "/explainable-ai",
            "/trust-scores",
            "/incident-response",
        ]:
            r = self.client.get(route)
            self.assertEqual(r.status_code, 200, f"Route {route} failed")

        # Verify automated incident was created for malicious packages & update status
        inc_list = self.client.get("/incident-response")
        self.assertIn(b"INC-", inc_list.data)
        self.assertIn(b"Quarantined", inc_list.data)

        upd_resp = self.client.post(
            "/incidents/1/update",
            data={"new_status": "Resolved", "notes": "Removed malicious dependency in review."},
            follow_redirects=True,
        )
        self.assertEqual(upd_resp.status_code, 200)
        self.assertIn(b"Resolved", upd_resp.data)

        inc_pdf = self.client.get("/incidents/1/pdf")
        self.assertEqual(inc_pdf.status_code, 200)
        self.assertEqual(inc_pdf.mimetype, "application/pdf")
        self.assertTrue(inc_pdf.data.startswith(b"%PDF-"))
        inc_pdf.close()

        # 9. Upload modified manifest for same project to trigger Anomaly Detection & Hash Mismatch
        modified_reqs = b"Flask==3.0.3\nrequests==2.32.3\nnew-suspicious-typosquat==0.1.0\n"
        up2 = self.client.post(
            "/upload",
            data={
                "project_name": "RiskyPythonApp",
                "dependency_file": (io.BytesIO(modified_reqs), "requirements.txt"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(up2.status_code, 200)
        scan2 = self.client.post("/scan/2", data={"check_online": "0"}, follow_redirects=True)
        self.assertEqual(scan2.status_code, 200)
        self.assertIn(b"Modified (Hash Mismatch)", scan2.data)

        anom_page = self.client.get("/anomaly-detection?scan_id=2")
        self.assertEqual(anom_page.status_code, 200)
        self.assertIn(b"Unusual Behaviour", anom_page.data)
        self.assertIn(b"Major Version Jump", anom_page.data)

    def test_ai_xai_graph_and_trust_modules(self):
        deps = [
            {
                "package_name": "Flask",
                "declared_version": "==3.0.3",
                "normalized_version": "3.0.3",
                "ecosystem": "pypi",
                "is_url_or_directive": False,
                "is_outdated": False,
                "is_duplicate": False,
                "line_number": 1,
            },
            {
                "package_name": "ctx",
                "declared_version": "==0.2.2",
                "normalized_version": "0.2.2",
                "ecosystem": "pypi",
                "is_url_or_directive": False,
                "is_outdated": True,
                "is_duplicate": False,
                "line_number": 2,
            },
            {
                "package_name": "flsak",
                "declared_version": "==1.0.0",
                "normalized_version": "1.0.0",
                "ecosystem": "pypi",
                "is_url_or_directive": False,
                "is_outdated": False,
                "is_duplicate": False,
                "line_number": 3,
            },
        ]
        mal_findings = [analyze_package(d, self.test_db) for d in deps]
        vuln_by_idx = {
            0: {"vuln_count": 0, "highest_severity": "None", "vulns": []},
            1: {"vuln_count": 0, "highest_severity": "None", "vulns": []},
            2: {"vuln_count": 0, "highest_severity": "None", "vulns": []},
        }

        ai_out = predict_dependency_threats(deps, mal_findings, vuln_by_idx, db_path=self.test_db)
        self.assertEqual(len(ai_out["predictions"]), 3)
        # Safe Flask should be Low risk; ctx should be Critical/High
        self.assertEqual(ai_out["predictions"][0]["risk_level"], "Low")
        self.assertIn(ai_out["predictions"][1]["risk_level"], ("High", "Critical"))
        # Unverified typosquat flsak must not claim confirmed attack
        self.assertTrue(ai_out["predictions"][2]["is_unverified_prediction"])

        explained = explain_predictions(ai_out["model"], ai_out["predictions"])
        self.assertTrue(len(explained[1]["top_reasons"]) >= 1)
        chart_uri = generate_shap_bar_chart_base64(
            "ctx", explained[1]["shap_values"], explained[1]["risk_level"]
        )
        self.assertTrue(chart_uri.startswith("data:image/png;base64,"))

        # Attack chain graph (offline: direct edges only, no fabricated paths)
        rel_out = build_dependency_relationships("UnitProj", "pypi", deps, check_online=False)
        self.assertFalse(rel_out["transitive_available"])
        self.assertEqual(len(rel_out["edges"]), 3)
        graph_res = generate_attack_chain_plotly(
            "UnitProj",
            rel_out["edges"],
            [
                {"package_name": "Flask", "risk_status": "Safe", "version": "==3.0.3", "highest_severity": "None"},
                {"package_name": "ctx", "risk_status": "Malicious", "version": "==0.2.2", "highest_severity": "Critical"},
                {"package_name": "flsak", "risk_status": "Suspicious", "version": "==1.0.0", "highest_severity": "None"},
            ],
        )
        self.assertEqual(graph_res["flagged_count"], 2)
        self.assertIn("data", graph_res["plotly_json"])

        # Trust score checks
        self.assertEqual(categorize_trust_score(85), "High Trust")
        self.assertEqual(categorize_trust_score(65), "Moderate Trust")
        self.assertEqual(categorize_trust_score(45), "Low Trust")
        self.assertEqual(categorize_trust_score(20), "Very Low Trust")

        t_safe = compute_dependency_trust_score(
            1, "UnitProj", deps[0], mal_findings[0], vuln_by_idx[0], "Baseline Recorded",
            {"behaviour_status": "Normal Behaviour"}, explained[0], db_path=self.test_db
        )
        self.assertGreaterEqual(t_safe["trust_score"], 80.0)

        t_mal = compute_dependency_trust_score(
            1, "UnitProj", deps[1], mal_findings[1], vuln_by_idx[1], "Baseline Recorded",
            {"behaviour_status": "Normal Behaviour"}, explained[1], db_path=self.test_db
        )
        self.assertLess(t_mal["trust_score"], 40.0)

    def test_authentication_and_authorization_enforcement(self):
        # 1. Unauthenticated direct URL access must redirect to /login for EVERY protected route
        protected_get_routes = [
            "/dashboard",
            "/upload",
            "/results/1",
            "/history",
            "/threat-db",
            "/ai-predictions",
            "/anomaly-detection",
            "/attack-chain",
            "/explainable-ai",
            "/trust-scores",
            "/incident-response",
            "/incidents/1/pdf",
            "/report/1/pdf",
        ]
        for route in protected_get_routes:
            resp = self.client.get(route, follow_redirects=False)
            self.assertEqual(resp.status_code, 302, f"GET {route} did not redirect!")
            self.assertIn("/login", resp.headers.get("Location", ""))

        for post_route in ["/scan/1", "/incidents/1/update"]:
            resp = self.client.post(post_route, follow_redirects=False)
            self.assertEqual(resp.status_code, 302, f"POST {post_route} did not redirect!")
            self.assertIn("/login", resp.headers.get("Location", ""))

        # Root '/' redirects to /login when unauthenticated
        root_resp = self.client.get("/", follow_redirects=False)
        self.assertEqual(root_resp.status_code, 302)
        self.assertIn("/login", root_resp.headers.get("Location", ""))

        # 2. Ghost session (user_id not present in SQLite users table) must be rejected & cleared
        with self.client.session_transaction() as sess:
            sess["user_id"] = 9999
            sess["username"] = "ghost"
            sess["last_active"] = 9999999999

        ghost_resp = self.client.get("/dashboard", follow_redirects=False)
        self.assertEqual(ghost_resp.status_code, 302)
        self.assertIn("/login", ghost_resp.headers.get("Location", ""))

        # 3. Register User 1 & User 2, test login, cache headers, logout, and cross-user isolation
        self.client.post(
            "/register",
            data={
                "full_name": "User One",
                "username": "userone",
                "email": "userone@example.com",
                "password": "PasswordOne123",
                "confirm_password": "PasswordOne123",
            },
        )
        self.client.post(
            "/login",
            data={"username": "userone", "password": "PasswordOne123"},
        )
        dash_ok = self.client.get("/dashboard")
        self.assertEqual(dash_ok.status_code, 200)
        self.assertIn("no-store", dash_ok.headers.get("Cache-Control", ""))
        self.assertEqual(dash_ok.headers.get("Pragma"), "no-cache")

        # Expired idle session must redirect to /login
        with self.client.session_transaction() as sess:
            sess["last_active"] = 1  # epoch 1 -> expired
        expired_resp = self.client.get("/dashboard", follow_redirects=False)
        self.assertEqual(expired_resp.status_code, 302)
        self.assertIn("/login", expired_resp.headers.get("Location", ""))

        # Log in again, upload & scan for User 1, then log out
        self.client.post(
            "/login",
            data={"username": "userone", "password": "PasswordOne123"},
        )
        req_sample_path = os.path.join(PROJECT_ROOT, "samples", "sample_safe_requirements.txt")
        with open(req_sample_path, "rb") as f:
            self.client.post(
                "/upload",
                data={"project_name": "User1SecretProj", "dependency_file": (io.BytesIO(f.read()), "requirements.txt")},
                content_type="multipart/form-data",
            )
        self.client.post("/scan/1", data={"check_online": "0"})

        logout_resp = self.client.post("/logout", follow_redirects=False)
        self.assertEqual(logout_resp.status_code, 302)
        self.assertIn("/login", logout_resp.headers.get("Location", ""))

        # After logout, back/direct access to /dashboard or /results/1 must redirect to /login
        post_logout_dash = self.client.get("/dashboard", follow_redirects=False)
        self.assertEqual(post_logout_dash.status_code, 302)
        self.assertIn("/login", post_logout_dash.headers.get("Location", ""))

        # Register & login as User 2 — must NOT be able to view User 1's scan or PDF
        self.client.post(
            "/register",
            data={
                "full_name": "User Two",
                "username": "usertwo",
                "email": "usertwo@example.com",
                "password": "PasswordTwo123",
                "confirm_password": "PasswordTwo123",
            },
        )
        self.client.post(
            "/login",
            data={"username": "usertwo", "password": "PasswordTwo123"},
        )
        cross_res = self.client.get("/results/1", follow_redirects=True)
        self.assertIn(b"Scan record not found", cross_res.data)
        self.assertNotIn(b"User1SecretProj", cross_res.data)


if __name__ == "__main__":
    unittest.main()
