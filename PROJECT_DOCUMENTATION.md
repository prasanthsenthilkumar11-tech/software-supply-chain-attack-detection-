# Software Supply Chain Attack Detection System (AI & XAI Upgraded Edition)

## 1. Project Abstract
Modern software applications depend heavily on open-source packages from ecosystems such as PyPI (`requirements.txt`) and npm (`package.json`). While third-party libraries accelerate delivery, supply chain attackers increasingly exploit typosquatting, maintainer account hijacking, malicious version pushes, unpinned dependency drift, and unpatched vulnerabilities (CVEs).

The upgraded **Software Supply Chain Attack Detection System** extends a Flask + SQLite cybersecurity platform with six advanced AI, behavioural, graph, trust, and incident-response capabilities—without executing untrusted code or installing scanned dependencies:
1. **AI-Based Threat Prediction** (`RandomForestClassifier` trained on a documented dependency risk dataset).
2. **Behaviour-Based Anomaly Detection** (`IsolationForest` comparing manifest changes, additions, removals, and version jumps across scan history).
3. **Interactive Attack Chain Visualization** (`NetworkX` + `Plotly` dependency graph highlighting safe, suspicious, vulnerable, and malicious paths without fabricating unavailable edges).
4. **Explainable AI (XAI)** (`SHAP TreeExplainer` + `Matplotlib` visualizations + human-readable reason explanations).
5. **Continuous Dependency Trust Scoring** (transparent 0–100 trust formula tracked across scans over time).
6. **Safe Automated Incident Response** (controlled `quarantine/` copy, workflow approval blocking, administrator review & resolution, audit history, and Incident PDF export).

---

## 2. Existing System vs. Proposed System

### Existing System
- Basic package managers (`pip`, `npm`) install packages directly without pre-install supply-chain inspection.
- Traditional scanners output raw CVE lists without explaining why an unverified package is risky, tracking manifest drift across scans, visualizing impact chains, or maintaining continuous package trust scores.
- Security teams lack a unified workflow linking detection to safe quarantine, administrator review, and audit trails.

### Proposed System
- Preserves all core features: authentication, safe static file validation, duplicate/outdated checks, SHA-256 integrity verification, local malicious database + heuristics, OSV.dev CVE analysis, and PDF reporting.
- Adds **Machine Learning threat prediction** with explicit separation between **unverified ML predictions** and **advisory/CVE-corroborated threats**.
- Adds **Explainable AI (SHAP)** so analysts see the exact features (e.g., unusual version change, known vulnerability match, typosquatting proximity) driving each risk score.
- Tracks **manifest-level behaviour anomalies** across historical scans via IsolationForest (explicitly distinguished from OS runtime monitoring).
- Visualizes **verified dependency relationships** in interactive NetworkX + Plotly graphs, computes **0–100 Trust Scores** over time, and records **safe automated incidents** with administrator sign-off.

---

## 3. Upgraded System Architecture Diagram

```mermaid
flowchart TB
    User["Developer / Security Administrator"] --> Flask["Flask Web Application (app.py)"]

    subgraph CoreModules["Core Security Modules (Preserved)"]
        Auth["Authentication & Sessions"]
        Upload["Upload & Path Validator"]
        Scan["Static Dependency Scanner (scanner.py)"]
        Detect["Malicious & Heuristic Detector (detector.py)"]
        Integ["SHA-256 Integrity Verifier (integrity.py)"]
        Vuln["OSV.dev Vulnerability Analyzer (vulnerability.py)"]
        PDF["PDF Report Generator (ReportLab)"]
    end

    subgraph AdvancedModules["Upgraded AI & Security Modules"]
        AI["Feature 1: AI Threat Prediction (ai_prediction.py)"]
        Anom["Feature 2: Manifest Anomaly Detection (anomaly_detection.py)"]
        Graph["Feature 3: Attack Chain Graph (attack_visualization.py)"]
        XAI["Feature 4: Explainable AI / SHAP (explainable_ai.py)"]
        Trust["Feature 5: Continuous Trust Scoring (trust_scoring.py)"]
        Inc["Feature 6: Automated Incident Response (incident_response.py)"]
    end

    Flask --> CoreModules
    Flask --> AdvancedModules

    DB[("SQLite Database (security_scans.db)")]
    Quarantine["Controlled Quarantine Storage (quarantine/)"]
    Dataset["Documented ML Dataset & Model (models/)"]

    CoreModules --> DB
    AdvancedModules --> DB
    AI --> Dataset
    Inc --> Quarantine
```

---

## 4. Data Flow Diagram (Upgraded Scan Pipeline)

```mermaid
flowchart LR
    U["User Uploads requirements.txt / package.json"] --> V["Validation + SHA-256 Hash"]
    V --> C["User Confirms Scan"]
    C --> P["Static Parser + Malicious DB + OSV.dev"]
    C --> H["Integrity & Scan History Comparison"]
    P & H --> AN["IsolationForest Anomaly Detector"]
    P & AN --> ML["RandomForest Threat Predictor"]
    ML --> SH["SHAP TreeExplainer (XAI)"]
    P & AN & ML --> TR["0-100 Continuous Trust Scorer"]
    P --> GR["NetworkX + Plotly Dependency Graph"]
    P & AN & ML --> IR["Safe Incident Response & Quarantine"]
    SH & TR & GR & IR --> DB[("SQLite Tables")]
    DB --> UI["Upgraded Security Dashboard & Feature Pages"]
```

---

## 5. Machine Learning & XAI Workflow

```mermaid
flowchart TB
    D["Documented Dataset (models/training_dataset.csv - 480 samples)"] --> F["11 Static & Behavioural Features"]
    F --> Split["Stratified 80/20 Train/Test Split"]
    Split --> RF["Scikit-learn RandomForestClassifier (120 trees, max_depth=8)"]
    RF --> Meta["Save Accuracy & Global Importances to SQLite model_metadata"]
    ScanDeps["Scanned Dependency Feature Vector"] --> RF
    RF --> Pred["Risk Level (Low/Medium/High/Critical) + Confidence %"]
    RF --> SHAP["shap.TreeExplainer"]
    ScanDeps --> SHAP
    SHAP --> Exp["Per-Feature SHAP Impacts + Matplotlib Chart + Plain-English Reasons"]
```

---

## 6. Database Schema (14 Tables)
Existing tables preserved without data loss:
- `users`, `uploaded_projects`, `scan_history`, `dependencies`, `scan_results`, `integrity_records`, `known_malicious_packages`

New relational tables added:
- `model_metadata`: Tracks RandomForest algorithm, version, dataset size, validation accuracy, and global feature importances.
- `threat_predictions`: Stores per-dependency ML predictions, risk level, confidence, feature vectors, SHAP values, and top XAI reasons.
- `anomaly_results`: Stores IsolationForest manifest-change anomaly scores, change types, and security warnings.
- `dependency_relationships`: Stores verified `Project -> Dependency` and registry-declared transitive edges.
- `trust_scores`: Stores historical 0–100 trust scores, categories, previous scores, deltas, and formula breakdowns.
- `incidents`: Stores automated security incidents, severity, quarantine copy path, workflow approval lock, and resolution status.
- `incident_history`: Full audit trail of automated and administrator review actions.

---

## 7. Testing Documentation
Run the full automated verification suite from the project root:
```bat
.\venv\Scripts\python.exe tests\test_system.py -v
```
Test coverage includes:
- Static parsing & duplicate detection (`requirements.txt` and `package.json`)
- Known malicious advisory vs. simulated test case vs. unverified heuristic separation
- Offline OSV.dev graceful fallback (`Not Completed`)
- SHA-256 baseline, verified unchanged, and modified hash mismatch lifecycle
- RandomForest threat prediction, SHAP explanations & Matplotlib PNG generation
- IsolationForest anomaly detection across multi-scan version jumps and manifest edits
- NetworkX + Plotly attack chain graph generation without fabricated paths
- 0–100 Trust Score calculation & category thresholds
- Safe automated incident creation, quarantine copy, administrator resolution workflow, and ReportLab PDF exports (scan report & incident report)

---

## 8. Advantages, Limitations & Future Enhancements

### Advantages
- Complete end-to-end static supply-chain defense combining deterministic signatures, live CVEs, ML risk prediction, SHAP explainability, manifest anomaly detection, interactive dependency graphs, trust scoring, and safe incident response.
- Zero execution of uploaded manifests or third-party install scripts.
- Preserves existing user data and scan records during database upgrades.

### Limitations
- **Training Dataset Scope**: The ML classifier uses a documented 480-sample synthetic + advisory-calibrated dataset; unverified ML predictions require human review.
- **Manifest-Only Behavioural Scope**: Anomaly detection compares dependency manifests across scans rather than monitoring live OS runtime syscalls or network traffic.
- **Transitive Graph Coverage**: In offline mode or for leaf packages, only direct manifest edges are available; lockfile parsing is recommended for complete transitive graphs.
- **Trust Score Interpretation**: A high trust score means no known static risk factors were triggered—it does not guarantee the absence of undiscovered zero-day threats.

### Future Enhancements
- Lockfile support (`package-lock.json`, `poetry.lock`, `requirements.lock`) for full transitive graph resolution.
- Continuous retraining pipeline from verified organizational feedback and resolved incidents.
- Role-based access control (Admin vs. Analyst) and CI/CD webhook integration.
