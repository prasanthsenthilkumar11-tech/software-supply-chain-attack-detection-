"""
Feature 1: AI-Based Threat Prediction

Trains and runs a Scikit-learn RandomForestClassifier on a documented
supply-chain feature dataset (saved to models/training_dataset.csv) to
predict dependency risk levels (Low, Medium, High, Critical) with
confidence scores and transparent explanations.

IMPORTANT: Unverified ML predictions are explicitly labeled as potential
risks and are never presented as confirmed attacks without corroborating
advisory/CVE evidence.
"""

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split

from database import DATA_DIR, get_db_connection
from detector import (
    POPULAR_NPM_PACKAGES,
    POPULAR_PYPI_PACKAGES,
    SUSPICIOUS_NAME_KEYWORDS,
    _damerau_levenshtein_distance,
)
from scanner import canonicalize_name

MODELS_DIR = os.path.join(DATA_DIR, "models")
DATASET_PATH = os.path.join(MODELS_DIR, "training_dataset.csv")
MODEL_PATH = os.path.join(MODELS_DIR, "threat_rf_model.joblib")

MODEL_NAME = "RandomForestThreatClassifier"
MODEL_VERSION = "1.0.0"

FEATURE_NAMES = [
    "name_length",
    "min_typosquat_dist",
    "has_suspicious_keyword",
    "has_homoglyph",
    "is_unpinned",
    "is_url_or_directive",
    "is_outdated",
    "is_duplicate",
    "known_malicious_match",
    "vuln_severity_score",
    "version_change_risk",
]

FEATURE_LABELS = {
    "name_length": "Package Name Length",
    "min_typosquat_dist": "Typosquatting Edit Distance",
    "has_suspicious_keyword": "Suspicious Keyword in Name",
    "has_homoglyph": "Mixed-Case Homoglyph Pattern",
    "is_unpinned": "Unpinned / Wildcard Version",
    "is_url_or_directive": "Direct URL / VCS / Directive",
    "is_outdated": "Outdated Package Version",
    "is_duplicate": "Duplicate Dependency Declaration",
    "known_malicious_match": "Known Malicious Database Match",
    "vuln_severity_score": "Known Vulnerability Severity (0-4)",
    "version_change_risk": "Version Change / Jump Risk (0-2)",
}

RISK_LABELS = ["Low", "Medium", "High", "Critical"]
SEVERITY_TO_SCORE = {"None": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}

DATASET_DESCRIPTION = (
    "Documented synthetic + advisory-calibrated supply-chain security dataset "
    "(480 labeled dependency feature vectors covering benign pinned packages, "
    "unpinned/outdated packages, typosquatting patterns, CVEs by severity, "
    "unexpected version jumps, and known malicious releases)."
)


def _generate_documented_dataset(csv_path: str = DATASET_PATH) -> pd.DataFrame:
    """
    Create a reproducible, documented training dataset covering 4 risk classes:
    0 = Low, 1 = Medium, 2 = High, 3 = Critical.
    """
    os.makedirs(os.path.dirname(csv_path), exist_ok=True)
    rng = np.random.default_rng(42)
    rows: List[Dict[str, Any]] = []

    # Class 0: Low Risk (140 samples) — pinned, clean, normal packages
    for _ in range(140):
        rows.append(
            {
                "name_length": int(rng.integers(4, 18)),
                "min_typosquat_dist": int(rng.choice([0, 0, 0, 4, 5, 6, 7])),
                "has_suspicious_keyword": 0,
                "has_homoglyph": 0,
                "is_unpinned": 0,
                "is_url_or_directive": 0,
                "is_outdated": int(rng.choice([0, 0, 0, 1])),
                "is_duplicate": 0,
                "known_malicious_match": 0,
                "vuln_severity_score": 0,
                "version_change_risk": int(rng.choice([0, 0, 0, 1])),
                "risk_label": 0,
            }
        )

    # Class 1: Medium Risk (120 samples) — unpinned, duplicate, outdated + low/med vuln, minor jump
    for _ in range(120):
        pattern = int(rng.integers(0, 3))
        rows.append(
            {
                "name_length": int(rng.integers(5, 22)),
                "min_typosquat_dist": int(rng.choice([3, 4, 5, 6])),
                "has_suspicious_keyword": 0,
                "has_homoglyph": 0,
                "is_unpinned": 1 if pattern == 0 else int(rng.choice([0, 1])),
                "is_url_or_directive": 0,
                "is_outdated": 1 if pattern in (0, 1) else int(rng.choice([0, 1])),
                "is_duplicate": 1 if pattern == 1 else int(rng.choice([0, 1])),
                "known_malicious_match": 0,
                "vuln_severity_score": int(rng.choice([1, 2])) if pattern == 2 else 0,
                "version_change_risk": 1 if pattern == 1 else int(rng.choice([0, 1])),
                "risk_label": 1,
            }
        )

    # Class 2: High Risk (110 samples) — typosquatting proximity, URL installs, high CVEs, major jumps
    for _ in range(110):
        pattern = int(rng.integers(0, 4))
        rows.append(
            {
                "name_length": int(rng.integers(5, 24)),
                "min_typosquat_dist": 1 if pattern == 0 else int(rng.choice([1, 2, 4, 6])),
                "has_suspicious_keyword": 1 if pattern == 3 else 0,
                "has_homoglyph": 1 if pattern == 0 and rng.random() < 0.4 else 0,
                "is_unpinned": int(rng.choice([0, 1])),
                "is_url_or_directive": 1 if pattern == 1 else 0,
                "is_outdated": int(rng.choice([0, 1])),
                "is_duplicate": int(rng.choice([0, 1])),
                "known_malicious_match": 0,
                "vuln_severity_score": 3 if pattern == 2 else int(rng.choice([0, 2, 3])),
                "version_change_risk": 2 if pattern in (1, 3) else int(rng.choice([1, 2])),
                "risk_label": 2,
            }
        )

    # Class 3: Critical Risk (110 samples) — known malicious or critical CVE + anomalies
    for _ in range(110):
        is_mal = int(rng.choice([0, 1, 1]))
        rows.append(
            {
                "name_length": int(rng.integers(3, 26)),
                "min_typosquat_dist": int(rng.choice([1, 2, 4, 5])) if is_mal else int(rng.choice([0, 4, 5])),
                "has_suspicious_keyword": 1 if (is_mal and rng.random() < 0.45) else 0,
                "has_homoglyph": 1 if (is_mal and rng.random() < 0.35) else 0,
                "is_unpinned": int(rng.choice([0, 1])),
                "is_url_or_directive": int(rng.choice([0, 0, 1])),
                "is_outdated": int(rng.choice([0, 1])),
                "is_duplicate": int(rng.choice([0, 1])),
                "known_malicious_match": is_mal,
                "vuln_severity_score": 4 if not is_mal else int(rng.choice([0, 3, 4])),
                "version_change_risk": int(rng.choice([0, 1, 2])),
                "risk_label": 3,
            }
        )

    df = pd.DataFrame(rows)
    df.to_csv(csv_path, index=False)
    return df


def _save_model_metadata(
    accuracy: float,
    dataset_size: int,
    feature_importances: Dict[str, float],
    db_path: Optional[str] = None,
) -> None:
    """Persist trained model metadata and global feature importances in SQLite."""
    conn = get_db_connection(db_path)
    try:
        conn.execute(
            """
            INSERT INTO model_metadata
            (model_name, algorithm, version, dataset_description, dataset_size,
             training_accuracy, feature_names_json, feature_importances_json, trained_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
            ON CONFLICT(model_name) DO UPDATE SET
                algorithm = excluded.algorithm,
                version = excluded.version,
                dataset_description = excluded.dataset_description,
                dataset_size = excluded.dataset_size,
                training_accuracy = excluded.training_accuracy,
                feature_names_json = excluded.feature_names_json,
                feature_importances_json = excluded.feature_importances_json,
                trained_at = datetime('now');
            """,
            (
                MODEL_NAME,
                "RandomForestClassifier (n_estimators=120, max_depth=8)",
                MODEL_VERSION,
                DATASET_DESCRIPTION,
                dataset_size,
                round(float(accuracy) * 100.0, 2),
                json.dumps(FEATURE_NAMES),
                json.dumps(feature_importances),
            ),
        )
        conn.commit()
    finally:
        conn.close()


def ensure_model_ready(
    force_retrain: bool = False, db_path: Optional[str] = None
) -> Tuple[RandomForestClassifier, Dict[str, Any]]:
    """
    Load the trained RandomForestClassifier or train it from the documented dataset.
    Returns (model, metadata_dict).
    """
    os.makedirs(MODELS_DIR, exist_ok=True)
    if not os.path.exists(DATASET_PATH) or force_retrain:
        df = _generate_documented_dataset(DATASET_PATH)
    else:
        df = pd.read_csv(DATASET_PATH)

    if os.path.exists(MODEL_PATH) and not force_retrain:
        try:
            bundle = joblib.load(MODEL_PATH)
            model = bundle["model"]
            meta = bundle["metadata"]
            _save_model_metadata(
                meta["accuracy"],
                meta["dataset_size"],
                meta["feature_importances"],
                db_path=db_path,
            )
            return model, meta
        except Exception:
            pass

    X = df[FEATURE_NAMES]
    y = df["risk_label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    model = RandomForestClassifier(
        n_estimators=120,
        max_depth=8,
        min_samples_leaf=2,
        random_state=42,
    )
    model.fit(X_train, y_train)
    preds = model.predict(X_test)
    acc = accuracy_score(y_test, preds)

    importances = {
        feat: round(float(imp), 4)
        for feat, imp in zip(FEATURE_NAMES, model.feature_importances_)
    }
    meta = {
        "model_name": MODEL_NAME,
        "version": MODEL_VERSION,
        "accuracy": float(acc),
        "dataset_size": int(len(df)),
        "feature_importances": importances,
        "dataset_path": DATASET_PATH,
    }
    joblib.dump({"model": model, "metadata": meta}, MODEL_PATH)
    _save_model_metadata(acc, len(df), importances, db_path=db_path)
    return model, meta


def _min_typosquat_distance(package_name: str, ecosystem: str) -> int:
    """Return 0 if exact popular match, else minimum edit distance (capped at 10)."""
    popular_list = POPULAR_PYPI_PACKAGES if ecosystem == "pypi" else POPULAR_NPM_PACKAGES
    canon_input = canonicalize_name(package_name, ecosystem)
    if not canon_input:
        return 10

    for pop in popular_list:
        if canon_input == canonicalize_name(pop, ecosystem):
            return 0

    best = 10
    for pop in popular_list:
        dist = _damerau_levenshtein_distance(canon_input, canonicalize_name(pop, ecosystem))
        if dist < best:
            best = dist
    return min(best, 10)


def extract_dependency_features(
    dep: Dict[str, Any],
    mal_info: Dict[str, Any],
    vuln_info: Dict[str, Any],
    version_change_risk: int = 0,
) -> Dict[str, float]:
    """Extract the 11 numeric ML features for a single dependency."""
    pkg_name = str(dep.get("package_name", ""))
    ecosystem = str(dep.get("ecosystem", "pypi"))
    declared_version = str(dep.get("declared_version", ""))
    lower_pkg = pkg_name.lower()

    has_kw = int(any(kw in lower_pkg for kw in SUSPICIOUS_NAME_KEYWORDS))
    has_homoglyph = int(bool(re.search(r"[a-z]I[a-z]", pkg_name)))
    is_unpinned = int(declared_version in ("Unpinned", "*") or not dep.get("normalized_version"))
    is_url = int(bool(dep.get("is_url_or_directive")))
    is_outdated = int(dep.get("is_outdated") is True)
    is_duplicate = int(bool(dep.get("is_duplicate")))
    known_mal = int(mal_info.get("match_type") == "Known Malicious")
    vuln_score = SEVERITY_TO_SCORE.get(str(vuln_info.get("highest_severity", "None")), 0)

    return {
        "name_length": float(len(pkg_name)),
        "min_typosquat_dist": float(_min_typosquat_distance(pkg_name, ecosystem)),
        "has_suspicious_keyword": float(has_kw),
        "has_homoglyph": float(has_homoglyph),
        "is_unpinned": float(is_unpinned),
        "is_url_or_directive": float(is_url),
        "is_outdated": float(is_outdated),
        "is_duplicate": float(is_duplicate),
        "known_malicious_match": float(known_mal),
        "vuln_severity_score": float(vuln_score),
        "version_change_risk": float(max(0, min(2, int(version_change_risk)))),
    }


def predict_dependency_threats(
    dependencies: List[Dict[str, Any]],
    malicious_findings: List[Dict[str, Any]],
    vuln_results_by_index: Dict[int, Dict[str, Any]],
    version_change_risks: Optional[List[int]] = None,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Run RandomForest threat prediction for all dependencies in a scan.
    Returns predictions list + model metadata.
    """
    model, meta = ensure_model_ready(db_path=db_path)
    feature_rows: List[Dict[str, float]] = []

    for idx, dep in enumerate(dependencies):
        mal_info = malicious_findings[idx]
        vuln_info = vuln_results_by_index.get(
            idx, {"highest_severity": "None", "vuln_count": 0}
        )
        v_risk = version_change_risks[idx] if version_change_risks else 0
        feature_rows.append(
            extract_dependency_features(dep, mal_info, vuln_info, version_change_risk=v_risk)
        )

    if not feature_rows:
        return {"predictions": [], "model_metadata": meta, "model": model}

    X_df = pd.DataFrame(feature_rows, columns=FEATURE_NAMES)
    probs = model.predict_proba(X_df)
    pred_classes = model.predict(X_df)

    predictions: List[Dict[str, Any]] = []
    for idx, dep in enumerate(dependencies):
        cls_idx = int(pred_classes[idx])
        risk_level = RISK_LABELS[cls_idx]
        confidence = round(float(np.max(probs[idx])) * 100.0, 1)
        fvec = feature_rows[idx]

        corroborated = (
            fvec["known_malicious_match"] > 0 or fvec["vuln_severity_score"] >= 3
        )
        is_unverified = not corroborated

        if risk_level in ("Critical", "High") and corroborated:
            threat_prediction = "High-Risk Threat (Corroborated by Advisory/CVE)"
        elif risk_level in ("Critical", "High", "Medium"):
            threat_prediction = "Potential Supply Chain Risk (Unverified ML Prediction)"
        else:
            threat_prediction = "Low Risk (Normal Dependency Pattern)"

        reasons = []
        if fvec["known_malicious_match"] > 0:
            reasons.append("Matched known malicious package signature")
        if fvec["vuln_severity_score"] > 0:
            reasons.append(f"Known vulnerability severity score ({int(fvec['vuln_severity_score'])}/4)")
        if 1 <= fvec["min_typosquat_dist"] <= 2:
            reasons.append(f"Close typosquatting similarity (distance {int(fvec['min_typosquat_dist'])})")
        if fvec["has_suspicious_keyword"] > 0:
            reasons.append("Suspicious naming keyword detected")
        if fvec["has_homoglyph"] > 0:
            reasons.append("Homoglyph pattern detected in package name")
        if fvec["is_url_or_directive"] > 0:
            reasons.append("Direct URL or VCS reference bypasses official registry")
        if fvec["version_change_risk"] >= 2:
            reasons.append("Unexpected major version jump or manifest shift")
        if fvec["is_unpinned"] > 0:
            reasons.append("Unpinned or wildcard version specifier")
        if fvec["is_outdated"] > 0:
            reasons.append("Outdated release compared to latest registry version")
        if fvec["is_duplicate"] > 0:
            reasons.append("Duplicate dependency declaration")

        if not reasons:
            reasons.append("Standard pinned package with no anomalous static indicators")

        explanation = "; ".join(reasons) + "."
        if is_unverified and risk_level != "Low":
            explanation += " Note: Unverified ML risk indicator—manual verification recommended."

        predictions.append(
            {
                "package_name": dep["package_name"],
                "version": dep["declared_version"],
                "predicted_class_index": cls_idx,
                "risk_level": risk_level,
                "threat_prediction": threat_prediction,
                "confidence_score": confidence,
                "prediction_explanation": explanation,
                "is_unverified_prediction": is_unverified,
                "feature_vector": fvec,
                "class_probabilities": {
                    RISK_LABELS[i]: round(float(probs[idx][i]) * 100.0, 1)
                    for i in range(len(RISK_LABELS))
                },
            }
        )

    return {"predictions": predictions, "model_metadata": meta, "model": model}


def get_model_metadata(db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Fetch stored ML model metadata from SQLite."""
    ensure_model_ready(db_path=db_path)
    conn = get_db_connection(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM model_metadata WHERE model_name = ?;", (MODEL_NAME,)
        ).fetchone()
        if not row:
            return None
        info = dict(row)
        info["feature_names"] = json.loads(info.get("feature_names_json") or "[]")
        info["feature_importances"] = json.loads(
            info.get("feature_importances_json") or "{}"
        )
        return info
    finally:
        conn.close()
