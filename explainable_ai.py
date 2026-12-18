"""
Feature 4: Explainable AI (XAI)

Explains RandomForest threat predictions using SHAP (TreeExplainer) and
global feature importances, producing human-readable reason lists as well
as Plotly interactive chart data and Matplotlib base64 visual explanations.
"""

import base64
import io
import os
from typing import Any, Dict, List, Tuple

from database import DATA_DIR

os.environ.setdefault("MPLCONFIGDIR", os.path.join(DATA_DIR, ".matplotlib_cache"))
os.makedirs(os.environ["MPLCONFIGDIR"], exist_ok=True)

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import shap

from ai_prediction import FEATURE_LABELS, FEATURE_NAMES


def _extract_class_shap_vector(
    shap_vals: Any, expected_vals: Any, sample_idx: int, class_idx: int, n_features: int
) -> Tuple[np.ndarray, float]:
    """
    Normalize SHAP outputs across different SHAP versions (list of 2D arrays vs 3D array).
    Returns (1D feature contribution array, scalar base value).
    """
    if isinstance(shap_vals, list):
        vec = np.asarray(shap_vals[class_idx][sample_idx], dtype=float).ravel()
        base = float(
            expected_vals[class_idx]
            if isinstance(expected_vals, (list, np.ndarray)) and len(expected_vals) > class_idx
            else 0.0
        )
        return vec[:n_features], base

    arr = np.asarray(shap_vals, dtype=float)
    if arr.ndim == 3:
        # Shape: (n_samples, n_features, n_classes)
        vec = arr[sample_idx, :, class_idx].ravel()
        exp_arr = np.asarray(expected_vals, dtype=float).ravel()
        base = float(exp_arr[class_idx]) if len(exp_arr) > class_idx else float(exp_arr[0])
        return vec[:n_features], base

    if arr.ndim == 2:
        vec = arr[sample_idx].ravel()
        exp_arr = np.asarray(expected_vals, dtype=float).ravel()
        base = float(exp_arr[0]) if len(exp_arr) > 0 else 0.0
        return vec[:n_features], base

    return np.zeros(n_features, dtype=float), 0.0


def _build_reason_sentence(feature_name: str, feature_val: float, shap_val: float) -> str:
    """Translate a feature value + SHAP contribution into a clear human explanation."""
    direction = "increases risk" if shap_val >= 0 else "reduces risk"
    impact = f"SHAP {shap_val:+.3f}"

    if feature_name == "known_malicious_match":
        if feature_val >= 1:
            return f"Known malicious package match in advisory database ({impact}, {direction})."
        return f"No match in known malicious package database ({impact}, {direction})."

    if feature_name == "vuln_severity_score":
        if feature_val >= 1:
            return f"Known vulnerability match (severity level {int(feature_val)}/4) ({impact}, {direction})."
        return f"No known CVE/OSV vulnerabilities recorded ({impact}, {direction})."

    if feature_name == "min_typosquat_dist":
        if 1 <= feature_val <= 2:
            return f"Package name closely resembles a popular library (edit distance {int(feature_val)}) ({impact}, {direction})."
        if feature_val == 0:
            return f"Matches an established popular package name ({impact}, {direction})."
        return f"Distinct package name (edit distance {int(feature_val)}) ({impact}, {direction})."

    if feature_name == "version_change_risk":
        if feature_val >= 2:
            return f"Unusual version change or unexpected manifest modification ({impact}, {direction})."
        if feature_val == 1:
            return f"Minor version or manifest update detected ({impact}, {direction})."
        return f"Consistent version pattern compared to history ({impact}, {direction})."

    if feature_name == "has_suspicious_keyword" and feature_val >= 1:
        return f"Suspicious security keyword present in package name ({impact}, {direction})."

    if feature_name == "has_homoglyph" and feature_val >= 1:
        return f"Mixed-case homoglyph pattern detected in package name ({impact}, {direction})."

    if feature_name == "is_url_or_directive" and feature_val >= 1:
        return f"Direct URL/VCS install bypasses standard registry verification ({impact}, {direction})."

    if feature_name == "is_unpinned":
        if feature_val >= 1:
            return f"Unpinned or non-exact version allows automatic drift ({impact}, {direction})."
        return f"Exact pinned version enforces deterministic installs ({impact}, {direction})."

    if feature_name == "is_outdated" and feature_val >= 1:
        return f"Outdated package release behind latest version ({impact}, {direction})."

    if feature_name == "is_duplicate" and feature_val >= 1:
        return f"Duplicate package declaration in manifest ({impact}, {direction})."

    label = FEATURE_LABELS.get(feature_name, feature_name)
    return f"{label} = {feature_val:g} ({impact}, {direction})."


def explain_predictions(
    model: Any,
    predictions: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Compute per-dependency SHAP explanations for a list of predictions from ai_prediction.
    Attaches `shap_values`, `base_value`, and `top_reasons` to each prediction dict.
    """
    if not predictions:
        return []

    X_df = pd.DataFrame(
        [p["feature_vector"] for p in predictions], columns=FEATURE_NAMES
    )

    try:
        explainer = shap.TreeExplainer(model)
        shap_vals = explainer.shap_values(X_df)
        expected_vals = explainer.expected_value
        used_shap = True
    except Exception:
        shap_vals = None
        expected_vals = 0.0
        used_shap = False

    explained: List[Dict[str, Any]] = []
    for idx, pred in enumerate(predictions):
        fvec = pred["feature_vector"]
        cls_idx = int(pred.get("predicted_class_index", 0))

        if used_shap and shap_vals is not None:
            vec, base_val = _extract_class_shap_vector(
                shap_vals, expected_vals, idx, cls_idx, len(FEATURE_NAMES)
            )
        else:
            # Safe fallback using global tree importances signed by feature activation
            importances = getattr(model, "feature_importances_", np.zeros(len(FEATURE_NAMES)))
            vec = np.array(
                [
                    float(importances[i]) * (1.0 if fvec[f] > 0 else -0.25)
                    for i, f in enumerate(FEATURE_NAMES)
                ]
            )
            base_val = 0.25

        shap_dict = {
            feat: round(float(vec[i]), 4) for i, feat in enumerate(FEATURE_NAMES)
        }

        # Sort features by positive contribution (or highest absolute magnitude)
        ranked = sorted(
            FEATURE_NAMES,
            key=lambda f: (shap_dict[f] > 0, abs(shap_dict[f])),
            reverse=True,
        )

        top_reasons: List[str] = []
        for feat in ranked[:4]:
            if abs(shap_dict[feat]) < 0.005 and len(top_reasons) >= 2:
                continue
            top_reasons.append(_build_reason_sentence(feat, fvec[feat], shap_dict[feat]))

        if not top_reasons:
            top_reasons.append("Prediction driven by baseline safe package distribution.")

        pred_copy = dict(pred)
        pred_copy["shap_values"] = shap_dict
        pred_copy["base_value"] = round(float(base_val), 4)
        pred_copy["top_reasons"] = top_reasons
        pred_copy["xai_method"] = "SHAP TreeExplainer" if used_shap else "Feature Importance Attribution"
        explained.append(pred_copy)

    return explained


def generate_shap_bar_chart_base64(
    package_name: str, shap_values: Dict[str, float], risk_level: str
) -> str:
    """
    Generate a dark-themed Matplotlib horizontal bar chart of SHAP feature contributions
    for a single dependency and return it as a base64 PNG data URI.
    """
    items = sorted(shap_values.items(), key=lambda kv: abs(kv[1]), reverse=True)[:8]
    items.reverse()

    labels = [FEATURE_LABELS.get(k, k) for k, _ in items]
    values = [v for _, v in items]
    colors_bar = ["#ef4444" if v >= 0 else "#10b981" for v in values]

    fig, ax = plt.subplots(figsize=(6.4, 3.2), dpi=120)
    fig.patch.set_facecolor("#131c2e")
    ax.set_facecolor("#0b1120")

    ax.barh(labels, values, color=colors_bar, edgecolor="#1f2d45", height=0.6)
    ax.axvline(0, color="#64748b", linewidth=1.0, linestyle="--")
    ax.set_title(
        f"SHAP Feature Impact — {package_name} (Predicted: {risk_level})",
        color="#f1f5f9",
        fontsize=10,
        fontweight="bold",
        pad=10,
    )
    ax.set_xlabel("SHAP Contribution (+ increases predicted risk class)", color="#94a3b8", fontsize=8.5)
    ax.tick_params(colors="#cbd5e1", labelsize=8)
    for spine in ax.spines.values():
        spine.set_color("#1f2d45")

    plt.tight_layout()
    buf = io.BytesIO()
    fig.savefig(buf, format="png", facecolor=fig.get_facecolor())
    plt.close(fig)
    buf.seek(0)
    encoded = base64.b64encode(buf.read()).decode("ascii")
    return f"data:image/png;base64,{encoded}"
