"""
agent/decision_engine.py

Enterprise Decision Engine for Fileless-XDR:
- Fault-tolerant ML model loading
- Real-time inference with StandardScaler
- Rule + ML score fusion with configurable weights
- MITRE ATT&CK technique mapping
- Explainable verdict with feature contribution analysis
"""

import os
import json
import logging
import joblib
import numpy as np
from typing import Dict, Optional
from pathlib import Path

logger = logging.getLogger("decision_engine")

ROOT = Path(__file__).resolve().parent.parent
MODEL_DIR = ROOT / "models"
DATASET_DIR = ROOT / "dataset"

MODEL_PATH = MODEL_DIR / "behavior_model.pkl"
SCALER_PATH = MODEL_DIR / "scaler.pkl"
FEATURE_MAP_PATH = DATASET_DIR / "feature_map.json"
IMPORTANCE_PATH = MODEL_DIR / "feature_importance.json"

# =====================================================================
# MITRE ATT&CK MAPPING
# =====================================================================

MITRE_MAPPING = {
    "encoded_powershell":       {"technique": "T1059.001", "tactic": "Execution",          "name": "PowerShell Encoded Command"},
    "lolbins_abuse":            {"technique": "T1218",     "tactic": "Defense Evasion",    "name": "System Binary Proxy Execution"},
    "network_loader":           {"technique": "T1105",     "tactic": "Command & Control",  "name": "Ingress Tool Transfer"},
    "wmi_execution":            {"technique": "T1047",     "tactic": "Execution",          "name": "WMI Execution"},
    "persistence_attempt":      {"technique": "T1547.001", "tactic": "Persistence",        "name": "Registry Run Keys / Startup Folder"},
    "scripted_download":        {"technique": "T1059.005", "tactic": "Execution",          "name": "Visual Basic Script Execution"},
    "fileless_memory_execution":{"technique": "T1055.012", "tactic": "Defense Evasion",    "name": "Process Hollowing"},
    "process_injection":        {"technique": "T1055",     "tactic": "Defense Evasion",    "name": "Process Injection"},
    "dll_injection":            {"technique": "T1055.001", "tactic": "Defense Evasion",    "name": "DLL Injection"},
    "privilege_escalation":     {"technique": "T1548",     "tactic": "Privilege Escalation","name": "Abuse Elevation Control"},
    "ptrace_abuse":             {"technique": "T1055.008", "tactic": "Defense Evasion",    "name": "Ptrace System Calls"},
    "memfd_create_exec":        {"technique": "T1620",     "tactic": "Defense Evasion",    "name": "Reflective Code Loading"},
    "setuid_abuse":             {"technique": "T1548.001", "tactic": "Privilege Escalation","name": "Setuid and Setgid"},
    "sudo_abuse":               {"technique": "T1548.003", "tactic": "Privilege Escalation","name": "Sudo and Sudo Caching"},
    "lateral_movement":         {"technique": "T1021",     "tactic": "Lateral Movement",   "name": "Remote Services"},
    "data_exfiltration":        {"technique": "T1041",     "tactic": "Exfiltration",       "name": "Exfiltration Over C2"},
    "crontab_persistence":      {"technique": "T1053.003", "tactic": "Persistence",        "name": "Cron Job"},
    "ml_behavioral_anomaly":    {"technique": "T1204",     "tactic": "Execution",          "name": "ML-Detected Behavioral Anomaly"},
}

# =====================================================================
# FAULT-TOLERANT MODEL LOADING
# =====================================================================

MODEL = None
SCALER = None
FEATURE_MAP = None
FEATURE_IMPORTANCE = None

def _load_model():
    """Load model, scaler, and feature map with graceful fallback."""
    global MODEL, SCALER, FEATURE_MAP, FEATURE_IMPORTANCE

    try:
        if MODEL_PATH.exists():
            MODEL = joblib.load(str(MODEL_PATH))
            logger.info("ML model loaded: %s", MODEL_PATH)
        else:
            logger.warning("ML model not found: %s — running in rules-only mode", MODEL_PATH)
    except Exception as e:
        logger.error("Failed to load ML model: %s", e)
        MODEL = None

    try:
        if SCALER_PATH.exists():
            SCALER = joblib.load(str(SCALER_PATH))
            logger.info("Scaler loaded: %s", SCALER_PATH)
        else:
            logger.warning("Scaler not found — ML inference will skip scaling")
    except Exception as e:
        logger.error("Failed to load scaler: %s", e)
        SCALER = None

    try:
        if FEATURE_MAP_PATH.exists():
            with open(FEATURE_MAP_PATH, "r") as f:
                FEATURE_MAP = json.load(f)
        else:
            FEATURE_MAP = None
    except Exception:
        FEATURE_MAP = None

    try:
        if IMPORTANCE_PATH.exists():
            with open(IMPORTANCE_PATH, "r") as f:
                FEATURE_IMPORTANCE = json.load(f)
    except Exception:
        FEATURE_IMPORTANCE = None


# Load on import
_load_model()


# =====================================================================
# FEATURE EXTRACTION (mirrors feature_extractor.py)
# =====================================================================

def _extract_features_for_inference(evt: Dict) -> Optional[np.ndarray]:
    """
    Extract feature vector from a live event for ML inference.
    Uses the same logic as feature_extractor.py.
    """
    try:
        from agent.ml.feature_extractor import extract_features
        return extract_features(evt).reshape(1, -1)
    except Exception as e:
        logger.error("Feature extraction failed: %s", e)
        return None


# =====================================================================
# ML INFERENCE
# =====================================================================

def ml_infer(evt: Dict) -> Dict:
    """
    Perform ML inference on a single event.
    Returns explainable output with probability, prediction, and
    top contributing features.
    """
    if MODEL is None:
        return {
            "ml_available": False,
            "ml_malicious": False,
            "ml_probability": 0.0,
            "ml_score": 0,
            "ml_explanation": "ML model not loaded",
        }

    X = _extract_features_for_inference(evt)
    if X is None:
        return {
            "ml_available": False,
            "ml_malicious": False,
            "ml_probability": 0.0,
            "ml_score": 0,
            "ml_explanation": "Feature extraction failed",
        }

    try:
        if SCALER is not None:
            X_scaled = SCALER.transform(X)
        else:
            X_scaled = X

        prob = float(MODEL.predict_proba(X_scaled)[0][1])
        pred = int(prob >= 0.5)

        # Build explanation from feature importance
        explanation = _build_explanation(X[0], prob)

        return {
            "ml_available": True,
            "ml_malicious": bool(pred),
            "ml_probability": round(prob, 4),
            "ml_score": int(prob * 10),
            "ml_explanation": explanation,
        }
    except Exception as e:
        logger.error("ML inference error: %s", e)
        return {
            "ml_available": False,
            "ml_malicious": False,
            "ml_probability": 0.0,
            "ml_score": 0,
            "ml_explanation": f"Inference error: {e}",
        }


def _build_explanation(features: np.ndarray, prob: float) -> str:
    """Build human-readable explanation of ML prediction."""
    if FEATURE_MAP is None or FEATURE_IMPORTANCE is None:
        return f"ML probability: {prob:.2%}"

    # Get feature names sorted by index
    names = sorted(FEATURE_MAP.keys(), key=lambda k: FEATURE_MAP[k])

    # Find top contributing features (importance * feature value)
    contributions = []
    for i, name in enumerate(names):
        if i < len(features) and features[i] > 0:
            imp = FEATURE_IMPORTANCE.get(name, 0)
            contributions.append((name, float(features[i]), imp))

    contributions.sort(key=lambda x: x[2], reverse=True)
    top = contributions[:5]

    if not top:
        return f"ML probability: {prob:.2%} — no significant features"

    parts = [f"ML probability: {prob:.2%}"]
    parts.append("Top signals: " + ", ".join(
        f"{name}={val:.1f}" for name, val, _ in top
    ))
    return " | ".join(parts)


# =====================================================================
# SCORE FUSION
# =====================================================================

def fuse_scores(
    rule_score: int,
    ml_result: Dict,
    rule_weight: float = 0.4,
    ml_weight: float = 0.6,
) -> Dict:
    """
    Fuse rule-based score with ML score using configurable weights.
    Returns unified verdict with MITRE ATT&CK context.
    """
    ml_score = ml_result.get("ml_score", 0)
    ml_prob = ml_result.get("ml_probability", 0.0)

    # Weighted fusion
    final_score = int(rule_score * rule_weight + ml_score * ml_weight * 2.5)

    # Override: if ML is very confident, ensure minimum score
    if ml_prob >= 0.9 and final_score < 12:
        final_score = max(final_score, 12)

    # Determine verdict
    if final_score >= 20:
        verdict = "critical"
    elif final_score >= 14:
        verdict = "high"
    elif final_score >= 8:
        verdict = "medium"
    elif final_score >= 4:
        verdict = "low"
    else:
        verdict = "info"

    return {
        "final_score": final_score,
        "verdict": verdict,
        "rule_score": rule_score,
        "ml_score": ml_score,
        "ml_probability": ml_prob,
        "fusion_weights": {"rule": rule_weight, "ml": ml_weight},
    }


# =====================================================================
# MITRE ATT&CK ENRICHMENT
# =====================================================================

def get_mitre_techniques(reasons: list) -> list:
    """Map detection reasons to MITRE ATT&CK techniques."""
    techniques = []
    seen = set()
    for reason in reasons:
        if reason in MITRE_MAPPING and reason not in seen:
            techniques.append(MITRE_MAPPING[reason])
            seen.add(reason)
    return techniques


def enrich_alert(alert: Dict) -> Dict:
    """Add MITRE ATT&CK context to an alert."""
    reasons = alert.get("reasons", [])
    techniques = get_mitre_techniques(reasons)

    alert["mitre_attack"] = techniques
    alert["mitre_tactics"] = list(set(t["tactic"] for t in techniques))
    alert["mitre_techniques"] = [t["technique"] for t in techniques]

    return alert
