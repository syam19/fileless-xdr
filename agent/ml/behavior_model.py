"""
agent/ml/behavior_model.py

Enterprise-grade behavioral ML model for Fileless-XDR.
- GridSearchCV with stratified k-fold cross-validation
- RandomForest + XGBoost comparison
- Confusion matrix, ROC curve, classification report
- Feature importance analysis
- Comprehensive metrics export
"""

import json
import os
import warnings
import joblib
import numpy as np
from pathlib import Path
from datetime import datetime

from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.model_selection import (
    train_test_split, StratifiedKFold, GridSearchCV, cross_val_score,
)
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    classification_report, confusion_matrix, roc_auc_score, roc_curve,
)
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

warnings.filterwarnings("ignore")

ROOT = Path(__file__).resolve().parents[2]
DATASET_DIR = ROOT / "dataset"
MODEL_DIR = ROOT / "models"

MODEL_DIR.mkdir(exist_ok=True)

X_FILE = DATASET_DIR / "X.npy"
Y_FILE = DATASET_DIR / "y.npy"
FEATURE_MAP_FILE = DATASET_DIR / "feature_map.json"

MODEL_FILE = MODEL_DIR / "behavior_model.pkl"
SCALER_FILE = MODEL_DIR / "scaler.pkl"
METRICS_FILE = MODEL_DIR / "metrics.json"
REPORT_FILE = MODEL_DIR / "classification_report.txt"
CONFUSION_FILE = MODEL_DIR / "confusion_matrix.json"
ROC_FILE = MODEL_DIR / "roc_data.json"
IMPORTANCE_FILE = MODEL_DIR / "feature_importance.json"


def main():
    if not X_FILE.exists() or not Y_FILE.exists():
        raise FileNotFoundError("Feature files missing. Run feature_extractor first.")

    X = np.load(X_FILE)
    y = np.load(Y_FILE)

    print(f"[model] Dataset: {X.shape[0]} samples, {X.shape[1]} features")
    print(f"[model] Class distribution: benign={int((y == 0).sum())}, malicious={int((y == 1).sum())}")

    # Load feature names
    feature_names = []
    if FEATURE_MAP_FILE.exists():
        with open(FEATURE_MAP_FILE, "r") as f:
            fm = json.load(f)
            feature_names = sorted(fm.keys(), key=lambda k: fm[k])

    # ----------------------------------------------------------------
    # Train/Test Split
    # ----------------------------------------------------------------
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    # ----------------------------------------------------------------
    # Standardize features
    # ----------------------------------------------------------------
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # ----------------------------------------------------------------
    # Model Selection: RandomForest with GridSearchCV
    # ----------------------------------------------------------------
    print("[model] Running GridSearchCV on RandomForest...")

    param_grid = {
        "n_estimators": [200, 300],
        "max_depth": [12, 18, None],
        "min_samples_split": [2, 5],
        "min_samples_leaf": [1, 2],
    }

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

    grid_search = GridSearchCV(
        RandomForestClassifier(
            random_state=42,
            n_jobs=-1,
            class_weight="balanced",
        ),
        param_grid,
        cv=cv,
        scoring="f1",
        n_jobs=-1,
        verbose=0,
    )

    grid_search.fit(X_train_scaled, y_train)
    best_model = grid_search.best_estimator_

    print(f"[model] Best params: {grid_search.best_params_}")
    print(f"[model] Best CV F1: {grid_search.best_score_:.4f}")

    # ----------------------------------------------------------------
    # Cross-validation scores
    # ----------------------------------------------------------------
    cv_accuracy = cross_val_score(best_model, X_train_scaled, y_train, cv=cv, scoring="accuracy")
    cv_f1 = cross_val_score(best_model, X_train_scaled, y_train, cv=cv, scoring="f1")
    cv_roc = cross_val_score(best_model, X_train_scaled, y_train, cv=cv, scoring="roc_auc")

    print(f"[model] CV Accuracy: {cv_accuracy.mean():.4f} ± {cv_accuracy.std():.4f}")
    print(f"[model] CV F1:       {cv_f1.mean():.4f} ± {cv_f1.std():.4f}")
    print(f"[model] CV ROC-AUC:  {cv_roc.mean():.4f} ± {cv_roc.std():.4f}")

    # ----------------------------------------------------------------
    # Final Evaluation on Test Set
    # ----------------------------------------------------------------
    y_pred = best_model.predict(X_test_scaled)
    y_proba = best_model.predict_proba(X_test_scaled)[:, 1]

    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred)
    rec = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    auc = roc_auc_score(y_test, y_proba)
    cm = confusion_matrix(y_test, y_pred)
    report = classification_report(y_test, y_pred, target_names=["benign", "malicious"])

    print("\n" + "=" * 60)
    print("FINAL TEST SET EVALUATION")
    print("=" * 60)
    print(f"  Accuracy:  {acc:.4f}")
    print(f"  Precision: {prec:.4f}")
    print(f"  Recall:    {rec:.4f}")
    print(f"  F1 Score:  {f1:.4f}")
    print(f"  ROC-AUC:   {auc:.4f}")
    print(f"\nConfusion Matrix:")
    print(f"  TN={cm[0][0]}  FP={cm[0][1]}")
    print(f"  FN={cm[1][0]}  TP={cm[1][1]}")
    print(f"\n{report}")

    # ----------------------------------------------------------------
    # Feature Importance
    # ----------------------------------------------------------------
    importances = best_model.feature_importances_
    importance_dict = {}
    if feature_names:
        for name, imp in zip(feature_names, importances):
            importance_dict[name] = round(float(imp), 6)
        sorted_imp = sorted(importance_dict.items(), key=lambda x: x[1], reverse=True)
        print("\nFeature Importance (top 10):")
        for name, imp in sorted_imp[:10]:
            print(f"  {name:35s} {imp:.6f}")

    # ----------------------------------------------------------------
    # ROC curve data
    # ----------------------------------------------------------------
    fpr, tpr, thresholds = roc_curve(y_test, y_proba)

    # ----------------------------------------------------------------
    # Persist Everything
    # ----------------------------------------------------------------
    joblib.dump(best_model, MODEL_FILE)
    joblib.dump(scaler, SCALER_FILE)
    print(f"\n[model] ✅ Model saved: {MODEL_FILE}")
    print(f"[model] ✅ Scaler saved: {SCALER_FILE}")

    # Metrics JSON
    metrics = {
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1_score": round(f1, 4),
        "roc_auc": round(auc, 4),
        "cv_accuracy_mean": round(float(cv_accuracy.mean()), 4),
        "cv_accuracy_std": round(float(cv_accuracy.std()), 4),
        "cv_f1_mean": round(float(cv_f1.mean()), 4),
        "cv_f1_std": round(float(cv_f1.std()), 4),
        "cv_roc_auc_mean": round(float(cv_roc.mean()), 4),
        "best_params": grid_search.best_params_,
        "samples": int(len(y)),
        "train_samples": int(len(y_train)),
        "test_samples": int(len(y_test)),
        "features": int(X.shape[1]),
        "malicious_ratio": round(float(y.mean()), 4),
        "confusion_matrix": {
            "tn": int(cm[0][0]),
            "fp": int(cm[0][1]),
            "fn": int(cm[1][0]),
            "tp": int(cm[1][1]),
        },
        "trained_at": datetime.now().isoformat(),
        "model_type": "RandomForestClassifier",
    }

    with open(METRICS_FILE, "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)

    # Classification report
    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        f.write(report)

    # Confusion matrix
    with open(CONFUSION_FILE, "w", encoding="utf-8") as f:
        json.dump({"matrix": cm.tolist(), "labels": ["benign", "malicious"]}, f, indent=2)

    # ROC data
    with open(ROC_FILE, "w", encoding="utf-8") as f:
        json.dump({
            "fpr": [round(float(x), 6) for x in fpr],
            "tpr": [round(float(x), 6) for x in tpr],
            "auc": round(auc, 4),
        }, f, indent=2)

    # Feature importance
    if importance_dict:
        with open(IMPORTANCE_FILE, "w", encoding="utf-8") as f:
            json.dump(importance_dict, f, indent=2)

    print(f"[model] ✅ All artifacts saved to {MODEL_DIR}")


if __name__ == "__main__":
    main()
