"""Offline Random Forest trainer for synthetic NIDS flow detection (Milestone 3)."""

import csv
import json
import time
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

ROOT_DIR = Path(__file__).resolve().parents[2]
DATA_CSV = ROOT_DIR / "data" / "synthetic" / "nids_train_synthetic.csv"
ARTIFACTS_DIR = ROOT_DIR / "ml" / "artifacts"

FEATURE_COLUMNS = [
    "flow_duration",
    "total_fwd_packets",
    "total_bwd_packets",
    "dst_port",
    "src_port",
]
TARGET_COLUMN = "is_suspicious"
MODEL_NAME = "rf_nids_v1"


def load_csv(csv_path: Path) -> tuple[np.ndarray, np.ndarray]:
    features: list[list[float]] = []
    labels: list[int] = []
    with csv_path.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            features.append([float(row[col]) for col in FEATURE_COLUMNS])
            labels.append(int(row[TARGET_COLUMN]))
    return np.array(features, dtype=np.float64), np.array(labels, dtype=np.int64)


def train_and_evaluate(data_path: Path = DATA_CSV, artifacts_dir: Path = ARTIFACTS_DIR) -> dict:
    X, y = load_csv(data_path)

    # Split BEFORE fitting to prevent any data leakage
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, stratify=y, random_state=42
    )

    model = RandomForestClassifier(
        n_estimators=50,
        max_depth=8,
        random_state=42,
        n_jobs=1,
    )
    model.fit(X_train, y_train)

    start = time.perf_counter()
    y_pred = model.predict(X_test)
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    metrics = {
        "model_name": MODEL_NAME,
        "algorithm": "RandomForestClassifier",
        "dataset_type": "synthetic_only",
        "disclaimer": (
            "Evaluated on synthetic data only; does not represent real-world NIDS accuracy."
        ),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "precision": round(float(precision_score(y_test, y_pred)), 4),
        "recall": round(float(recall_score(y_test, y_pred)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred)), 4),
        "false_positive_rate": round(fpr, 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "test_inference_latency_ms": round(elapsed_ms, 2),
    }

    artifacts_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, artifacts_dir / "nids_rf_v1.joblib")

    with (artifacts_dir / "feature_schema.json").open("w", encoding="utf-8") as f:
        json.dump(
            {"model_name": MODEL_NAME, "features": FEATURE_COLUMNS, "target": TARGET_COLUMN},
            f,
            indent=2,
        )

    with (artifacts_dir / "metrics.json").open("w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)

    return metrics


if __name__ == "__main__":
    result = train_and_evaluate()
    print(json.dumps(result, indent=2))
