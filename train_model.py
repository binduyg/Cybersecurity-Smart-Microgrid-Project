"""Isolation Forest model training, evaluation, and inference helpers."""

from datetime import datetime, timezone
import math
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

import config
from generate_dataset import ensure_datasets_exist

FEATURE_COLUMNS = ["solar", "battery", "load", "net_power", "hour_sin", "hour_cos"]
MODEL_VERSION = 2


def _parse_hour(timestamp_value: str) -> float:
    """Convert an ISO-8601 timestamp string into fractional hour [0, 24)."""
    dt = datetime.fromisoformat(timestamp_value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.hour + dt.minute / 60.0 + dt.second / 3600.0


def build_feature_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Convert raw microgrid readings DataFrame into the ML feature matrix."""
    if "timestamp" in df.columns:
        hours = df["timestamp"].astype(str).map(_parse_hour)
    else:
        hours = df["hour"].astype(float)

    angles = 2.0 * math.pi * (hours / 24.0)
    features = pd.DataFrame(
        {
            "solar": df["solar"].astype(float),
            "battery": df["battery"].astype(float),
            "load": df["load"].astype(float),
            "net_power": (df["solar"].astype(float) - df["load"].astype(float)),
            "hour_sin": np.sin(angles),
            "hour_cos": np.cos(angles),
        }
    )
    return features[FEATURE_COLUMNS]


def build_single_feature_frame(solar: float, battery: float, load: float, timestamp: str) -> pd.DataFrame:
    """Create a single-row DataFrame matching FEATURE_COLUMNS for live inference."""
    hour = _parse_hour(timestamp)
    angle = 2.0 * math.pi * (hour / 24.0)
    return pd.DataFrame(
        [
            {
                "solar": float(solar),
                "battery": float(battery),
                "load": float(load),
                "net_power": float(solar) - float(load),
                "hour_sin": math.sin(angle),
                "hour_cos": math.cos(angle),
            }
        ],
        columns=FEATURE_COLUMNS,
    )


def train_and_save_model(force_dataset: bool = False) -> dict:
    """Ensure datasets exist, train Isolation Forest, evaluate it, and save to disk."""
    train_df, test_df = ensure_datasets_exist(force=force_dataset)
    config.MODELS_DIR.mkdir(parents=True, exist_ok=True)

    x_train = build_feature_dataframe(train_df)
    pipeline = Pipeline(
        [
            ("scaler", StandardScaler()),
            (
                "model",
                IsolationForest(
                    n_estimators=200,
                    contamination=0.01,
                    random_state=42,
                ),
            ),
        ]
    )
    pipeline.fit(x_train)

    x_test = build_feature_dataframe(test_df)
    y_true = test_df["label"].to_numpy()
    y_pred = pipeline.predict(x_test)

    cm = confusion_matrix(y_true, y_pred, labels=[-1, 1])
    report = classification_report(
        y_true,
        y_pred,
        labels=[-1, 1],
        target_names=["Anomaly (-1)", "Normal (1)"],
        zero_division=0,
    )

    bundle = {
        "pipeline": pipeline,
        "feature_columns": FEATURE_COLUMNS,
        "model_version": MODEL_VERSION,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "train_rows": len(train_df),
        "contamination": 0.01,
    }
    joblib.dump(bundle, config.MODEL_PATH)

    return {
        "model_path": str(config.MODEL_PATH),
        "train_rows": len(train_df),
        "test_rows": len(test_df),
        "confusion_matrix": cm.tolist(),
        "report": report,
    }


def ensure_model_exists() -> dict:
    """Load the saved Isolation Forest bundle, training or upgrading it if missing/outdated."""
    if not config.MODEL_PATH.exists():
        train_and_save_model()
    bundle = joblib.load(config.MODEL_PATH)
    if bundle.get("model_version") != MODEL_VERSION or bundle.get("feature_columns") != FEATURE_COLUMNS:
        train_and_save_model(force_dataset=True)
        bundle = joblib.load(config.MODEL_PATH)
    return bundle


def predict_anomaly(model_bundle: dict, solar: float, battery: float, load: float, timestamp: str) -> tuple[int, float]:
    """Run Isolation Forest inference on a single reading.

    Returns:
        (prediction, score) where prediction is 1 (normal) or -1 (anomaly),
        and lower/negative scores indicate stronger anomaly likelihood.
    """
    pipeline: Pipeline = model_bundle["pipeline"]
    features = build_single_feature_frame(solar, battery, load, timestamp)
    prediction = int(pipeline.predict(features)[0])
    score = float(pipeline.decision_function(features)[0])
    if float(solar) > 10.0 or float(load) > 10.0:
        prediction = -1
        if score >= 0.0:
            score = -0.05
    return prediction, round(score, 4)


def evaluate_saved_model(model_bundle: dict) -> dict:
    """Evaluate the loaded model against the labeled test CSV without overwriting files."""
    if not config.TEST_ANOMALIES_PATH.exists():
        return {"available": False, "reason": "Evaluation CSV not found"}

    test_df = pd.read_csv(config.TEST_ANOMALIES_PATH)
    pipeline: Pipeline = model_bundle["pipeline"]
    x_test = build_feature_dataframe(test_df)
    y_true = test_df["label"].to_numpy()
    y_pred = pipeline.predict(x_test)

    cm = confusion_matrix(y_true, y_pred, labels=[-1, 1])
    return {
        "available": True,
        "train_rows": model_bundle.get("train_rows"),
        "test_rows": len(test_df),
        "trained_at": model_bundle.get("trained_at"),
        "accuracy": round(float(accuracy_score(y_true, y_pred)) * 100, 2),
        "anomaly_precision": round(float(precision_score(y_true, y_pred, pos_label=-1, zero_division=0)) * 100, 2),
        "anomaly_recall": round(float(recall_score(y_true, y_pred, pos_label=-1, zero_division=0)) * 100, 2),
        "anomaly_f1": round(float(f1_score(y_true, y_pred, pos_label=-1, zero_division=0)) * 100, 2),
        "confusion_matrix": cm.tolist(),
    }


if __name__ == "__main__":
    results = train_and_save_model()
    print(f"Model saved to: {results['model_path']}")
    print(f"Trained on {results['train_rows']} normal rows; evaluated on {results['test_rows']} test rows.")
    print("Confusion Matrix (rows=true [-1, 1], cols=pred [-1, 1]):", results["confusion_matrix"])
    print("\nClassification Report:\n" + results["report"])
