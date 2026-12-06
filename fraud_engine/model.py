"""Machine learning pipeline for credit card fraud prediction with feedback learning."""

from __future__ import annotations

import csv
import io
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from .data_generator import FEATURE_LABELS, FEATURE_NAMES, generate_dataset
from .ml_core import (
    NumpyLogisticRegression,
    NumpyRandomForestClassifier,
    compute_classification_metrics,
    stratified_split,
)
from .security import extract_features

BASE_DIR = Path(__file__).resolve().parent.parent
MODEL_DIR = BASE_DIR / "models"
MODEL_PATH = MODEL_DIR / "fraud_rf_pipeline.joblib"
METRICS_PATH = MODEL_DIR / "model_metrics.json"


def _try_sklearn_backend():
    """Import scikit-learn only when explicitly enabled and permitted by OS policy."""
    if os.environ.get("USE_SKLEARN", "0").lower() not in {"1", "true", "yes"}:
        return None
    try:
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.pipeline import Pipeline
        from sklearn.preprocessing import StandardScaler

        return RandomForestClassifier, Pipeline, StandardScaler
    except (ImportError, OSError):
        return None


class FraudModelService:
    """Manages training, feedback retraining, loading, and predicting."""

    def __init__(self, model_path: Path = MODEL_PATH, metrics_path: Path = METRICS_PATH) -> None:
        self.model_path = model_path
        self.metrics_path = metrics_path
        self.pipeline: Any = None
        self.metrics: dict[str, Any] = {}
        self.load_or_train()

    def load_or_train(self) -> dict[str, Any]:
        """Load persisted model if available, otherwise train a fresh model."""
        if self.model_path.exists() and self.metrics_path.exists():
            try:
                self.pipeline = joblib.load(self.model_path)
                self.metrics = json.loads(self.metrics_path.read_text(encoding="utf-8"))
                return self.metrics
            except (ImportError, OSError, ValueError):
                pass
        return self.train()

    def _fit_and_evaluate(
        self,
        X: np.ndarray,
        y: np.ndarray,
        *,
        seed: int = 42,
        extra_samples: tuple[np.ndarray, np.ndarray] | None = None,
        dataset_source: str = "Synthetic Indian Banking Dataset",
    ) -> dict[str, Any]:
        X_train, X_test, y_train, y_test = stratified_split(X, y, test_size=0.22, seed=seed)

        feedback_count = 0
        if extra_samples is not None and len(extra_samples[0]) > 0:
            X_fb, y_fb = extra_samples
            feedback_count = int(len(y_fb))
            # Repeat confirmed analyst feedback 5x so real-world triage shapes decisions
            X_train = np.vstack([X_train, np.repeat(X_fb, 5, axis=0)])
            y_train = np.concatenate([y_train, np.repeat(y_fb, 5)])

        sklearn_tools = _try_sklearn_backend()
        if sklearn_tools is not None:
            RandomForestClassifier, Pipeline, StandardScaler = sklearn_tools
            pipeline: Any = Pipeline(
                [
                    ("scaler", StandardScaler()),
                    (
                        "classifier",
                        RandomForestClassifier(
                            n_estimators=160,
                            max_depth=9,
                            min_samples_leaf=3,
                            class_weight="balanced",
                            random_state=seed,
                        ),
                    ),
                ]
            )
            pipeline.fit(X_train, y_train)
            raw_importances = pipeline.named_steps["classifier"].feature_importances_
            algorithm_name = "Random Forest Classifier (Scikit-learn)"
        else:
            pipeline = NumpyRandomForestClassifier(
                n_estimators=45,
                max_depth=7,
                min_samples_leaf=4,
                random_state=seed,
            )
            pipeline.fit(X_train, y_train)
            raw_importances = pipeline.feature_importances_
            algorithm_name = "Random Forest Classifier (NumPy ML Engine)"

        y_pred = pipeline.predict(X_test)
        y_prob = pipeline.predict_proba(X_test)[:, 1]
        eval_metrics = compute_classification_metrics(y_test, y_pred, y_prob)

        # Benchmark Logistic Regression baseline on identical split for multi-model comparison
        lr_model = NumpyLogisticRegression().fit(X_train, y_train)
        lr_pred = lr_model.predict(X_test)
        lr_prob = lr_model.predict_proba(X_test)[:, 1]
        lr_metrics = compute_classification_metrics(y_test, lr_pred, lr_prob)

        importances = [
            {
                "feature": name,
                "label": FEATURE_LABELS[name],
                "importance": round(float(score) * 100, 2),
            }
            for name, score in sorted(
                zip(FEATURE_NAMES, raw_importances),
                key=lambda item: item[1],
                reverse=True,
            )
        ]

        metrics = {
            "algorithm": algorithm_name,
            "dataset_source": dataset_source,
            "dataset_size": int(len(y) + feedback_count),
            "train_samples": int(len(y_train)),
            "test_samples": int(len(y_test)),
            "feedback_samples_used": feedback_count,
            "fraud_rate_percent": round(float(y.mean()) * 100, 2),
            **eval_metrics,
            "model_comparison": [
                {
                    "name": "Random Forest (Active)",
                    "accuracy": eval_metrics["accuracy"],
                    "precision": eval_metrics["precision"],
                    "recall": eval_metrics["recall"],
                    "f1_score": eval_metrics["f1_score"],
                    "roc_auc": eval_metrics["roc_auc"],
                },
                {
                    "name": "Logistic Regression (Baseline)",
                    "accuracy": lr_metrics["accuracy"],
                    "precision": lr_metrics["precision"],
                    "recall": lr_metrics["recall"],
                    "f1_score": lr_metrics["f1_score"],
                    "roc_auc": lr_metrics["roc_auc"],
                },
            ],
            "feature_importances": importances,
            "trained_at": datetime.now(timezone.utc).isoformat(),
        }

        self.model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(pipeline, self.model_path)
        self.metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

        self.pipeline = pipeline
        self.metrics = metrics
        return metrics

    def train(
        self,
        n_samples: int = 3500,
        seed: int = 42,
        extra_samples: tuple[np.ndarray, np.ndarray] | None = None,
    ) -> dict[str, Any]:
        """Train Random Forest pipeline, incorporating optional analyst feedback samples."""
        X, y = generate_dataset(n_samples=n_samples, seed=seed)
        return self._fit_and_evaluate(
            X,
            y,
            seed=seed,
            extra_samples=extra_samples,
            dataset_source="SentinelBank Synthetic + Feedback",
        )

    def train_custom_csv(
        self,
        csv_text: str,
        *,
        seed: int = 42,
        extra_samples: tuple[np.ndarray, np.ndarray] | None = None,
    ) -> dict[str, Any]:
        """Train & benchmark ML models from a Super Admin uploaded labeled CSV dataset."""
        reader = csv.DictReader(io.StringIO(csv_text.strip()))
        if not reader.fieldnames:
            raise ValueError("CSV must contain a header row.")

        feats: list[list[float]] = []
        labels: list[int] = []
        raw_feat_cols = all(col in reader.fieldnames for col in FEATURE_NAMES)

        for row in reader:
            raw_lbl = row.get("label") if "label" in row else row.get("is_fraud")
            if raw_lbl is None or str(raw_lbl).strip() == "":
                continue
            try:
                lbl_int = int(float(str(raw_lbl).strip()))
                if lbl_int not in (0, 1):
                    continue
                if raw_feat_cols:
                    vec = [float(row[c]) for c in FEATURE_NAMES]
                else:
                    vec, _ = extract_features(
                        {
                            "amount": row.get("amount", 0),
                            "avg_spend": row.get("avg_spend", 2500),
                            "home_city": row.get("home_city", "Ahmedabad"),
                            "location": row.get("location", "Ahmedabad"),
                            "frequency": row.get("frequency", "Normal"),
                            "merchant": row.get("merchant", "Retail"),
                            "device": row.get("device", "trusted"),
                            "hour": int(float(row.get("hour", 12) or 12)),
                        }
                    )
                feats.append(vec)
                labels.append(lbl_int)
            except (TypeError, ValueError, KeyError):
                continue

        if len(labels) < 20:
            raise ValueError("Custom dataset requires at least 20 valid labeled rows (label/is_fraud 0 or 1).")
        if len(set(labels)) < 2:
            raise ValueError("Custom dataset must include both genuine (0) and fraud (1) samples.")

        X = np.array(feats, dtype=np.float64)
        y = np.array(labels, dtype=np.int64)
        return self._fit_and_evaluate(
            X,
            y,
            seed=seed,
            extra_samples=extra_samples,
            dataset_source=f"Custom Uploaded CSV ({len(labels)} rows)",
        )

    def predict_fraud_probability(self, features: list[float]) -> float:
        """Return the ML model's fraud probability in [0.0, 1.0]."""
        if self.pipeline is None:
            self.load_or_train()
        arr = np.array([features], dtype=np.float64)
        prob = float(self.pipeline.predict_proba(arr)[0][1])
        return max(0.0, min(1.0, prob))
