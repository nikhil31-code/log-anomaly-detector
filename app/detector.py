"""
detector.py
───────────
Isolation Forest anomaly detector with:
  • Auto-training on new log files
  • Persistence (save/load model to disk)
  • Anomaly scoring + labelling
  • Multiple model support (compare contamination levels)
  • SHAP-style feature importance explanation
"""

import os
import pickle
import numpy as np
import pandas as pd
from typing import Tuple, Dict, List
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report


# ── Constants ────────────────────────────────────────────────────────────────
MODEL_PATH   = os.path.join(os.path.dirname(__file__), "..", "models", "isolation_forest.pkl")
FEATURE_COLS = [
    "hour", "minute", "day_of_week", "is_weekend",
    "status_code", "is_4xx", "is_5xx",
    "response_size", "method_enc",
    "path_depth", "path_length", "is_suspicious_path",
    "ip_request_rate", "error_rate_1min",
    "size_zscore", "level_enc",
]


# ── Main detector class ──────────────────────────────────────────────────────
class AnomalyDetector:
    """
    Wraps an sklearn Pipeline (StandardScaler → IsolationForest).

    Parameters
    ----------
    contamination : float
        Expected fraction of anomalies in data (0.01 – 0.5).
    n_estimators  : int
        Number of isolation trees.
    random_state  : int
        Reproducibility seed.
    """

    def __init__(
        self,
        contamination: float = 0.05,
        n_estimators: int = 200,
        random_state: int = 42,
    ):
        self.contamination = contamination
        self.n_estimators  = n_estimators
        self.random_state  = random_state
        self.pipeline      = self._build_pipeline()
        self.feature_cols: List[str] = FEATURE_COLS
        self.is_trained: bool = False

    # ── Build ────────────────────────────────────────────────────────────────
    def _build_pipeline(self) -> Pipeline:
        return Pipeline([
            ("scaler", StandardScaler()),
            ("iforest", IsolationForest(
                n_estimators  = self.n_estimators,
                contamination = self.contamination,
                random_state  = self.random_state,
                n_jobs        = -1,
            )),
        ])

    # ── Prepare features ─────────────────────────────────────────────────────
    def _prepare(self, features_df: pd.DataFrame) -> np.ndarray:
        """Select and align feature columns, filling missing with 0."""
        cols = [c for c in self.feature_cols if c in features_df.columns]
        X = features_df[cols].copy().fillna(0).astype(float)
        # Add missing cols as zeros
        for c in self.feature_cols:
            if c not in X.columns:
                X[c] = 0.0
        return X[self.feature_cols].values

    # ── Train ────────────────────────────────────────────────────────────────
    def train(self, features_df: pd.DataFrame) -> Dict:
        """
        Fit the pipeline on feature DataFrame.
        Returns training summary dict.
        """
        X = self._prepare(features_df)
        self.pipeline.fit(X)
        self.is_trained = True

        # Quick stats on training set
        labels  = self.pipeline.predict(X)           # +1 normal, -1 anomaly
        scores  = self.pipeline.decision_function(X) # lower = more anomalous
        n_anom  = int((labels == -1).sum())

        return {
            "n_samples":       len(X),
            "n_anomalies":     n_anom,
            "anomaly_pct":     round(n_anom / len(X) * 100, 2),
            "contamination":   self.contamination,
            "n_estimators":    self.n_estimators,
            "mean_score":      float(np.mean(scores)),
            "std_score":       float(np.std(scores)),
        }

    # ── Predict ──────────────────────────────────────────────────────────────
    def predict(self, features_df: pd.DataFrame) -> Tuple[np.ndarray, np.ndarray]:
        """
        Returns
        -------
        labels : ndarray  +1 = normal, -1 = anomaly
        scores : ndarray  anomaly score (higher = more anomalous, 0-1 range)
        """
        if not self.is_trained:
            raise RuntimeError("Model not trained. Call train() or load() first.")
        X      = self._prepare(features_df)
        labels = self.pipeline.predict(X)
        raw    = self.pipeline.decision_function(X)
        # Normalise to 0-1 where 1 = most anomalous
        scores = 1 - (raw - raw.min()) / (raw.max() - raw.min() + 1e-9)
        return labels, scores

    # ── Explain ──────────────────────────────────────────────────────────────
    def feature_importance(self, features_df: pd.DataFrame) -> pd.DataFrame:
        """
        Approximate feature importance by measuring how much each feature
        increases the anomaly score when permuted.
        Returns DataFrame sorted by importance descending.
        """
        if not self.is_trained:
            raise RuntimeError("Model not trained.")
        X       = self._prepare(features_df)
        _, base = self.predict(features_df)
        base_mean = base.mean()

        importances = {}
        for i, col in enumerate(self.feature_cols):
            X_perm        = X.copy()
            X_perm[:, i]  = np.random.permutation(X_perm[:, i])
            perm_labels   = self.pipeline.predict(X_perm)
            perm_raw      = self.pipeline.decision_function(X_perm)
            perm_scores   = 1 - (perm_raw - perm_raw.min()) / (perm_raw.max() - perm_raw.min() + 1e-9)
            importances[col] = float(perm_scores.mean() - base_mean)

        df = pd.DataFrame.from_dict(importances, orient="index", columns=["importance"])
        df["importance"] = df["importance"].abs()
        return df.sort_values("importance", ascending=False)

    # ── Save / Load ──────────────────────────────────────────────────────────
    def save(self, path: str = MODEL_PATH) -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            pickle.dump({
                "pipeline":      self.pipeline,
                "feature_cols":  self.feature_cols,
                "contamination": self.contamination,
                "n_estimators":  self.n_estimators,
                "is_trained":    self.is_trained,
            }, f)

    def load(self, path: str = MODEL_PATH) -> None:
        with open(path, "rb") as f:
            data = pickle.load(f)
        self.pipeline      = data["pipeline"]
        self.feature_cols  = data["feature_cols"]
        self.contamination = data["contamination"]
        self.n_estimators  = data["n_estimators"]
        self.is_trained    = data["is_trained"]


# ── Multi-model comparison ───────────────────────────────────────────────────
def compare_contamination_levels(
    features_df: pd.DataFrame,
    levels: List[float] = [0.01, 0.05, 0.10, 0.15, 0.20],
) -> pd.DataFrame:
    """
    Train one Isolation Forest per contamination level and compare results.
    Returns a summary DataFrame useful for choosing the right threshold.
    """
    rows = []
    for c in levels:
        det    = AnomalyDetector(contamination=c)
        stats  = det.train(features_df)
        rows.append({
            "contamination":   c,
            "anomalies_found": stats["n_anomalies"],
            "anomaly_pct":     stats["anomaly_pct"],
            "mean_score":      round(stats["mean_score"], 4),
        })
    return pd.DataFrame(rows)


# ── Quick CLI usage ──────────────────────────────────────────────────────────
if __name__ == "__main__":
    import sys
    sys.path.insert(0, os.path.dirname(__file__))
    from log_parser import load_logs, engineer_features

    log_file = sys.argv[1] if len(sys.argv) > 1 else "../logs/sample_server.log"
    print(f"Loading logs from: {log_file}")

    raw      = load_logs(log_file)
    features = engineer_features(raw)

    detector = AnomalyDetector(contamination=0.05)
    stats    = detector.train(features)
    detector.save()

    labels, scores = detector.predict(features)

    print("\n── Training Summary ──────────────────────")
    for k, v in stats.items():
        print(f"  {k:<20} {v}")

    print("\n── Top 5 Anomalous Log Lines ─────────────")
    raw["anomaly_score"] = scores
    raw["is_anomaly"]    = labels == -1
    top5 = raw[raw["is_anomaly"]].nlargest(5, "anomaly_score")
    print(top5.to_string())

    print("\n── Feature Importance ────────────────────")
    fi = detector.feature_importance(features)
    print(fi.head(8).to_string())
