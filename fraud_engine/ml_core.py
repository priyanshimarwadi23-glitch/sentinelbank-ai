"""Pure-NumPy Machine Learning core: StandardScaler, CART RandomForest, and metrics."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np


@dataclass
class _TreeNode:
    feature_idx: int | None = None
    threshold: float | None = None
    left: _TreeNode | None = None
    right: _TreeNode | None = None
    prob_fraud: float = 0.0


class NumpyStandardScaler:
    """Zero-mean, unit-variance feature scaler implemented in NumPy."""

    def __init__(self) -> None:
        self.mean_: np.ndarray | None = None
        self.scale_: np.ndarray | None = None

    def fit_transform(self, X: np.ndarray) -> np.ndarray:
        self.mean_ = X.mean(axis=0)
        std = X.std(axis=0)
        self.scale_ = np.where(std < 1e-8, 1.0, std)
        return (X - self.mean_) / self.scale_

    def transform(self, X: np.ndarray) -> np.ndarray:
        if self.mean_ is None or self.scale_ is None:
            raise RuntimeError("Scaler has not been fitted.")
        return (X - self.mean_) / self.scale_


class _DecisionTree:
    """CART binary decision tree with sample weights and Gini impurity."""

    def __init__(
        self,
        max_depth: int = 7,
        min_samples_leaf: int = 4,
        max_features: int | None = None,
        rng: np.random.Generator | None = None,
    ) -> None:
        self.max_depth = max_depth
        self.min_samples_leaf = min_samples_leaf
        self.max_features = max_features
        self.rng = rng or np.random.default_rng(42)
        self.root: _TreeNode | None = None
        self.feature_gains: np.ndarray | None = None

    def fit(self, X: np.ndarray, y: np.ndarray, sample_weight: np.ndarray) -> None:
        n_features = X.shape[1]
        self.feature_gains = np.zeros(n_features, dtype=np.float64)
        self.root = self._build(X, y, sample_weight, depth=0)

    @staticmethod
    def _gini(w0: float, w1: float) -> float:
        total = w0 + w1
        if total <= 0.0:
            return 0.0
        p0 = w0 / total
        p1 = w1 / total
        return 1.0 - (p0 * p0 + p1 * p1)

    def _best_split(
        self, X: np.ndarray, y: np.ndarray, w: np.ndarray
    ) -> tuple[int | None, float | None, float]:
        n_samples, n_features = X.shape
        total_w = float(w.sum())
        w1_total = float(w[y == 1].sum())
        w0_total = total_w - w1_total
        parent_gini = self._gini(w0_total, w1_total)
        if parent_gini <= 1e-7:
            return None, None, 0.0

        k = self.max_features or max(1, int(np.sqrt(n_features)))
        feat_indices = self.rng.choice(n_features, size=min(k, n_features), replace=False)

        best_gain = 0.0
        best_feat: int | None = None
        best_thresh: float | None = None

        for feat in feat_indices:
            col = X[:, feat]
            uniq = np.unique(col)
            if len(uniq) <= 1:
                continue
            if len(uniq) > 24:
                thresholds = np.quantile(col, np.linspace(0.05, 0.95, 20))
                thresholds = np.unique(thresholds)
            else:
                thresholds = (uniq[:-1] + uniq[1:]) * 0.5

            for thresh in thresholds:
                left_mask = col <= thresh
                n_left = int(left_mask.sum())
                n_right = n_samples - n_left
                if n_left < self.min_samples_leaf or n_right < self.min_samples_leaf:
                    continue

                w_left = float(w[left_mask].sum())
                w_right = total_w - w_left
                if w_left <= 0.0 or w_right <= 0.0:
                    continue

                w1_left = float(w[left_mask & (y == 1)].sum())
                w0_left = w_left - w1_left
                w1_right = w1_total - w1_left
                w0_right = w0_total - w0_left

                weighted_gini = (w_left / total_w) * self._gini(w0_left, w1_left) + (
                    w_right / total_w
                ) * self._gini(w0_right, w1_right)
                gain = total_w * (parent_gini - weighted_gini)

                if gain > best_gain:
                    best_gain = gain
                    best_feat = int(feat)
                    best_thresh = float(thresh)

        return best_feat, best_thresh, best_gain

    def _build(
        self, X: np.ndarray, y: np.ndarray, w: np.ndarray, depth: int
    ) -> _TreeNode:
        total_w = float(w.sum())
        w1 = float(w[y == 1].sum())
        prob_fraud = (w1 / total_w) if total_w > 0.0 else 0.0

        if (
            depth >= self.max_depth
            or len(y) < 2 * self.min_samples_leaf
            or prob_fraud <= 0.0
            or prob_fraud >= 1.0
        ):
            return _TreeNode(prob_fraud=prob_fraud)

        feat, thresh, gain = self._best_split(X, y, w)
        if feat is None or thresh is None or gain <= 1e-7:
            return _TreeNode(prob_fraud=prob_fraud)

        assert self.feature_gains is not None
        self.feature_gains[feat] += gain

        left_mask = X[:, feat] <= thresh
        right_mask = ~left_mask
        return _TreeNode(
            feature_idx=feat,
            threshold=thresh,
            left=self._build(X[left_mask], y[left_mask], w[left_mask], depth + 1),
            right=self._build(X[right_mask], y[right_mask], w[right_mask], depth + 1),
            prob_fraud=prob_fraud,
        )

    def predict_proba_row(self, row: np.ndarray) -> float:
        node = self.root
        while node is not None and node.feature_idx is not None and node.threshold is not None:
            node = node.left if row[node.feature_idx] <= node.threshold else node.right
        return node.prob_fraud if node is not None else 0.0


class NumpyRandomForestClassifier:
    """Balanced Random Forest Classifier built with pure NumPy."""

    def __init__(
        self,
        n_estimators: int = 45,
        max_depth: int = 7,
        min_samples_leaf: int = 4,
        random_state: int = 42,
    ) -> None:
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.min_samples_leaf = min_samples_leaf
        self.random_state = random_state
        self.scaler = NumpyStandardScaler()
        self.trees: list[_DecisionTree] = []
        self.feature_importances_: np.ndarray | None = None

    def fit(self, X: np.ndarray, y: np.ndarray) -> NumpyRandomForestClassifier:
        X_scaled = self.scaler.fit_transform(X)
        n_samples, n_features = X_scaled.shape
        rng = np.random.default_rng(self.random_state)

        n_pos = max(1, int((y == 1).sum()))
        n_neg = max(1, int((y == 0).sum()))
        w_pos = n_samples / (2.0 * n_pos)
        w_neg = n_samples / (2.0 * n_neg)
        base_weights = np.where(y == 1, w_pos, w_neg)

        self.trees = []
        total_gains = np.zeros(n_features, dtype=np.float64)
        max_features = max(2, int(np.sqrt(n_features)))

        for i in range(self.n_estimators):
            idx = rng.integers(0, n_samples, size=n_samples)
            tree_rng = np.random.default_rng(self.random_state + i + 1)
            tree = _DecisionTree(
                max_depth=self.max_depth,
                min_samples_leaf=self.min_samples_leaf,
                max_features=max_features,
                rng=tree_rng,
            )
            tree.fit(X_scaled[idx], y[idx], base_weights[idx])
            self.trees.append(tree)
            if tree.feature_gains is not None:
                total_gains += tree.feature_gains

        gain_sum = float(total_gains.sum())
        self.feature_importances_ = (
            total_gains / gain_sum if gain_sum > 0 else np.full(n_features, 1.0 / n_features)
        )
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        X_scaled = self.scaler.transform(X)
        probs = np.empty(len(X_scaled), dtype=np.float64)
        for i, row in enumerate(X_scaled):
            p1 = sum(tree.predict_proba_row(row) for tree in self.trees) / len(self.trees)
            probs[i] = p1
        return np.column_stack([1.0 - probs, probs])

    def predict(self, X: np.ndarray, threshold: float = 0.5) -> np.ndarray:
        return (self.predict_proba(X)[:, 1] >= threshold).astype(np.int64)


class NumpyLogisticRegression:
    """Balanced L2-regularized Logistic Regression benchmark classifier in pure NumPy."""

    def __init__(self, lr: float = 0.25, epochs: int = 240, l2: float = 1e-3) -> None:
        self.lr = lr
        self.epochs = epochs
        self.l2 = l2
        self.scaler = NumpyStandardScaler()
        self.weights: np.ndarray | None = None
        self.bias: float = 0.0

    @staticmethod
    def _sigmoid(z: np.ndarray) -> np.ndarray:
        return 1.0 / (1.0 + np.exp(-np.clip(z, -30.0, 30.0)))

    def fit(self, X: np.ndarray, y: np.ndarray) -> NumpyLogisticRegression:
        X_scaled = self.scaler.fit_transform(X)
        n_samples, n_features = X_scaled.shape
        self.weights = np.zeros(n_features, dtype=np.float64)
        self.bias = 0.0

        n_pos = max(1, int((y == 1).sum()))
        n_neg = max(1, int((y == 0).sum()))
        sample_w = np.where(y == 1, n_samples / (2.0 * n_pos), n_samples / (2.0 * n_neg))
        sample_w = sample_w / max(1e-9, float(sample_w.mean()))

        for _ in range(self.epochs):
            logits = X_scaled @ self.weights + self.bias
            probs = self._sigmoid(logits)
            diff = (probs - y) * sample_w
            grad_w = (X_scaled.T @ diff) / n_samples + self.l2 * self.weights
            grad_b = float(np.mean(diff))
            self.weights -= self.lr * grad_w
            self.bias -= self.lr * grad_b
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        if self.weights is None:
            raise RuntimeError("LogisticRegression model has not been fitted.")
        X_scaled = self.scaler.transform(X)
        probs = self._sigmoid(X_scaled @ self.weights + self.bias)
        return np.column_stack([1.0 - probs, probs])

    def predict(self, X: np.ndarray, threshold: float = 0.5) -> np.ndarray:
        return (self.predict_proba(X)[:, 1] >= threshold).astype(np.int64)


def stratified_split(
    X: np.ndarray, y: np.ndarray, test_size: float = 0.22, seed: int = 42
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Stratified train/test split implemented in NumPy."""
    rng = np.random.default_rng(seed)
    train_idx: list[np.ndarray] = []
    test_idx: list[np.ndarray] = []

    for cls in (0, 1):
        cls_idx = np.where(y == cls)[0]
        rng.shuffle(cls_idx)
        n_test = max(1, int(round(len(cls_idx) * test_size)))
        test_idx.append(cls_idx[:n_test])
        train_idx.append(cls_idx[n_test:])

    tr = np.concatenate(train_idx)
    te = np.concatenate(test_idx)
    rng.shuffle(tr)
    rng.shuffle(te)
    return X[tr], X[te], y[tr], y[te]


def compute_classification_metrics(
    y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray
) -> dict[str, Any]:
    """Compute Accuracy, Precision, Recall, F1, ROC-AUC, and Confusion Matrix."""
    tn = int(np.sum((y_true == 0) & (y_pred == 0)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))
    tp = int(np.sum((y_true == 1) & (y_pred == 1)))

    total = max(1, len(y_true))
    accuracy = (tp + tn) / total
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    # Exact ROC-AUC via trapezoidal integration over sorted probability thresholds
    order = np.argsort(-y_prob)
    y_sorted = y_true[order]
    n_pos = max(1, int(np.sum(y_true == 1)))
    n_neg = max(1, int(np.sum(y_true == 0)))
    tps = np.cumsum(y_sorted == 1) / n_pos
    fps = np.cumsum(y_sorted == 0) / n_neg
    tps = np.concatenate(([0.0], tps, [1.0]))
    fps = np.concatenate(([0.0], fps, [1.0]))
    roc_auc = float(np.trapezoid(tps, fps))

    return {
        "accuracy": round(accuracy * 100, 2),
        "precision": round(precision * 100, 2),
        "recall": round(recall * 100, 2),
        "f1_score": round(f1 * 100, 2),
        "roc_auc": round(roc_auc * 100, 2),
        "confusion_matrix": {
            "true_negative": tn,
            "false_positive": fp,
            "false_negative": fn,
            "true_positive": tp,
        },
    }
