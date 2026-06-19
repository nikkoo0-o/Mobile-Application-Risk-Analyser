"""Train a permission-based risk model on CICAndMal2017-style data.

This script expects a preprocessed CSV where:
- Each row is an app (benign or malicious)
- There is a column "label" (0 = benign, 1 = malicious)
- Each other column is a permission name (e.g. android.permission.INTERNET)
    with values 0/1 indicating whether the app requests that permission.

Example path: data/cicandmal2017_permissions.csv

The script will:
- Train a simple logistic regression classifier implemented with NumPy
- Save the model to models/permission_risk_model.joblib
- Save the ordered permission list to models/permission_features.json

Run from project root:
        python train_model.py
"""

import json
import os
from dataclasses import dataclass
import csv

import numpy as np
import joblib

DATA_PATH = os.path.join('data', 'cicandmal2017_permissions.csv')
MODELS_DIR = os.path.join('models')
MODEL_PATH = os.path.join(MODELS_DIR, 'permission_risk_model.joblib')
FEATURES_PATH = os.path.join(MODELS_DIR, 'permission_features.json')


@dataclass
class PermissionRiskModel:
    """Simple logistic regression model for malware risk.

    This implements a minimal ``predict_proba`` API compatible with the
    RiskClassifier expectations, without depending on scikit-learn.
    """

    weights: np.ndarray  # shape (n_features,)
    bias: float

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """Return probabilities for [benign, malicious] for each sample."""

        logits = X @ self.weights + self.bias  # shape (n_samples,)
        probs_malicious = 1.0 / (1.0 + np.exp(-logits))
        probs_benign = 1.0 - probs_malicious
        return np.stack([probs_benign, probs_malicious], axis=1)


def main() -> None:
    if not os.path.exists(DATA_PATH):
        raise FileNotFoundError(
            f"Dataset not found at {DATA_PATH}. Please preprocess CICAndMal2017 "
            "into a CSV of permissions and labels as described in train_model.py."
        )

    # Load CSV manually without pandas so this works on Python 3.13
    with open(DATA_PATH, 'r', encoding='utf-8') as f:
        reader = csv.reader(f)
        rows = list(reader)

    if not rows:
        raise ValueError("Dataset CSV is empty")

    header = rows[0]
    if 'label' not in header:
        raise ValueError("CSV must contain a 'label' column (0=benign, 1=malicious)")

    label_idx = header.index('label')
    # All columns except label are treated as permission features
    feature_columns = [col for i, col in enumerate(header) if i != label_idx]

    data_rows = rows[1:]
    if not data_rows:
        raise ValueError("Dataset CSV has no data rows")

    X_list = []
    y_list = []
    for row in data_rows:
        if len(row) != len(header):
            continue  # skip malformed rows
        y_list.append(float(row[label_idx]))
        feature_vals = [float(val) for i, val in enumerate(row) if i != label_idx]
        X_list.append(feature_vals)

    X = np.array(X_list, dtype=np.float64)
    y = np.array(y_list, dtype=np.float64)

    # Simple train/validation split (80/20)
    n_samples = X.shape[0]
    idx = np.arange(n_samples)
    rng = np.random.default_rng(seed=42)
    rng.shuffle(idx)
    split = int(0.8 * n_samples)
    train_idx, test_idx = idx[:split], idx[split:]

    X_train, X_test = X[train_idx], X[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    # Train logistic regression with gradient descent
    n_features = X_train.shape[1]
    w = np.zeros(n_features, dtype=np.float64)
    b = 0.0

    lr = 0.1
    n_epochs = 1000

    for epoch in range(n_epochs):
        logits = X_train @ w + b
        preds = 1.0 / (1.0 + np.exp(-logits))
        # Gradients for binary cross-entropy
        error = preds - y_train
        grad_w = (X_train.T @ error) / X_train.shape[0]
        grad_b = float(np.mean(error))

        w -= lr * grad_w
        b -= lr * grad_b

    # Evaluate on validation set
    val_logits = X_test @ w + b
    val_probs = 1.0 / (1.0 + np.exp(-val_logits))
    val_preds = (val_probs >= 0.5).astype(int)
    accuracy = float(np.mean(val_preds == y_test))
    print(f"Validation accuracy: {accuracy * 100:.2f}% on {X_test.shape[0]} samples")

    os.makedirs(MODELS_DIR, exist_ok=True)

    # Wrap weights in PermissionRiskModel so RiskClassifier can call
    # model.predict_proba just like a scikit-learn estimator.
    model = PermissionRiskModel(weights=w, bias=b)
    joblib.dump(model, MODEL_PATH)

    with open(FEATURES_PATH, 'w', encoding='utf-8') as f:
        json.dump(feature_columns, f, indent=2)

    print(f"Saved model to {MODEL_PATH}")
    print(f"Saved feature list to {FEATURES_PATH}")


if __name__ == '__main__':
    main()
