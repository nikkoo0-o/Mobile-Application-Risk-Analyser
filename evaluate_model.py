"""Evaluate the trained permission-based malware model.

This script reloads the trained model and the CICAndMal2017-based
permissions dataset, then reports basic accuracy metrics. It is
intended to support the "validation" objective in the proposal.

Run from project root:
    python evaluate_model.py
"""

import csv
import json
import os
from typing import List

import numpy as np
import joblib

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_PATH = os.path.join(BASE_DIR, 'data', 'cicandmal2017_permissions.csv')
MODEL_PATH = os.path.join(BASE_DIR, 'models', 'permission_risk_model.joblib')
FEATURES_PATH = os.path.join(BASE_DIR, 'models', 'permission_features.json')


def load_dataset(feature_order: List[str]):
    if not os.path.exists(DATA_PATH):
        raise FileNotFoundError(
            f'Dataset not found at {DATA_PATH}. Run build_permissions_dataset.py first.'
        )

    with open(DATA_PATH, 'r', encoding='utf-8') as f:
        reader = csv.reader(f)
        rows = list(reader)

    if not rows:
        raise ValueError('Dataset CSV is empty')

    header = rows[0]
    if 'label' not in header:
        raise ValueError("CSV must contain a 'label' column")

    label_idx = header.index('label')
    # Map header columns to indices for quick lookup
    col_to_idx = {name: i for i, name in enumerate(header)}

    # Ensure all model features exist in the CSV header
    missing = [feat for feat in feature_order if feat not in col_to_idx]
    if missing:
        raise ValueError(f'Model feature(s) not found in CSV header: {missing[:5]} ...')

    data_rows = rows[1:]
    X_list = []
    y_list = []

    for row in data_rows:
        if len(row) != len(header):
            continue
        y_list.append(float(row[label_idx]))
        # Build feature vector following feature_order
        vals = []
        for feat in feature_order:
            idx = col_to_idx[feat]
            vals.append(float(row[idx]))
        X_list.append(vals)

    X = np.array(X_list, dtype=np.float64)
    y = np.array(y_list, dtype=np.float64)
    return X, y


def main() -> None:
    if not os.path.exists(MODEL_PATH) or not os.path.exists(FEATURES_PATH):
        raise FileNotFoundError(
            'Model or feature list not found. Train the model first with train_model.py.'
        )

    # Load feature order
    with open(FEATURES_PATH, 'r', encoding='utf-8') as f:
        feature_order: List[str] = json.load(f)

    # Load dataset in the same feature order
    X, y = load_dataset(feature_order)

    # Simple 80/20 split as in train_model.py
    n_samples = X.shape[0]
    idx = np.arange(n_samples)
    rng = np.random.default_rng(seed=42)
    rng.shuffle(idx)
    split = int(0.8 * n_samples)
    train_idx, test_idx = idx[:split], idx[split:]

    X_test, y_test = X[test_idx], y[test_idx]

    # Load trained model (PermissionRiskModel)
    model = joblib.load(MODEL_PATH)

    # Predict probabilities and labels
    proba = model.predict_proba(X_test)
    # malicious probability assumed at index 1
    malicious_prob = proba[:, 1]
    y_pred = (malicious_prob >= 0.5).astype(float)

    # Metrics
    accuracy = float(np.mean(y_pred == y_test))

    # Precision and recall for malicious class (1)
    tp = float(np.sum((y_pred == 1.0) & (y_test == 1.0)))
    fp = float(np.sum((y_pred == 1.0) & (y_test == 0.0)))
    fn = float(np.sum((y_pred == 0.0) & (y_test == 1.0)))

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0

    print(f'Test samples: {X_test.shape[0]}')
    print(f'Accuracy:  {accuracy * 100:.2f}%')
    print(f'Precision: {precision * 100:.2f}% (malicious class)')
    print(f'Recall:    {recall * 100:.2f}% (malicious class)')


if __name__ == '__main__':
    main()
