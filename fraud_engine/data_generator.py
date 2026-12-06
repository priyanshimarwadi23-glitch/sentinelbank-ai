"""Synthetic Indian credit card transaction dataset generator for ML training."""

from __future__ import annotations

import numpy as np

FEATURE_NAMES = [
    "amount",
    "amount_ratio",
    "location_risk",
    "frequency_level",
    "is_unusual_hour",
    "is_new_device",
    "merchant_risk",
]

FEATURE_LABELS = {
    "amount": "Transaction Amount (₹)",
    "amount_ratio": "Spend Deviation Ratio",
    "location_risk": "Geo-Location Risk",
    "frequency_level": "Transaction Velocity",
    "is_unusual_hour": "Odd-Hour Activity",
    "is_new_device": "Unrecognized Device",
    "merchant_risk": "Merchant Category Risk",
}


def generate_dataset(n_samples: int = 5000, seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    """Generate a balanced, realistic dataset of genuine and fraudulent transactions.

    Includes normal everyday purchases, legitimate high-value local purchases on
    trusted devices (so amount alone does not force a false positive), and multiple
    cyber-fraud patterns (carding bursts, international takeover, odd-hour spikes).
    """
    rng = np.random.default_rng(seed)

    rows: list[list[float]] = []
    labels: list[int] = []

    n_genuine_normal = int(n_samples * 0.52)
    n_genuine_high = int(n_samples * 0.11)
    n_genuine_travel = int(n_samples * 0.05)
    n_fraud_takeover = int(n_samples * 0.14)
    n_fraud_velocity = int(n_samples * 0.10)
    n_fraud_stealth = n_samples - (
        n_genuine_normal
        + n_genuine_high
        + n_genuine_travel
        + n_fraud_takeover
        + n_fraud_velocity
    )

    # 1. Normal everyday genuine transactions (e.g. Rahul's ₹500–₹3,500 local spend)
    for _ in range(n_genuine_normal):
        avg_spend = float(rng.uniform(1200, 6000))
        amount = float(np.clip(rng.normal(avg_spend, avg_spend * 0.45), 150, 15000))
        amount_ratio = amount / avg_spend
        location_risk = int(rng.choice([0, 1], p=[0.84, 0.16]))
        frequency_level = int(rng.choice([0, 1], p=[0.88, 0.12]))
        is_unusual_hour = int(rng.choice([0, 1], p=[0.91, 0.09]))
        is_new_device = int(rng.choice([0, 1], p=[0.92, 0.08]))
        merchant_risk = int(rng.choice([0, 1], p=[0.76, 0.24]))
        rows.append([amount, amount_ratio, location_risk, frequency_level, is_unusual_hour, is_new_device, merchant_risk])
        labels.append(0)

    # 2. Legitimate expensive local shopping (e.g. ₹25,000–₹95,000 on trusted device, normal freq)
    for _ in range(n_genuine_high):
        avg_spend = float(rng.uniform(1500, 4500))
        amount = float(rng.uniform(20000, 95000))
        amount_ratio = amount / avg_spend
        location_risk = int(rng.choice([0, 1], p=[0.85, 0.15]))
        frequency_level = 0
        is_unusual_hour = 0
        is_new_device = 0
        merchant_risk = int(rng.choice([0, 1], p=[0.25, 0.75]))
        rows.append([amount, amount_ratio, location_risk, frequency_level, is_unusual_hour, is_new_device, merchant_risk])
        labels.append(0)

    # 2b. Genuine travel / borderline noisy purchases (creates realistic overlap)
    for _ in range(n_genuine_travel):
        avg_spend = float(rng.uniform(2000, 5000))
        amount = float(rng.uniform(6000, 38000))
        amount_ratio = amount / avg_spend
        location_risk = int(rng.choice([1, 2], p=[0.55, 0.45]))
        frequency_level = int(rng.choice([0, 1], p=[0.65, 0.35]))
        is_unusual_hour = int(rng.choice([0, 1], p=[0.60, 0.40]))
        is_new_device = int(rng.choice([0, 1], p=[0.75, 0.25]))
        merchant_risk = int(rng.choice([1, 2], p=[0.80, 0.20]))
        rows.append([amount, amount_ratio, location_risk, frequency_level, is_unusual_hour, is_new_device, merchant_risk])
        labels.append(0)

    # 3. Account takeover / international high-amount fraud (Rahul 12:35 PM scenario)
    for _ in range(n_fraud_takeover):
        avg_spend = float(rng.uniform(1200, 4000))
        amount = float(rng.uniform(35000, 180000))
        amount_ratio = amount / avg_spend
        location_risk = int(rng.choice([1, 2], p=[0.25, 0.75]))
        frequency_level = int(rng.choice([1, 2], p=[0.35, 0.65]))
        is_unusual_hour = int(rng.choice([0, 1], p=[0.45, 0.55]))
        is_new_device = int(rng.choice([0, 1], p=[0.20, 0.80]))
        merchant_risk = int(rng.choice([1, 2], p=[0.40, 0.60]))
        rows.append([amount, amount_ratio, location_risk, frequency_level, is_unusual_hour, is_new_device, merchant_risk])
        labels.append(1)

    # 4. Carding / high-velocity burst fraud (medium amounts repeated rapidly)
    for _ in range(n_fraud_velocity):
        avg_spend = float(rng.uniform(1500, 4500))
        amount = float(rng.uniform(4500, 40000))
        amount_ratio = amount / avg_spend
        location_risk = int(rng.choice([0, 1, 2], p=[0.18, 0.42, 0.40]))
        frequency_level = 2
        is_unusual_hour = int(rng.choice([0, 1], p=[0.30, 0.70]))
        is_new_device = int(rng.choice([0, 1], p=[0.25, 0.75]))
        merchant_risk = int(rng.choice([1, 2], p=[0.45, 0.55]))
        rows.append([amount, amount_ratio, location_risk, frequency_level, is_unusual_hour, is_new_device, merchant_risk])
        labels.append(1)

    # 5. Stealth international / moderate-amount fraud (includes realistic edge overlap)
    for _ in range(n_fraud_stealth):
        avg_spend = float(rng.uniform(1200, 3500))
        amount = float(rng.uniform(6500, 48000))
        amount_ratio = amount / avg_spend
        location_risk = int(rng.choice([1, 2], p=[0.30, 0.70]))
        frequency_level = int(rng.choice([0, 1, 2], p=[0.20, 0.50, 0.30]))
        is_unusual_hour = int(rng.choice([0, 1], p=[0.40, 0.60]))
        is_new_device = int(rng.choice([0, 1], p=[0.25, 0.75]))
        merchant_risk = int(rng.choice([1, 2], p=[0.35, 0.65]))
        rows.append([amount, amount_ratio, location_risk, frequency_level, is_unusual_hour, is_new_device, merchant_risk])
        labels.append(1)

    X = np.array(rows, dtype=np.float64)
    y = np.array(labels, dtype=np.int64)

    perm = rng.permutation(len(y))
    return X[perm], y[perm]
