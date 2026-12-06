"""Cyber Security risk analysis, PCI-DSS masking, Impossible Travel, and 5-step fraud evaluation."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from .config import get_card_token_salt

if TYPE_CHECKING:
    from .model import FraudModelService

DEFAULT_RISK_CONFIG: dict[str, Any] = {
    "otp_threshold": 35.0,
    "block_threshold": 68.0,
    "ml_weight": 0.60,
    "rules": {
        "spend_spike": True,
        "impossible_travel": True,
        "geo_location": True,
        "velocity": True,
        "new_device": True,
        "odd_hour": True,
        "high_risk_merchant": True,
    },
}

def normalize_risk_config(raw: dict[str, Any] | None = None) -> dict[str, Any]:
    """Merge partial risk threshold / rule-toggle config safely with defaults."""
    raw = raw or {}
    default_rules = dict(DEFAULT_RISK_CONFIG["rules"])
    incoming_rules = raw.get("rules") if isinstance(raw.get("rules"), dict) else {}
    for key in default_rules:
        if key in incoming_rules:
            default_rules[key] = bool(incoming_rules[key])
    try:
        otp_thr = float(raw.get("otp_threshold", DEFAULT_RISK_CONFIG["otp_threshold"]))
    except (TypeError, ValueError):
        otp_thr = 35.0
    try:
        blk_thr = float(raw.get("block_threshold", DEFAULT_RISK_CONFIG["block_threshold"]))
    except (TypeError, ValueError):
        blk_thr = 68.0
    try:
        ml_w = float(raw.get("ml_weight", DEFAULT_RISK_CONFIG["ml_weight"]))
    except (TypeError, ValueError):
        ml_w = 0.60

    otp_thr = max(10.0, min(75.0, round(otp_thr, 1)))
    blk_thr = max(otp_thr + 10.0, min(95.0, round(blk_thr, 1)))
    ml_w = max(0.10, min(0.90, round(ml_w, 2)))
    return {
        "otp_threshold": otp_thr,
        "block_threshold": blk_thr,
        "ml_weight": ml_w,
        "rules": default_rules,
    }

LOCATION_RISK_MAP = {
    "ahmedabad": 0,
    "home": 0,
    "mumbai": 1,
    "delhi": 1,
    "bengaluru": 1,
    "domestic": 1,
    "international": 2,
}

FREQUENCY_MAP = {
    "normal": 0,
    "high": 1,
    "very high": 2,
    "very_high": 2,
}

MERCHANT_RISK_MAP = {
    "retail": 0,
    "groceries": 0,
    "dining": 0,
    "transfer": 1,
    "electronics": 1,
    "travel": 1,
    "jewelry": 1,
    "crypto": 2,
    "gaming": 2,
    "gift_cards": 2,
}


def mask_card_number(card_input: str) -> str:
    """Mask card PAN to PCI-DSS safe format (e.g. XXXX-XXXX-XXXX-4821)."""
    digits = re.sub(r"\D", "", card_input or "")
    last4 = digits[-4:] if len(digits) >= 4 else (digits.zfill(4) if digits else "0000")
    return f"XXXX-XXXX-XXXX-{last4}"


def tokenize_card(card_input: str) -> str:
    """Create a one-way salted SHA-256 token so raw PANs are never stored."""
    digits = re.sub(r"\D", "", card_input or "") or "0000"
    salt = get_card_token_salt()
    digest = hashlib.sha256(f"{salt}:{digits}".encode("utf-8")).hexdigest()
    return f"tok_{digest[:16]}"


def extract_features(payload: dict[str, Any]) -> tuple[list[float], dict[str, Any]]:
    """Parse raw transaction inputs into ML features and normalized context."""
    amount = max(1.0, float(payload.get("amount", 0)))
    avg_spend = max(100.0, float(payload.get("avg_spend", 2000)))
    amount_ratio = round(amount / avg_spend, 2)

    location_raw = str(payload.get("location", "Ahmedabad")).strip()
    home_city = str(payload.get("home_city", "Ahmedabad")).strip() or "Ahmedabad"
    loc_key = location_raw.lower()
    if loc_key == home_city.lower():
        location_risk = 0
    else:
        location_risk = LOCATION_RISK_MAP.get(loc_key, 1)

    frequency_raw = str(payload.get("frequency", "Normal")).strip()
    frequency_level = FREQUENCY_MAP.get(frequency_raw.lower(), 0)

    hour = int(payload.get("hour", 12)) % 24
    is_unusual_hour = 1 if (hour <= 5 or hour >= 23) else 0

    device_raw = str(payload.get("device", "trusted")).strip().lower()
    is_new_device = 1 if device_raw in {"new", "unrecognized", "unknown", "1", "true"} else 0

    merchant_raw = str(payload.get("merchant", "Retail")).strip()
    merchant_risk = MERCHANT_RISK_MAP.get(merchant_raw.lower(), 0)

    features = [
        amount,
        amount_ratio,
        float(location_risk),
        float(frequency_level),
        float(is_unusual_hour),
        float(is_new_device),
        float(merchant_risk),
    ]
    context = {
        "amount": amount,
        "avg_spend": avg_spend,
        "amount_ratio": amount_ratio,
        "location": location_raw,
        "home_city": home_city,
        "location_risk": location_risk,
        "frequency": frequency_raw,
        "frequency_level": frequency_level,
        "hour": hour,
        "is_unusual_hour": is_unusual_hour,
        "device": "Unrecognized Device" if is_new_device else "Trusted Known Device",
        "is_new_device": is_new_device,
        "merchant": merchant_raw,
        "merchant_risk": merchant_risk,
    }
    return features, context


def _check_impossible_travel(
    ctx: dict[str, Any], previous_txn: dict[str, Any] | None
) -> tuple[int, dict[str, str] | None]:
    """Detect physically impossible travel between consecutive transaction cities."""
    if not previous_txn:
        return 0, None

    prev_loc = str(previous_txn.get("location", "")).strip()
    curr_loc = ctx["location"]
    if not prev_loc or prev_loc.lower() == curr_loc.lower():
        return 0, None

    try:
        prev_dt = datetime.fromisoformat(str(previous_txn["created_at"]))
        if prev_dt.tzinfo is None:
            prev_dt = prev_dt.replace(tzinfo=timezone.utc)
        now_dt = datetime.now(timezone.utc)
        minutes_elapsed = max(0.0, (now_dt - prev_dt).total_seconds() / 60.0)
    except (ValueError, KeyError, TypeError):
        return 0, None

    involves_intl = prev_loc.lower() == "international" or curr_loc.lower() == "international"
    threshold_mins = 180.0 if involves_intl else 45.0
    if minutes_elapsed <= threshold_mins:
        return 34, {
            "severity": "high",
            "concept": "Threat Detection (Impossible Travel)",
            "title": f"Geo-Velocity Anomaly ({prev_loc} → {curr_loc} in {int(minutes_elapsed)}m)",
            "detail": (
                f"Previous activity was in {prev_loc} {int(minutes_elapsed)} min ago; "
                f"rapid jump to {curr_loc} indicates possible stolen credentials or proxy."
            ),
        }
    return 0, None


def _evaluate_cyber_signals(
    ctx: dict[str, Any],
    previous_txn: dict[str, Any] | None = None,
    *,
    risk_config: dict[str, Any] | None = None,
    is_whitelisted: bool = False,
) -> tuple[int, list[dict[str, str]], bool]:
    """Compute explainable Cyber Security heuristic risk score and triggered signals."""
    cfg = normalize_risk_config(risk_config)
    rules = cfg["rules"]
    score = 0
    signals: list[dict[str, str]] = []
    ratio = ctx["amount_ratio"]

    if rules.get("spend_spike", True):
        if ratio >= 15:
            score += 32
            signals.append(
                {
                    "severity": "high",
                    "concept": "Risk Analysis",
                    "title": f"Extreme Spend Spike ({ratio:.1f}x baseline)",
                    "detail": f"₹{ctx['amount']:,.0f} vs cardholder's normal ₹{ctx['avg_spend']:,.0f} average spend.",
                }
            )
        elif ratio >= 5:
            score += 18
            signals.append(
                {
                    "severity": "medium",
                    "concept": "Risk Analysis",
                    "title": f"Elevated Transaction Amount ({ratio:.1f}x baseline)",
                    "detail": f"Significantly above usual ₹{ctx['avg_spend']:,.0f} spending profile.",
                }
            )
        else:
            signals.append(
                {
                    "severity": "low",
                    "concept": "Risk Analysis",
                    "title": "Amount Within Historical Pattern",
                    "detail": f"₹{ctx['amount']:,.0f} aligns closely with ₹{ctx['avg_spend']:,.0f} average.",
                }
            )

    has_impossible_travel = False
    if rules.get("impossible_travel", True):
        travel_pts, travel_sig = _check_impossible_travel(ctx, previous_txn)
        has_impossible_travel = travel_sig is not None
        if travel_sig is not None:
            score += travel_pts
            signals.append(travel_sig)

    if rules.get("geo_location", True):
        if ctx["location_risk"] == 2:
            score += 28
            signals.append(
                {
                    "severity": "high",
                    "concept": "Threat Detection",
                    "title": "International Geo-Location Anomaly",
                    "detail": f"Transaction originated outside India while home base is {ctx['home_city']}.",
                }
            )
        elif ctx["location_risk"] == 1:
            score += 12
            signals.append(
                {
                    "severity": "medium",
                    "concept": "Threat Detection",
                    "title": f"Out-of-City Location ({ctx['location']})",
                    "detail": f"Differs from cardholder's primary city ({ctx['home_city']}).",
                }
            )
        else:
            signals.append(
                {
                    "severity": "low",
                    "concept": "Threat Detection",
                    "title": f"Verified Home Location ({ctx['location']})",
                    "detail": "Matches cardholder's expected geographic profile.",
                }
            )

    if rules.get("velocity", True):
        if ctx["frequency_level"] == 2:
            score += 25
            signals.append(
                {
                    "severity": "high",
                    "concept": "Cyber Fraud",
                    "title": "Very High Velocity Burst",
                    "detail": "Rapid back-to-back attempts often indicate automated card testing or takeover.",
                }
            )
        elif ctx["frequency_level"] == 1:
            score += 12
            signals.append(
                {
                    "severity": "medium",
                    "concept": "Cyber Fraud",
                    "title": "Elevated Transaction Frequency",
                    "detail": "Higher than usual transaction rate in a short window.",
                }
            )

    if rules.get("new_device", True) and ctx["is_new_device"]:
        score += 15
        signals.append(
            {
                "severity": "high",
                "concept": "Data Security",
                "title": "Unrecognized Device Fingerprint",
                "detail": "Checkout initiated from a device not previously bound to this card.",
            }
        )

    if rules.get("odd_hour", True) and ctx["is_unusual_hour"]:
        score += 10
        signals.append(
            {
                "severity": "medium",
                "concept": "Threat Detection",
                "title": f"Odd-Hour Activity ({ctx['hour']:02d}:00 hrs)",
                "detail": "Late-night transaction window carries elevated unauthorized-use risk.",
            }
        )

    if rules.get("high_risk_merchant", True) and ctx["merchant_risk"] == 2:
        score += 12
        signals.append(
            {
                "severity": "medium",
                "concept": "Cyber Fraud",
                "title": f"High-Risk Merchant ({ctx['merchant']})",
                "detail": "Digital cash-equivalent categories are prime targets for rapid liquidation.",
            }
        )

    if is_whitelisted:
        score = max(0, score - 14)
        signals.append(
            {
                "severity": "low",
                "concept": "Customer Whitelist",
                "title": "Trusted Merchant / Payee Whitelisted",
                "detail": "Customer marked this payee or merchant category as trusted (-14 heuristic risk).",
            }
        )

    return min(100, score), signals, has_impossible_travel


def analyze_transaction(
    payload: dict[str, Any],
    model_service: FraudModelService,
    *,
    previous_txn: dict[str, Any] | None = None,
    risk_config: dict[str, Any] | None = None,
    is_whitelisted: bool = False,
) -> dict[str, Any]:
    """Execute the 5-step fraud detection pipeline with Geo-Velocity, Whitelist & ML scoring."""
    cfg = normalize_risk_config(risk_config)
    cardholder = str(payload.get("cardholder", "Cardholder")).strip() or "Cardholder"
    raw_card = str(payload.get("card_number", "0000-0000-0000-0000"))
    masked_card = mask_card_number(raw_card)
    card_token = tokenize_card(raw_card)

    features, ctx = extract_features(payload)
    heuristic_score, signals, has_impossible_travel = _evaluate_cyber_signals(
        ctx,
        previous_txn=previous_txn,
        risk_config=cfg,
        is_whitelisted=is_whitelisted,
    )

    ml_probability = model_service.predict_fraud_probability(features)
    ml_score = round(ml_probability * 100, 1)

    ml_w = cfg["ml_weight"]
    rule_w = round(1.0 - ml_w, 2)
    combined_risk = round(ml_w * ml_score + rule_w * heuristic_score, 1)

    rules = cfg["rules"]
    multi_factor_flags = sum(
        [
            rules.get("geo_location", True) and ctx["location_risk"] > 0,
            rules.get("velocity", True) and ctx["frequency_level"] > 0,
            rules.get("new_device", True) and bool(ctx["is_new_device"]),
            rules.get("odd_hour", True) and bool(ctx["is_unusual_hour"]),
            rules.get("high_risk_merchant", True) and ctx["merchant_risk"] == 2,
            has_impossible_travel,
        ]
    )

    block_thr = cfg["block_threshold"]
    otp_thr = cfg["otp_threshold"]
    if is_whitelisted and combined_risk < block_thr:
        combined_risk = max(0.0, round(combined_risk - 8.0, 1))

    if combined_risk >= block_thr or (ml_score >= max(78.0, block_thr + 10.0) and multi_factor_flags >= 2):
        verdict = "Potential Fraud"
        risk_level = "Critical" if combined_risk >= max(82.0, block_thr + 14.0) else "High"
        recommended_action = "Transaction Blocked — Freeze Card & Alert Cardholder"
        alert_status = "Blocked"
    elif combined_risk >= otp_thr:
        verdict = "Suspicious"
        risk_level = "Medium"
        recommended_action = "Hold Transaction — 6-Digit 2FA OTP Required"
        alert_status = "2FA Pending"
    else:
        verdict = "Genuine"
        risk_level = "Low"
        recommended_action = "Approve Transaction — Standard Monitoring"
        alert_status = "Cleared"

    pipeline_steps = [
        {
            "step": 1,
            "name": "Transaction Input",
            "status": "completed",
            "summary": f"₹{ctx['amount']:,.0f} • {ctx['location']} • {ctx['frequency']} freq • {masked_card}",
        },
        {
            "step": 2,
            "name": "Data Analysis",
            "status": "completed",
            "summary": (
                f"Spend ratio {ctx['amount_ratio']}x • {multi_factor_flags} flags"
                + (" • Impossible Travel!" if has_impossible_travel else "")
            ),
        },
        {
            "step": 3,
            "name": "Machine Learning",
            "status": "completed",
            "summary": f"Random Forest fraud probability: {ml_score:.1f}%",
        },
        {
            "step": 4,
            "name": "Fraud Prediction",
            "status": "completed",
            "summary": f"Verdict: {verdict} (Combined Risk {combined_risk:.1f}/100)",
        },
        {
            "step": 5,
            "name": "Security Alert",
            "status": "alert" if verdict != "Genuine" else "completed",
            "summary": recommended_action,
        },
    ]

    return {
        "cardholder": cardholder,
        "masked_card": masked_card,
        "card_token": card_token,
        "amount": ctx["amount"],
        "avg_spend": ctx["avg_spend"],
        "amount_ratio": ctx["amount_ratio"],
        "location": ctx["location"],
        "home_city": ctx["home_city"],
        "frequency": ctx["frequency"],
        "hour": ctx["hour"],
        "device": ctx["device"],
        "merchant": ctx["merchant"],
        "ml_probability": ml_score,
        "heuristic_score": heuristic_score,
        "combined_risk": combined_risk,
        "verdict": verdict,
        "risk_level": risk_level,
        "recommended_action": recommended_action,
        "alert_status": alert_status,
        "signals": signals,
        "pipeline_steps": pipeline_steps,
        "features": features,
    }
