"""Persistent cryptographic configuration and password policy helpers."""

from __future__ import annotations

import json
import os
import re
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SECRETS_PATH = BASE_DIR / "data" / ".secrets.json"


def _load_or_create_secrets(secrets_path: Path = SECRETS_PATH) -> dict[str, str]:
    if secrets_path.exists():
        try:
            data = json.loads(secrets_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("flask_secret_key") and data.get("card_token_salt"):
                return data
        except (OSError, ValueError):
            pass

    secrets_path.parent.mkdir(parents=True, exist_ok=True)
    generated = {
        "flask_secret_key": secrets.token_hex(32),
        "card_token_salt": secrets.token_hex(24),
    }
    secrets_path.write_text(json.dumps(generated, indent=2), encoding="utf-8")
    return generated


def get_flask_secret_key() -> str:
    env_val = os.environ.get("FLASK_SECRET_KEY", "").strip()
    if env_val:
        return env_val
    return _load_or_create_secrets()["flask_secret_key"]


def get_card_token_salt() -> str:
    env_val = os.environ.get("CARD_TOKEN_SALT", "").strip()
    if env_val:
        return env_val
    return _load_or_create_secrets()["card_token_salt"]


def validate_password_strength(password: str) -> str | None:
    """Enforce >= 8 characters with uppercase, lowercase, and a digit."""
    if len(password) < 8:
        return "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return "Password must contain at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return "Password must contain at least one lowercase letter."
    if not re.search(r"\d", password):
        return "Password must contain at least one number."
    return None
