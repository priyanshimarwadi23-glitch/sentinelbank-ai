"""SQLite persistence, 3-tier RBAC, brute-force protection, balances, 2FA OTP, notifications & audit log."""

from __future__ import annotations

import csv
import io
import json
import os
import secrets
import sqlite3
import tempfile
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

import numpy as np
from werkzeug.security import check_password_hash, generate_password_hash

from .config import validate_password_strength
from .model import FraudModelService
from .notifier import (
    DEFAULT_ALERT_CHANNELS,
    dispatch_alert_async,
    normalize_alert_channels,
    public_alert_channels,
)
from .security import (
    DEFAULT_RISK_CONFIG,
    analyze_transaction,
    extract_features,
    mask_card_number,
    normalize_risk_config,
    tokenize_card,
)

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = BASE_DIR / "data" / "sentinelbank.db"

MAX_LOGIN_FAILURES = 5
LOCKOUT_MINUTES = 5
OTP_TTL_MINUTES = 5
MAX_OTP_ATTEMPTS = 3


class BankRepository:
    """Thread-safe SQLite repository enforcing RBAC, banking balances, OTPs, and audit logging."""

    def __init__(
        self,
        model_service: FraudModelService,
        db_path: Path = DEFAULT_DB_PATH,
        on_event: Callable[[str], None] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._model_service = model_service
        self._on_event = on_event
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()
        self._seed_if_empty()

    def _emit_event(self, event_name: str) -> None:
        if self._on_event is not None:
            try:
                self._on_event(event_name)
            except Exception:
                pass

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            user_cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
            has_otp = (
                conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='otp_challenges'"
                ).fetchone()
                is not None
            )
            if user_cols and ("balance" not in user_cols or not has_otp):
                conn.executescript(
                    """
                    DROP TABLE IF EXISTS otp_challenges;
                    DROP TABLE IF EXISTS notifications;
                    DROP TABLE IF EXISTS login_attempts;
                    DROP TABLE IF EXISTS transactions;
                    DROP TABLE IF EXISTS registration_requests;
                    DROP TABLE IF EXISTS bank_integrations;
                    DROP TABLE IF EXISTS audit_logs;
                    DROP TABLE IF EXISTS users;
                    """
                )

            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    account_number TEXT UNIQUE NOT NULL,
                    full_name TEXT NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    phone TEXT NOT NULL DEFAULT '+91-9000000000',
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('super_admin', 'admin', 'customer')),
                    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active')),
                    home_city TEXT NOT NULL DEFAULT 'Ahmedabad',
                    masked_card TEXT NOT NULL,
                    card_token TEXT NOT NULL,
                    avg_spend REAL NOT NULL DEFAULT 2000.0,
                    credit_limit REAL NOT NULL DEFAULT 150000.0,
                    balance REAL NOT NULL DEFAULT 50000.0,
                    card_status TEXT NOT NULL DEFAULT 'Active' CHECK(card_status IN ('Active', 'Frozen')),
                    online_enabled INTEGER NOT NULL DEFAULT 1,
                    intl_enabled INTEGER NOT NULL DEFAULT 1,
                    daily_spend_limit REAL NOT NULL DEFAULT 150000.0,
                    created_at TEXT NOT NULL
                );

                CREATE UNIQUE INDEX IF NOT EXISTS idx_single_super_admin
                ON users(role) WHERE role = 'super_admin';

                CREATE TABLE IF NOT EXISTS registration_requests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    full_name TEXT NOT NULL,
                    email TEXT NOT NULL,
                    phone TEXT NOT NULL DEFAULT '+91-9000000000',
                    password_hash TEXT NOT NULL,
                    requested_role TEXT NOT NULL CHECK(requested_role IN ('admin', 'customer')),
                    home_city TEXT NOT NULL DEFAULT 'Ahmedabad',
                    masked_card TEXT NOT NULL,
                    card_token TEXT NOT NULL,
                    avg_spend REAL NOT NULL DEFAULT 2000.0,
                    credit_limit REAL NOT NULL DEFAULT 150000.0,
                    balance REAL NOT NULL DEFAULT 50000.0,
                    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'approved', 'rejected')),
                    reviewed_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
                    reviewed_by_name TEXT,
                    reviewed_at TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS login_attempts (
                    identifier TEXT PRIMARY KEY,
                    failures INTEGER NOT NULL DEFAULT 0,
                    locked_until TEXT
                );

                CREATE TABLE IF NOT EXISTS notifications (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    level TEXT NOT NULL DEFAULT 'info',
                    is_read INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    actor_id INTEGER,
                    actor_name TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    details TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS bank_integrations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    bank_name TEXT NOT NULL,
                    api_key TEXT UNIQUE NOT NULL,
                    status TEXT NOT NULL DEFAULT 'Active',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS transactions (
                    id TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    cardholder TEXT NOT NULL,
                    masked_card TEXT NOT NULL,
                    card_token TEXT NOT NULL,
                    amount REAL NOT NULL,
                    avg_spend REAL NOT NULL,
                    amount_ratio REAL NOT NULL,
                    home_city TEXT NOT NULL,
                    location TEXT NOT NULL,
                    frequency TEXT NOT NULL,
                    hour INTEGER NOT NULL,
                    device TEXT NOT NULL,
                    merchant TEXT NOT NULL,
                    ml_probability REAL NOT NULL,
                    heuristic_score REAL NOT NULL,
                    combined_risk REAL NOT NULL,
                    verdict TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    recommended_action TEXT NOT NULL,
                    alert_status TEXT NOT NULL,
                    signals_json TEXT NOT NULL,
                    pipeline_json TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT 'Portal',
                    transfer_recipient_id INTEGER,
                    transfer_recipient_name TEXT,
                    feedback_label INTEGER,
                    timestamp TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS otp_challenges (
                    txn_id TEXT PRIMARY KEY REFERENCES transactions(id) ON DELETE CASCADE,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    otp_hash TEXT NOT NULL,
                    otp_preview TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    verified INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS trusted_whitelists (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    entry_type TEXT NOT NULL CHECK(entry_type IN ('merchant', 'recipient')),
                    entry_value TEXT NOT NULL,
                    label TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE(user_id, entry_type, entry_value)
                );

                CREATE TABLE IF NOT EXISTS user_sessions (
                    session_id TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    ip_address TEXT NOT NULL,
                    user_agent TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS password_reset_otps (
                    email TEXT PRIMARY KEY,
                    otp_hash TEXT NOT NULL,
                    otp_preview TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS system_settings (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            # Non-destructive column upgrades for existing databases
            existing_cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
            if "online_enabled" not in existing_cols:
                conn.execute("ALTER TABLE users ADD COLUMN online_enabled INTEGER NOT NULL DEFAULT 1")
            if "intl_enabled" not in existing_cols:
                conn.execute("ALTER TABLE users ADD COLUMN intl_enabled INTEGER NOT NULL DEFAULT 1")
            if "daily_spend_limit" not in existing_cols:
                conn.execute("ALTER TABLE users ADD COLUMN daily_spend_limit REAL NOT NULL DEFAULT 150000.0")
                conn.execute("UPDATE users SET daily_spend_limit = CASE WHEN credit_limit > 0 THEN credit_limit ELSE 150000.0 END")

    def _seed_if_empty(self) -> None:
        with self._lock, self._connect() as conn:
            count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            if count == 0:
                self._seed_initial_data_locked(conn)

    def reset_system_data(self, *, actor: dict[str, Any] | None = None) -> None:
        """Reset all accounts, pending requests, audit logs, and transactions."""
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                DELETE FROM otp_challenges;
                DELETE FROM password_reset_otps;
                DELETE FROM trusted_whitelists;
                DELETE FROM user_sessions;
                DELETE FROM system_settings;
                DELETE FROM notifications;
                DELETE FROM login_attempts;
                DELETE FROM transactions;
                DELETE FROM registration_requests;
                DELETE FROM audit_logs;
                DELETE FROM bank_integrations;
                DELETE FROM users;
                DELETE FROM sqlite_sequence WHERE name IN (
                    'users', 'registration_requests', 'audit_logs', 'bank_integrations', 'notifications', 'trusted_whitelists'
                );
                """
            )
            self._seed_initial_data_locked(conn)
            if actor is not None:
                self._log_audit_locked(
                    conn,
                    actor_id=1,
                    actor_name=actor["full_name"],
                    actor_role=actor["role"],
                    action="SYSTEM_RESET",
                    target_type="system",
                    target_id="sentinelbank",
                    details="System database reset by Super Admin.",
                )
        self._emit_event("system_reset")

    @staticmethod
    def _next_account_number_locked(conn: sqlite3.Connection, role: str) -> str:
        prefix = "SA" if role == "super_admin" else ("ADM" if role == "admin" else "SB")
        count = conn.execute("SELECT COALESCE(MAX(id), 0) FROM users").fetchone()[0] + 1
        return f"{prefix}-{100000 + count}"

    @staticmethod
    def _log_audit_locked(
        conn: sqlite3.Connection,
        *,
        actor_id: int | None,
        actor_name: str,
        actor_role: str,
        action: str,
        target_type: str,
        target_id: str,
        details: str,
    ) -> None:
        conn.execute(
            """
            INSERT INTO audit_logs (
                actor_id, actor_name, actor_role, action, target_type, target_id, details, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                actor_id,
                actor_name,
                actor_role,
                action,
                target_type,
                str(target_id),
                details,
                datetime.now(timezone.utc).isoformat(),
            ),
        )

    @staticmethod
    def _notify_locked(
        conn: sqlite3.Connection,
        *,
        user_id: int,
        title: str,
        message: str,
        level: str = "info",
    ) -> None:
        conn.execute(
            """
            INSERT INTO notifications (user_id, title, message, level, is_read, created_at)
            VALUES (?, ?, ?, ?, 0, ?)
            """,
            (user_id, title, message, level, datetime.now(timezone.utc).isoformat()),
        )

    def _seed_initial_data_locked(self, conn: sqlite3.Connection) -> None:
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT INTO users (
                account_number, full_name, email, phone, password_hash, role, status, home_city,
                masked_card, card_token, avg_spend, credit_limit, balance, card_status,
                online_enabled, intl_enabled, daily_spend_limit, created_at
            ) VALUES (?, ?, ?, ?, ?, 'super_admin', 'active', 'Mumbai', 'SUPER-ADMIN-ROOT', 'tok_super_admin', 0, 0, 0, 'Active', 1, 1, 0, ?)
            """,
            (
                "SA-100001",
                "Super Admin",
                "superadmin@sentinelbank.in",
                "+91-9800000001",
                generate_password_hash("SuperAdmin@123"),
                now,
            ),
        )
        conn.execute(
            """
            INSERT INTO bank_integrations (bank_name, api_key, status, created_at)
            VALUES (?, ?, 'Active', ?)
            """,
            ("SentinelBank Core Banking", "sb_live_sentinel_core_2026", now),
        )
        conn.execute(
            "INSERT OR IGNORE INTO system_settings (key, value_json, updated_at) VALUES (?, ?, ?)",
            ("risk_config", json.dumps(DEFAULT_RISK_CONFIG), now),
        )
        conn.execute(
            "INSERT OR IGNORE INTO system_settings (key, value_json, updated_at) VALUES (?, ?, ?)",
            ("alert_channels", json.dumps(DEFAULT_ALERT_CHANNELS), now),
        )
        self._log_audit_locked(
            conn,
            actor_id=1,
            actor_name="Super Admin",
            actor_role="super_admin",
            action="SYSTEM_INITIALIZED",
            target_type="system",
            target_id="sentinelbank",
            details="Initialized clean system with single Super Admin account.",
        )

    @classmethod
    def _insert_user_locked(
        cls,
        conn: sqlite3.Connection,
        *,
        full_name: str,
        email: str,
        phone: str,
        password_hash: str,
        role: str,
        home_city: str,
        masked_card: str,
        card_token: str,
        avg_spend: float,
        credit_limit: float,
        balance: float = 50000.0,
        daily_spend_limit: float | None = None,
    ) -> int:
        now = datetime.now(timezone.utc).isoformat()
        account_number = cls._next_account_number_locked(conn, role)
        c_limit = float(credit_limit if role == "customer" else 0.0)
        d_limit = float(daily_spend_limit if daily_spend_limit is not None else c_limit) if role == "customer" else 0.0
        cur = conn.execute(
            """
            INSERT INTO users (
                account_number, full_name, email, phone, password_hash, role, status, home_city,
                masked_card, card_token, avg_spend, credit_limit, balance, card_status,
                online_enabled, intl_enabled, daily_spend_limit, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, 'Active', 1, 1, ?, ?)
            """,
            (
                account_number,
                full_name.strip(),
                email.strip().lower(),
                phone.strip() or "+91-9000000000",
                password_hash,
                role,
                home_city.strip() or "Ahmedabad",
                masked_card,
                card_token,
                float(avg_spend if role == "customer" else 0.0),
                c_limit,
                float(balance if role == "customer" else 0.0),
                d_limit,
                now,
            ),
        )
        return int(cur.lastrowid)

    @staticmethod
    def _row_to_public_user(row: sqlite3.Row) -> dict[str, Any]:
        keys = set(row.keys())
        return {
            "id": row["id"],
            "account_number": row["account_number"],
            "full_name": row["full_name"],
            "email": row["email"],
            "phone": row["phone"],
            "role": row["role"],
            "status": row["status"],
            "home_city": row["home_city"],
            "masked_card": row["masked_card"],
            "card_token": row["card_token"],
            "avg_spend": row["avg_spend"],
            "credit_limit": row["credit_limit"],
            "balance": row["balance"],
            "card_status": row["card_status"],
            "online_enabled": bool(row["online_enabled"]) if "online_enabled" in keys else True,
            "intl_enabled": bool(row["intl_enabled"]) if "intl_enabled" in keys else True,
            "daily_spend_limit": float(row["daily_spend_limit"]) if "daily_spend_limit" in keys else float(row["credit_limit"]),
            "created_at": row["created_at"],
        }

    @staticmethod
    def _row_to_request(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "full_name": row["full_name"],
            "email": row["email"],
            "phone": row["phone"],
            "requested_role": row["requested_role"],
            "home_city": row["home_city"],
            "masked_card": row["masked_card"],
            "card_token": row["card_token"],
            "avg_spend": row["avg_spend"],
            "credit_limit": row["credit_limit"],
            "balance": row["balance"],
            "status": row["status"],
            "reviewed_by": row["reviewed_by"],
            "reviewed_by_name": row["reviewed_by_name"],
            "reviewed_at": row["reviewed_at"],
            "created_at": row["created_at"],
        }

    @staticmethod
    def _row_to_audit(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "actor_id": row["actor_id"],
            "actor_name": row["actor_name"],
            "actor_role": row["actor_role"],
            "action": row["action"],
            "target_type": row["target_type"],
            "target_id": row["target_id"],
            "details": row["details"],
            "created_at": row["created_at"],
        }

    @staticmethod
    def _row_to_txn(row: sqlite3.Row, otp_preview: str | None = None) -> dict[str, Any]:
        return {
            "id": row["id"],
            "user_id": row["user_id"],
            "cardholder": row["cardholder"],
            "masked_card": row["masked_card"],
            "card_token": row["card_token"],
            "amount": row["amount"],
            "avg_spend": row["avg_spend"],
            "amount_ratio": row["amount_ratio"],
            "home_city": row["home_city"],
            "location": row["location"],
            "frequency": row["frequency"],
            "hour": row["hour"],
            "device": row["device"],
            "merchant": row["merchant"],
            "ml_probability": row["ml_probability"],
            "heuristic_score": row["heuristic_score"],
            "combined_risk": row["combined_risk"],
            "verdict": row["verdict"],
            "risk_level": row["risk_level"],
            "recommended_action": row["recommended_action"],
            "alert_status": row["alert_status"],
            "signals": json.loads(row["signals_json"]),
            "pipeline_steps": json.loads(row["pipeline_json"]),
            "source": row["source"],
            "transfer_recipient_id": row["transfer_recipient_id"],
            "transfer_recipient_name": row["transfer_recipient_name"],
            "feedback_label": row["feedback_label"],
            "otp_preview": otp_preview,
            "timestamp": row["timestamp"],
            "created_at": row["created_at"],
        }

    @staticmethod
    def _get_user_row_locked(conn: sqlite3.Connection, user_id: int) -> sqlite3.Row | None:
        return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    @staticmethod
    def _get_setting_locked(conn: sqlite3.Connection, key: str, default: dict[str, Any]) -> dict[str, Any]:
        row = conn.execute("SELECT value_json FROM system_settings WHERE key = ?", (key,)).fetchone()
        if row is None:
            return dict(default)
        try:
            loaded = json.loads(row["value_json"])
            return loaded if isinstance(loaded, dict) else dict(default)
        except ValueError:
            return dict(default)

    @staticmethod
    def _set_setting_locked(conn: sqlite3.Connection, key: str, val: dict[str, Any]) -> None:
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT INTO system_settings (key, value_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
            """,
            (key, json.dumps(val), now),
        )

    def get_risk_config(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            return normalize_risk_config(self._get_setting_locked(conn, "risk_config", DEFAULT_RISK_CONFIG))

    def save_risk_config(self, updates: dict[str, Any], *, actor: dict[str, Any]) -> dict[str, Any]:
        if actor["role"] != "super_admin":
            raise PermissionError("Only Super Admin can modify fraud risk thresholds and rule toggles.")
        with self._lock, self._connect() as conn:
            current = normalize_risk_config(self._get_setting_locked(conn, "risk_config", DEFAULT_RISK_CONFIG))
            merged = {
                **current,
                **updates,
                "rules": {**current["rules"], **(updates.get("rules") or {})},
            }
            clean = normalize_risk_config(merged)
            self._set_setting_locked(conn, "risk_config", clean)
            self._log_audit_locked(
                conn,
                actor_id=actor["id"],
                actor_name=actor["full_name"],
                actor_role=actor["role"],
                action="UPDATE_RISK_CONFIG",
                target_type="system_settings",
                target_id="risk_config",
                details=f"Thresholds set OTP>={clean['otp_threshold']}, Block>={clean['block_threshold']}, ML={int(clean['ml_weight']*100)}%.",
            )
        self._emit_event("risk_config_updated")
        return clean

    def get_alert_channels(self, *, mask_secret: bool = True) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            cfg = normalize_alert_channels(self._get_setting_locked(conn, "alert_channels", DEFAULT_ALERT_CHANNELS))
        return public_alert_channels(cfg) if mask_secret else cfg

    def save_alert_channels(self, updates: dict[str, Any], *, actor: dict[str, Any]) -> dict[str, Any]:
        if actor["role"] != "super_admin":
            raise PermissionError("Only Super Admin can configure SMTP or Webhook alert channels.")
        with self._lock, self._connect() as conn:
            existing = normalize_alert_channels(self._get_setting_locked(conn, "alert_channels", DEFAULT_ALERT_CHANNELS))
            clean = normalize_alert_channels(updates, existing=existing)
            self._set_setting_locked(conn, "alert_channels", clean)
            self._log_audit_locked(
                conn,
                actor_id=actor["id"],
                actor_name=actor["full_name"],
                actor_role=actor["role"],
                action="UPDATE_ALERT_CHANNELS",
                target_type="system_settings",
                target_id="alert_channels",
                details=f"Alert channels updated (SMTP={'ON' if clean['smtp_enabled'] else 'OFF'}, Webhook={'ON' if clean['webhook_enabled'] else 'OFF'}).",
            )
        self._emit_event("alert_channels_updated")
        return public_alert_channels(clean)

    # ---------------- Authentication, Brute-Force Protection & Passwords ----------------
    def authenticate_with_status(
        self, email: str, password: str, *, client_ip: str = "127.0.0.1"
    ) -> tuple[dict[str, Any] | None, str | None, int]:
        """Verify credentials with brute-force lockout protection and status checks."""
        clean_email = email.strip().lower()
        attempt_key = f"{clean_email}|{client_ip}"
        now_dt = datetime.now(timezone.utc)

        with self._lock, self._connect() as conn:
            lock_row = conn.execute(
                "SELECT * FROM login_attempts WHERE identifier = ?", (attempt_key,)
            ).fetchone()
            if lock_row and lock_row["locked_until"]:
                locked_until = datetime.fromisoformat(lock_row["locked_until"])
                if now_dt < locked_until:
                    rem_secs = int((locked_until - now_dt).total_seconds()) + 1
                    return (
                        None,
                        f"Too many failed login attempts. Account locked for {rem_secs}s.",
                        429,
                    )
                conn.execute("DELETE FROM login_attempts WHERE identifier = ?", (attempt_key,))

            row = conn.execute("SELECT * FROM users WHERE email = ?", (clean_email,)).fetchone()
            if row is not None:
                if check_password_hash(row["password_hash"], password):
                    conn.execute("DELETE FROM login_attempts WHERE identifier = ?", (attempt_key,))
                    user = self._row_to_public_user(row)
                    self._log_audit_locked(
                        conn,
                        actor_id=user["id"],
                        actor_name=user["full_name"],
                        actor_role=user["role"],
                        action="LOGIN_SUCCESS",
                        target_type="user",
                        target_id=str(user["id"]),
                        details=f"{user['role']} signed in ({user['email']}).",
                    )
                    return user, None, 200

                # Record failed attempt
                failures = (lock_row["failures"] if lock_row else 0) + 1
                locked_until_str = None
                if failures >= MAX_LOGIN_FAILURES:
                    locked_until_str = (now_dt + timedelta(minutes=LOCKOUT_MINUTES)).isoformat()
                conn.execute(
                    """
                    INSERT INTO login_attempts (identifier, failures, locked_until)
                    VALUES (?, ?, ?)
                    ON CONFLICT(identifier) DO UPDATE SET failures = excluded.failures, locked_until = excluded.locked_until
                    """,
                    (attempt_key, failures, locked_until_str),
                )
                self._log_audit_locked(
                    conn,
                    actor_id=row["id"],
                    actor_name=row["full_name"],
                    actor_role=row["role"],
                    action="ACCOUNT_LOCKED" if locked_until_str else "LOGIN_FAILED",
                    target_type="user",
                    target_id=str(row["id"]),
                    details=f"Failed login #{failures} for {clean_email} from {client_ip}.",
                )
                if locked_until_str:
                    channels = normalize_alert_channels(
                        self._get_setting_locked(conn, "alert_channels", DEFAULT_ALERT_CHANNELS)
                    )
                    dispatch_alert_async(
                        channels,
                        event_type="ACCOUNT_LOCKED",
                        title="Account Locked After Failed Logins",
                        message=f"Account {clean_email} locked for {LOCKOUT_MINUTES}m after {failures} failed logins from {client_ip}.",
                        recipient_email=clean_email,
                        metadata={"email": clean_email, "ip": client_ip},
                    )
                    return (
                        None,
                        f"Account temporarily locked after {MAX_LOGIN_FAILURES} failed attempts. Try again in {LOCKOUT_MINUTES} minutes.",
                        429,
                    )
                return None, "Invalid email or password.", 401

            req = conn.execute(
                "SELECT * FROM registration_requests WHERE email = ? ORDER BY id DESC LIMIT 1",
                (clean_email,),
            ).fetchone()
            if req is not None and check_password_hash(req["password_hash"], password):
                approver = "Super Admin" if req["requested_role"] == "admin" else "an Admin"
                if req["status"] == "pending":
                    return (
                        None,
                        f"Your {req['requested_role'].title()} account request is PENDING approval from {approver}.",
                        403,
                    )
                if req["status"] == "rejected":
                    by = req["reviewed_by_name"] or approver
                    return None, f"Your registration request was REJECTED by {by}.", 403

            return None, "Invalid email or password.", 401

    def change_password(self, user_id: int, old_password: str, new_password: str) -> None:
        policy_err = validate_password_strength(new_password)
        if policy_err:
            raise ValueError(policy_err)
        with self._lock, self._connect() as conn:
            row = self._get_user_row_locked(conn, user_id)
            if row is None:
                raise LookupError("User not found.")
            if not check_password_hash(row["password_hash"], old_password):
                raise PermissionError("Current password is incorrect.")
            conn.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (generate_password_hash(new_password), user_id),
            )
            self._log_audit_locked(
                conn,
                actor_id=row["id"],
                actor_name=row["full_name"],
                actor_role=row["role"],
                action="CHANGE_PASSWORD",
                target_type="user",
                target_id=str(row["id"]),
                details=f"{row['email']} changed their password.",
            )

    # ---------------- Active Sessions, Unlock & Forgot Password OTP ----------------
    def create_user_session(self, user_id: int, *, ip_address: str, user_agent: str) -> str:
        sid = secrets.token_urlsafe(18)
        now = datetime.now(timezone.utc).isoformat()
        ua_clean = (user_agent or "Unknown Client")[:160]
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO user_sessions (session_id, user_id, ip_address, user_agent, created_at, last_seen_at, revoked)
                VALUES (?, ?, ?, ?, ?, ?, 0)
                """,
                (sid, user_id, ip_address or "127.0.0.1", ua_clean, now, now),
            )
        return sid

    def verify_and_touch_session(self, session_id: str, user_id: int) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT revoked FROM user_sessions WHERE session_id = ? AND user_id = ?",
                (session_id, user_id),
            ).fetchone()
            if row is None or int(row["revoked"]) == 1:
                return False
            conn.execute(
                "UPDATE user_sessions SET last_seen_at = ? WHERE session_id = ?",
                (now, session_id),
            )
            return True

    def list_active_sessions(self, *, actor: dict[str, Any], current_sid: str = "") -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if actor["role"] == "super_admin":
                rows = conn.execute(
                    """
                    SELECT s.*, u.full_name, u.email, u.role
                    FROM user_sessions s
                    JOIN users u ON u.id = s.user_id
                    WHERE s.revoked = 0
                    ORDER BY s.last_seen_at DESC
                    LIMIT 60
                    """
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT s.*, u.full_name, u.email, u.role
                    FROM user_sessions s
                    JOIN users u ON u.id = s.user_id
                    WHERE s.user_id = ? AND s.revoked = 0
                    ORDER BY s.last_seen_at DESC
                    """,
                    (actor["id"],),
                ).fetchall()
        return [
            {
                "session_id": r["session_id"],
                "user_id": r["user_id"],
                "full_name": r["full_name"],
                "email": r["email"],
                "role": r["role"],
                "ip_address": r["ip_address"],
                "user_agent": r["user_agent"],
                "created_at": r["created_at"],
                "last_seen_at": r["last_seen_at"],
                "is_current": r["session_id"] == current_sid,
            }
            for r in rows
        ]

    def revoke_session(self, session_id: str, *, actor: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM user_sessions WHERE session_id = ?", (session_id,)).fetchone()
            if row is None:
                raise LookupError("Session not found.")
            if row["user_id"] != actor["id"] and actor["role"] != "super_admin":
                raise PermissionError("Cannot revoke another user's session.")
            conn.execute("UPDATE user_sessions SET revoked = 1 WHERE session_id = ?", (session_id,))
            self._log_audit_locked(
                conn,
                actor_id=actor["id"],
                actor_name=actor["full_name"],
                actor_role=actor["role"],
                action="SESSION_REVOKED",
                target_type="session",
                target_id=session_id[:12],
                details=f"Session {session_id[:12]} revoked by {actor['full_name']}.",
            )
        self._emit_event("sessions_changed")

    def revoke_all_sessions(
        self,
        *,
        target_user_id: int,
        actor: dict[str, Any],
        except_sid: str | None = None,
    ) -> int:
        if target_user_id != actor["id"] and actor["role"] != "super_admin":
            raise PermissionError("Cannot revoke sessions of another user.")
        with self._lock, self._connect() as conn:
            if except_sid:
                cur = conn.execute(
                    "UPDATE user_sessions SET revoked = 1 WHERE user_id = ? AND session_id != ? AND revoked = 0",
                    (target_user_id, except_sid),
                )
            else:
                cur = conn.execute(
                    "UPDATE user_sessions SET revoked = 1 WHERE user_id = ? AND revoked = 0",
                    (target_user_id,),
                )
            revoked_count = cur.rowcount
            self._log_audit_locked(
                conn,
                actor_id=actor["id"],
                actor_name=actor["full_name"],
                actor_role=actor["role"],
                action="REVOKE_ALL_SESSIONS",
                target_type="user",
                target_id=str(target_user_id),
                details=f"Revoked {revoked_count} active session(s) for user #{target_user_id}.",
            )
        self._emit_event("sessions_changed")
        return revoked_count

    @staticmethod
    def _locked_accounts_locked(conn: sqlite3.Connection) -> list[dict[str, Any]]:
        now_dt = datetime.now(timezone.utc)
        rows = conn.execute("SELECT * FROM login_attempts WHERE locked_until IS NOT NULL").fetchall()
        locked = []
        for r in rows:
            until = datetime.fromisoformat(r["locked_until"])
            if until > now_dt:
                email_part, _, ip_part = str(r["identifier"]).partition("|")
                locked.append(
                    {
                        "identifier": r["identifier"],
                        "email": email_part,
                        "ip_address": ip_part or "127.0.0.1",
                        "failures": r["failures"],
                        "locked_until": r["locked_until"],
                        "remaining_seconds": int((until - now_dt).total_seconds()) + 1,
                    }
                )
        return locked

    def get_locked_accounts(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            return self._locked_accounts_locked(conn)

    def unlock_account(self, identifier_or_email: str, *, actor: dict[str, Any]) -> int:
        if actor["role"] != "super_admin":
            raise PermissionError("Only Super Admin can manually unlock accounts.")
        target = identifier_or_email.strip().lower()
        if not target:
            raise ValueError("Target email or lockout identifier required.")
        with self._lock, self._connect() as conn:
            if "|" in target:
                cur = conn.execute("DELETE FROM login_attempts WHERE identifier = ?", (target,))
            else:
                cur = conn.execute("DELETE FROM login_attempts WHERE identifier LIKE ?", (f"{target}|%",))
            self._log_audit_locked(
                conn,
                actor_id=actor["id"],
                actor_name=actor["full_name"],
                actor_role=actor["role"],
                action="ACCOUNT_UNLOCKED",
                target_type="login_attempts",
                target_id=target,
                details=f"Super Admin unlocked '{target}' ({cur.rowcount} lockout record(s) cleared).",
            )
        self._emit_event("account_unlocked")
        return cur.rowcount

    def request_password_reset(self, email: str) -> dict[str, Any]:
        clean_email = email.strip().lower()
        with self._lock, self._connect() as conn:
            user_row = conn.execute("SELECT * FROM users WHERE email = ?", (clean_email,)).fetchone()
            if user_row is None:
                raise LookupError("No active account found with that email address.")
            otp_code = f"{100000 + secrets.randbelow(900000)}"
            expires_at = (datetime.now(timezone.utc) + timedelta(minutes=OTP_TTL_MINUTES)).isoformat()
            conn.execute(
                """
                INSERT INTO password_reset_otps (email, otp_hash, otp_preview, expires_at, attempts)
                VALUES (?, ?, ?, ?, 0)
                ON CONFLICT(email) DO UPDATE SET
                    otp_hash = excluded.otp_hash,
                    otp_preview = excluded.otp_preview,
                    expires_at = excluded.expires_at,
                    attempts = 0
                """,
                (clean_email, generate_password_hash(otp_code), otp_code, expires_at),
            )
            self._log_audit_locked(
                conn,
                actor_id=user_row["id"],
                actor_name=user_row["full_name"],
                actor_role=user_row["role"],
                action="PASSWORD_RESET_REQUESTED",
                target_type="user",
                target_id=str(user_row["id"]),
                details=f"Password reset OTP generated for {clean_email}.",
            )
            channels = normalize_alert_channels(
                self._get_setting_locked(conn, "alert_channels", DEFAULT_ALERT_CHANNELS)
            )
            dispatch_alert_async(
                channels,
                event_type="PASSWORD_RESET_OTP",
                title="Password Reset 6-Digit OTP",
                message=f"Your SentinelBank password reset code is {otp_code} (valid for {OTP_TTL_MINUTES} minutes).",
                recipient_email=clean_email,
                metadata={"email": clean_email},
            )
        return {"email": clean_email, "otp_preview": otp_code, "expires_minutes": OTP_TTL_MINUTES}

    def reset_password_with_otp(self, email: str, otp_code: str, new_password: str) -> None:
        clean_email = email.strip().lower()
        policy_err = validate_password_strength(new_password)
        if policy_err:
            raise ValueError(policy_err)
        with self._lock, self._connect() as conn:
            challenge = conn.execute(
                "SELECT * FROM password_reset_otps WHERE email = ?", (clean_email,)
            ).fetchone()
            if challenge is None:
                raise ValueError("No active password reset request found for this email.")
            if datetime.now(timezone.utc) > datetime.fromisoformat(challenge["expires_at"]):
                conn.execute("DELETE FROM password_reset_otps WHERE email = ?", (clean_email,))
                raise ValueError("Reset OTP has expired. Please request a new one.")
            if challenge["attempts"] >= MAX_OTP_ATTEMPTS:
                raise ValueError("Maximum reset OTP attempts exceeded. Request a new OTP.")
            if not check_password_hash(challenge["otp_hash"], otp_code.strip()):
                new_att = int(challenge["attempts"]) + 1
                conn.execute(
                    "UPDATE password_reset_otps SET attempts = ? WHERE email = ?",
                    (new_att, clean_email),
                )
                raise ValueError(f"Invalid reset OTP ({MAX_OTP_ATTEMPTS - new_att} attempts left).")

            user_row = conn.execute("SELECT * FROM users WHERE email = ?", (clean_email,)).fetchone()
            if user_row is None:
                raise LookupError("Account not found.")
            conn.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (generate_password_hash(new_password), user_row["id"]),
            )
            conn.execute("DELETE FROM password_reset_otps WHERE email = ?", (clean_email,))
            conn.execute("DELETE FROM login_attempts WHERE identifier LIKE ?", (f"{clean_email}|%",))
            conn.execute("UPDATE user_sessions SET revoked = 1 WHERE user_id = ?", (user_row["id"],))
            self._log_audit_locked(
                conn,
                actor_id=user_row["id"],
                actor_name=user_row["full_name"],
                actor_role=user_row["role"],
                action="PASSWORD_RESET_COMPLETED",
                target_type="user",
                target_id=str(user_row["id"]),
                details=f"Password reset completed via 6-digit OTP for {clean_email}; existing sessions revoked.",
            )
        self._emit_event("password_reset")

    def submit_registration_request(
        self,
        *,
        full_name: str,
        email: str,
        phone: str = "+91-9000000000",
        password: str,
        requested_role: str,
        home_city: str,
        card_number: str,
        avg_spend: float,
        credit_limit: float,
        balance: float = 50000.0,
    ) -> dict[str, Any]:
        """Submit a customer or admin registration request in PENDING state."""
        role = requested_role.strip().lower()
        if role == "super_admin":
            raise PermissionError("Only one Super Admin account is allowed. Cannot register as Super Admin.")
        if role not in {"customer", "admin"}:
            raise ValueError("Requested role must be 'customer' or 'admin'.")

        policy_err = validate_password_strength(password)
        if policy_err:
            raise ValueError(policy_err)

        clean_email = email.strip().lower()
        now = datetime.now(timezone.utc).isoformat()
        masked = mask_card_number(card_number) if role == "customer" else "BANK-ADMIN-SOC"
        token = tokenize_card(card_number) if role == "customer" else f"tok_{clean_email.split('@')[0]}"

        with self._lock, self._connect() as conn:
            if conn.execute("SELECT id FROM users WHERE email = ?", (clean_email,)).fetchone():
                raise ValueError(f"An account with email '{clean_email}' already exists.")
            if conn.execute(
                "SELECT id FROM registration_requests WHERE email = ? AND status = 'pending'",
                (clean_email,),
            ).fetchone():
                raise ValueError(f"A pending registration request for '{clean_email}' already exists.")

            cur = conn.execute(
                """
                INSERT INTO registration_requests (
                    full_name, email, phone, password_hash, requested_role, home_city,
                    masked_card, card_token, avg_spend, credit_limit, balance, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (
                    full_name.strip(),
                    clean_email,
                    phone.strip() or "+91-9000000000",
                    generate_password_hash(password),
                    role,
                    home_city.strip() or "Ahmedabad",
                    masked,
                    token,
                    float(avg_spend if role == "customer" else 0.0),
                    float(credit_limit if role == "customer" else 0.0),
                    float(balance if role == "customer" else 0.0),
                    now,
                ),
            )
            req_id = int(cur.lastrowid)
            self._log_audit_locked(
                conn,
                actor_id=None,
                actor_name=full_name.strip(),
                actor_role=f"applicant:{role}",
                action="REGISTRATION_SUBMITTED",
                target_type="registration_request",
                target_id=str(req_id),
                details=f"New {role} registration request submitted for {clean_email} (status=pending).",
            )
            req_row = conn.execute(
                "SELECT * FROM registration_requests WHERE id = ?", (req_id,)
            ).fetchone()
            assert req_row is not None
            return self._row_to_request(req_row)

    def review_registration_request(
        self, request_id: int, decision: str, *, reviewer: dict[str, Any]
    ) -> dict[str, Any]:
        """Atomically approve or reject a pending registration request."""
        decision_clean = decision.strip().lower()
        if decision_clean not in {"approve", "reject"}:
            raise ValueError("Decision must be 'approve' or 'reject'.")

        with self._lock, self._connect() as conn:
            req = conn.execute(
                "SELECT * FROM registration_requests WHERE id = ?", (request_id,)
            ).fetchone()
            if req is None:
                raise LookupError("Registration request not found.")

            if req["requested_role"] == "admin" and reviewer["role"] != "super_admin":
                raise PermissionError("Only Super Admin can approve or reject Admin registration requests.")
            if reviewer["role"] not in {"admin", "super_admin"}:
                raise PermissionError("Insufficient permissions to review requests.")

            if req["status"] != "pending":
                raise ValueError(
                    f"Request already {req['status']} by {req['reviewed_by_name'] or 'another reviewer'}."
                )

            now = datetime.now(timezone.utc).isoformat()
            new_status = "approved" if decision_clean == "approve" else "rejected"

            upd = conn.execute(
                """
                UPDATE registration_requests
                SET status = ?, reviewed_by = ?, reviewed_by_name = ?, reviewed_at = ?
                WHERE id = ? AND status = 'pending'
                """,
                (new_status, reviewer["id"], reviewer["full_name"], now, request_id),
            )
            if upd.rowcount != 1:
                raise ValueError("Request was already processed by another reviewer.")

            created_user = None
            if new_status == "approved":
                if conn.execute("SELECT id FROM users WHERE email = ?", (req["email"],)).fetchone():
                    raise ValueError(f"User with email '{req['email']}' already exists.")
                uid = self._insert_user_locked(
                    conn,
                    full_name=req["full_name"],
                    email=req["email"],
                    phone=req["phone"],
                    password_hash=req["password_hash"],
                    role=req["requested_role"],
                    home_city=req["home_city"],
                    masked_card=req["masked_card"],
                    card_token=req["card_token"],
                    avg_spend=req["avg_spend"],
                    credit_limit=req["credit_limit"],
                    balance=req["balance"],
                )
                created_row = self._get_user_row_locked(conn, uid)
                if created_row:
                    created_user = self._row_to_public_user(created_row)
                    self._notify_locked(
                        conn,
                        user_id=uid,
                        title="Account Approved & Active",
                        message=f"Welcome {req['full_name']}! Your {req['requested_role']} account was approved by {reviewer['full_name']}.",
                        level="safe",
                    )

            action_name = f"{'APPROVE' if new_status == 'approved' else 'REJECT'}_{req['requested_role'].upper()}"
            self._log_audit_locked(
                conn,
                actor_id=reviewer["id"],
                actor_name=reviewer["full_name"],
                actor_role=reviewer["role"],
                action=action_name,
                target_type="registration_request",
                target_id=str(request_id),
                details=f"{reviewer['full_name']} {new_status} {req['requested_role']} request for {req['email']}.",
            )

            updated_req = conn.execute(
                "SELECT * FROM registration_requests WHERE id = ?", (request_id,)
            ).fetchone()
            assert updated_req is not None
            channels = normalize_alert_channels(
                self._get_setting_locked(conn, "alert_channels", DEFAULT_ALERT_CHANNELS)
            )
            dispatch_alert_async(
                channels,
                event_type=action_name,
                title=f"Account Request {new_status.title()}",
                message=f"Registration for {req['email']} ({req['requested_role']}) was {new_status} by {reviewer['full_name']}.",
                recipient_email=req["email"],
                metadata={"request_id": request_id, "status": new_status},
            )
        self._emit_event("registration_reviewed")
        return {"request": self._row_to_request(updated_req), "created_user": created_user}

    def get_user_by_id(self, user_id: int) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = self._get_user_row_locked(conn, user_id)
            return self._row_to_public_user(row) if row else None

    def get_customer_by_identifier(
        self, email: str | None = None, card_token: str | None = None, account_number: str | None = None
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = None
            if email:
                row = conn.execute(
                    "SELECT * FROM users WHERE email = ? AND role = 'customer'",
                    (email.strip().lower(),),
                ).fetchone()
            elif account_number:
                row = conn.execute(
                    "SELECT * FROM users WHERE account_number = ? AND role = 'customer'",
                    (account_number.strip().upper(),),
                ).fetchone()
            elif card_token:
                row = conn.execute(
                    "SELECT * FROM users WHERE card_token = ? AND role = 'customer'",
                    (card_token.strip(),),
                ).fetchone()
            return self._row_to_public_user(row) if row else None

    # ---------------- Super Admin Exclusive CRUD ----------------
    def create_user_direct(
        self,
        *,
        full_name: str,
        email: str,
        phone: str = "+91-9000000000",
        password: str,
        role: str,
        home_city: str,
        card_number: str = "4532-0000-0000-0000",
        avg_spend: float = 3000.0,
        credit_limit: float = 150000.0,
        balance: float = 50000.0,
        actor: dict[str, Any],
    ) -> dict[str, Any]:
        if actor["role"] != "super_admin":
            raise PermissionError("Only Super Admin can directly add Customer or Admin accounts.")

        clean_role = role.strip().lower()
        if clean_role == "super_admin":
            raise PermissionError("Cannot create another Super Admin account.")
        if clean_role not in {"customer", "admin"}:
            raise ValueError("Role must be 'customer' or 'admin'.")

        policy_err = validate_password_strength(password)
        if policy_err:
            raise ValueError(policy_err)

        clean_email = email.strip().lower()
        masked = mask_card_number(card_number) if clean_role == "customer" else "BANK-ADMIN-SOC"
        token = tokenize_card(card_number) if clean_role == "customer" else f"tok_{clean_email.split('@')[0]}"

        with self._lock, self._connect() as conn:
            if conn.execute("SELECT id FROM users WHERE email = ?", (clean_email,)).fetchone():
                raise ValueError(f"User with email '{clean_email}' already exists.")

            uid = self._insert_user_locked(
                conn,
                full_name=full_name,
                email=clean_email,
                phone=phone,
                password_hash=generate_password_hash(password),
                role=clean_role,
                home_city=home_city,
                masked_card=masked,
                card_token=token,
                avg_spend=avg_spend if clean_role == "customer" else 0.0,
                credit_limit=credit_limit if clean_role == "customer" else 0.0,
                balance=balance if clean_role == "customer" else 0.0,
            )
            self._log_audit_locked(
                conn,
                actor_id=actor["id"],
                actor_name=actor["full_name"],
                actor_role=actor["role"],
                action=f"CREATE_{clean_role.upper()}",
                target_type="user",
                target_id=str(uid),
                details=f"Super Admin directly created {clean_role} account {clean_email}.",
            )
            self._notify_locked(
                conn,
                user_id=uid,
                title="Welcome to SentinelBank",
                message=f"Your {clean_role} account was created by {actor['full_name']}.",
                level="safe",
            )
            created = self._get_user_row_locked(conn, uid)
            assert created is not None
            return self._row_to_public_user(created)

    def update_user_account(
        self, target_id: int, updates: dict[str, Any], *, actor: dict[str, Any]
    ) -> dict[str, Any]:
        if actor["role"] != "super_admin":
            raise PermissionError("Only Super Admin can edit or modify Customer or Admin accounts.")

        with self._lock, self._connect() as conn:
            target = self._get_user_row_locked(conn, target_id)
            if target is None:
                raise LookupError("Account not found.")
            if target["role"] == "super_admin":
                raise PermissionError("The protected Super Admin root account cannot be modified here.")

            full_name = str(updates.get("full_name", target["full_name"])).strip() or target["full_name"]
            phone = str(updates.get("phone", target["phone"])).strip() or target["phone"]
            home_city = str(updates.get("home_city", target["home_city"])).strip() or target["home_city"]
            card_status = str(updates.get("card_status", target["card_status"])).strip()
            if card_status not in {"Active", "Frozen"}:
                raise ValueError("Invalid card_status.")

            avg_spend = float(updates.get("avg_spend", target["avg_spend"]))
            credit_limit = float(updates.get("credit_limit", target["credit_limit"]))
            balance = float(updates.get("balance", target["balance"]))
            online_enabled = 1 if bool(updates.get("online_enabled", bool(target["online_enabled"]))) else 0
            intl_enabled = 1 if bool(updates.get("intl_enabled", bool(target["intl_enabled"]))) else 0
            daily_spend_limit = float(updates.get("daily_spend_limit", target["daily_spend_limit"]))
            if target["role"] == "customer" and (
                avg_spend < 100 or credit_limit < 5000 or balance < 0 or daily_spend_limit < 500
            ):
                raise ValueError(
                    "Avg spend >= ₹100, credit limit >= ₹5,000, daily limit >= ₹500, and balance >= ₹0 required."
                )

            conn.execute(
                """
                UPDATE users
                SET full_name = ?, phone = ?, home_city = ?, avg_spend = ?, credit_limit = ?,
                    balance = ?, card_status = ?, online_enabled = ?, intl_enabled = ?, daily_spend_limit = ?
                WHERE id = ?
                """,
                (
                    full_name,
                    phone,
                    home_city,
                    avg_spend,
                    credit_limit,
                    balance,
                    card_status,
                    online_enabled,
                    intl_enabled,
                    daily_spend_limit,
                    target_id,
                ),
            )
            conn.execute("UPDATE transactions SET cardholder = ? WHERE user_id = ?", (full_name, target_id))
            self._log_audit_locked(
                conn,
                actor_id=actor["id"],
                actor_name=actor["full_name"],
                actor_role=actor["role"],
                action=f"UPDATE_{target['role'].upper()}",
                target_type="user",
                target_id=str(target_id),
                details=f"Super Admin updated {target['role']} '{target['email']}' (city={home_city}, status={card_status}, balance=₹{balance:,.0f}).",
            )
            updated = self._get_user_row_locked(conn, target_id)
            assert updated is not None
            pub_updated = self._row_to_public_user(updated)
        self._emit_event("user_updated")
        return pub_updated

    # ---------------- Customer Card Controls & Trusted Whitelist ----------------
    def update_customer_card_controls(self, user_id: int, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            row = self._get_user_row_locked(conn, user_id)
            if row is None or row["role"] != "customer":
                raise LookupError("Customer account not found.")

            card_status = str(updates.get("card_status", row["card_status"])).strip()
            if card_status not in {"Active", "Frozen"}:
                raise ValueError("card_status must be 'Active' or 'Frozen'.")
            online_enabled = 1 if bool(updates.get("online_enabled", bool(row["online_enabled"]))) else 0
            intl_enabled = 1 if bool(updates.get("intl_enabled", bool(row["intl_enabled"]))) else 0
            try:
                daily_limit = float(updates.get("daily_spend_limit", row["daily_spend_limit"]))
            except (TypeError, ValueError) as exc:
                raise ValueError("Daily spend limit must be numeric.") from exc
            if daily_limit < 500 or daily_limit > float(row["credit_limit"]):
                raise ValueError(f"Daily spend limit must be between ₹500 and credit limit (₹{row['credit_limit']:,.0f}).")

            conn.execute(
                """
                UPDATE users
                SET card_status = ?, online_enabled = ?, intl_enabled = ?, daily_spend_limit = ?
                WHERE id = ?
                """,
                (card_status, online_enabled, intl_enabled, daily_limit, user_id),
            )
            self._log_audit_locked(
                conn,
                actor_id=row["id"],
                actor_name=row["full_name"],
                actor_role=row["role"],
                action="CUSTOMER_CARD_CONTROLS",
                target_type="user",
                target_id=str(user_id),
                details=f"Card={card_status}, Online={'ON' if online_enabled else 'OFF'}, Intl={'ON' if intl_enabled else 'OFF'}, DailyCap=₹{daily_limit:,.0f}.",
            )
            updated = self._get_user_row_locked(conn, user_id)
            assert updated is not None
            pub_updated = self._row_to_public_user(updated)
        self._emit_event("card_controls_updated")
        return pub_updated

    def get_customer_whitelist(self, user_id: int) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM trusted_whitelists WHERE user_id = ? ORDER BY id DESC",
                (user_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def add_whitelist_entry(
        self, user_id: int, entry_type: str, entry_value: str, label: str = ""
    ) -> dict[str, Any]:
        etype = entry_type.strip().lower()
        evalue = entry_value.strip()
        if etype not in {"merchant", "recipient"} or not evalue:
            raise ValueError("Entry type must be 'merchant' or 'recipient' with a non-empty value.")
        norm_value = evalue.lower() if etype == "recipient" else evalue
        clean_label = label.strip() or evalue
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            try:
                cur = conn.execute(
                    """
                    INSERT INTO trusted_whitelists (user_id, entry_type, entry_value, label, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (user_id, etype, norm_value, clean_label, now),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"'{evalue}' is already in your trusted {etype} whitelist.") from exc
            row = conn.execute(
                "SELECT * FROM trusted_whitelists WHERE id = ?", (cur.lastrowid,)
            ).fetchone()
            assert row is not None
            return dict(row)

    def remove_whitelist_entry(self, user_id: int, item_id: int) -> None:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM trusted_whitelists WHERE id = ? AND user_id = ?",
                (item_id, user_id),
            )
            if cur.rowcount == 0:
                raise LookupError("Whitelist entry not found.")

    def delete_user_account(self, target_id: int, *, actor: dict[str, Any]) -> None:
        if actor["role"] != "super_admin":
            raise PermissionError("Only Super Admin can delete Customer or Admin accounts.")

        with self._lock, self._connect() as conn:
            target = self._get_user_row_locked(conn, target_id)
            if target is None:
                raise LookupError("Account not found.")
            if target["role"] == "super_admin":
                raise PermissionError("The single Super Admin account is protected and cannot be deleted.")

            conn.execute("DELETE FROM users WHERE id = ?", (target_id,))
            self._log_audit_locked(
                conn,
                actor_id=actor["id"],
                actor_name=actor["full_name"],
                actor_role=actor["role"],
                action=f"DELETE_{target['role'].upper()}",
                target_type="user",
                target_id=str(target_id),
                details=f"Super Admin deleted {target['role']} account '{target['email']}'.",
            )

    def delete_transaction(self, txn_id: str, *, actor: dict[str, Any]) -> None:
        if actor["role"] != "super_admin":
            raise PermissionError("Only Super Admin can delete transaction records.")
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM transactions WHERE id = ?", (txn_id,))
            if cur.rowcount == 0:
                raise LookupError("Transaction not found.")
            self._log_audit_locked(
                conn,
                actor_id=actor["id"],
                actor_name=actor["full_name"],
                actor_role=actor["role"],
                action="DELETE_TRANSACTION",
                target_type="transaction",
                target_id=txn_id,
                details=f"Super Admin deleted transaction {txn_id}.",
            )

    def verify_bank_api_key(self, api_key: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM bank_integrations WHERE api_key = ? AND status = 'Active'",
                (api_key.strip(),),
            ).fetchone()
            return dict(row) if row else None

    def rotate_bank_api_key(self, *, actor: dict[str, Any]) -> str:
        if actor["role"] != "super_admin":
            raise PermissionError("Only Super Admin can rotate the Bank API key.")
        new_key = f"sb_live_{secrets.token_hex(12)}"
        with self._lock, self._connect() as conn:
            conn.execute("UPDATE bank_integrations SET api_key = ? WHERE id = 1", (new_key,))
            self._log_audit_locked(
                conn,
                actor_id=actor["id"],
                actor_name=actor["full_name"],
                actor_role=actor["role"],
                action="ROTATE_BANK_API_KEY",
                target_type="bank_integration",
                target_id="1",
                details="Super Admin rotated Core Banking API key.",
            )
        return new_key

    @staticmethod
    def _daily_spent_locked(conn: sqlite3.Connection, user_id: int) -> float:
        today_prefix = datetime.now(timezone.utc).isoformat()[:10]
        row = conn.execute(
            """
            SELECT COALESCE(SUM(amount), 0.0) AS spent
            FROM transactions
            WHERE user_id = ?
              AND substr(created_at, 1, 10) = ?
              AND alert_status IN ('Cleared', '2FA Verified by Customer', 'Verified Safe')
            """,
            (user_id, today_prefix),
        ).fetchone()
        return float(row["spent"]) if row else 0.0

    # ---------------- Transactions, Balances, 2FA OTP & Transfers ----------------
    def _record_transaction_locked(
        self,
        conn: sqlite3.Connection,
        user: sqlite3.Row,
        payload: dict[str, Any],
        *,
        source: str = "Portal",
        recipient: sqlite3.Row | None = None,
    ) -> dict[str, Any]:
        amount = float(payload.get("amount", 0))
        loc_lower = str(payload.get("location", user["home_city"])).strip().lower()
        merchant_raw = str(payload.get("merchant", "Retail")).strip()
        merchant_lower = merchant_raw.lower()
        channel_raw = str(payload.get("channel", "")).strip().lower()
        user_keys = set(user.keys())

        if "intl_enabled" in user_keys and not bool(user["intl_enabled"]) and loc_lower == "international":
            raise PermissionError("International transactions are disabled in your Card Controls.")
        is_online_txn = channel_raw == "online" or merchant_lower in {
            "crypto",
            "gaming",
            "gift_cards",
            "electronics",
            "travel",
            "transfer",
        }
        if "online_enabled" in user_keys and not bool(user["online_enabled"]) and is_online_txn:
            raise PermissionError("Online / digital transactions are disabled in your Card Controls.")

        credit_limit = float(user["credit_limit"] or 0.0)
        if credit_limit > 0 and amount > credit_limit:
            raise ValueError(f"Transaction ₹{amount:,.0f} exceeds your credit limit (₹{credit_limit:,.0f}).")

        daily_limit = float(user["daily_spend_limit"]) if "daily_spend_limit" in user_keys else credit_limit
        daily_spent = self._daily_spent_locked(conn, user["id"])
        if daily_limit > 0 and (daily_spent + amount) > daily_limit:
            remaining = max(0.0, daily_limit - daily_spent)
            raise ValueError(
                f"Daily spend cap exceeded (Daily limit: ₹{daily_limit:,.0f}, Remaining today: ₹{remaining:,.0f})."
            )

        wl_rows = conn.execute(
            "SELECT entry_type, entry_value FROM trusted_whitelists WHERE user_id = ?",
            (user["id"],),
        ).fetchall()
        is_whitelisted = False
        for w in wl_rows:
            val = str(w["entry_value"]).strip().lower()
            if w["entry_type"] == "merchant" and val == merchant_lower:
                is_whitelisted = True
                break
            if w["entry_type"] == "recipient" and recipient is not None and val in {
                recipient["email"].lower(),
                recipient["account_number"].lower(),
            }:
                is_whitelisted = True
                break

        risk_cfg = normalize_risk_config(
            self._get_setting_locked(conn, "risk_config", DEFAULT_RISK_CONFIG)
        )

        prev_row = conn.execute(
            "SELECT location, created_at FROM transactions WHERE user_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1",
            (user["id"],),
        ).fetchone()
        previous_txn = dict(prev_row) if prev_row else None

        enriched_payload = {
            **payload,
            "cardholder": user["full_name"],
            "avg_spend": user["avg_spend"],
            "home_city": user["home_city"],
        }
        result = analyze_transaction(
            enriched_payload,
            self._model_service,
            previous_txn=previous_txn,
            risk_config=risk_cfg,
            is_whitelisted=is_whitelisted,
        )
        result["masked_card"] = user["masked_card"]
        result["card_token"] = user["card_token"]
        result["pipeline_steps"][0]["summary"] = (
            f"₹{result['amount']:,.0f} • {result['location']} • {result['frequency']} freq • {user['masked_card']}"
        )

        txn_id = f"TXN-{uuid.uuid4().hex[:6].upper()}"
        created_at = datetime.now(timezone.utc).isoformat()
        ts_label = datetime.now(timezone.utc).astimezone().strftime("Today, %I:%M %p")
        amount = float(result["amount"])

        otp_preview = None
        pending_otp_data = None
        if result["verdict"] == "Genuine":
            if user["balance"] < amount:
                raise ValueError(f"Insufficient balance (Available: ₹{user['balance']:,.0f}).")
            conn.execute("UPDATE users SET balance = balance - ? WHERE id = ?", (amount, user["id"]))
            if recipient is not None:
                conn.execute("UPDATE users SET balance = balance + ? WHERE id = ?", (amount, recipient["id"]))
                self._notify_locked(
                    conn,
                    user_id=recipient["id"],
                    title="Fund Transfer Received",
                    message=f"Received ₹{amount:,.0f} from {user['full_name']} ({user['account_number']}).",
                    level="safe",
                )
        elif result["verdict"] == "Suspicious":
            if user["balance"] < amount:
                raise ValueError(f"Insufficient balance (Available: ₹{user['balance']:,.0f}).")
            otp_code = f"{100000 + secrets.randbelow(900000)}"
            otp_preview = otp_code
            expires_at = (datetime.now(timezone.utc) + timedelta(minutes=OTP_TTL_MINUTES)).isoformat()
            pending_otp_data = (txn_id, user["id"], generate_password_hash(otp_code), otp_code, expires_at)
            self._notify_locked(
                conn,
                user_id=user["id"],
                title="2FA OTP Verification Required",
                message=f"Transaction {txn_id} (₹{amount:,.0f}) is on hold. Simulated SMS OTP: {otp_code}",
                level="warn",
            )
        else:
            self._notify_locked(
                conn,
                user_id=user["id"],
                title="Potential Fraud Blocked",
                message=f"Blocked ₹{amount:,.0f} attempt in {result['location']}. Your balance remains protected.",
                level="danger",
            )
            channels = normalize_alert_channels(
                self._get_setting_locked(conn, "alert_channels", DEFAULT_ALERT_CHANNELS)
            )
            dispatch_alert_async(
                channels,
                event_type="FRAUD_BLOCKED",
                title=f"Critical Fraud Blocked ({txn_id})",
                message=f"Blocked ₹{amount:,.0f} attempt for {user['full_name']} in {result['location']} (Risk {result['combined_risk']}/100).",
                recipient_email=user["email"],
                metadata={"txn_id": txn_id, "amount": amount, "risk": result["combined_risk"]},
            )

        conn.execute(
            """
            INSERT INTO transactions (
                id, user_id, cardholder, masked_card, card_token,
                amount, avg_spend, amount_ratio, home_city, location,
                frequency, hour, device, merchant,
                ml_probability, heuristic_score, combined_risk,
                verdict, risk_level, recommended_action, alert_status,
                signals_json, pipeline_json, source,
                transfer_recipient_id, transfer_recipient_name, feedback_label,
                timestamp, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
            """,
            (
                txn_id,
                user["id"],
                user["full_name"],
                user["masked_card"],
                user["card_token"],
                result["amount"],
                result["avg_spend"],
                result["amount_ratio"],
                result["home_city"],
                result["location"],
                result["frequency"],
                result["hour"],
                result["device"],
                result["merchant"],
                result["ml_probability"],
                result["heuristic_score"],
                result["combined_risk"],
                result["verdict"],
                result["risk_level"],
                result["recommended_action"],
                result["alert_status"],
                json.dumps(result["signals"]),
                json.dumps(result["pipeline_steps"]),
                source,
                recipient["id"] if recipient else None,
                recipient["full_name"] if recipient else None,
                ts_label,
                created_at,
            ),
        )
        if pending_otp_data is not None:
            conn.execute(
                """
                INSERT INTO otp_challenges (txn_id, user_id, otp_hash, otp_preview, expires_at, attempts, verified)
                VALUES (?, ?, ?, ?, ?, 0, 0)
                """,
                pending_otp_data,
            )
        row = conn.execute("SELECT * FROM transactions WHERE id = ?", (txn_id,)).fetchone()
        assert row is not None
        return self._row_to_txn(row, otp_preview=otp_preview)

    def record_transaction_for_user(
        self, user_id: int, payload: dict[str, Any], *, source: str = "Portal"
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            user = self._get_user_row_locked(conn, user_id)
            if user is None or user["role"] != "customer":
                raise ValueError("Customer account not found.")
            if user["card_status"] == "Frozen":
                raise PermissionError("Card is Frozen by Bank Security or Card Controls. Unfreeze to transact.")
            txn = self._record_transaction_locked(conn, user, payload, source=source)
        self._emit_event("transaction_recorded")
        return txn

    def execute_fund_transfer(
        self,
        *,
        sender_id: int,
        recipient_identifier: str,
        amount: float,
        location: str,
        device: str = "trusted",
        hour: int = 12,
    ) -> dict[str, Any]:
        """Execute Customer-to-Customer transfer protected by ML + Impossible Travel + 2FA OTP."""
        clean_target = recipient_identifier.strip()
        with self._lock, self._connect() as conn:
            sender = self._get_user_row_locked(conn, sender_id)
            if sender is None or sender["role"] != "customer":
                raise ValueError("Sender customer account not found.")
            if sender["card_status"] == "Frozen":
                raise PermissionError("Your account/card is Frozen. Cannot initiate transfers.")

            recipient = conn.execute(
                "SELECT * FROM users WHERE (email = ? OR account_number = ?) AND role = 'customer'",
                (clean_target.lower(), clean_target.upper()),
            ).fetchone()
            if recipient is None:
                raise LookupError("Recipient customer account not found (check email or account number).")
            if recipient["id"] == sender["id"]:
                raise ValueError("Cannot transfer funds to your own account.")

            txn = self._record_transaction_locked(
                conn,
                sender,
                {
                    "amount": amount,
                    "location": location,
                    "frequency": "Normal",
                    "merchant": "Transfer",
                    "device": device,
                    "hour": hour,
                },
                source="Transfer",
                recipient=recipient,
            )
            self._log_audit_locked(
                conn,
                actor_id=sender["id"],
                actor_name=sender["full_name"],
                actor_role=sender["role"],
                action="FUND_TRANSFER",
                target_type="transaction",
                target_id=txn["id"],
                details=f"Transfer ₹{amount:,.0f} from {sender['account_number']} to {recipient['account_number']} -> {txn['verdict']}.",
            )
        self._emit_event("fund_transfer")
        return txn

    def update_alert_status(
        self, txn_id: str, action: str, *, acting_user: dict[str, Any], otp_code: str = ""
    ) -> dict[str, Any] | None:
        if acting_user["role"] == "admin":
            raise PermissionError("Admins cannot modify customer records or transaction states.")

        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM transactions WHERE id = ?", (txn_id,)).fetchone()
            if row is None:
                return None

            if acting_user["role"] == "customer":
                if row["user_id"] != acting_user["id"]:
                    return None
                if action not in {"confirm_otp", "report_fraud"}:
                    return None
            elif acting_user["role"] == "super_admin":
                if action not in {"block", "otp", "approve"}:
                    return None
            else:
                return None

            if action == "confirm_otp":
                challenge = conn.execute(
                    "SELECT * FROM otp_challenges WHERE txn_id = ? AND verified = 0", (txn_id,)
                ).fetchone()
                if challenge is not None:
                    now_dt = datetime.now(timezone.utc)
                    if now_dt > datetime.fromisoformat(challenge["expires_at"]):
                        raise ValueError("OTP expired. Contact Super Admin or retry transaction.")
                    if challenge["attempts"] >= MAX_OTP_ATTEMPTS:
                        raise ValueError("Maximum OTP attempts exceeded.")
                    if not otp_code or not check_password_hash(challenge["otp_hash"], otp_code.strip()):
                        new_attempts = challenge["attempts"] + 1
                        conn.execute(
                            "UPDATE otp_challenges SET attempts = ? WHERE txn_id = ?",
                            (new_attempts, txn_id),
                        )
                        self._log_audit_locked(
                            conn,
                            actor_id=acting_user["id"],
                            actor_name=acting_user["full_name"],
                            actor_role=acting_user["role"],
                            action="OTP_FAILED",
                            target_type="transaction",
                            target_id=txn_id,
                            details=f"Invalid OTP attempt #{new_attempts} on {txn_id}.",
                        )
                        raise ValueError(f"Invalid 6-digit OTP ({MAX_OTP_ATTEMPTS - new_attempts} attempts left).")
                    conn.execute("UPDATE otp_challenges SET verified = 1 WHERE txn_id = ?", (txn_id,))

                # Settle held balance / transfer once verified if transaction wasn't already cleared
                if row["verdict"] == "Suspicious":
                    owner = self._get_user_row_locked(conn, row["user_id"])
                    if owner and owner["balance"] < row["amount"]:
                        raise ValueError("Insufficient balance to complete held transaction.")
                    conn.execute(
                        "UPDATE users SET balance = balance - ? WHERE id = ?",
                        (row["amount"], row["user_id"]),
                    )
                    if row["transfer_recipient_id"]:
                        conn.execute(
                            "UPDATE users SET balance = balance + ? WHERE id = ?",
                            (row["amount"], row["transfer_recipient_id"]),
                        )
                        self._notify_locked(
                            conn,
                            user_id=row["transfer_recipient_id"],
                            title="Fund Transfer Received",
                            message=f"Received ₹{row['amount']:,.0f} from {row['cardholder']} (2FA verified).",
                            level="safe",
                        )

                status, verdict, recommended, fb_label = (
                    "2FA Verified by Customer",
                    "Genuine",
                    "OTP Confirmed — Transaction Settled",
                    0,
                )
            elif action == "report_fraud":
                status, verdict, recommended, fb_label = (
                    "Reported Fraud by Customer",
                    "Potential Fraud",
                    "Card Frozen — Fraud Escalated to Bank",
                    1,
                )
                conn.execute("UPDATE users SET card_status = 'Frozen' WHERE id = ?", (row["user_id"],))
            elif action == "block":
                status, verdict, recommended, fb_label = (
                    "Blocked by Super Admin",
                    "Potential Fraud",
                    "Card Frozen & Fraud Confirmed",
                    1,
                )
                conn.execute("UPDATE users SET card_status = 'Frozen' WHERE id = ?", (row["user_id"],))
            elif action == "otp":
                otp_code_new = f"{100000 + secrets.randbelow(900000)}"
                expires_at = (datetime.now(timezone.utc) + timedelta(minutes=OTP_TTL_MINUTES)).isoformat()
                conn.execute(
                    """
                    INSERT INTO otp_challenges (txn_id, user_id, otp_hash, otp_preview, expires_at, attempts, verified)
                    VALUES (?, ?, ?, ?, ?, 0, 0)
                    ON CONFLICT(txn_id) DO UPDATE SET
                        otp_hash = excluded.otp_hash, otp_preview = excluded.otp_preview,
                        expires_at = excluded.expires_at, attempts = 0, verified = 0
                    """,
                    (txn_id, row["user_id"], generate_password_hash(otp_code_new), otp_code_new, expires_at),
                )
                self._notify_locked(
                    conn,
                    user_id=row["user_id"],
                    title="2FA OTP Challenge Issued",
                    message=f"Verification requested for {txn_id}. Simulated SMS OTP: {otp_code_new}",
                    level="warn",
                )
                status, verdict, recommended, fb_label = (
                    "OTP Challenge Sent",
                    "Suspicious",
                    "Awaiting Cardholder 6-Digit 2FA Code",
                    row["feedback_label"],
                )
            else:  # approve
                status, verdict, recommended, fb_label = (
                    "Verified Safe",
                    "Genuine",
                    "False Positive Cleared by Super Admin",
                    0,
                )

            conn.execute(
                """
                UPDATE transactions
                SET alert_status = ?, verdict = ?, recommended_action = ?, feedback_label = ?
                WHERE id = ?
                """,
                (status, verdict, recommended, fb_label, txn_id),
            )
            self._log_audit_locked(
                conn,
                actor_id=acting_user["id"],
                actor_name=acting_user["full_name"],
                actor_role=acting_user["role"],
                action=f"ALERT_{action.upper()}",
                target_type="transaction",
                target_id=txn_id,
                details=f"{acting_user['full_name']} set transaction {txn_id} to '{status}'.",
            )
            updated = conn.execute("SELECT * FROM transactions WHERE id = ?", (txn_id,)).fetchone()
            otp_row = conn.execute(
                "SELECT otp_preview FROM otp_challenges WHERE txn_id = ? AND verified = 0", (txn_id,)
            ).fetchone()
            out_txn = self._row_to_txn(updated, otp_preview=otp_row["otp_preview"] if otp_row else None)
        self._emit_event("alert_updated")
        return out_txn

    def mark_notifications_read(self, user_id: int) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ?", (user_id,))

    def get_feedback_dataset(self) -> tuple[np.ndarray, np.ndarray] | None:
        """Extract confirmed analyst feedback rows for ML model retraining."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM transactions WHERE feedback_label IN (0, 1)"
            ).fetchall()
        if not rows:
            return None
        feats = []
        labels = []
        for r in rows:
            f, _ = extract_features(
                {
                    "amount": r["amount"],
                    "avg_spend": r["avg_spend"],
                    "home_city": r["home_city"],
                    "location": r["location"],
                    "frequency": r["frequency"],
                    "hour": r["hour"],
                    "device": "new" if "Unrecognized" in r["device"] else "trusted",
                    "merchant": r["merchant"],
                }
            )
            feats.append(f)
            labels.append(int(r["feedback_label"]))
        return np.array(feats, dtype=np.float64), np.array(labels, dtype=np.int64)

    def scan_bulk_csv(self, csv_text: str, *, actor: dict[str, Any]) -> dict[str, Any]:
        """Run batch ML + Risk evaluation on CSV rows without altering balances."""
        risk_cfg = self.get_risk_config()
        reader = csv.DictReader(io.StringIO(csv_text.strip()))
        results: list[dict[str, Any]] = []
        for idx, row in enumerate(reader, start=1):
            if idx > 200:
                break
            try:
                amount = float(row.get("amount", 0) or 0)
                if amount <= 0:
                    continue
                email = str(row.get("customer_email", "")).strip().lower()
                cust = self.get_customer_by_identifier(email=email) if email else None
                avg_spend = cust["avg_spend"] if cust else float(row.get("avg_spend", 2500) or 2500)
                home_city = cust["home_city"] if cust else str(row.get("home_city", "Ahmedabad") or "Ahmedabad")
                analysis = analyze_transaction(
                    {
                        "cardholder": cust["full_name"] if cust else (email or f"Batch Row #{idx}"),
                        "card_number": row.get("card_number", "0000"),
                        "amount": amount,
                        "avg_spend": avg_spend,
                        "home_city": home_city,
                        "location": row.get("location", home_city),
                        "frequency": row.get("frequency", "Normal"),
                        "merchant": row.get("merchant", "Retail"),
                        "device": row.get("device", "trusted"),
                        "hour": int(row.get("hour", 12) or 12),
                    },
                    self._model_service,
                    risk_config=risk_cfg,
                )
                results.append(
                    {
                        "row": idx,
                        "cardholder": analysis["cardholder"],
                        "amount": analysis["amount"],
                        "location": analysis["location"],
                        "ml_probability": analysis["ml_probability"],
                        "combined_risk": analysis["combined_risk"],
                        "verdict": analysis["verdict"],
                    }
                )
            except (TypeError, ValueError):
                continue

        with self._lock, self._connect() as conn:
            self._log_audit_locked(
                conn,
                actor_id=actor["id"],
                actor_name=actor["full_name"],
                actor_role=actor["role"],
                action="BULK_CSV_SCAN",
                target_type="batch",
                target_id=str(len(results)),
                details=f"Scanned {len(results)} batch CSV transactions.",
            )

        return {
            "total": len(results),
            "genuine": sum(1 for r in results if r["verdict"] == "Genuine"),
            "suspicious": sum(1 for r in results if r["verdict"] == "Suspicious"),
            "fraud": sum(1 for r in results if r["verdict"] == "Potential Fraud"),
            "rows": results,
        }

    def export_transactions_csv(self, actor: dict[str, Any]) -> str:
        """Generate RFC-4180 CSV export scoped by user role."""
        with self._lock, self._connect() as conn:
            if actor["role"] in {"admin", "super_admin"}:
                rows = conn.execute(
                    "SELECT * FROM transactions ORDER BY created_at DESC, rowid DESC"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM transactions WHERE user_id = ? ORDER BY created_at DESC, rowid DESC",
                    (actor["id"],),
                ).fetchall()

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "Transaction ID",
                "Timestamp",
                "Cardholder",
                "Masked Card",
                "Amount (INR)",
                "Location",
                "Frequency",
                "Merchant",
                "ML Prob (%)",
                "Combined Risk",
                "Verdict",
                "Alert Status",
                "Source",
            ]
        )
        for r in rows:
            writer.writerow(
                [
                    r["id"],
                    r["timestamp"],
                    r["cardholder"],
                    r["masked_card"],
                    r["amount"],
                    r["location"],
                    r["frequency"],
                    r["merchant"],
                    r["ml_probability"],
                    r["combined_risk"],
                    r["verdict"],
                    r["alert_status"],
                    r["source"],
                ]
            )
        return buf.getvalue()

    def get_statement_data(self, actor: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Fetch transactions and KPI summary scoped by user role for PDF statement export."""
        with self._lock, self._connect() as conn:
            if actor["role"] in {"admin", "super_admin"}:
                rows = conn.execute(
                    "SELECT * FROM transactions ORDER BY created_at DESC, rowid DESC"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM transactions WHERE user_id = ? ORDER BY created_at DESC, rowid DESC",
                    (actor["id"],),
                ).fetchall()
        txns = [self._row_to_txn(r) for r in rows]
        return txns, self._compute_kpis(txns)

    # ---------------- SQLite Backup & Restore (Super Admin Only) ----------------
    def backup_database_bytes(self) -> bytes:
        """Create a consistent point-in-time SQLite database snapshot as raw bytes."""
        fd, tmp_name = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            with self._lock, self._connect() as src_conn:
                dst_conn = sqlite3.connect(str(tmp_path))
                try:
                    src_conn.backup(dst_conn)
                    dst_conn.commit()
                finally:
                    dst_conn.close()
            return tmp_path.read_bytes()
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    def restore_database_bytes(self, raw_bytes: bytes, *, actor: dict[str, Any]) -> None:
        """Validate and atomically restore the SQLite database from an uploaded .db snapshot."""
        if actor["role"] != "super_admin":
            raise PermissionError("Only Super Admin can restore database backups.")
        if not raw_bytes or len(raw_bytes) < 100 or not raw_bytes.startswith(b"SQLite format 3"):
            raise ValueError("Invalid SQLite database backup file.")

        fd, tmp_name = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            tmp_path.write_bytes(raw_bytes)
            check_conn = sqlite3.connect(str(tmp_path))
            check_conn.row_factory = sqlite3.Row
            try:
                integrity = check_conn.execute("PRAGMA integrity_check").fetchone()
                if not integrity or integrity[0] != "ok":
                    raise ValueError("Backup file failed SQLite integrity verification.")
                tables = {
                    r["name"]
                    for r in check_conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                if not {"users", "transactions", "registration_requests", "audit_logs"}.issubset(tables):
                    raise ValueError("Backup archive does not contain valid SentinelBank schema tables.")
                sa_count = check_conn.execute(
                    "SELECT COUNT(*) FROM users WHERE role = 'super_admin'"
                ).fetchone()[0]
                if sa_count != 1:
                    raise ValueError("Backup database must contain exactly one Super Admin root account.")
            finally:
                check_conn.close()

            with self._lock:
                src_conn = sqlite3.connect(str(tmp_path))
                try:
                    with self._connect() as dst_conn:
                        src_conn.backup(dst_conn)
                        dst_conn.commit()
                finally:
                    src_conn.close()
            # Run schema migrations safely on restored DB and log restoration
            self._init_schema()
            with self._lock, self._connect() as conn:
                self._log_audit_locked(
                    conn,
                    actor_id=actor["id"],
                    actor_name=actor["full_name"],
                    actor_role=actor["role"],
                    action="DATABASE_RESTORED",
                    target_type="system",
                    target_id="sentinelbank.db",
                    details=f"Super Admin restored database snapshot ({len(raw_bytes)} bytes).",
                )
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        self._emit_event("database_restored")

    # ---------------- Role-Scoped Dashboards with Search, Pagination & Charts ----------------
    @staticmethod
    def _filter_and_paginate_txns(
        txns: list[dict[str, Any]], *, search: str, page: int, page_size: int
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        q = search.strip().lower()
        if q:
            txns = [
                t
                for t in txns
                if q in t["id"].lower()
                or q in t["cardholder"].lower()
                or q in t["location"].lower()
                or q in t["merchant"].lower()
                or q in t["verdict"].lower()
            ]
        total = len(txns)
        total_pages = max(1, (total + page_size - 1) // page_size)
        safe_page = max(1, min(page, total_pages))
        start = (safe_page - 1) * page_size
        return txns[start : start + page_size], {
            "page": safe_page,
            "page_size": page_size,
            "total_items": total,
            "total_pages": total_pages,
        }

    @staticmethod
    def _build_chart_data(txns: list[dict[str, Any]]) -> dict[str, Any]:
        verdicts = {"Genuine": 0, "Suspicious": 0, "Potential Fraud": 0}
        by_location: dict[str, float] = {}
        by_date: dict[str, dict[str, Any]] = {}
        for t in txns:
            verdicts[t["verdict"]] = verdicts.get(t["verdict"], 0) + 1
            by_location[t["location"]] = by_location.get(t["location"], 0.0) + float(t["amount"])
            day_key = str(t.get("created_at", ""))[:10] or "Today"
            bucket = by_date.setdefault(
                day_key,
                {"date": day_key, "genuine": 0, "suspicious": 0, "fraud": 0, "amount": 0.0},
            )
            bucket["amount"] = round(bucket["amount"] + float(t["amount"]), 2)
            if t["verdict"] == "Potential Fraud":
                bucket["fraud"] += 1
            elif t["verdict"] == "Suspicious":
                bucket["suspicious"] += 1
            else:
                bucket["genuine"] += 1

        top_locations = [
            {"label": k, "amount": round(v, 2)}
            for k, v in sorted(by_location.items(), key=lambda x: x[1], reverse=True)[:5]
        ]
        daily_trend = [by_date[k] for k in sorted(by_date.keys())[-10:]]
        return {"verdicts": verdicts, "top_locations": top_locations, "daily_trend": daily_trend}

    def get_customer_dashboard(
        self,
        user_id: int,
        *,
        search: str = "",
        page: int = 1,
        page_size: int = 10,
        current_sid: str = "",
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            user_row = self._get_user_row_locked(conn, user_id)
            if user_row is None:
                raise ValueError("User not found.")
            txn_rows = conn.execute(
                "SELECT * FROM transactions WHERE user_id = ? ORDER BY created_at DESC, rowid DESC",
                (user_id,),
            ).fetchall()
            otp_map = {
                r["txn_id"]: r["otp_preview"]
                for r in conn.execute(
                    "SELECT txn_id, otp_preview FROM otp_challenges WHERE user_id = ? AND verified = 0",
                    (user_id,),
                ).fetchall()
            }
            notif_rows = conn.execute(
                "SELECT * FROM notifications WHERE user_id = ? ORDER BY id DESC LIMIT 15",
                (user_id,),
            ).fetchall()
            wl_rows = conn.execute(
                "SELECT * FROM trusted_whitelists WHERE user_id = ? ORDER BY id DESC",
                (user_id,),
            ).fetchall()
            daily_spent = self._daily_spent_locked(conn, user_id)

        user_pub = self._row_to_public_user(user_row)
        user_pub["daily_spent"] = round(daily_spent, 2)
        all_txns = [self._row_to_txn(r, otp_preview=otp_map.get(r["id"])) for r in txn_rows]
        paged_txns, pagination = self._filter_and_paginate_txns(
            all_txns, search=search, page=page, page_size=page_size
        )
        return {
            "user": user_pub,
            "kpis": self._compute_kpis(all_txns),
            "transactions": paged_txns,
            "pagination": pagination,
            "charts": self._build_chart_data(all_txns),
            "whitelist": [dict(w) for w in wl_rows],
            "active_sessions": self.list_active_sessions(actor=user_pub, current_sid=current_sid),
            "notifications": [dict(n) for n in notif_rows],
            "unread_notifications": sum(1 for n in notif_rows if n["is_read"] == 0),
            "model_metrics": self._model_service.metrics,
        }

    def get_admin_or_super_dashboard(
        self,
        actor_id: int,
        *,
        customer_id: int | None = None,
        verdict_filter: str | None = None,
        search: str = "",
        page: int = 1,
        page_size: int = 10,
        current_sid: str = "",
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            actor_row = self._get_user_row_locked(conn, actor_id)
            if actor_row is None:
                raise ValueError("Account not found.")
            is_super = actor_row["role"] == "super_admin"

            customer_rows = conn.execute(
                """
                SELECT u.*,
                       COUNT(t.id) AS txn_count,
                       COALESCE(SUM(CASE WHEN t.verdict = 'Potential Fraud' THEN 1 ELSE 0 END), 0) AS fraud_count,
                       COALESCE(SUM(CASE WHEN t.verdict = 'Suspicious' THEN 1 ELSE 0 END), 0) AS suspicious_count
                FROM users u
                LEFT JOIN transactions t ON t.user_id = u.id
                WHERE u.role = 'customer'
                GROUP BY u.id
                ORDER BY u.id ASC
                """
            ).fetchall()

            customer_req_rows = conn.execute(
                "SELECT * FROM registration_requests WHERE requested_role = 'customer' ORDER BY id DESC"
            ).fetchall()

            admin_rows = (
                conn.execute("SELECT * FROM users WHERE role = 'admin' ORDER BY id ASC").fetchall()
                if is_super
                else []
            )
            admin_req_rows = (
                conn.execute(
                    "SELECT * FROM registration_requests WHERE requested_role = 'admin' ORDER BY id DESC"
                ).fetchall()
                if is_super
                else []
            )

            if is_super:
                audit_rows = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 80").fetchall()
            else:
                audit_rows = conn.execute(
                    """
                    SELECT * FROM audit_logs
                    WHERE action IN ('APPROVE_CUSTOMER', 'REJECT_CUSTOMER')
                       OR (action = 'REGISTRATION_SUBMITTED' AND actor_role = 'applicant:customer')
                       OR (action = 'LOGIN_SUCCESS' AND actor_id = ?)
                    ORDER BY id DESC LIMIT 40
                    """,
                    (actor_id,),
                ).fetchall()

            all_txn_rows = conn.execute(
                "SELECT * FROM transactions ORDER BY created_at DESC, rowid DESC"
            ).fetchall()
            integration_row = (
                conn.execute("SELECT * FROM bank_integrations LIMIT 1").fetchone() if is_super else None
            )
            notif_rows = conn.execute(
                "SELECT * FROM notifications WHERE user_id = ? ORDER BY id DESC LIMIT 15",
                (actor_id,),
            ).fetchall()
            locked_accounts = self._locked_accounts_locked(conn) if is_super else []
            risk_cfg = (
                normalize_risk_config(self._get_setting_locked(conn, "risk_config", DEFAULT_RISK_CONFIG))
                if is_super
                else None
            )
            alert_cfg = (
                public_alert_channels(
                    normalize_alert_channels(self._get_setting_locked(conn, "alert_channels", DEFAULT_ALERT_CHANNELS))
                )
                if is_super
                else None
            )

        actor_pub = self._row_to_public_user(actor_row)
        all_txns = [self._row_to_txn(r) for r in all_txn_rows]
        filtered_txns = all_txns
        if customer_id is not None:
            filtered_txns = [t for t in filtered_txns if t["user_id"] == customer_id]
        if verdict_filter and verdict_filter != "ALL":
            filtered_txns = [t for t in filtered_txns if t["verdict"] == verdict_filter]

        paged_txns, pagination = self._filter_and_paginate_txns(
            filtered_txns, search=search, page=page, page_size=page_size
        )

        customers = []
        for r in customer_rows:
            cust = self._row_to_public_user(r)
            cust["txn_count"] = r["txn_count"]
            cust["fraud_count"] = r["fraud_count"]
            cust["suspicious_count"] = r["suspicious_count"]
            customers.append(cust)

        customer_requests = [self._row_to_request(r) for r in customer_req_rows]
        pending_cust_reqs = [r for r in customer_requests if r["status"] == "pending"]
        rejected_cust_reqs = [r for r in customer_requests if r["status"] == "rejected"]

        kpis = self._compute_kpis(all_txns)
        kpis["total_customers"] = len(customers)
        kpis["frozen_cards"] = sum(1 for c in customers if c["card_status"] == "Frozen")
        kpis["pending_customer_requests"] = len(pending_cust_reqs)
        kpis["rejected_customer_requests"] = len(rejected_cust_reqs)

        payload: dict[str, Any] = {
            "user": actor_pub,
            "kpis": kpis,
            "customers": customers,
            "customer_requests": customer_requests,
            "pending_customer_requests": pending_cust_reqs,
            "rejected_customer_requests": rejected_cust_reqs,
            "transactions": paged_txns,
            "pagination": pagination,
            "charts": self._build_chart_data(all_txns),
            "active_sessions": self.list_active_sessions(actor=actor_pub, current_sid=current_sid),
            "audit_logs": [self._row_to_audit(r) for r in audit_rows],
            "notifications": [dict(n) for n in notif_rows],
            "unread_notifications": sum(1 for n in notif_rows if n["is_read"] == 0),
            "model_metrics": self._model_service.metrics,
        }

        if is_super:
            admins = [self._row_to_public_user(r) for r in admin_rows]
            admin_requests = [self._row_to_request(r) for r in admin_req_rows]
            pending_admin_reqs = [r for r in admin_requests if r["status"] == "pending"]
            rejected_admin_reqs = [r for r in admin_requests if r["status"] == "rejected"]
            kpis["total_admins"] = len(admins)
            kpis["pending_admin_requests"] = len(pending_admin_reqs)
            kpis["rejected_admin_requests"] = len(rejected_admin_reqs)
            payload["admins"] = admins
            payload["admin_requests"] = admin_requests
            payload["pending_admin_requests"] = pending_admin_reqs
            payload["rejected_admin_requests"] = rejected_admin_reqs
            payload["bank_integration"] = dict(integration_row) if integration_row else None
            payload["locked_accounts"] = locked_accounts
            payload["risk_config"] = risk_cfg
            payload["alert_channels"] = alert_cfg

        return payload

    @staticmethod
    def _compute_kpis(txns: list[dict[str, Any]]) -> dict[str, Any]:
        genuine = sum(1 for t in txns if t["verdict"] == "Genuine")
        suspicious = sum(1 for t in txns if t["verdict"] == "Suspicious")
        fraud = sum(1 for t in txns if t["verdict"] == "Potential Fraud")
        protected = sum(t["amount"] for t in txns if t["verdict"] in {"Suspicious", "Potential Fraud"})
        return {
            "total_scanned": len(txns),
            "genuine_count": genuine,
            "suspicious_count": suspicious,
            "fraud_count": fraud,
            "protected_amount": round(protected, 2),
        }
