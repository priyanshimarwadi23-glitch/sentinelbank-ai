"""Flask application with CSRF, Brute-Force Lockout, Transfers, 2FA OTP, CSV Export & Bulk Scan."""

from __future__ import annotations

import hmac
import json
import os
import queue
import secrets
import threading
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, render_template, request, session, stream_with_context
from werkzeug.serving import make_server

from fraud_engine import BankRepository, FraudModelService
from fraud_engine.config import get_flask_secret_key
from fraud_engine.model import METRICS_PATH, MODEL_PATH
from fraud_engine.notifier import send_smtp_sync, send_webhook_sync
from fraud_engine.pdf_utils import build_statement_pdf


def _validate_txn_payload(payload: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(payload, dict):
        return None, "Invalid JSON payload."
    try:
        amount = float(payload.get("amount", 0))
        hour = int(payload.get("hour", 12))
    except (TypeError, ValueError):
        return None, "Amount and hour must be numeric."
    if amount <= 0:
        return None, "Transaction amount must be greater than zero."
    if not (0 <= hour <= 23):
        return None, "Hour must be between 0 and 23."
    return payload, None


def create_app(
    *,
    db_path: Path | None = None,
    model_path: Path = MODEL_PATH,
    metrics_path: Path = METRICS_PATH,
) -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(__name__)
    app.secret_key = get_flask_secret_key()
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = os.environ.get("HTTPS_ENABLED", "0") == "1"

    model_service = FraudModelService(model_path=model_path, metrics_path=metrics_path)
    sse_lock = threading.Lock()
    sse_subscribers: set[queue.Queue[str]] = set()

    def broadcast_sse(event_name: str) -> None:
        msg = json.dumps({"type": event_name, "ts": datetime.now(timezone.utc).isoformat()})
        with sse_lock:
            subs = list(sse_subscribers)
        for q in subs:
            try:
                q.put_nowait(msg)
            except queue.Full:
                pass

    repo = (
        BankRepository(model_service, db_path=db_path, on_event=broadcast_sse)
        if db_path
        else BankRepository(model_service, on_event=broadcast_sse)
    )

    def ensure_csrf_token() -> str:
        tok = session.get("csrf_token")
        if not tok:
            tok = secrets.token_urlsafe(32)
            session["csrf_token"] = tok
        return tok

    def verify_csrf() -> bool:
        expected = session.get("csrf_token", "")
        provided = request.headers.get("X-CSRF-Token", "")
        return bool(expected and provided and hmac.compare_digest(expected, provided))

    def current_user() -> dict[str, Any] | None:
        uid = session.get("user_id")
        if not uid:
            return None
        sid = session.get("sid")
        if sid and not repo.verify_and_touch_session(str(sid), int(uid)):
            session.clear()
            return None
        user = repo.get_user_by_id(int(uid))
        if user is None:
            session.clear()
        return user

    def login_required(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = current_user()
            if user is None:
                return jsonify({"error": "Authentication required. Please log in."}), 401
            if request.method in {"POST", "PATCH", "PUT", "DELETE"} and not verify_csrf():
                return jsonify({"error": "Invalid or missing X-CSRF-Token."}), 403
            return fn(user, *args, **kwargs)

        return wrapper

    def staff_required(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = current_user()
            if user is None:
                return jsonify({"error": "Authentication required."}), 401
            if request.method in {"POST", "PATCH", "PUT", "DELETE"} and not verify_csrf():
                return jsonify({"error": "Invalid or missing X-CSRF-Token."}), 403
            if user["role"] not in {"admin", "super_admin"}:
                return jsonify({"error": "Admin or Super Admin privileges required."}), 403
            return fn(user, *args, **kwargs)

        return wrapper

    def super_admin_required(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = current_user()
            if user is None:
                return jsonify({"error": "Authentication required."}), 401
            if request.method in {"POST", "PATCH", "PUT", "DELETE"} and not verify_csrf():
                return jsonify({"error": "Invalid or missing X-CSRF-Token."}), 403
            if user["role"] != "super_admin":
                return jsonify({"error": "Super Admin privileges required for this operation."}), 403
            return fn(user, *args, **kwargs)

        return wrapper

    def dashboard_for(
        user: dict[str, Any],
        *,
        customer_id: int | None = None,
        verdict: str | None = None,
        search: str = "",
        page: int = 1,
        page_size: int = 10,
    ):
        sid = str(session.get("sid", ""))
        if user["role"] in {"admin", "super_admin"}:
            return repo.get_admin_or_super_dashboard(
                user["id"],
                customer_id=customer_id,
                verdict_filter=verdict,
                search=search,
                page=page,
                page_size=page_size,
                current_sid=sid,
            )
        return repo.get_customer_dashboard(
            user["id"], search=search, page=page, page_size=page_size, current_sid=sid
        )

    @app.after_request
    def security_headers(response):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    @app.get("/")
    def index():
        return render_template("index.html", csrf_token=ensure_csrf_token())

    # ---------------- Authentication, Registration & Password Management ----------------
    @app.get("/api/auth/me")
    def auth_me():
        user = current_user()
        return jsonify({"authenticated": user is not None, "user": user, "csrf_token": ensure_csrf_token()})

    @app.post("/api/auth/login")
    def auth_login():
        payload = request.get_json(silent=True) or {}
        email = str(payload.get("email", "")).strip()
        password = str(payload.get("password", ""))
        if not email or not password:
            return jsonify({"error": "Email and password are required."}), 400

        client_ip = request.remote_addr or "127.0.0.1"
        user, err_msg, status_code = repo.authenticate_with_status(email, password, client_ip=client_ip)
        if user is None:
            return jsonify({"error": err_msg or "Invalid email or password."}), status_code

        sid = repo.create_user_session(
            user["id"],
            ip_address=client_ip,
            user_agent=request.headers.get("User-Agent", "Browser"),
        )
        session["user_id"] = user["id"]
        session["role"] = user["role"]
        session["sid"] = sid
        csrf_token = ensure_csrf_token()
        return jsonify({"user": user, "csrf_token": csrf_token})

    @app.post("/api/auth/register")
    def auth_register():
        payload = request.get_json(silent=True) or {}
        full_name = str(payload.get("full_name", "")).strip()
        email = str(payload.get("email", "")).strip()
        phone = str(payload.get("phone", "+91-9000000000")).strip()
        password = str(payload.get("password", ""))
        requested_role = str(payload.get("requested_role", "customer")).strip().lower()
        home_city = str(payload.get("home_city", "Ahmedabad")).strip()
        card_number = str(payload.get("card_number", "0000")).strip()

        if requested_role == "super_admin":
            return jsonify({"error": "Only one Super Admin account can exist."}), 403

        if not full_name or not email or not password:
            return jsonify({"error": "Full name, email, and password are required."}), 400
        if requested_role == "customer" and len("".join(c for c in card_number if c.isdigit())) < 4:
            return jsonify({"error": "Please enter at least the last 4 digits of your card number."}), 400

        try:
            avg_spend = float(payload.get("avg_spend", 2500))
            credit_limit = float(payload.get("credit_limit", 150000))
            balance = float(payload.get("balance", 50000))
        except (TypeError, ValueError):
            return jsonify({"error": "Avg spend, credit limit, and balance must be numeric."}), 400

        if requested_role == "customer" and (avg_spend < 100 or credit_limit < 5000 or balance < 0):
            return jsonify({"error": "Avg spend >= ₹100, limit >= ₹5,000, and balance >= ₹0 required."}), 400

        try:
            req_record = repo.submit_registration_request(
                full_name=full_name,
                email=email,
                phone=phone,
                password=password,
                requested_role=requested_role,
                home_city=home_city,
                card_number=card_number,
                avg_spend=avg_spend,
                credit_limit=credit_limit,
                balance=balance,
            )
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ValueError as exc:
            status = 409 if "already exists" in str(exc).lower() else 400
            return jsonify({"error": str(exc)}), status

        approver = "Super Admin" if requested_role == "admin" else "all Bank Admins"
        return (
            jsonify(
                {
                    "request": req_record,
                    "message": f"Registration request saved as PENDING and sent to {approver}. You can log in after approval.",
                }
            ),
            201,
        )

    @app.post("/api/auth/change-password")
    @login_required
    def auth_change_password(user: dict[str, Any]):
        payload = request.get_json(silent=True) or {}
        old_pw = str(payload.get("old_password", ""))
        new_pw = str(payload.get("new_password", ""))
        if not old_pw or not new_pw:
            return jsonify({"error": "Current password and new password are required."}), 400
        try:
            repo.change_password(user["id"], old_pw, new_pw)
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"ok": True, "message": "Password updated successfully."})

    @app.post("/api/auth/logout")
    def auth_logout():
        sid = session.get("sid")
        uid = session.get("user_id")
        if sid and uid:
            u = repo.get_user_by_id(int(uid))
            if u is not None:
                try:
                    repo.revoke_session(str(sid), actor=u)
                except (LookupError, PermissionError):
                    pass
        session.clear()
        return jsonify({"ok": True, "csrf_token": ensure_csrf_token()})

    @app.post("/api/auth/forgot-password")
    def auth_forgot_password():
        payload = request.get_json(silent=True) or {}
        email = str(payload.get("email", "")).strip()
        if not email:
            return jsonify({"error": "Email address is required."}), 400
        try:
            res = repo.request_password_reset(email)
        except LookupError as exc:
            return jsonify({"error": str(exc)}), 404
        return jsonify({**res, "message": "6-digit password reset OTP generated."})

    @app.post("/api/auth/reset-password")
    def auth_reset_password():
        payload = request.get_json(silent=True) or {}
        email = str(payload.get("email", "")).strip()
        otp_code = str(payload.get("otp_code", "")).strip()
        new_pw = str(payload.get("new_password", ""))
        if not email or not otp_code or not new_pw:
            return jsonify({"error": "Email, 6-digit OTP, and new password are required."}), 400
        try:
            repo.reset_password_with_otp(email, otp_code, new_pw)
        except LookupError as exc:
            return jsonify({"error": str(exc)}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"ok": True, "message": "Password reset successfully. Please sign in."})

    @app.get("/api/auth/sessions")
    @login_required
    def list_sessions(user: dict[str, Any]):
        return jsonify({"sessions": repo.list_active_sessions(actor=user, current_sid=str(session.get("sid", "")))})

    @app.delete("/api/auth/sessions/<sid>")
    @login_required
    def delete_session(user: dict[str, Any], sid: str):
        try:
            repo.revoke_session(sid, actor=user)
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except LookupError as exc:
            return jsonify({"error": str(exc)}), 404
        logged_out_self = sid == str(session.get("sid", ""))
        if logged_out_self:
            session.clear()
        return jsonify(
            {
                "ok": True,
                "logged_out_self": logged_out_self,
                "dashboard": None if logged_out_self else dashboard_for(user),
            }
        )

    @app.post("/api/auth/sessions/revoke-all")
    @login_required
    def revoke_all_sessions(user: dict[str, Any]):
        payload = request.get_json(silent=True) or {}
        keep_current = bool(payload.get("keep_current", False))
        target_uid = int(payload.get("target_user_id", user["id"]))
        except_sid = str(session.get("sid", "")) if (keep_current and target_uid == user["id"]) else None
        try:
            count = repo.revoke_all_sessions(target_user_id=target_uid, actor=user, except_sid=except_sid)
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        logged_out_self = (target_uid == user["id"]) and not keep_current
        if logged_out_self:
            session.clear()
        return jsonify(
            {
                "ok": True,
                "revoked_count": count,
                "logged_out_self": logged_out_self,
                "dashboard": None if logged_out_self else dashboard_for(user),
            }
        )

    # ---------------- Real-Time SSE Event Stream ----------------
    @app.get("/api/events")
    @login_required
    def event_stream(user: dict[str, Any]):
        if os.environ.get("DISABLE_SSE", "0") == "1" or os.environ.get("PYTHONANYWHERE_DOMAIN"):
            return Response("", status=204)

        once = request.args.get("once", "0") == "1"

        @stream_with_context
        def generate():
            q: queue.Queue[str] = queue.Queue(maxsize=40)
            with sse_lock:
                sse_subscribers.add(q)
            try:
                yield f"event: connected\ndata: {json.dumps({'user_id': user['id']})}\n\n"
                if once:
                    return
                while True:
                    try:
                        msg = q.get(timeout=15)
                        yield f"event: refresh\ndata: {msg}\n\n"
                    except queue.Empty:
                        yield ": keepalive\n\n"
            finally:
                with sse_lock:
                    sse_subscribers.discard(q)

        return Response(generate(), mimetype="text/event-stream")

    # ---------------- Role-Scoped Dashboards & Notifications ----------------
    @app.get("/api/dashboard")
    @login_required
    def get_dashboard(user: dict[str, Any]):
        search = request.args.get("search", "").strip()
        try:
            page = max(1, int(request.args.get("page", "1")))
            page_size = min(50, max(5, int(request.args.get("page_size", "10"))))
        except ValueError:
            page, page_size = 1, 10

        if user["role"] in {"admin", "super_admin"}:
            cust_raw = request.args.get("customer_id", "").strip()
            customer_id = int(cust_raw) if cust_raw.isdigit() else None
            verdict_filter = request.args.get("verdict", "").strip() or None
            return jsonify(
                dashboard_for(
                    user,
                    customer_id=customer_id,
                    verdict=verdict_filter,
                    search=search,
                    page=page,
                    page_size=page_size,
                )
            )
        return jsonify(dashboard_for(user, search=search, page=page, page_size=page_size))

    @app.post("/api/notifications/read")
    @login_required
    def notifications_read(user: dict[str, Any]):
        repo.mark_notifications_read(user["id"])
        return jsonify({"ok": True, "dashboard": dashboard_for(user)})

    # ---------------- Registration Request Approvals ----------------
    @app.post("/api/requests/<int:request_id>/review")
    @staff_required
    def review_request(user: dict[str, Any], request_id: int):
        payload = request.get_json(silent=True) or {}
        decision = str(payload.get("decision", "")).strip().lower()
        try:
            result = repo.review_registration_request(request_id, decision, reviewer=user)
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except LookupError as exc:
            return jsonify({"error": str(exc)}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 409

        return jsonify({**result, "dashboard": dashboard_for(user)})

    # ---------------- Super Admin Exclusive User CRUD ----------------
    @app.post("/api/users")
    @super_admin_required
    def create_user(user: dict[str, Any]):
        payload = request.get_json(silent=True) or {}
        full_name = str(payload.get("full_name", "")).strip()
        email = str(payload.get("email", "")).strip()
        phone = str(payload.get("phone", "+91-9000000000")).strip()
        password = str(payload.get("password", ""))
        role = str(payload.get("role", "customer")).strip().lower()
        home_city = str(payload.get("home_city", "Ahmedabad")).strip()
        card_number = str(payload.get("card_number", "4532-0000-0000-0000")).strip()

        if role == "super_admin":
            return jsonify({"error": "Cannot create another Super Admin account."}), 403
        if not full_name or not email or not password:
            return jsonify({"error": "Full name, email, and password are required."}), 400

        try:
            avg_spend = float(payload.get("avg_spend", 3000))
            credit_limit = float(payload.get("credit_limit", 150000))
            balance = float(payload.get("balance", 50000))
        except (TypeError, ValueError):
            return jsonify({"error": "Avg spend, credit limit, and balance must be numeric."}), 400

        if role == "customer" and (avg_spend < 100 or credit_limit < 5000 or balance < 0):
            return jsonify({"error": "Avg spend >= ₹100, limit >= ₹5,000, and balance >= ₹0 required."}), 400

        try:
            created = repo.create_user_direct(
                full_name=full_name,
                email=email,
                phone=phone,
                password=password,
                role=role,
                home_city=home_city,
                card_number=card_number,
                avg_spend=avg_spend,
                credit_limit=credit_limit,
                balance=balance,
                actor=user,
            )
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ValueError as exc:
            status = 409 if "already exists" in str(exc).lower() else 400
            return jsonify({"error": str(exc)}), status

        return jsonify({"user": created, "dashboard": dashboard_for(user)}), 201

    @app.patch("/api/users/<int:target_id>")
    @super_admin_required
    def update_user(user: dict[str, Any], target_id: int):
        payload = request.get_json(silent=True) or {}
        try:
            updated = repo.update_user_account(target_id, payload, actor=user)
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except LookupError as exc:
            return jsonify({"error": str(exc)}), 404
        except (ValueError, TypeError) as exc:
            return jsonify({"error": str(exc)}), 400

        return jsonify({"user": updated, "dashboard": dashboard_for(user)})

    @app.delete("/api/users/<int:target_id>")
    @super_admin_required
    def delete_user(user: dict[str, Any], target_id: int):
        try:
            repo.delete_user_account(target_id, actor=user)
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except LookupError as exc:
            return jsonify({"error": str(exc)}), 404

        return jsonify({"ok": True, "dashboard": dashboard_for(user)})

    # ---------------- Transactions, Transfers, 2FA OTP & CSV Tools ----------------
    @app.post("/api/analyze")
    @login_required
    def analyze(user: dict[str, Any]):
        if user["role"] == "admin":
            return jsonify({"error": "Admins have view-only access to customer transactions."}), 403

        payload, err = _validate_txn_payload(request.get_json(silent=True))
        if err or payload is None:
            return jsonify({"error": err}), 400

        target_user_id = user["id"]
        if user["role"] == "super_admin":
            raw_cid = payload.get("customer_id")
            if not raw_cid:
                return jsonify({"error": "Please select a customer account first."}), 400
            target_user_id = int(raw_cid)

        try:
            result = repo.record_transaction_for_user(target_user_id, payload, source="Portal")
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ValueError as exc:
            status = 404 if "not found" in str(exc).lower() else 400
            return jsonify({"error": str(exc)}), status

        return jsonify({"result": result, "dashboard": dashboard_for(user)})

    @app.post("/api/transfers")
    @login_required
    def create_transfer(user: dict[str, Any]):
        if user["role"] != "customer":
            return jsonify({"error": "Only active Customer accounts can initiate fund transfers."}), 403
        payload = request.get_json(silent=True) or {}
        recipient = str(payload.get("recipient", "")).strip()
        if not recipient:
            return jsonify({"error": "Recipient email or account number (e.g. SB-100002) is required."}), 400
        try:
            amount = float(payload.get("amount", 0))
            hour = int(payload.get("hour", 12))
        except (TypeError, ValueError):
            return jsonify({"error": "Amount and hour must be numeric."}), 400
        if amount <= 0:
            return jsonify({"error": "Transfer amount must be greater than zero."}), 400

        try:
            txn = repo.execute_fund_transfer(
                sender_id=user["id"],
                recipient_identifier=recipient,
                amount=amount,
                location=str(payload.get("location", user["home_city"])).strip(),
                device=str(payload.get("device", "trusted")).strip(),
                hour=hour,
            )
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except LookupError as exc:
            return jsonify({"error": str(exc)}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        return jsonify({"result": txn, "dashboard": dashboard_for(user)})

    @app.post("/api/alerts/<txn_id>/action")
    @login_required
    def alert_action(user: dict[str, Any], txn_id: str):
        payload = request.get_json(silent=True) or {}
        action = str(payload.get("action", "")).strip().lower()
        otp_code = str(payload.get("otp_code", "")).strip()
        try:
            updated = repo.update_alert_status(txn_id, action, acting_user=user, otp_code=otp_code)
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if updated is None:
            return jsonify({"error": "Transaction not found or action not permitted."}), 404

        return jsonify({"transaction": updated, "dashboard": dashboard_for(user)})

    @app.delete("/api/transactions/<txn_id>")
    @super_admin_required
    def remove_transaction(user: dict[str, Any], txn_id: str):
        try:
            repo.delete_transaction(txn_id, actor=user)
        except LookupError as exc:
            return jsonify({"error": str(exc)}), 404
        return jsonify({"ok": True, "dashboard": dashboard_for(user)})

    @app.get("/api/transactions/export")
    @login_required
    def export_csv(user: dict[str, Any]):
        csv_body = repo.export_transactions_csv(user)
        return Response(
            csv_body,
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=sentinelbank_statement.csv"},
        )

    @app.get("/api/transactions/statement")
    @login_required
    def export_pdf_statement(user: dict[str, Any]):
        txns, kpis = repo.get_statement_data(user)
        pdf_bytes = build_statement_pdf(user, txns, kpis)
        return Response(
            pdf_bytes,
            mimetype="application/pdf",
            headers={"Content-Disposition": "attachment; filename=sentinelbank_statement.pdf"},
        )

    # ---------------- Customer Card Controls & Trusted Whitelist ----------------
    @app.patch("/api/customer/card-controls")
    @login_required
    def customer_card_controls(user: dict[str, Any]):
        if user["role"] != "customer":
            return jsonify({"error": "Only active Customer accounts can manage personal card controls."}), 403
        payload = request.get_json(silent=True) or {}
        try:
            updated = repo.update_customer_card_controls(user["id"], payload)
        except LookupError as exc:
            return jsonify({"error": str(exc)}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"user": updated, "dashboard": dashboard_for(user)})

    @app.get("/api/customer/whitelist")
    @login_required
    def get_whitelist(user: dict[str, Any]):
        if user["role"] != "customer":
            return jsonify({"error": "Customer account required."}), 403
        return jsonify({"whitelist": repo.get_customer_whitelist(user["id"])})

    @app.post("/api/customer/whitelist")
    @login_required
    def add_whitelist(user: dict[str, Any]):
        if user["role"] != "customer":
            return jsonify({"error": "Customer account required."}), 403
        payload = request.get_json(silent=True) or {}
        try:
            entry = repo.add_whitelist_entry(
                user["id"],
                str(payload.get("entry_type", "merchant")),
                str(payload.get("entry_value", "")),
                str(payload.get("label", "")),
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"entry": entry, "dashboard": dashboard_for(user)}), 201

    @app.delete("/api/customer/whitelist/<int:item_id>")
    @login_required
    def delete_whitelist(user: dict[str, Any], item_id: int):
        if user["role"] != "customer":
            return jsonify({"error": "Customer account required."}), 403
        try:
            repo.remove_whitelist_entry(user["id"], item_id)
        except LookupError as exc:
            return jsonify({"error": str(exc)}), 404
        return jsonify({"ok": True, "dashboard": dashboard_for(user)})

    @app.post("/api/bulk-scan")
    @super_admin_required
    def bulk_scan(user: dict[str, Any]):
        payload = request.get_json(silent=True) or {}
        csv_text = str(payload.get("csv_text", "")).strip()
        if not csv_text:
            return jsonify({"error": "Please provide CSV content with header row."}), 400
        summary = repo.scan_bulk_csv(csv_text, actor=user)
        return jsonify({"scan": summary, "dashboard": dashboard_for(user)})

    # ---------------- Super Admin System Controls ----------------
    @app.post("/api/admin/rotate-api-key")
    @super_admin_required
    def admin_rotate_key(user: dict[str, Any]):
        new_key = repo.rotate_bank_api_key(actor=user)
        return jsonify({"api_key": new_key, "dashboard": dashboard_for(user)})

    @app.post("/api/admin/unlock-account")
    @super_admin_required
    def admin_unlock_account(user: dict[str, Any]):
        payload = request.get_json(silent=True) or {}
        target = str(payload.get("identifier") or payload.get("email") or "").strip()
        try:
            cleared = repo.unlock_account(target, actor=user)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"ok": True, "cleared": cleared, "dashboard": dashboard_for(user)})

    @app.post("/api/admin/risk-config")
    @super_admin_required
    def admin_risk_config(user: dict[str, Any]):
        payload = request.get_json(silent=True) or {}
        cfg = repo.save_risk_config(payload, actor=user)
        return jsonify({"risk_config": cfg, "dashboard": dashboard_for(user)})

    @app.get("/api/admin/alert-channels")
    @super_admin_required
    def admin_get_alert_channels(user: dict[str, Any]):
        return jsonify({"alert_channels": repo.get_alert_channels(mask_secret=True)})

    @app.post("/api/admin/alert-channels")
    @super_admin_required
    def admin_save_alert_channels(user: dict[str, Any]):
        payload = request.get_json(silent=True) or {}
        saved = repo.save_alert_channels(payload, actor=user)
        return jsonify({"alert_channels": saved, "dashboard": dashboard_for(user)})

    @app.post("/api/admin/alert-channels/test")
    @super_admin_required
    def admin_test_alert_channel(user: dict[str, Any]):
        payload = request.get_json(silent=True) or {}
        channel = str(payload.get("channel", "webhook")).strip().lower()
        cfg = repo.get_alert_channels(mask_secret=False)
        if channel == "smtp":
            to_email = str(payload.get("to_email") or user["email"]).strip()
            ok, msg = send_smtp_sync(cfg, to_email, "[SentinelBank AI] SMTP Test Alert", "Test SMTP notification from SentinelBank AI.")
        else:
            ok, msg = send_webhook_sync(
                str(cfg.get("webhook_url", "")),
                {"service": "SentinelBank AI", "event": "TEST_ALERT", "actor": user["email"], "message": "Webhook test ping."},
            )
        return (jsonify({"ok": True, "message": msg}) if ok else jsonify({"error": msg})), (200 if ok else 400)

    @app.post("/api/admin/retrain")
    @super_admin_required
    def admin_retrain(user: dict[str, Any]):
        feedback = repo.get_feedback_dataset()
        metrics = model_service.train(extra_samples=feedback)
        return jsonify({"metrics": metrics, "dashboard": dashboard_for(user)})

    @app.post("/api/admin/train-custom")
    @super_admin_required
    def admin_train_custom(user: dict[str, Any]):
        payload = request.get_json(silent=True) or {}
        csv_text = str(payload.get("csv_text", "")).strip()
        if not csv_text:
            return jsonify({"error": "Please upload or paste a labeled CSV training dataset."}), 400
        try:
            feedback = repo.get_feedback_dataset()
            metrics = model_service.train_custom_csv(csv_text, extra_samples=feedback)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"metrics": metrics, "dashboard": dashboard_for(user)})

    @app.get("/api/admin/backup")
    @super_admin_required
    def admin_backup_db(user: dict[str, Any]):
        db_bytes = repo.backup_database_bytes()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        return Response(
            db_bytes,
            mimetype="application/octet-stream",
            headers={"Content-Disposition": f"attachment; filename=sentinelbank_backup_{stamp}.db"},
        )

    @app.post("/api/admin/restore")
    @super_admin_required
    def admin_restore_db(user: dict[str, Any]):
        raw_bytes = b""
        if "backup_file" in request.files:
            raw_bytes = request.files["backup_file"].read()
        elif request.data:
            raw_bytes = request.data
        if not raw_bytes:
            return jsonify({"error": "Please select a valid .db backup file to restore."}), 400
        try:
            repo.restore_database_bytes(raw_bytes, actor=user)
        except (ValueError, PermissionError) as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"ok": True, "dashboard": dashboard_for(user)})

    @app.post("/api/admin/reset")
    @super_admin_required
    def admin_reset(user: dict[str, Any]):
        repo.reset_system_data(actor=user)
        refreshed, _, _ = repo.authenticate_with_status("superadmin@sentinelbank.in", "SuperAdmin@123")
        assert refreshed is not None
        sid = repo.create_user_session(
            refreshed["id"],
            ip_address=request.remote_addr or "127.0.0.1",
            user_agent=request.headers.get("User-Agent", "Browser"),
        )
        session["user_id"] = refreshed["id"]
        session["role"] = refreshed["role"]
        session["sid"] = sid
        return jsonify({"dashboard": dashboard_for(refreshed)})

    # ---------------- External Bank System Integration API ----------------
    @app.post("/api/bank/ingest")
    def bank_ingest():
        api_key = request.headers.get("X-Bank-API-Key", "").strip()
        if not api_key or repo.verify_bank_api_key(api_key) is None:
            return jsonify({"error": "Invalid or missing X-Bank-API-Key header."}), 401

        payload, err = _validate_txn_payload(request.get_json(silent=True))
        if err or payload is None:
            return jsonify({"error": err}), 400

        customer = repo.get_customer_by_identifier(
            email=payload.get("customer_email"),
            card_token=payload.get("card_token"),
            account_number=payload.get("account_number"),
        )
        if customer is None:
            return jsonify({"error": "Customer not found for given identifier."}), 404

        try:
            result = repo.record_transaction_for_user(customer["id"], payload, source="Bank API")
        except PermissionError as exc:
            return jsonify({"error": str(exc), "card_status": "Frozen"}), 403
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        return jsonify(
            {
                "transaction_id": result["id"],
                "customer_email": customer["email"],
                "verdict": result["verdict"],
                "risk_level": result["risk_level"],
                "combined_risk": result["combined_risk"],
                "ml_probability": result["ml_probability"],
                "recommended_action": result["recommended_action"],
                "result": result,
            }
        )

    return app


app = create_app()

if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    try:
        from waitress import serve

        serve(app, host=host, port=port, threads=8)
    except ImportError:
        server = make_server(host, port, app, threaded=True)
        server.serve_forever()
