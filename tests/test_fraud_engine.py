"""Comprehensive tests for all security, banking, ML feedback, and 3-tier RBAC features."""

from __future__ import annotations

import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from app import create_app
from fraud_engine.model import FraudModelService
from fraud_engine.security import analyze_transaction, mask_card_number, tokenize_card


class CsrfClient:
    """Thin wrapper around Flask test_client that automatically attaches X-CSRF-Token."""

    def __init__(self, client) -> None:
        self._client = client
        self.csrf_token = ""

    def _sync_csrf(self, resp) -> None:
        data = resp.get_json(silent=True)
        if isinstance(data, dict) and data.get("csrf_token"):
            self.csrf_token = data["csrf_token"]

    def raw(self):
        return self._client

    def get(self, url: str, **kwargs):
        resp = self._client.get(url, **kwargs)
        self._sync_csrf(resp)
        return resp

    def post(self, url: str, **kwargs):
        headers = dict(kwargs.pop("headers", {}) or {})
        if self.csrf_token and "X-CSRF-Token" not in headers:
            headers["X-CSRF-Token"] = self.csrf_token
        resp = self._client.post(url, headers=headers, **kwargs)
        self._sync_csrf(resp)
        return resp

    def patch(self, url: str, **kwargs):
        headers = dict(kwargs.pop("headers", {}) or {})
        if self.csrf_token and "X-CSRF-Token" not in headers:
            headers["X-CSRF-Token"] = self.csrf_token
        return self._client.patch(url, headers=headers, **kwargs)

    def delete(self, url: str, **kwargs):
        headers = dict(kwargs.pop("headers", {}) or {})
        if self.csrf_token and "X-CSRF-Token" not in headers:
            headers["X-CSRF-Token"] = self.csrf_token
        return self._client.delete(url, headers=headers, **kwargs)


class FullPlatformTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        tmp_dir = Path(cls._tmp.name)
        cls.model_path = tmp_dir / "model.joblib"
        cls.metrics_path = tmp_dir / "metrics.json"
        cls.model_service = FraudModelService(
            model_path=cls.model_path,
            metrics_path=cls.metrics_path,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def _new_app(self, db_name: str):
        return create_app(
            db_path=Path(self._tmp.name) / db_name,
            model_path=self.model_path,
            metrics_path=self.metrics_path,
        )

    def _bootstrap(self, app):
        sa = CsrfClient(app.test_client())
        login = sa.post(
            "/api/auth/login",
            json={"email": "superadmin@sentinelbank.in", "password": "SuperAdmin@123"},
        )
        self.assertEqual(login.status_code, 200)

        for name, email in [("Admin One", "admin1@sentinelbank.in"), ("Admin Two", "admin2@sentinelbank.in")]:
            self.assertEqual(
                sa.post(
                    "/api/users",
                    json={
                        "role": "admin",
                        "full_name": name,
                        "email": email,
                        "password": "Admin@1234",
                        "home_city": "Mumbai",
                    },
                ).status_code,
                201,
            )

        for name, email, city, card, avg, bal in [
            ("Rahul Sharma", "rahul@sentinelbank.in", "Ahmedabad", "4532-8910-2231-4821", 2000, 100000),
            ("Priya Patel", "priya@sentinelbank.in", "Mumbai", "5241-6620-9012-7394", 6500, 60000),
        ]:
            self.assertEqual(
                sa.post(
                    "/api/users",
                    json={
                        "role": "customer",
                        "full_name": name,
                        "email": email,
                        "password": "User@1234",
                        "home_city": city,
                        "card_number": card,
                        "avg_spend": avg,
                        "credit_limit": 150000,
                        "balance": bal,
                    },
                ).status_code,
                201,
            )
        return sa

    def test_csrf_bruteforce_lockout_and_password_policy(self) -> None:
        app = self._new_app("sec_hardening.db")
        self._bootstrap(app)

        # Missing CSRF token rejected for authenticated mutation
        raw = app.test_client()
        raw.post("/api/auth/login", json={"email": "rahul@sentinelbank.in", "password": "User@1234"})
        no_csrf = raw.post("/api/analyze", json={"amount": 500})
        self.assertEqual(no_csrf.status_code, 403)

        # Weak password rejected on registration & change password
        pub = CsrfClient(app.test_client())
        weak_reg = pub.post(
            "/api/auth/register",
            json={
                "full_name": "Weak Pw",
                "email": "weak@sentinelbank.in",
                "password": "weak",
                "requested_role": "customer",
                "card_number": "1234",
            },
        )
        self.assertEqual(weak_reg.status_code, 400)

        # Change password works
        rahul = CsrfClient(app.test_client())
        rahul.post("/api/auth/login", json={"email": "rahul@sentinelbank.in", "password": "User@1234"})
        self.assertEqual(
            rahul.post(
                "/api/auth/change-password",
                json={"old_password": "User@1234", "new_password": "User@5678"},
            ).status_code,
            200,
        )

        # Brute-force 5 failed attempts triggers 429 lockout
        attacker = CsrfClient(app.test_client())
        for i in range(4):
            r = attacker.post("/api/auth/login", json={"email": "rahul@sentinelbank.in", "password": f"Wrong@{i}1"})
            self.assertEqual(r.status_code, 401)
        locked = attacker.post("/api/auth/login", json={"email": "rahul@sentinelbank.in", "password": "Wrong@99"})
        self.assertEqual(locked.status_code, 429)

    def test_balance_transfers_otp_and_impossible_travel(self) -> None:
        app = self._new_app("banking_otp.db")
        self._bootstrap(app)

        rahul = CsrfClient(app.test_client())
        priya = CsrfClient(app.test_client())
        rahul.post("/api/auth/login", json={"email": "rahul@sentinelbank.in", "password": "User@1234"})
        priya.post("/api/auth/login", json={"email": "priya@sentinelbank.in", "password": "User@1234"})

        # 1. Genuine local purchase deducts balance (100000 - 2000 = 98000)
        buy = rahul.post(
            "/api/analyze",
            json={"amount": 2000, "location": "Ahmedabad", "frequency": "Normal", "merchant": "Retail", "device": "trusted", "hour": 10},
        )
        self.assertEqual(buy.status_code, 200)
        self.assertEqual(buy.get_json()["result"]["verdict"], "Genuine")
        self.assertEqual(buy.get_json()["dashboard"]["user"]["balance"], 98000.0)

        # 2. Impossible Travel: immediate jump Ahmedabad -> Mumbai triggers Geo-Velocity signal & Suspicious 2FA OTP
        jump = rahul.post(
            "/api/analyze",
            json={"amount": 18000, "location": "Mumbai", "frequency": "High", "merchant": "Electronics", "device": "trusted", "hour": 10},
        )
        self.assertEqual(jump.status_code, 200)
        jump_res = jump.get_json()["result"]
        self.assertEqual(jump_res["verdict"], "Suspicious")
        self.assertTrue(any("Geo-Velocity Anomaly" in s["title"] for s in jump_res["signals"]))
        otp_code = jump_res["otp_preview"]
        self.assertEqual(len(otp_code), 6)

        # Wrong OTP rejected (400); correct OTP settles balance (98000 - 18000 = 80000)
        bad_otp = rahul.post(
            f"/api/alerts/{jump_res['id']}/action",
            json={"action": "confirm_otp", "otp_code": "000000"},
        )
        self.assertEqual(bad_otp.status_code, 400)

        good_otp = rahul.post(
            f"/api/alerts/{jump_res['id']}/action",
            json={"action": "confirm_otp", "otp_code": otp_code},
        )
        self.assertEqual(good_otp.status_code, 200)
        self.assertEqual(good_otp.get_json()["dashboard"]["user"]["balance"], 80000.0)

        # 3. Genuine Customer-to-Customer Fund Transfer (Rahul -> Priya ₹5,000)
        txf = rahul.post(
            "/api/transfers",
            json={"recipient": "priya@sentinelbank.in", "amount": 5000, "location": "Mumbai", "device": "trusted", "hour": 11},
        )
        self.assertEqual(txf.status_code, 200)
        self.assertEqual(txf.get_json()["result"]["verdict"], "Genuine")
        self.assertEqual(txf.get_json()["dashboard"]["user"]["balance"], 75000.0)

        p_dash = priya.get("/api/dashboard").get_json()
        self.assertEqual(p_dash["user"]["balance"], 65000.0)
        self.assertGreaterEqual(p_dash["unread_notifications"], 1)
        self.assertEqual(priya.post("/api/notifications/read").status_code, 200)

    def test_csv_export_bulk_scan_search_pagination_and_feedback_retrain(self) -> None:
        app = self._new_app("analytics_csv.db")
        sa = self._bootstrap(app)
        rahul = CsrfClient(app.test_client())
        rahul.post("/api/auth/login", json={"email": "rahul@sentinelbank.in", "password": "User@1234"})

        txn = rahul.post(
            "/api/analyze",
            json={"amount": 2000, "location": "Ahmedabad", "frequency": "Normal", "merchant": "Retail", "device": "trusted", "hour": 10},
        ).get_json()["result"]

        # Super Admin labels txn as Safe -> feedback_samples_used >= 1 on retrain
        self.assertEqual(sa.post(f"/api/alerts/{txn['id']}/action", json={"action": "approve"}).status_code, 200)
        retrain = sa.post("/api/admin/retrain")
        self.assertEqual(retrain.status_code, 200)
        self.assertGreaterEqual(retrain.get_json()["metrics"]["feedback_samples_used"], 1)

        # CSV export
        csv_resp = sa.get("/api/transactions/export")
        self.assertEqual(csv_resp.status_code, 200)
        self.assertIn("Transaction ID", csv_resp.get_data(as_text=True))

        # Bulk CSV Fraud Scanner
        bulk = sa.post(
            "/api/bulk-scan",
            json={
                "csv_text": (
                    "customer_email,amount,location,frequency,merchant,device,hour\n"
                    "rahul@sentinelbank.in,1500,Ahmedabad,Normal,Retail,trusted,11\n"
                    "rahul@sentinelbank.in,90000,International,Very High,Crypto,new,2\n"
                )
            },
        )
        self.assertEqual(bulk.status_code, 200)
        scan = bulk.get_json()["scan"]
        self.assertEqual(scan["total"], 2)
        self.assertEqual(scan["fraud"], 1)

        # Search + pagination + charts
        dash = sa.get("/api/dashboard?search=Ahmedabad&page=1&page_size=5").get_json()
        self.assertEqual(dash["pagination"]["total_items"], 1)
        self.assertIn("verdicts", dash["charts"])

    def test_single_super_admin_and_admin_rbac_and_concurrent_approval(self) -> None:
        app = self._new_app("rbac_core.db")
        sa = self._bootstrap(app)
        pub = CsrfClient(app.test_client())
        admin1 = CsrfClient(app.test_client())
        admin2 = CsrfClient(app.test_client())

        # Single super_admin enforced
        self.assertEqual(
            pub.post("/api/auth/register", json={"full_name": "SA2", "email": "sa2@x.in", "password": "Password@1", "requested_role": "super_admin"}).status_code,
            403,
        )
        db_file = Path(self._tmp.name) / "rbac_core.db"
        conn = sqlite3.connect(str(db_file))
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    """
                    INSERT INTO users (
                        account_number, full_name, email, phone, password_hash, role, status,
                        home_city, masked_card, card_token, avg_spend, credit_limit, balance, card_status, created_at
                    ) VALUES ('SA-99', 'SA2', 'sa2@x.in', '+91', 'h', 'super_admin', 'active', 'Mumbai', 'X', 'tok', 0, 0, 0, 'Active', 'now')
                    """
                )
        finally:
            conn.close()

        # Customer registers -> pending -> concurrent Admin1 & Admin2 approval race guard
        reg = pub.post(
            "/api/auth/register",
            json={
                "full_name": "Amit Verma",
                "email": "amit@sentinelbank.in",
                "password": "Amit@1234",
                "requested_role": "customer",
                "card_number": "4111-2222-3333-9012",
            },
        )
        self.assertEqual(reg.status_code, 201)
        req_id = reg.get_json()["request"]["id"]

        admin1.post("/api/auth/login", json={"email": "admin1@sentinelbank.in", "password": "Admin@1234"})
        admin2.post("/api/auth/login", json={"email": "admin2@sentinelbank.in", "password": "Admin@1234"})

        # Admin cannot edit/delete/add users
        sa_dash = sa.get("/api/dashboard").get_json()
        rahul_id = next(c["id"] for c in sa_dash["customers"] if c["email"] == "rahul@sentinelbank.in")
        self.assertEqual(admin1.patch(f"/api/users/{rahul_id}", json={"full_name": "X"}).status_code, 403)
        self.assertEqual(admin1.delete(f"/api/users/{rahul_id}").status_code, 403)
        self.assertEqual(admin1.post("/api/users", json={"full_name": "X", "email": "x@y.in", "password": "Password@1", "role": "customer"}).status_code, 403)

        # Simultaneous Admin approval -> exactly one 200, one 409
        results: list[int] = []
        lock = threading.Lock()

        def worker(c):
            r = c.post(f"/api/requests/{req_id}/review", json={"decision": "approve"})
            with lock:
                results.append(r.status_code)

        t1 = threading.Thread(target=worker, args=(admin1,))
        t2 = threading.Thread(target=worker, args=(admin2,))
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        self.assertEqual(sorted(results), [200, 409])

    def test_card_controls_daily_limit_whitelist_and_pdf_statement(self) -> None:
        app = self._new_app("card_controls.db")
        self._bootstrap(app)
        rahul = CsrfClient(app.test_client())
        rahul.post("/api/auth/login", json={"email": "rahul@sentinelbank.in", "password": "User@1234"})

        # Disable international & online channels, set daily spend cap to ₹5,000
        ctrl = rahul.patch(
            "/api/customer/card-controls",
            json={"intl_enabled": False, "online_enabled": False, "daily_spend_limit": 5000},
        )
        self.assertEqual(ctrl.status_code, 200)

        intl_block = rahul.post(
            "/api/analyze",
            json={"amount": 1000, "location": "International", "merchant": "Retail", "device": "trusted", "hour": 12},
        )
        self.assertEqual(intl_block.status_code, 403)

        online_block = rahul.post(
            "/api/analyze",
            json={"amount": 1000, "location": "Ahmedabad", "merchant": "Crypto", "device": "trusted", "hour": 12},
        )
        self.assertEqual(online_block.status_code, 403)

        cap_block = rahul.post(
            "/api/analyze",
            json={"amount": 6000, "location": "Ahmedabad", "merchant": "Retail", "device": "trusted", "hour": 12},
        )
        self.assertEqual(cap_block.status_code, 400)

        # Freeze card by customer
        freeze = rahul.patch("/api/customer/card-controls", json={"card_status": "Frozen"})
        self.assertEqual(freeze.status_code, 200)
        frozen_txn = rahul.post(
            "/api/analyze",
            json={"amount": 500, "location": "Ahmedabad", "merchant": "Retail", "device": "trusted", "hour": 12},
        )
        self.assertEqual(frozen_txn.status_code, 403)

        # Unfreeze, raise daily cap, add Electronics to trusted whitelist
        self.assertEqual(
            rahul.patch(
                "/api/customer/card-controls",
                json={"card_status": "Active", "online_enabled": True, "intl_enabled": True, "daily_spend_limit": 50000},
            ).status_code,
            200,
        )
        wl = rahul.post("/api/customer/whitelist", json={"entry_type": "merchant", "entry_value": "Electronics"})
        self.assertEqual(wl.status_code, 201)

        buy = rahul.post(
            "/api/analyze",
            json={"amount": 2000, "location": "Ahmedabad", "merchant": "Electronics", "device": "trusted", "hour": 12},
        )
        self.assertEqual(buy.status_code, 200)
        self.assertTrue(any("Whitelisted" in s["title"] for s in buy.get_json()["result"]["signals"]))

        # PDF statement export & daily_trend chart
        dash = rahul.get("/api/dashboard").get_json()
        self.assertGreaterEqual(len(dash["charts"]["daily_trend"]), 1)
        pdf_resp = rahul.get("/api/transactions/statement")
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertEqual(pdf_resp.mimetype, "application/pdf")
        self.assertTrue(pdf_resp.data.startswith(b"%PDF-1.4"))

    def test_sessions_unlock_forgot_password_ops_custom_ml_and_backup_restore(self) -> None:
        app = self._new_app("ops_recovery.db")
        sa = self._bootstrap(app)

        # Active sessions & Logout All Devices
        r1 = CsrfClient(app.test_client())
        r2 = CsrfClient(app.test_client())
        self.assertEqual(r1.post("/api/auth/login", json={"email": "rahul@sentinelbank.in", "password": "User@1234"}).status_code, 200)
        self.assertEqual(r2.post("/api/auth/login", json={"email": "rahul@sentinelbank.in", "password": "User@1234"}).status_code, 200)
        self.assertGreaterEqual(len(r1.get("/api/auth/sessions").get_json()["sessions"]), 2)
        rev = r1.post("/api/auth/sessions/revoke-all", json={"keep_current": False})
        self.assertEqual(rev.status_code, 200)
        self.assertTrue(rev.get_json()["logged_out_self"])
        self.assertEqual(r2.get("/api/dashboard").status_code, 401)

        # Brute-force lock -> Super Admin manual unlock
        atk = CsrfClient(app.test_client())
        for i in range(5):
            atk.post("/api/auth/login", json={"email": "rahul@sentinelbank.in", "password": f"Bad@{i}1"})
        sa_dash = sa.get("/api/dashboard").get_json()
        self.assertGreaterEqual(len(sa_dash["locked_accounts"]), 1)
        self.assertEqual(sa.post("/api/admin/unlock-account", json={"email": "rahul@sentinelbank.in"}).status_code, 200)
        self.assertEqual(atk.post("/api/auth/login", json={"email": "rahul@sentinelbank.in", "password": "User@1234"}).status_code, 200)

        # Forgot password + 6-digit OTP reset
        fp = CsrfClient(app.test_client())
        req_fp = fp.post("/api/auth/forgot-password", json={"email": "rahul@sentinelbank.in"})
        self.assertEqual(req_fp.status_code, 200)
        fp_otp = req_fp.get_json()["otp_preview"]
        self.assertEqual(
            fp.post(
                "/api/auth/reset-password",
                json={"email": "rahul@sentinelbank.in", "otp_code": fp_otp, "new_password": "Reset@9876"},
            ).status_code,
            200,
        )
        self.assertEqual(fp.post("/api/auth/login", json={"email": "rahul@sentinelbank.in", "password": "Reset@9876"}).status_code, 200)

        # SSE feed check
        sse_resp = sa.get("/api/events?once=1")
        self.assertEqual(sse_resp.status_code, 200)
        self.assertIn("event: connected", sse_resp.get_data(as_text=True))

        # Live risk config, alert channels & custom CSV ML training + multi-model comparison
        self.assertEqual(
            sa.post("/api/admin/risk-config", json={"otp_threshold": 30, "block_threshold": 70, "ml_weight": 0.65}).status_code,
            200,
        )
        self.assertEqual(
            sa.post("/api/admin/alert-channels", json={"webhook_enabled": False, "smtp_enabled": False}).status_code,
            200,
        )

        rows = ["amount,avg_spend,home_city,location,frequency,merchant,device,hour,label"]
        for i in range(15):
            rows.append(f"{1000 + i*100},2500,Ahmedabad,Ahmedabad,Normal,Retail,trusted,12,0")
        for i in range(15):
            rows.append(f"{70000 + i*2000},2500,Ahmedabad,International,Very High,Crypto,new,2,1")
        custom_train = sa.post("/api/admin/train-custom", json={"csv_text": "\n".join(rows)})
        self.assertEqual(custom_train.status_code, 200)
        self.assertEqual(len(custom_train.get_json()["metrics"]["model_comparison"]), 2)

        # SQLite Backup & Restore round-trip
        backup_resp = sa.get("/api/admin/backup")
        self.assertEqual(backup_resp.status_code, 200)
        self.assertTrue(backup_resp.data.startswith(b"SQLite format 3"))
        restore_resp = sa.post(
            "/api/admin/restore",
            data=backup_resp.data,
            content_type="application/octet-stream",
        )
        self.assertEqual(restore_resp.status_code, 200)


if __name__ == "__main__":
    unittest.main()
