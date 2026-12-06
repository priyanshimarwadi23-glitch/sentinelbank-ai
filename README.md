# SentinelBank AI — Bank Management, Approval Workflow & Fraud Detection System

A **Python + Flask + NumPy ML + SQLite** multi-tier Bank Management and Credit Card Fraud Detection platform (no pre-seeded demo customers or demo admins).

## Initial Setup & Accounts
- On clean startup, **only the single Super Admin root account** exists:
  - **Super Admin:** `superadmin@sentinelbank.in` / `SuperAdmin@123`
- **Creating Accounts:**
  - **By Super Admin:** Log in as Super Admin and use `+ Add Customer` / `+ Add Admin` to create active accounts directly, or accept pending registration requests.
  - **Self-Registration:** Users submit the **Register Account** form (`Customer` or `Admin`). Customer requests go to all active Admins (and Super Admin); Admin requests go only to Super Admin.

## Run Locally
Double-click `start_app.bat`, or run:
```powershell
.\.venv\Scripts\python.exe app.py
```

## Run Tests
```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
