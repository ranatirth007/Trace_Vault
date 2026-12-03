# TraceVault — Secure Digital Evidence Chain-of-Custody Management System

TraceVault is a Flask-based web application for managing digital evidence metadata, SHA-256 integrity hashes, verification reviews, and hash-chained chain-of-custody records during cybersecurity investigations.

> **Scope Note:** TraceVault manages digital evidence metadata, optional isolated file uploads, and integrity verification records. It is not a forensic disk-recovery or malware-analysis tool.

---

## Key Features & Security Objectives

- **Authentication & Session Security:** Registration (defaulting to `investigator`), login, `POST`-only CSRF-protected logout, profile & password change (`/auth/change-password`), CSP-compliant show/hide password toggle, Werkzeug password hashing, 8-character complexity policy, 5-attempt brute-force lockout, and 30-minute session inactivity timeout.
- **Role-Based Dashboards:** Dedicated dashboards with live statistics for `administrator`, `investigator`, and `reviewer` roles.
- **Investigation Management:** Create, view, update, search, filter (by status and severity), assign reviewers, and delete empty investigations.
- **Evidence Management:** Register evidence metadata with manual SHA-256 hashes or optional file upload (server computes SHA-256 via `hashlib`, enforces extension allow-list and 10 MB size limit, and stores files in an isolated `instance/uploads/` directory).
- **Evidence Verification:** Assigned reviewers record verification decisions (`verified`, `needs_info`, `rejected`) with notes. When original uploaded bytes are present, TraceVault recalculates SHA-256 and flags any mismatch.
- **Hash-Chained Chain of Custody:** Chronological handling history automatically recorded on evidence creation, metadata updates, verification requests, and reviews. Each entry stores `previous_hash` and `entry_hash` (SHA-256), enabling live tamper detection alongside a printable report (`/evidence/<id>/custody-report`) and formula-safe CSV export.
- **System Audit Logging:** Records logins, failed logins, password changes, registrations, role changes, account activation/deactivation, investigation/evidence lifecycle events, exports, and `access_denied` (`403`) attempts, with filtered CSV export for administrators.

---

## Technology Stack

- **Backend:** Python 3, Flask, Flask-SQLAlchemy, Flask-Login, Flask-WTF, Werkzeug
- **Database:** SQLite with SQLAlchemy ORM (`PRAGMA foreign_keys=ON` and `PRAGMA busy_timeout=15000` enforced per connection)
- **Frontend:** HTML5, CSS3, Bootstrap 5, Bootstrap Icons, Jinja2 templates, CSP-compliant JavaScript
- **Testing & SAST:** Pytest, Flask test client, Bandit

---

## Project Structure

```
tracevault/
├── app/
│   ├── __init__.py          # Application factory, security headers, error handlers, CLI
│   ├── config.py            # Development, Testing, and Production configurations
│   ├── extensions.py        # Shared db, login_manager, and csrf instances
│   ├── models.py            # 6 SQLAlchemy entities (User, Investigation, Evidence, etc.)
│   ├── security.py          # RBAC decorators, object-level auth, audit logger, validators
│   ├── auth/                # Authentication & password change routes and forms
│   ├── main/                # Landing page and role-specific dashboards
│   ├── admin/               # User management, audit log viewer/export, security settings
│   ├── investigations/      # Investigation CRUD, search, and filtering
│   ├── evidence/            # Evidence CRUD, SHA-256 verification, hash-chained custody, exports
│   ├── static/              # CSS and CSP-compliant JS
│   └── templates/           # Jinja2 HTML templates
├── tests/                   # Pytest functional and security test suite
├── .env.example             # Environment variable template (placeholders only)
├── .gitignore
├── bandit_report.txt        # Bandit SAST scan output
├── requirements.txt
├── run.py
└── README.md
```

---

## Local Setup & Installation

1. **Clone the repository** and enter the project directory:
   ```powershell
   git clone https://github.com/ranatirth007/Trace_Vault.git
   cd Trace_Vault
   ```

2. **Create and activate a virtual environment (Python 3.12 recommended):**
   ```powershell
   py -3.12 -m venv venv312
   .\venv312\Scripts\Activate.ps1
   ```
   *(If PowerShell blocks `Activate.ps1`, run commands directly using `.\venv312\Scripts\python.exe`.)*

3. **Install dependencies:**
   ```powershell
   .\venv312\Scripts\python.exe -m pip install -r requirements.txt
   ```

4. **Configure environment variables (optional for local dev):**
   Copy `.env.example` to `.env` and set a strong `SECRET_KEY` (never commit `.env`).

5. **Initialise an Administrator account (CLI):**
   Tables are created automatically on startup. Create your first admin without hardcoding credentials:
   ```powershell
   $env:FLASK_APP="run.py"
   .\venv312\Scripts\python.exe -m flask create-admin
   ```

6. **Run the application:**
   ```powershell
   .\venv312\Scripts\python.exe run.py
   ```
   Visit `http://127.0.0.1:5000`.

---

## Usage Guidelines

1. **Administrator:** Sign in and open **Users** to create Investigator and Reviewer accounts (or promote self-registered investigators). Use **Audit Logs** to monitor logins, exports, and `access_denied` events, or export filtered logs to CSV.
2. **Investigator:** Register or sign in, create an **Investigation**, optionally assign a **Reviewer**, and register **Evidence** (upload a file for automatic SHA-256 hashing or supply a 64-character hex digest). Click **Request Verification** when ready, or export the **Printable Report / CSV**.
3. **Reviewer:** Sign in to view **Assigned Cases**, inspect evidence metadata and custody history, and submit a verification decision (`Verified`, `Needs More Information`, or `Rejected`)—TraceVault recalculates stored file hashes automatically.

---

## User Roles

| Role | Capabilities |
|---|---|
| **Administrator** | Manage users, assign roles, activate/deactivate accounts, view all investigations/evidence, view and export audit logs, view active security settings. |
| **Investigator** | Create/update/delete own empty investigations, assign reviewers, register/update/delete (`pending` only) own evidence, request verification, view/export chain-of-custody history. |
| **Reviewer** | View assigned investigations and evidence, submit verification decisions and review notes, inspect SHA-256 comparison results, view/export custody history. |

---

## Security Controls Implemented

- **Password Hashing:** `werkzeug.security.generate_password_hash` / `check_password_hash`; minimum 8-character complexity policy (uppercase, lowercase, digit, special character) and 5-attempt lockout.
- **RBAC & Object-Level Authorisation (IDOR Prevention):** Server-side `@role_required(...)` and ownership/assignment checks (`can_view_investigation`, `can_modify_investigation`, `can_review_evidence`, etc.) returning `403` and logging `access_denied`.
- **SQL Injection Prevention:** Parameterised queries via SQLAlchemy ORM.
- **XSS & CSV Formula Injection Prevention:** Jinja2 auto-escaping (`|safe` never used on user input) and `' ` prefixing on spreadsheet formula triggers (`=`, `+`, `-`, `@`) in CSV exports.
- **CSRF Protection:** `Flask-WTF` `CSRFProtect` enabled on all state-changing `POST` forms including logout.
- **Session & Cookie Security:** `HttpOnly=True`, `SameSite=Lax`, `Secure=True` in `ProductionConfig`, `PERMANENT_SESSION_LIFETIME=30 minutes`, `Cache-Control: no-store` on authenticated responses.
- **Security Headers & Error Handling:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Content-Security-Policy` (no inline scripts), and generic `403`/`404`/`500` templates.

---

## Running Tests & SAST

Run the automated Pytest suite (uses an isolated in-memory SQLite database):

```powershell
.\venv312\Scripts\python.exe -m pytest -v
```

Current test coverage (**28 tests passing**):
- `tests/test_app_setup.py` — schema creation, SQLite foreign keys, headers, 404 handler
- `tests/test_auth.py` — registration, password hashing, privilege escalation blocking, generic login errors, cookie flags, deactivation, 5-attempt lockout, CSRF, logout, open redirect protection, password change
- `tests/test_authorisation.py` — RBAC enforcement, `access_denied` auditing, admin user lifecycle
- `tests/test_investigations.py` — CRUD, search/filtering, SQLi input safety, IDOR prevention, non-empty delete protection
- `tests/test_evidence_and_custody.py` — SHA-256 upload calculation, extension allow-list, tamper/mismatch detection, metadata-only verification honesty, hash-chain tamper detection, printable/CSV export auth, pending delete
- `tests/test_security.py` — unauthenticated access blocking, XSS escaping, audit log access control & CSV export, formula-injection neutralisation, append-only custody enforcement, immediate deactivation enforcement

Static Analysis (**Bandit SAST**):
- Latest scan (`bandit_report.txt`): **2,128 lines scanned**, `0` `#nosec` suppressions, **0 issues** (`High: 0`, `Medium: 0`, `Low: 0`).

---

## Known Limitations

1. **Local Database Storage:** TraceVault enforces application-layer append-only custody records with SHA-256 hash chaining (so direct database edits are *detectable* in the UI). However, SQLite is a single-writer local file without hardware write-once storage or external trusted timestamping.
2. **Production Deployment:** Local development runs over HTTP (`SESSION_COOKIE_SECURE=False`). Production use requires HTTPS with `ProductionConfig` and a multi-user database such as PostgreSQL.

---

## Contributions & References

Developed by **Tirth Rohitbhai Rana** for MSc Secure Web Development (National College of Ireland). Built using Flask, Flask-SQLAlchemy, Flask-Login, Flask-WTF, Werkzeug, Bootstrap 5, Pytest, and Bandit.
