# TraceVault — Secure Digital Evidence Chain-of-Custody Management System

TraceVault is a Flask-based web application for managing digital evidence metadata, SHA-256 integrity hashes, verification reviews, and chain-of-custody records during cybersecurity investigations.

> **Scope Note:** TraceVault manages digital evidence metadata, optional isolated file uploads, and integrity verification records. It is not a forensic disk-recovery or malware-analysis tool.

---

## Key Features

- **Authentication & Session Security:** Registration (defaulting to `investigator`), login, `POST`-only CSRF-protected logout, Werkzeug password hashing, 5-attempt brute-force lockout, and 30-minute session inactivity timeout.
- **Role-Based Dashboards:** Dedicated dashboards for `administrator`, `investigator`, and `reviewer` roles.
- **Investigation Management:** Create, view, update, search, filter (by status and severity), assign reviewers, and delete empty investigations.
- **Evidence Management:** Register evidence metadata with manual SHA-256 hashes or optional file upload (server computes SHA-256 via `hashlib`, enforces extension allow-list and 10 MB size limit, and stores files in an isolated `instance/uploads/` directory).
- **Evidence Verification:** Assigned reviewers record verification decisions (`verified`, `needs_info`, `rejected`) with notes. When original uploaded bytes are present, TraceVault recalculates SHA-256 and flags any mismatch.
- **Chain of Custody:** Chronological handling history automatically recorded on evidence creation, metadata updates, verification requests, and reviews. No update or delete routes exist for custody entries.
- **System Audit Logging:** Records logins, failed logins, registrations, role changes, account activation/deactivation, investigation/evidence lifecycle events, and `access_denied` (`403`) attempts.

---

## Technology Stack

- **Backend:** Python 3, Flask, Flask-SQLAlchemy, Flask-Login, Flask-WTF, Werkzeug
- **Database:** SQLite with SQLAlchemy ORM (`PRAGMA foreign_keys=ON` enforced per connection)
- **Frontend:** HTML5, CSS3, Bootstrap 5, Bootstrap Icons, Jinja2 templates, CSP-compliant JavaScript
- **Testing:** Pytest & Flask test client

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
│   ├── auth/                # Authentication routes and forms
│   ├── main/                # Landing page and role-specific dashboards
│   ├── admin/               # User management, audit log viewer, security settings
│   ├── investigations/      # Investigation CRUD, search, and filtering
│   ├── evidence/            # Evidence CRUD, SHA-256 verification, and chain of custody
│   ├── static/              # CSS and CSP-compliant JS
│   └── templates/           # Jinja2 HTML templates
├── tests/                   # Pytest functional and security test suite
├── .env.example             # Environment variable template (placeholders only)
├── .gitignore
├── requirements.txt
├── run.py
└── README.md
```

---

## Local Setup & Installation

1. **Clone the repository** and enter the project directory:
   ```powershell
   git clone https://github.com/ranatirth007/Trace_vaulte.git
   cd Trace_vaulte
   ```

2. **Create and activate a virtual environment:**
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```
   *(If PowerShell blocks `Activate.ps1`, run commands directly using `.\venv\Scripts\python.exe`.)*

3. **Install dependencies:**
   ```powershell
   .\venv\Scripts\python.exe -m pip install -r requirements.txt
   ```

4. **Configure environment variables (optional for local dev):**
   Copy `.env.example` to `.env` and set a strong `SECRET_KEY` (never commit `.env`).

5. **Initialise an Administrator account (CLI):**
   Tables are created automatically on startup. Create your first admin without hardcoding credentials:
   ```powershell
   $env:FLASK_APP="run.py"
   .\venv\Scripts\python.exe -m flask create-admin
   ```

6. **Run the application:**
   ```powershell
   .\venv\Scripts\python.exe run.py
   ```
   Visit `http://127.0.0.1:5000`.

---

## User Roles

| Role | Capabilities |
|---|---|
| **Administrator** | Manage users, assign roles, activate/deactivate accounts, view all investigations/evidence, view audit logs, view active security settings. |
| **Investigator** | Create/update/delete own empty investigations, assign reviewers, register/update own evidence, request verification, view chain-of-custody history. |
| **Reviewer** | View assigned investigations and evidence, submit verification decisions and review notes, inspect SHA-256 comparison results, view custody history. |

---

## Security Controls Implemented

- **Password Hashing:** `werkzeug.security.generate_password_hash` / `check_password_hash`; minimum 8-character complexity policy (uppercase, lowercase, digit, special character).
- **RBAC & Object-Level Authorisation (IDOR Prevention):** Server-side `@role_required(...)` and ownership/assignment checks (`can_view_investigation`, `can_modify_investigation`, `can_review_evidence`, etc.) returning `403` and logging `access_denied`.
- **SQL Injection Prevention:** Parameterised queries via SQLAlchemy ORM.
- **XSS Prevention:** Jinja2 auto-escaping; no `|safe` filter on user input.
- **CSRF Protection:** `Flask-WTF` `CSRFProtect` enabled on all state-changing `POST` forms including logout.
- **Session & Cookie Security:** `HttpOnly=True`, `SameSite=Lax`, `Secure=True` in `ProductionConfig`, `PERMANENT_SESSION_LIFETIME=30 minutes`, `Cache-Control: no-store` on authenticated responses.
- **Security Headers & Error Handling:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Content-Security-Policy`, and generic `403`/`404`/`500` templates.

---

## Running Tests

Run the automated Pytest suite (uses an isolated in-memory SQLite database):

```powershell
.\venv\Scripts\python.exe -m pytest -v
```

Current test coverage (**21 tests**):
- `tests/test_app_setup.py` — schema creation, SQLite foreign keys, headers, 404 handler
- `tests/test_auth.py` — registration, password hashing, privilege escalation blocking, generic login errors, cookie flags, deactivation, 5-attempt lockout, CSRF, logout, open redirect protection
- `tests/test_authorisation.py` — RBAC enforcement, `access_denied` auditing, admin user lifecycle
- `tests/test_investigations.py` — CRUD, search/filtering, SQLi input safety, IDOR prevention, non-empty delete protection
- `tests/test_evidence_and_custody.py` — SHA-256 upload calculation, extension allow-list, tamper/mismatch detection, metadata-only verification honesty, CoC progression, pending delete
- `tests/test_security.py` — unauthenticated access blocking, XSS escaping, audit log access control, `Cache-Control: no-store`

---

## Known Limitations

1. **Application-Layer Append-Only Custody Trail:** TraceVault enforces an append-only `CHAIN_OF_CUSTODY` table at the application layer (no update/delete routes or UI actions). However, SQLite does not provide cryptographic hash chaining or write-once storage, so someone with direct filesystem/database access could modify the `.db` file.
2. **SAST Tooling on Python 3.15.0:** `bandit` could not be installed in this local Python 3.15.0 environment because its `PyYAML` dependency lacks a prebuilt wheel for Python 3.15 and requires Microsoft C++ Build Tools. Running Bandit or Semgrep in a Python 3.12/3.13 environment (or after installing Build Tools) is recommended before final submission.
