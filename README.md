
# Multi-Language Secure Code Review: Python, Java, and JavaScript

Side-by-side vulnerable and remediated implementations of a user-management API across **Python (Flask)**, **Java (Servlets/JDBC)**, and **JavaScript (Node.js/Express)**.

## Vulnerability & Remediation Matrix

| Vulnerability Class | Endpoint | Vulnerable Pattern | Remediation Applied |
| :--- | :--- | :--- | :--- |
| **SQL Injection (CWE-89)** | `/login`, `/profile`, `/update-email`, `/admin/delete-user` | String interpolation / concatenation (`f"..."`, `+`, `` `${...}` ``) | Parameterized queries (`?` placeholders & `PreparedStatement`) |
| **Plaintext Credentials & Session Fixation (CWE-256 / CWE-384)** | `/login` | Raw password equality check; reusing pre-auth session | Salted cryptographic password hashing + session rotation on login |
| **Broken Object Level Authorization / IDOR (CWE-639)** | `/profile`, `/update-email` | Trusting client-supplied `id` or `user_id` parameters | Server-side ownership checks and session-derived `user_id` |
| **Broken Function Level Authorization (CWE-285)** | `/admin/delete-user` | Accepting spoofable `X-Admin: true` request header | Enforcing server-side session role verification (`admin`) |
| **Security Misconfiguration (CWE-16)** | App Config | Hardcoded secret keys, `debug=True`, missing cookie flags | Environment-backed secrets, `HttpOnly`/`SameSite` cookies, debug disabled |

## Repository Layout
* `python/` — Flask vulnerable baseline vs. hardened version
* `java/` — Jakarta/Java Servlet + JDBC vulnerable baseline vs. hardened version
* `javascript/` — Express + SQLite vulnerable baseline vs. hardened version
* `.github/workflows/` — Automated static analysis (`Semgrep`) scanning vulnerable vs. secure folders

