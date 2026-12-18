# AuthGuard — Authentication Bypass Detection Tool

A Flask web application for detecting authentication bypass vulnerabilities in web targets.

## Features

- **Multi-vector scan engine** — direct access, HTTP method bypass, path traversal,
  header injection, cookie security, SSL/TLS, information disclosure, CORS,
  rate limiting, open redirect, clickjacking, and admin/sensitive path exposure
- **Security header analysis** — scores the target on 9 standard security headers
- **Risk scoring** — weighted 0–100 score mapped to Secure / Low / Medium / High / Critical
- **PDF reports** — auto-generated after each scan, one file per user per scan
  (downloadable, never shared across users)
- **Scan history** — per-user history table with a detail page per scan
- **Analytics** — risk distribution chart and recent activity
- **User accounts** — bcrypt-hashed passwords, session-based auth, CSRF protection,
  and rate limiting on login/register
- **Live monitoring** — continuous availability probes + scheduled re-scans per target,
  real-time alert feed (`/monitoring`), change detection between scans, optional webhook alerts
- **SSRF protection** — scan targets are validated and private/reserved IP ranges
  are blocked before any request is made

## Setup

```bash
pip install -r requirements.txt
python app.py
```

Then open http://localhost:5000

`scans.db` (SQLite) is created automatically on first run if it's missing.
Generated PDF reports are written to `reports/` (created automatically).

For production, set a persistent `SECRET_KEY` and `FLASK_ENV=production`:

```bash
export SECRET_KEY="$(python -c 'import os; print(os.urandom(32).hex())')"
export FLASK_ENV=production
python app.py
```

## Project Structure

```
authguard/
├── app.py                  # Flask routes & main logic
├── database.py              # SQLite helpers (users + scans)
├── monitor.py               # Live monitoring: scheduler, probes, scan diffing, alerts
├── report_generator.py      # PDF report generation (reportlab)
├── scanner/
│   ├── __init__.py
│   ├── engine.py             # Active scan engine (full_scan) used by app.py
│   ├── scanner.py            # Legacy single-purpose HTTP scanner (unused by app.py)
│   └── auth_tests.py         # Legacy auth-result classifier (unused by app.py)
├── templates/
│   ├── base.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── analytics.html
│   ├── monitoring.html       # Live monitoring dashboard (SSE-driven)
│   └── scan_detail.html
├── static/
│   ├── css/
│   │   ├── dashboard.css     # Dark cybersecurity theme (logged in)
│   │   └── style.css         # Auth pages theme (login/register)
│   └── js/
│       └── main.js
├── reports/                  # Generated PDF reports (created at runtime)
└── scans.db                  # SQLite database
```

## Risk Tiers

| Score   | Tier     |
|---------|----------|
| 65–100  | Critical |
| 45–64   | High     |
| 25–44   | Medium   |
| 8–24    | Low      |
| 0–7     | Secure   |

Score is a weighted sum of finding severities (Critical 30, High 18, Medium 8,
Low 3) plus a penalty for missing security headers, capped at 100.

## Live Monitoring

Open **/monitoring** (add a nav link to it in `base.html`). Each monitored target gets:

- an **availability probe** every 5/15/30/60 min (status + latency, sparkline). A target is
  marked **DOWN** after 2 consecutive failures and **recovered** on the next success.
- an optional **full security re-scan** every 1/6/12/24 h. Results are saved like manual scans
  (history, trend chart) and diffed against the previous scan of that URL, producing alerts for
  *new findings*, *resolved findings* and *risk-tier changes*. A PDF is generated only when
  something changed.
- **alerts** in a live feed (Server-Sent Events, auto-reconnect), browser notifications for
  high/critical, and an optional **webhook** (JSON POST with a Slack/Discord-compatible `text`).

Guard-rails: 10 monitors per user, minimum 5-minute probe / 60-minute scan interval, an
ownership/permission confirmation when adding a target, SSRF validation on every probe,
every redirect hop and every webhook.

Scheduler notes:

- It starts automatically with `python app.py` (debug reloader child) or when
  `FLASK_ENV=production` / `AUTHGUARD_RUN_MONITOR=1` is set. `AUTHGUARD_DISABLE_MONITOR=1` turns it off.
- Several workers are safe: due work is claimed atomically in the database.
- The live feed holds one open connection per browser tab. Use a threaded/async worker
  (e.g. `gunicorn -k gthread --threads 8`) rather than plain sync workers.

API: `GET/POST /api/monitors`, `PATCH/DELETE /api/monitors/<id>`, `POST /api/monitors/<id>/run`,
`GET /api/monitors/events?after=<id>`, `GET /api/monitors/stream` (SSE).
