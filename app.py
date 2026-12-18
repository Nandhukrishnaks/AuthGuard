import os
import uuid
import json
import time
import threading
import ipaddress
import socket

from dotenv import load_dotenv
# Read .env (or Windows' accidental .env.txt) into os.environ BEFORE ai_advisor.py
# checks for GEMINI_API_KEY. Paths are relative to this file, not the working dir.
_here = os.path.dirname(os.path.abspath(__file__))
for _name in (".env", ".env.txt"):
    load_dotenv(os.path.join(_here, _name))
from flask import (Flask, render_template, request, redirect, send_file, abort,
                   make_response, jsonify, Response, stream_with_context)
from urllib.parse import urlparse
import bcrypt
from flask_wtf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from auth import current_user, login_required, set_auth_cookie, clear_auth_cookie
from scanner.engine import full_scan
from database import (
    init_db,
    create_user,
    get_user,
    save_scan,
    get_scans,
    get_scan_stats,
    get_chart_data,
    get_scan_by_id,
    delete_scan,
    get_recent_scans,
    get_target_history,
)
from report_generator import generate_report
from ai_advisor import get_remediation, get_role_explanation, get_remediation_code, ROLE_META, LANGUAGE_META
from plain_language import annotate_findings, annotate_headers
import intelligence
import monitor as monitoring

app = Flask(__name__)

# SECRET_KEY: persist across restarts using a local .secret_key file so
# JWT auth tokens are not invalidated every time the dev server reloads.
# In production, always set the SECRET_KEY environment variable instead.
SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY:
    if os.environ.get("FLASK_ENV") == "production":
        raise RuntimeError("SECRET_KEY environment variable must be set in production")
    _key_file = os.path.join(os.path.dirname(__file__), ".secret_key")
    if os.path.exists(_key_file):
        with open(_key_file) as f:
            SECRET_KEY = f.read().strip()
    if not SECRET_KEY:
        SECRET_KEY = os.urandom(24).hex()
        with open(_key_file, "w") as f:
            f.write(SECRET_KEY)
app.secret_key = SECRET_KEY

csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per day", "50 per hour"])

init_db()
os.makedirs("reports", exist_ok=True)

# ── Async scan job store ──────────────────────────────────────────────────────
# Jobs are keyed by a UUID so results can be polled from the browser without
# the HTTP request timing out during a long scan.
_scan_jobs: dict = {}   # job_id -> {"status": "running"|"done"|"error", ...}
_scan_jobs_lock = threading.Lock()


def _run_scan_job(job_id: str, username: str, url: str):
    """Execute full_scan in a background thread and stash the result."""
    try:
        scan_data = full_scan(url)
        if not scan_data.get("error"):
            http = scan_data.get("http", {})
            scan_id = save_scan(
                username, url,
                http.get("status", "—"),
                http.get("response_time", "—"),
                http.get("server", "—"),
                scan_data.get("risk_score", 0),
                scan_data.get("risk_tier", "Unknown"),
                scan_data.get("findings", []),
                scan_data.get("headers_analysis", {}),
                scan_data.get("summary", {})
            )
            generate_report(username, scan_id, scan_data)
            result = {"status": "done", "scan_id": scan_id,
                      "risk_tier": scan_data["risk_tier"],
                      "risk_score": scan_data["risk_score"]}
        else:
            result = {"status": "error", "message": scan_data["error"]}
    except Exception as e:
        result = {"status": "error", "message": str(e)}
    with _scan_jobs_lock:
        _scan_jobs[job_id] = result


# Private/reserved IP ranges to block for SSRF protection
BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),  # link-local, incl. cloud metadata
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
]

def _decorate_scan(scan):
    """Add presentation-only plain-language + risk-intelligence fields to a
    scan dict fetched from the database. Does not alter any stored/scored
    data — everything here is derived fresh from scan.findings each time."""
    if not scan:
        return scan
    scan = dict(scan)
    raw_findings = scan.get("findings") or []

    friendly = annotate_findings(raw_findings)          # friendly_* fields
    enriched = intelligence.enrich_findings(raw_findings)  # owasp/cwe/mitre/etc.
    # Same input order/length from both passes -> safe to merge positionally.
    merged = []
    for f_friendly, f_enriched in zip(friendly, enriched):
        combo = dict(f_friendly)
        combo.update(f_enriched)
        merged.append(combo)

    scan["findings"] = merged
    scan["headers"] = annotate_headers(scan.get("headers"))
    scan["priority_fixes"] = intelligence.prioritize_findings(raw_findings, top_n=5)
    scan["attack_paths"] = intelligence.build_attack_paths(raw_findings)
    scan["business_risk"] = intelligence.business_risk_summary(raw_findings)
    return scan


def is_blocked_host(hostname):
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return True  # can't resolve -> reject rather than risk it
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if any(ip in net for net in BLOCKED_NETWORKS):
            return True
    return False

def validate_url(url):
    try:
        p = urlparse(url)
        if p.scheme not in ("http", "https") or not p.netloc:
            return False
        hostname = p.hostname
        if not hostname:
            return False
        if is_blocked_host(hostname):
            return False
        return True
    except Exception:
        return False

@app.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per hour")
def register():
    message = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not username or not password:
            message = "All fields are required."
        elif len(password) < 8:
            message = "Password must be at least 8 characters."
        else:
            hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
            if create_user(username, hashed):
                return redirect("/login")
            message = "Username already taken."
    return render_template("register.html", message=message)

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def login():
    error = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = get_user(username)
        if user and bcrypt.checkpw(password.encode(), user["password"].encode()):
            response = make_response(redirect("/"))
            set_auth_cookie(response, username)
            return response
        error = "Invalid username or password."
    return render_template("login.html", error=error)

@app.route("/logout", methods=["POST"])
def logout():
    response = make_response(redirect("/login"))
    clear_auth_cookie(response)
    return response

@app.route("/", methods=["GET"])
def dashboard():
    username = current_user()
    if not username:
        return redirect("/login")
    history = get_scans(username)
    stats = get_scan_stats(username)
    latest_scan = history[0] if history else None
    return render_template(
        "dashboard.html",
        username=username,
        latest_scan=_decorate_scan(latest_scan),
        history=history,
        stats=stats
    )


@app.route("/api/scan/start", methods=["POST"])
@csrf.exempt
def scan_start():
    """Start an async scan job. Returns a job_id to poll."""
    username = current_user()
    if not username:
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    if not url.startswith("http"):
        url = "https://" + url

    if not validate_url(url):
        return jsonify({"error": "Please enter a valid, publicly routable URL."}), 400

    job_id = str(uuid.uuid4())
    with _scan_jobs_lock:
        _scan_jobs[job_id] = {"status": "running"}

    t = threading.Thread(target=_run_scan_job, args=(job_id, username, url), daemon=True)
    t.start()
    return jsonify({"job_id": job_id})


@app.route("/api/scan/status/<job_id>", methods=["GET"])
def scan_status(job_id):
    """Poll the status of a running scan job."""
    username = current_user()
    if not username:
        return jsonify({"error": "Unauthorized"}), 401
    with _scan_jobs_lock:
        job = _scan_jobs.get(job_id)
    if job is None:
        return jsonify({"error": "Unknown job"}), 404
    return jsonify(job)


@app.route("/scan/<int:scan_id>")
def view_scan(scan_id):
    username = current_user()
    if not username:
        return redirect("/login")
    scan = get_scan_by_id(scan_id, username)
    if not scan:
        abort(404)
    decorated = _decorate_scan(scan)
    target_history = get_target_history(username, scan["url"])
    return render_template(
        "scan_detail.html",
        username=username,
        scan=decorated,
        target_history=target_history,
        roles=ROLE_META,
        languages=LANGUAGE_META,
    )

@app.route("/delete/<int:scan_id>", methods=["POST"])
def delete_scan_route(scan_id):
    username = current_user()
    if not username:
        return redirect("/login")
    delete_scan(scan_id, username)
    return redirect("/")

@app.route("/analytics")
def analytics():

    username = current_user()
    if not username:
        return redirect("/login")

    stats = get_scan_stats(username)

    chart = get_chart_data(username)

    labels = [x[0] for x in chart]

    values = [x[1] for x in chart]

    recent = get_recent_scans(username)

    return render_template(
        "analytics.html",
        stats=stats,
        labels=labels,
        values=values,
        recent=recent
    )

@app.route("/download-report/<int:scan_id>")
def download_report(scan_id):
    username = current_user()
    if not username:
        return redirect("/login")
    scan = get_scan_by_id(scan_id, username)
    if not scan:
        abort(404)
    report_path = f"reports/{username}_{scan_id}.pdf"
    if not os.path.exists(report_path):
        abort(404)
    return send_file(report_path, as_attachment=True, download_name=f"authguard_report_{scan_id}.pdf")

@app.route("/api/ai-remediation", methods=["POST"])
@csrf.exempt
def ai_remediation():
    """Return AI-generated remediation advice for a single finding."""
    if not current_user():
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Invalid request body"}), 400

    test = str(data.get("test", ""))[:200]
    result = str(data.get("result", ""))[:200]
    severity = str(data.get("severity", ""))[:50]
    detail = str(data.get("detail", ""))[:500]

    advice = get_remediation(test, result, severity, detail)
    return jsonify(advice)


@app.route("/api/ai-analyst", methods=["POST"])
@csrf.exempt
def ai_analyst():
    """Role-tailored explanation of a finding (developer / manager / executive)."""
    if not current_user():
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Invalid request body"}), 400

    test = str(data.get("test", ""))[:200]
    result = str(data.get("result", ""))[:200]
    severity = str(data.get("severity", ""))[:50]
    detail = str(data.get("detail", ""))[:500]
    role = str(data.get("role", "developer"))[:20]

    return jsonify(get_role_explanation(test, result, severity, detail, role))


@app.route("/api/ai-remediation-code", methods=["POST"])
@csrf.exempt
def ai_remediation_code():
    """AI/curated code-level fix for a finding, in the requested language."""
    if not current_user():
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Invalid request body"}), 400

    test = str(data.get("test", ""))[:200]
    result = str(data.get("result", ""))[:200]
    severity = str(data.get("severity", ""))[:50]
    detail = str(data.get("detail", ""))[:500]
    language = str(data.get("language", "python_flask"))[:30]

    return jsonify(get_remediation_code(test, result, severity, detail, language))


@app.route("/api/attack-simulation/<int:scan_id>/<path_id>", methods=["GET"])
def attack_simulation(scan_id, path_id):
    """Safe, descriptive step-by-step walkthrough of a chained attack path
    (or a single finding if path_id looks like a finding index)."""
    username = current_user()
    if not username:
        return jsonify({"error": "Unauthorized"}), 401

    scan = get_scan_by_id(scan_id, username)
    if not scan:
        abort(404)

    findings = scan.get("findings") or []
    paths = intelligence.build_attack_paths(findings)
    match = next((p for p in paths if p["id"] == path_id), None)
    if match:
        return jsonify(intelligence.simulate_path(match))

    # Fallback: path_id may be a raw finding index for a single-finding sim.
    try:
        idx = int(path_id)
        finding = findings[idx]
        return jsonify(intelligence.simulate_finding(finding))
    except (ValueError, IndexError):
        return jsonify({"error": "Unknown attack path"}), 404



# ── Live monitoring ───────────────────────────────────────────────────────────
# Start the background scheduler once per process. With the Werkzeug reloader
# (python app.py in debug) only the reloaded child should run it; under a
# production server set FLASK_ENV=production (or AUTHGUARD_RUN_MONITOR=1).
# Safe with several workers: due work is claimed atomically in the database.
if os.environ.get("AUTHGUARD_RUN_MONITOR") == "1" \
        or os.environ.get("FLASK_ENV") == "production" \
        or os.environ.get("WERKZEUG_RUN_MAIN") == "true":
    if os.environ.get("AUTHGUARD_DISABLE_MONITOR") != "1":
        monitoring.start_scheduler(validate_url)


@app.route("/monitoring")
def monitoring_page():
    username = current_user()
    if not username:
        return redirect("/login")
    return render_template(
        "monitoring.html",
        username=username,
        check_options=monitoring.ALLOWED_CHECK_MINUTES,
        scan_options=monitoring.ALLOWED_SCAN_MINUTES,
        max_monitors=monitoring.MAX_MONITORS_PER_USER,
    )


@app.route("/api/monitors", methods=["GET"])
@limiter.exempt
def monitors_list():
    username = current_user()
    if not username:
        return jsonify({"error": "Unauthorized"}), 401
    return jsonify({"monitors": monitoring.list_monitors(username),
                    "events": monitoring.get_events(username, limit=30, newest_first=True)})


@app.route("/api/monitors", methods=["POST"])
@limiter.limit("20 per hour")
def monitors_create():
    username = current_user()
    if not username:
        return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    if data.get("authorized") is not True:
        return jsonify({"error": "You must confirm you own this target or have permission to test it."}), 400
    url = str(data.get("url", "")).strip()
    if not url.startswith("http"):
        url = "https://" + url
    if not validate_url(url):
        return jsonify({"error": "Please enter a valid, publicly routable URL."}), 400
    try:
        check_i = int(data.get("check_interval", 5))
        scan_i = int(data.get("scan_interval", 360))
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid interval."}), 400
    mon, err = monitoring.create_monitor(username, url, check_i, scan_i,
                                         str(data.get("webhook_url", "")).strip()[:500])
    if err:
        return jsonify({"error": err}), 400
    return jsonify(mon), 201


@app.route("/api/monitors/<int:monitor_id>", methods=["PATCH"])
@limiter.limit("60 per hour")
def monitors_update(monitor_id):
    username = current_user()
    if not username:
        return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    fields = {}
    try:
        if "enabled" in data:
            fields["enabled"] = bool(data["enabled"])
        if "check_interval" in data:
            fields["check_interval"] = int(data["check_interval"])
        if "scan_interval" in data:
            fields["scan_interval"] = int(data["scan_interval"])
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid value."}), 400
    mon, err = monitoring.update_monitor(username, monitor_id, **fields)
    if err:
        return jsonify({"error": err}), 404 if err == "Not found" else 400
    return jsonify(mon)


@app.route("/api/monitors/<int:monitor_id>", methods=["DELETE"])
@limiter.limit("60 per hour")
def monitors_delete(monitor_id):
    username = current_user()
    if not username:
        return jsonify({"error": "Unauthorized"}), 401
    if not monitoring.delete_monitor(username, monitor_id):
        return jsonify({"error": "Not found"}), 404
    return jsonify({"ok": True})


@app.route("/api/monitors/<int:monitor_id>/run", methods=["POST"])
@limiter.limit("30 per hour")
def monitors_run(monitor_id):
    """'Check now' / 'Scan now' - the scheduler picks it up within seconds."""
    username = current_user()
    if not username:
        return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    if not monitoring.run_now(username, monitor_id, scan=bool(data.get("scan"))):
        return jsonify({"error": "Not found or paused"}), 404
    return jsonify({"ok": True})


@app.route("/api/monitors/events", methods=["GET"])
@limiter.exempt
def monitors_events():
    """Plain-JSON fallback for the live feed (use ?after=<last event id>)."""
    username = current_user()
    if not username:
        return jsonify({"error": "Unauthorized"}), 401
    after = request.args.get("after", 0, type=int)
    return jsonify({"events": monitoring.get_events(username, after_id=after)})


@app.route("/api/monitors/health", methods=["GET"])
@limiter.exempt
def monitors_health():
    """Quick 'is monitoring actually running?' check - open it in the browser."""
    username = current_user()
    if not username:
        return jsonify({"error": "Unauthorized"}), 401
    mons = monitoring.list_monitors(username)
    return jsonify({
        "scheduler": monitoring.scheduler_status(),
        "monitors": [{"url": m["url"], "state": m["state"], "enabled": m["enabled"],
                      "last_check_at": m["last_check_at"], "next_check": m["next_check"],
                      "busy": m["busy"]} for m in mons],
    })


@app.route("/api/monitors/stream")
@limiter.exempt
def monitors_stream():
    """Server-Sent Events: pushes new alerts immediately and a fresh monitor
    snapshot every few seconds (doubles as a heartbeat). The browser's
    EventSource reconnects automatically and resumes via Last-Event-ID."""
    username = current_user()
    if not username:
        return jsonify({"error": "Unauthorized"}), 401

    last_id = request.headers.get("Last-Event-ID", type=int)
    if last_id is None:
        last_id = request.args.get("after", type=int)
    if last_id is None:
        last_id = monitoring.latest_event_id(username)
    max_seconds = 300   # recycle the connection periodically; the client reconnects
    act_seq = monitoring.latest_activity_seq()

    def generate():
        nonlocal last_id, act_seq
        started = time.time()
        yield "retry: 3000\n\n"
        last_snapshot = 0.0
        while time.time() - started < max_seconds:
            for e in monitoring.get_events(username, after_id=last_id):
                last_id = e["id"]
                yield f"id: {e['id']}\nevent: alert\ndata: {json.dumps(e)}\n\n"
            for act in monitoring.activity_since(username, act_seq):
                act_seq = act["seq"]
                yield f"event: activity\ndata: {json.dumps(act)}\n\n"
            if time.time() - last_snapshot >= 5:
                last_snapshot = time.time()
                mons = monitoring.list_monitors(username)
                yield f"event: snapshot\ndata: {json.dumps(mons)}\n\n"
            yield ("event: status\ndata: " + json.dumps({
                "scheduler": monitoring.scheduler_status(),
                "busy": monitoring.busy_for(monitoring.user_monitor_ids(username)),
                "server_time": monitoring._iso(monitoring._now()),
            }) + "\n\n")
            time.sleep(1.5)

    return Response(stream_with_context(generate()), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})



# ── Floating "Live Monitoring" shortcut ───────────────────────────────────────
# Adds a small button to every HTML page for logged-in users, so the monitoring
# page is reachable without editing base.html. Once you add your own nav link
# (<a href="/monitoring">Monitoring</a>) you can delete this whole function.
_MONITOR_BTN = (
    '<a href="/monitoring" id="ag-monitor-fab" style="position:fixed;right:22px;bottom:22px;'
    'z-index:9999;padding:11px 18px;border-radius:12px;font:600 14px system-ui,sans-serif;'
    'color:#04121f;background:linear-gradient(135deg,#06b6d4,#0ea5e9);text-decoration:none;'
    'box-shadow:0 6px 24px rgba(6,182,212,.35)">&#128225; Live Monitoring</a>'
)


@app.after_request
def _inject_monitor_button(response):
    try:
        if (response.status_code != 200 or response.mimetype != "text/html"
                or response.direct_passthrough or request.path.startswith("/monitoring")
                or not current_user()):
            return response
        html = response.get_data(as_text=True)
        if "</body>" not in html or 'id="ag-monitor-fab"' in html:
            return response
        head, _, tail = html.rpartition("</body>")
        response.set_data(head + _MONITOR_BTN + "</body>" + tail)
    except Exception:
        pass            # never break a page because of the shortcut
    return response


if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_ENV") != "production"
    app.run(debug=debug_mode, port=5000)
