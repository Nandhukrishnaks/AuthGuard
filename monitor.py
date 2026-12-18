"""
AuthGuard live monitoring.

A *monitor* watches one target continuously:

  1. Availability probe  - cheap GET every `check_interval` minutes. Records
                           status + latency, raises "down" / "recovered" alerts.
  2. Security re-scan    - full_scan() every `scan_interval` minutes (optional).
                           The result is saved like any other scan (so it shows
                           up in history + the per-target trend chart) and is
                           diffed against the previous scan of the same URL to
                           raise "new finding" / "resolved" / "tier change"
                           alerts.

Alerts are stored in `monitor_events` (the dashboard streams them live) and
optionally POSTed to a webhook (Slack/Discord/Teams-style JSON).

Scheduling is a single background thread that wakes every few seconds and
*claims* due work with an atomic UPDATE, so running several app processes
against the same database will not double-fire a check.
"""

import collections
import json
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin, urlparse

import requests
from sqlalchemy import update

from models import get_session, Monitor, MonitorCheck, MonitorEvent, Scan
from database import save_scan
from scanner.engine import full_scan
from report_generator import generate_report

log = logging.getLogger("authguard.monitor")

# ── Limits (anti-abuse + keep the box healthy) ────────────────────────────────
ALLOWED_CHECK_MINUTES = (5, 15, 30, 60)
ALLOWED_SCAN_MINUTES = (0, 60, 360, 720, 1440)      # 0 = availability only
MAX_MONITORS_PER_USER = 10
FAILS_BEFORE_DOWN = 2          # consecutive failed probes before we call it DOWN
KEEP_CHECKS = 1000             # probe history kept per monitor
TICK_SECONDS = 5
PROBE_TIMEOUT = (5, 10)        # connect, read
MAX_REDIRECTS = 5
UA = "AuthGuard-Monitor/1.0"

SEV_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}   # real findings only
TIER_RANK = {"Secure": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}

_validator = lambda url: False      # set by start_scheduler(); fail closed
_started = False
_start_lock = threading.Lock()
_check_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="ag-check")
_scan_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="ag-scan")
_inflight = set()
_inflight_lock = threading.Lock()

# Live-activity plumbing (in-memory, per process): scheduler heartbeat and a
# ring buffer of recent probe/scan activity that the dashboard streams.
_thread = None
_last_tick = None
_activity = collections.deque(maxlen=300)
_activity_seq = 0
_activity_lock = threading.Lock()


def _now():
    """Naive UTC, matching how SQLite stores DateTime columns."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(dt):
    return dt.isoformat() + "Z" if dt else None


# ══════════════════════════════════════════════════════════════════════════════
# Pure logic (no DB / network) - easy to unit test
# ══════════════════════════════════════════════════════════════════════════════

def _fkey(f):
    return (f.get("test", ""), f.get("result", ""))


def diff_findings(old, new):
    """Return (added, resolved) between two finding lists. Only findings with a
    real severity count; Info/None ("check passed" / "check incomplete") are
    ignored so a flaky probe can't cause noisy alerts."""
    o = {_fkey(f): f for f in (old or []) if f.get("severity") in SEV_RANK}
    n = {_fkey(f): f for f in (new or []) if f.get("severity") in SEV_RANK}
    added = [n[k] for k in n if k not in o]
    resolved = [o[k] for k in o if k not in n]
    added.sort(key=lambda f: -SEV_RANK[f["severity"]])
    resolved.sort(key=lambda f: -SEV_RANK[f["severity"]])
    return added, resolved


def next_state(prev_state, fail_count, up):
    """Availability state machine -> (state, fail_count, event_kind | None).
    A target is only DOWN after FAILS_BEFORE_DOWN consecutive failures, which
    stops one dropped packet from paging anyone."""
    if up:
        return "up", 0, ("recovered" if prev_state == "down" else None)
    fail_count += 1
    if fail_count >= FAILS_BEFORE_DOWN:
        return "down", fail_count, ("down" if prev_state != "down" else None)
    return prev_state, fail_count, None


# ══════════════════════════════════════════════════════════════════════════════
# Live activity / health (feeds the "is it really running?" parts of the UI)
# ══════════════════════════════════════════════════════════════════════════════

def _host(url):
    return urlparse(url).netloc or url


def _log_activity(username, monitor_id, text, ok=True):
    global _activity_seq
    with _activity_lock:
        _activity_seq += 1
        _activity.append({"seq": _activity_seq, "username": username, "monitor_id": monitor_id,
                          "text": text, "ok": ok, "ts": _iso(_now())})


def latest_activity_seq():
    with _activity_lock:
        return _activity_seq


def activity_since(username, seq):
    with _activity_lock:
        return [{k: v for k, v in a.items() if k != "username"}
                for a in _activity if a["seq"] > seq and a["username"] == username]


def scheduler_status():
    alive = bool(_thread and _thread.is_alive())
    return {"running": alive, "last_tick": _iso(_last_tick), "tick_seconds": TICK_SECONDS}


def busy_for(ids):
    """{monitor_id: "check" | "scan"} for jobs running right now."""
    out = {}
    with _inflight_lock:
        for kind, mid in _inflight:
            if mid in ids:
                out[mid] = "scan" if kind == "scan" or out.get(mid) == "scan" else "check"
    return out


# ══════════════════════════════════════════════════════════════════════════════
# Network helpers
# ══════════════════════════════════════════════════════════════════════════════

def probe(url, validator=None):
    """One availability probe. Returns (up, status_code_str, ms | None, error).

    Redirects are followed by hand so every hop is re-validated; otherwise a
    public host could bounce the monitor to an internal address (SSRF).
    4xx counts as UP (the server answered); 5xx / network errors count as down.
    """
    validator = validator or _validator
    current = url
    start = time.time()
    try:
        for _ in range(MAX_REDIRECTS + 1):
            if not validator(current):
                return False, "", None, "Blocked: host is private, unresolvable or invalid"
            r = requests.get(current, timeout=PROBE_TIMEOUT, allow_redirects=False,
                             headers={"User-Agent": UA}, stream=True)
            r.close()
            if r.is_redirect and r.headers.get("Location"):
                current = urljoin(current, r.headers["Location"])
                continue
            ms = int((time.time() - start) * 1000)
            up = r.status_code < 500
            return up, str(r.status_code), ms, ("" if up else f"HTTP {r.status_code}")
        return False, "", None, "Too many redirects"
    except requests.exceptions.SSLError:
        return False, "", None, "TLS/SSL error"
    except requests.exceptions.Timeout:
        return False, "", None, "Timed out"
    except requests.RequestException as e:
        return False, "", None, type(e).__name__


def _notify(webhook_url, payload):
    """Best-effort webhook delivery. `text` makes it work with Slack/Discord-
    compatible endpoints; the other keys are for custom receivers."""
    if not webhook_url:
        return
    try:
        if not _validator(webhook_url):
            log.warning("webhook blocked by validator: %s", webhook_url)
            return
        requests.post(webhook_url, json=payload, timeout=5, allow_redirects=False,
                      headers={"User-Agent": UA})
    except Exception as e:                      # never let alerting kill a job
        log.warning("webhook failed: %s", e)


def _add_event(db, mon, kind, severity, message, scan_id=None, outbox=None):
    db.add(MonitorEvent(monitor_id=mon.id, username=mon.username, kind=kind,
                        severity=severity, message=message, scan_id=scan_id,
                        created_at=_now()))
    if outbox is not None:
        outbox.append({
            "text": f"[AuthGuard] {mon.url} - {message}",
            "kind": kind, "severity": severity, "url": mon.url,
            "message": message, "scan_id": scan_id,
        })


# ══════════════════════════════════════════════════════════════════════════════
# Jobs (run on the worker pools)
# ══════════════════════════════════════════════════════════════════════════════

def _guarded(kind, fn, monitor_id):
    key = (kind, monitor_id)
    with _inflight_lock:
        if key in _inflight:
            return
        _inflight.add(key)
    try:
        fn(monitor_id)
    except Exception:
        log.exception("%s job failed for monitor %s", kind, monitor_id)
    finally:
        with _inflight_lock:
            _inflight.discard(key)


def _do_check(monitor_id):
    db = get_session()
    outbox = []
    try:
        mon = db.get(Monitor, monitor_id)
        if not mon or not mon.enabled:
            return
        up, status, ms, err = probe(mon.url)
        now = _now()

        db.add(MonitorCheck(monitor_id=mon.id, ts=now, up=up, status_code=status,
                            response_ms=ms, error=err))
        _log_activity(mon.username, mon.id,
                      f"{_host(mon.url)} - probe OK, HTTP {status}, {ms} ms" if up
                      else f"{_host(mon.url)} - probe FAILED ({err or status})", ok=up)
        state, fails, ev = next_state(mon.state, mon.fail_count or 0, up)
        mon.state, mon.fail_count = state, fails
        mon.last_check_at, mon.last_status, mon.last_ms = now, status, ms

        if ev == "down":
            _add_event(db, mon, "down", "critical",
                       f"Target is DOWN ({err or status}) after {fails} failed checks", outbox=outbox)
        elif ev == "recovered":
            _add_event(db, mon, "recovered", "info",
                       f"Target recovered (HTTP {status}, {ms} ms)", outbox=outbox)
        db.commit()

        # Trim probe history: keep the newest KEEP_CHECKS rows for this monitor.
        cutoff = (db.query(MonitorCheck.id).filter_by(monitor_id=mon.id)
                    .order_by(MonitorCheck.id.desc()).offset(KEEP_CHECKS).limit(1).scalar())
        if cutoff:
            db.query(MonitorCheck).filter(MonitorCheck.monitor_id == mon.id,
                                          MonitorCheck.id <= cutoff).delete()
            db.commit()
        webhook = mon.webhook_url
    finally:
        db.close()
    for payload in outbox:
        _notify(webhook, payload)


def _do_scan(monitor_id):
    db = get_session()
    try:
        mon = db.get(Monitor, monitor_id)
        if not mon or not mon.enabled:
            return
        url, username, webhook = mon.url, mon.username, mon.webhook_url
        mon_id = mon.id
    finally:
        db.close()

    outbox = []
    scan_data = None
    error = None
    _log_activity(username, monitor_id, f"{_host(url)} - security scan started (can take 1-3 min)")
    if not _validator(url):
        error = "Target is private, unresolvable or invalid - scan skipped"
    else:
        scan_data = full_scan(url)
        if scan_data.get("error"):
            error = scan_data["error"]

    db = get_session()
    try:
        mon = db.get(Monitor, mon_id)
        if not mon:                       # deleted while the scan was running
            return

        if error:
            _add_event(db, mon, "scan_failed", "high", f"Scheduled scan failed: {error}", outbox=outbox)
            db.commit()
            _log_activity(username, mon_id, f"{_host(url)} - scan failed: {error}", ok=False)
        else:
            # Baseline = the most recent earlier scan of this exact URL (this
            # includes manual scans, so a manual scan -> monitor needs no warm-up).
            prev = (db.query(Scan).filter_by(username=username, url=url)
                      .order_by(Scan.id.desc()).first())
            try:
                prev_findings = json.loads(prev.findings_json or "[]") if prev else None
            except Exception:
                prev_findings = None
            prev_tier = prev.risk_tier if prev else None
            prev_score = prev.risk_score if prev else None

            http = scan_data.get("http", {})
            scan_id = save_scan(username, url, http.get("status", "-"),
                                http.get("response_time", "-"), http.get("server", "-"),
                                scan_data.get("risk_score", 0), scan_data.get("risk_tier", "Unknown"),
                                scan_data.get("findings", []), scan_data.get("headers_analysis", {}),
                                scan_data.get("summary", {}))

            score, tier = scan_data["risk_score"], scan_data["risk_tier"]
            added, resolved = ([], [])
            if prev_findings is None:
                _add_event(db, mon, "baseline", "info",
                           f"Baseline scan complete - risk {score}/100 ({tier})", scan_id, outbox)
            else:
                added, resolved = diff_findings(prev_findings, scan_data["findings"])
                for f in added:
                    _add_event(db, mon, "new_finding", f["severity"].lower(),
                               f"New {f['severity']} finding: {f.get('test','?')} - {f.get('result','')}",
                               scan_id, outbox)
                for f in resolved:
                    _add_event(db, mon, "resolved", "info",
                               f"Resolved: {f.get('test','?')} - {f.get('result','')}", scan_id, outbox)
                if prev_tier and tier != prev_tier:
                    worse = TIER_RANK.get(tier, 0) > TIER_RANK.get(prev_tier, 0)
                    _add_event(db, mon, "tier_change", "high" if worse else "info",
                               f"Risk tier {'increased' if worse else 'improved'}: "
                               f"{prev_tier} ({prev_score}) -> {tier} ({score})", scan_id, outbox)

            mon.last_scan_id, mon.last_score, mon.last_tier = scan_id, score, tier
            db.commit()
            _log_activity(username, mon_id,
                          f"{_host(url)} - scan finished: risk {score}/100 ({tier}), "
                          f"{len(added)} new / {len(resolved)} resolved finding(s)")

            # PDF only when something changed (avoids a PDF per scheduled run).
            if prev_findings is None or added or resolved:
                try:
                    generate_report(username, scan_id, scan_data)
                except Exception:
                    log.exception("report generation failed for scan %s", scan_id)
    finally:
        db.close()
    for payload in outbox:
        _notify(webhook, payload)


# ══════════════════════════════════════════════════════════════════════════════
# Scheduler
# ══════════════════════════════════════════════════════════════════════════════

def _claim(db, monitor_id, column, old, new):
    """Atomically move next_check/next_scan forward. True only for the one
    process/thread whose UPDATE actually matched."""
    col = getattr(Monitor, column)
    res = db.execute(update(Monitor).where(Monitor.id == monitor_id, col == old)
                     .values({column: new}))
    db.commit()
    return res.rowcount == 1


def tick():
    global _last_tick
    now = _now()
    _last_tick = now
    db = get_session()
    try:
        for m in (db.query(Monitor)
                    .filter(Monitor.enabled == True, Monitor.next_check <= now).all()):  # noqa: E712
            nxt = now + timedelta(minutes=m.check_interval or 5)
            if _claim(db, m.id, "next_check", m.next_check, nxt):
                _check_pool.submit(_guarded, "check", _do_check, m.id)

        for m in (db.query(Monitor)
                    .filter(Monitor.enabled == True, Monitor.scan_interval > 0,   # noqa: E712
                            Monitor.next_scan != None, Monitor.next_scan <= now).all()):  # noqa: E711
            nxt = now + timedelta(minutes=m.scan_interval)
            if _claim(db, m.id, "next_scan", m.next_scan, nxt):
                _scan_pool.submit(_guarded, "scan", _do_scan, m.id)
    finally:
        db.close()


def _loop():
    while True:
        try:
            tick()
        except Exception:
            log.exception("monitor tick failed")
        time.sleep(TICK_SECONDS)


def start_scheduler(validator):
    """Start the background scheduler once per process. `validator(url)->bool`
    must be the app's SSRF check (public http/https hosts only)."""
    global _validator, _started
    with _start_lock:
        if _started:
            return
        _started = True
        _validator = validator
    global _thread
    _thread = threading.Thread(target=_loop, daemon=True, name="authguard-monitor")
    _thread.start()
    log.info("AuthGuard monitor scheduler started")


# ══════════════════════════════════════════════════════════════════════════════
# CRUD / queries used by the Flask routes (every query is scoped by username)
# ══════════════════════════════════════════════════════════════════════════════

def _monitor_dict(m, recent=None):
    d = {
        "id": m.id, "url": m.url, "enabled": bool(m.enabled),
        "check_interval": m.check_interval, "scan_interval": m.scan_interval,
        "webhook": bool(m.webhook_url), "state": m.state or "unknown",
        "last_status": m.last_status or "", "last_ms": m.last_ms,
        "last_check_at": _iso(m.last_check_at), "next_check": _iso(m.next_check),
        "next_scan": _iso(m.next_scan), "last_scan_id": m.last_scan_id,
        "last_score": m.last_score, "last_tier": m.last_tier or "",
        "busy": busy_for({m.id}).get(m.id, ""),
    }
    if recent is not None:
        d["recent"] = recent
    return d


def _recent(db, monitor_id, n=40):
    rows = (db.query(MonitorCheck).filter_by(monitor_id=monitor_id)
              .order_by(MonitorCheck.id.desc()).limit(n).all())
    return [{"ms": r.response_ms, "up": bool(r.up)} for r in reversed(rows)]


def user_monitor_ids(username):
    """Cheap single query (used by the 1.5 s status tick)."""
    db = get_session()
    try:
        return {r[0] for r in db.query(Monitor.id).filter_by(username=username).all()}
    finally:
        db.close()


def list_monitors(username):
    db = get_session()
    try:
        rows = db.query(Monitor).filter_by(username=username).order_by(Monitor.id.asc()).all()
        return [_monitor_dict(m, _recent(db, m.id)) for m in rows]
    finally:
        db.close()


def create_monitor(username, url, check_interval, scan_interval, webhook_url=""):
    """Returns (monitor_dict, None) or (None, error_message)."""
    if check_interval not in ALLOWED_CHECK_MINUTES:
        return None, f"Check interval must be one of {list(ALLOWED_CHECK_MINUTES)} minutes."
    if scan_interval not in ALLOWED_SCAN_MINUTES:
        return None, f"Scan interval must be one of {list(ALLOWED_SCAN_MINUTES)} minutes (0 = off)."
    if webhook_url:
        p = urlparse(webhook_url)
        if p.scheme not in ("http", "https") or not _validator(webhook_url):
            return None, "Webhook must be a valid, publicly routable http(s) URL."
    db = get_session()
    try:
        existing = db.query(Monitor).filter_by(username=username).all()
        if len(existing) >= MAX_MONITORS_PER_USER:
            return None, f"Monitor limit reached ({MAX_MONITORS_PER_USER})."
        if any(m.url == url for m in existing):
            return None, "You are already monitoring this URL."
        now = _now()
        m = Monitor(username=username, url=url, check_interval=check_interval,
                    scan_interval=scan_interval, enabled=True, webhook_url=webhook_url or "",
                    created_at=now, next_check=now,
                    next_scan=(now + timedelta(minutes=1)) if scan_interval else None)
        db.add(m)
        db.commit()
        return _monitor_dict(m, []), None
    finally:
        db.close()


def update_monitor(username, monitor_id, **fields):
    """Allowed: enabled (bool), check_interval, scan_interval. Returns (dict, err)."""
    db = get_session()
    try:
        m = db.query(Monitor).filter_by(id=monitor_id, username=username).first()
        if not m:
            return None, "Not found"
        now = _now()
        if "check_interval" in fields:
            if fields["check_interval"] not in ALLOWED_CHECK_MINUTES:
                return None, "Invalid check interval."
            m.check_interval = fields["check_interval"]
        if "scan_interval" in fields:
            if fields["scan_interval"] not in ALLOWED_SCAN_MINUTES:
                return None, "Invalid scan interval."
            m.scan_interval = fields["scan_interval"]
            m.next_scan = (now + timedelta(minutes=1)) if m.scan_interval else None
        if "enabled" in fields:
            m.enabled = bool(fields["enabled"])
            if m.enabled:                       # resume -> check right away
                m.next_check = now
                m.fail_count = 0
        db.commit()
        return _monitor_dict(m, _recent(db, m.id)), None
    finally:
        db.close()


def delete_monitor(username, monitor_id):
    db = get_session()
    try:
        m = db.query(Monitor).filter_by(id=monitor_id, username=username).first()
        if not m:
            return False
        db.query(MonitorCheck).filter_by(monitor_id=m.id).delete()
        db.query(MonitorEvent).filter_by(monitor_id=m.id).delete()
        db.delete(m)
        db.commit()
        return True
    finally:
        db.close()


def run_now(username, monitor_id, scan=False):
    """Pull the next probe (and optionally the next scan) forward to 'now'."""
    db = get_session()
    try:
        m = db.query(Monitor).filter_by(id=monitor_id, username=username).first()
        if not m or not m.enabled:
            return False
        now = _now()
        m.next_check = now
        if scan:
            m.next_scan = now
        db.commit()
        return True
    finally:
        db.close()


def get_events(username, after_id=0, limit=50, newest_first=False):
    db = get_session()
    try:
        q = db.query(MonitorEvent).filter(MonitorEvent.username == username)
        if after_id:
            q = q.filter(MonitorEvent.id > after_id)
        q = q.order_by(MonitorEvent.id.desc() if newest_first else MonitorEvent.id.asc()).limit(limit)
        return [{"id": e.id, "monitor_id": e.monitor_id, "kind": e.kind,
                 "severity": e.severity, "message": e.message, "scan_id": e.scan_id,
                 "created_at": _iso(e.created_at)} for e in q.all()]
    finally:
        db.close()


def latest_event_id(username):
    db = get_session()
    try:
        e = (db.query(MonitorEvent.id).filter_by(username=username)
               .order_by(MonitorEvent.id.desc()).first())
        return e[0] if e else 0
    finally:
        db.close()
