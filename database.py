"""
Data-access layer. Same public function names/signatures as the original
sqlite3 version, so app.py and templates don't need to change — only the
storage engine underneath moved to SQLAlchemy (models.py).
"""

import json
from collections import namedtuple
from datetime import datetime

from sqlalchemy import func, delete

from models import init_db as _init_db, get_session, User, Scan, scan_to_dict

init_db = _init_db


class RecentScan(namedtuple("RecentScan",
                            "url risk_tier status_code scan_date scan_time risk_score")):
    """Row for the analytics page. Still a tuple (so scan[0], scan[5] and
    unpacking keep working) but also readable by name (scan.risk_score)."""
    __slots__ = ()
    tier = property(lambda self: self.risk_tier)
    score = property(lambda self: self.risk_score)
    status = property(lambda self: self.status_code)
    date = property(lambda self: self.scan_date)
    time = property(lambda self: self.scan_time)



def create_user(username, password):
    db = get_session()
    try:
        if db.query(User).filter_by(username=username).first():
            return False
        db.add(User(username=username, password=password))
        db.commit()
        return True
    except Exception:
        db.rollback()
        return False
    finally:
        db.close()


def get_user(username):
    db = get_session()
    try:
        user = db.query(User).filter_by(username=username).first()
        if not user:
            return None
        return {"id": user.id, "username": user.username, "password": user.password}
    finally:
        db.close()


def save_scan(username, url, status_code, response_time, server,
              risk_score, risk_tier, findings, headers_analysis, summary):
    now = datetime.now()
    db = get_session()
    try:
        user = db.query(User).filter_by(username=username).first()
        scan = Scan(
            username=username,
            user_id=user.id if user else None,
            url=url,
            status_code=str(status_code),
            response_time=str(response_time),
            server=server,
            risk_score=risk_score,
            risk_tier=risk_tier,
            findings_json=json.dumps(findings),
            headers_json=json.dumps(headers_analysis),
            summary_json=json.dumps(summary),
            scan_date=now.strftime("%d-%m-%Y"),
            scan_time=now.strftime("%H:%M:%S"),
        )
        db.add(scan)
        db.commit()
        return scan.id
    finally:
        db.close()


def get_scans(username, limit=50):
    db = get_session()
    try:
        rows = (db.query(Scan)
                  .filter_by(username=username)
                  .order_by(Scan.id.desc())
                  .limit(limit)
                  .all())
        return [scan_to_dict(r) for r in rows]
    finally:
        db.close()


def get_scan_by_id(scan_id, username):
    db = get_session()
    try:
        row = db.query(Scan).filter_by(id=scan_id, username=username).first()
        return scan_to_dict(row) if row else None
    finally:
        db.close()


def get_scan_stats(username):
    db = get_session()
    try:
        total = db.query(func.count(Scan.id)).filter_by(username=username).scalar() or 0
        secure = (db.query(func.count(Scan.id))
                    .filter_by(username=username, risk_tier="Secure").scalar() or 0)
        critical = (db.query(func.count(Scan.id))
                      .filter(Scan.username == username, Scan.risk_tier.in_(["Critical", "High"]))
                      .scalar() or 0)
        avg_score = db.query(func.avg(Scan.risk_score)).filter_by(username=username).scalar()
        return {"total": total, "secure": secure, "critical": critical,
                "avg_score": round(avg_score or 0)}
    finally:
        db.close()


def get_chart_data(username):
    db = get_session()
    try:
        rows = (db.query(Scan.risk_tier, func.count(Scan.id))
                  .filter_by(username=username)
                  .group_by(Scan.risk_tier)
                  .all())
        return rows
    finally:
        db.close()


def delete_scan(scan_id, username):
    db = get_session()
    try:
        db.execute(delete(Scan).where(Scan.id == scan_id, Scan.username == username))
        db.commit()
    finally:
        db.close()


def get_target_history(username, url, limit=25):
    """All past scans of this exact URL for this user, oldest first —
    powers the per-target continuous-monitoring risk trend chart."""
    db = get_session()
    try:
        rows = (db.query(Scan)
                  .filter_by(username=username, url=url)
                  .order_by(Scan.id.asc())
                  .limit(limit)
                  .all())
        return [{
            "id": r.id, "scan_date": r.scan_date, "scan_time": r.scan_time,
            "risk_score": r.risk_score, "risk_tier": r.risk_tier,
        } for r in rows]
    finally:
        db.close()


def get_recent_scans(username):
    db = get_session()
    try:
        rows = (db.query(Scan)
                  .filter_by(username=username)
                  .order_by(Scan.id.desc())
                  .limit(10)
                  .all())
        return [RecentScan(r.url, r.risk_tier, r.status_code, r.scan_date, r.scan_time, r.risk_score)
                for r in rows]
    finally:
        db.close()
