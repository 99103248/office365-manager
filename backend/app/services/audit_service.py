from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple

from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.db.database import db_session
from app.db.models import AuditLog, utcnow


def _parse_date_bound(raw: Optional[str], *, end_of_day: bool = False) -> Optional[datetime]:
    if not raw or not raw.strip():
        return None
    s = raw.strip()
    try:
        if len(s) == 10 and s[4] == "-" and s[7] == "-":
            dt = datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
            if end_of_day:
                dt = dt + timedelta(days=1) - timedelta(microseconds=1)
            return dt
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def record_audit(
    category: str,
    action: str,
    status: str = "success",
    actor: str = "admin",
    org_id: Optional[str] = None,
    org_name: Optional[str] = None,
    target: Optional[str] = None,
    detail: Optional[str] = None,
    ip_address: Optional[str] = None,
    db: Optional[Session] = None,
) -> None:
    """Persist an audit log record using either an existing session or a short-lived one."""
    entry = AuditLog(
        timestamp=utcnow(),
        actor=(actor or "admin")[:64],
        category=category,
        action=action,
        org_id=org_id,
        org_name=org_name,
        target=(target[:256] if target else None),
        detail=(detail[:2000] if detail else None),
        status=status,
        ip_address=ip_address,
    )
    if db is not None:
        db.add(entry)
        db.commit()
    else:
        with db_session() as s:
            s.add(entry)


def list_audit_logs(
    db: Session,
    category: Optional[str] = None,
    org_id: Optional[str] = None,
    status: Optional[str] = None,
    search: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    page: int = 1,
    page_size: int = 50,
) -> Tuple[List[AuditLog], int]:
    stmt = select(AuditLog)
    count_stmt = select(func.count(AuditLog.id))

    if category:
        stmt = stmt.where(AuditLog.category == category)
        count_stmt = count_stmt.where(AuditLog.category == category)
    if org_id:
        stmt = stmt.where(AuditLog.org_id == org_id)
        count_stmt = count_stmt.where(AuditLog.org_id == org_id)
    if status:
        stmt = stmt.where(AuditLog.status == status)
        count_stmt = count_stmt.where(AuditLog.status == status)
    start_dt = _parse_date_bound(start_date, end_of_day=False)
    if start_dt is not None:
        stmt = stmt.where(AuditLog.timestamp >= start_dt)
        count_stmt = count_stmt.where(AuditLog.timestamp >= start_dt)
    end_dt = _parse_date_bound(end_date, end_of_day=True)
    if end_dt is not None:
        stmt = stmt.where(AuditLog.timestamp <= end_dt)
        count_stmt = count_stmt.where(AuditLog.timestamp <= end_dt)
    if search:
        pattern = f"%{search.strip()}%"
        cond = (
            AuditLog.action.ilike(pattern)
            | AuditLog.target.ilike(pattern)
            | AuditLog.detail.ilike(pattern)
            | AuditLog.org_name.ilike(pattern)
            | AuditLog.actor.ilike(pattern)
            | AuditLog.ip_address.ilike(pattern)
        )
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    total = db.scalar(count_stmt) or 0
    offset = max(page - 1, 0) * page_size
    items = list(db.scalars(stmt.order_by(desc(AuditLog.timestamp)).offset(offset).limit(page_size)).all())
    return items, total
