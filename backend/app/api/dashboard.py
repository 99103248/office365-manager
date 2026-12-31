from typing import Any, Dict, List

from fastapi import APIRouter, Depends
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session, defer

from app.core.security import get_current_admin
from app.db.database import get_db
from app.db.models import AdminUser, AuditLog, BatchTask, BatchTaskItem, Organization, to_utc_iso
from app.services.audit_service import masked_target
from app.services.cache import org_cache, user_cache
from app.services.fleet import running_scans
from app.services.graph_client import graph_client
from app.services.org_service import get_secret_warning_days, serialize_org
from app.services.overview import list_overview
from app.services.task_engine import serialize_tasks, uncertain_item

router = APIRouter(prefix="/api/dashboard", tags=["仪表盘"])


@router.get("")
def get_dashboard(admin: str = Depends(get_current_admin), db: Session = Depends(get_db)) -> Dict[str, Any]:
    warn_days = get_secret_warning_days(db)
    orgs = list(
        db.scalars(
            select(Organization)
            .options(defer(Organization.client_secret_enc), defer(Organization.cert_private_key_enc))
            .order_by(Organization.name.asc())
        ).all()
    )
    serialized_orgs = [serialize_org(o, secret_warn_days=warn_days) for o in orgs]

    known_users_total = sum(o.cached_total_users for o in orgs if o.cached_total_users is not None)
    known_users_org_count = sum(1 for o in orgs if o.cached_total_users is not None)
    license_alerts_total = sum(o.cached_alerts_count for o in orgs if o.cached_alerts_count is not None)
    secret_expiring_orgs = [so for so in serialized_orgs if so.get("secret_expiring_soon") or so.get("secret_expired")]

    org_stats = {
        "total": len(orgs),
        "ok": sum(1 for o in orgs if o.api_status == "ok"),
        "error": sum(1 for o in orgs if o.api_status == "error"),
        "untested": sum(1 for o in orgs if o.api_status == "untested"),
        "china": sum(1 for o in orgs if o.cloud_env == "china"),
        "global": sum(1 for o in orgs if o.cloud_env == "global"),
        "known_users_total": known_users_total,
        "known_users_org_count": known_users_org_count,
        "license_alerts_total": license_alerts_total,
        "secret_expiring_count": len(secret_expiring_orgs),
        "partial_perm_count": sum(1 for o in orgs if (o.perm_status or o.permission_status) == "partial"),
        "least_priv_count": sum(1 for o in orgs if o.privilege_mode == "least_privilege"),
        "cert_auth_count": sum(1 for o in orgs if (o.auth_type or "secret") == "certificate"),
    }

    recent_tasks = list(db.scalars(select(BatchTask).order_by(desc(BatchTask.created_at)).limit(6)).all())
    running_tasks_count = db.scalar(select(func.count(BatchTask.id)).where(BatchTask.status == "running")) or 0
    paused_tasks_count = db.scalar(select(func.count(BatchTask.id)).where(BatchTask.status == "paused")) or 0
    review_count = db.scalar(select(func.count()).select_from(BatchTaskItem).where(
        BatchTaskItem.status == "failed", uncertain_item())) or 0
    total_tasks_count = db.scalar(select(func.count(BatchTask.id))) or 0

    recent_logs = list(db.scalars(select(AuditLog).order_by(desc(AuditLog.timestamp)).limit(8)).all())
    admin_user = db.scalar(select(AdminUser).where(AdminUser.username == admin))

    error_orgs: List[Dict[str, Any]] = [so for so in serialized_orgs if so["api_status"] == "error"][:5]

    return {
        "is_default_password": bool(admin_user.is_default_password) if admin_user else False,
        "totp_enabled": bool(admin_user.totp_enabled) if admin_user else False,
        "org_stats": org_stats,
        "overview": list_overview(db),
        "scans": running_scans(),
        "metrics": {**graph_client.gate.metrics(), "cache_hits": org_cache.hits + user_cache.hits,
                    "cache_misses": org_cache.misses + user_cache.misses},
        "task_stats": {
            "total": total_tasks_count,
            "running": running_tasks_count,
            "paused": paused_tasks_count,
            "pending_review": review_count,
        },
        "error_orgs": error_orgs,
        "secret_expiring_orgs": secret_expiring_orgs[:5],
        "recent_tasks": serialize_tasks(db, recent_tasks),
        "recent_logs": [
            {
                "id": log.id,
                "timestamp": to_utc_iso(log.timestamp),
                "actor": log.actor,
                "category": log.category,
                "action": log.action,
                "org_name": log.org_name,
                "target": masked_target(log),
                "detail": None,
                "status": log.status,
            }
            for log in recent_logs
        ],
    }
