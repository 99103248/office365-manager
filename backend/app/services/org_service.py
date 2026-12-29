import asyncio
import base64
import csv
import io
import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import (
    cipher,
    encode_graph_ref,
    odata_quote,
    sanitize_spreadsheet_cell,
    validate_tenant_or_client_id,
)
from app.db.database import db_session
from app.db.models import BatchTask, Organization, SystemSetting, to_utc_iso, utcnow
from app.services.cache import get_or_load_async, invalidate_org_cache, org_cache
from app.services.graph_client import GraphAPIError, GraphCredentials, graph_client
from app.services.sku_service import get_sku_map

CAPABILITY_STATUS_LABELS: Dict[str, str] = {
    "Enabled": "活动",
    "Warning": "警告",
    "Suspended": "已禁用",
    "Deleted": "已删除",
    "LockedOut": "已锁定",
    "Expired": "已过期",
    "Unknown": "未知",
}


def _parse_iso_dt(val: Optional[str]) -> Optional[datetime]:
    if not val or not str(val).strip():
        return None
    s = str(val).strip()
    try:
        if len(s) == 10 and s[4] == "-" and s[7] == "-":
            return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def get_secret_warning_days(db: Session) -> int:
    row = db.get(SystemSetting, "secret_expiry_warning_days")
    try:
        return max(0, int(row.value)) if row and row.value else 30
    except (TypeError, ValueError):
        return 30


def serialize_org(org: Organization, secret_warn_days: int = 30) -> Dict[str, Any]:
    """Serialize an organization without ever exposing client_secret."""
    perm_missing: List[str] = []
    if org.perm_missing_json:
        try:
            parsed = json.loads(org.perm_missing_json)
            if isinstance(parsed, list):
                perm_missing = [str(x) for x in parsed if x]
        except Exception:
            perm_missing = []

    secret_days_remaining: Optional[int] = None
    secret_expiring_soon = False
    secret_expired = False
    if org.secret_expires_at is not None:
        exp_dt = org.secret_expires_at
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        secret_days_remaining = (exp_dt - datetime.now(timezone.utc)).days
        secret_expired = secret_days_remaining < 0
        secret_expiring_soon = secret_days_remaining <= secret_warn_days

    return {
        "id": org.id,
        "name": org.name,
        "cloud_env": org.cloud_env,
        "cloud_env_label": "世纪互联" if org.cloud_env == "china" else "国际版",
        "tenant_id": org.tenant_id,
        "client_id": org.client_id,
        "notes": org.notes or "",
        "api_status": org.api_status,
        "api_last_error": org.api_last_error,
        "api_latency_ms": org.api_latency_ms,
        "api_checked_at": to_utc_iso(org.api_checked_at),
        "perm_status": org.perm_status,
        "perm_missing": perm_missing,
        "perm_checked_at": to_utc_iso(org.perm_checked_at),
        "secret_expires_at": to_utc_iso(org.secret_expires_at),
        "secret_days_remaining": secret_days_remaining,
        "secret_expiring_soon": secret_expiring_soon,
        "secret_expired": secret_expired,
        "cached_total_users": org.cached_total_users,
        "cached_alerts_count": org.cached_alerts_count,
        "created_at": to_utc_iso(org.created_at),
        "updated_at": to_utc_iso(org.updated_at),
    }


def get_org_credentials(org_id: str) -> Tuple[GraphCredentials, str]:
    """Load and decrypt organization credentials in a short-lived DB session."""
    with db_session() as db:
        org = db.get(Organization, org_id)
        if not org:
            raise ValueError("未找到指定组织")
        secret = cipher.decrypt(org.client_secret_enc)
        creds = GraphCredentials(
            org_id=org.id,
            cloud_env=org.cloud_env,
            tenant_id=org.tenant_id,
            client_id=org.client_id,
            client_secret=secret,
        )
        return creds, org.name


def get_alert_settings(db: Session) -> Dict[str, int]:
    keys = [
        "license_low_threshold",
        "license_low_percent",
        "license_expiry_warning_days",
        "secret_expiry_warning_days",
    ]
    rows = db.scalars(select(SystemSetting).where(SystemSetting.key.in_(keys))).all()
    values = {r.key: r.value for r in rows}

    def _int(key: str, default: int) -> int:
        try:
            return max(0, int(values.get(key, default)))
        except (ValueError, TypeError):
            return default

    return {
        "low_threshold": _int("license_low_threshold", 5),
        "low_percent": _int("license_low_percent", 10),
        "expiry_days": _int("license_expiry_warning_days", 30),
        "secret_expiry_days": _int("secret_expiry_warning_days", 30),
    }


def create_organization(
    db: Session,
    name: str,
    cloud_env: str,
    tenant_id: str,
    client_id: str,
    client_secret: str,
    notes: str = "",
    secret_expires_at: Optional[str] = None,
) -> Organization:
    name = name.strip()
    tenant_id = (tenant_id or "").strip()
    client_id = (client_id or "").strip()
    cloud_env = (cloud_env or "global").strip().lower()
    if cloud_env not in ("global", "china"):
        raise ValueError("cloud_env 仅支持 global 或 china")
    if not all([name, tenant_id, client_id, client_secret]):
        raise ValueError("组织名称、Tenant ID、Client ID 和 Client Secret 均为必填")
    tenant_id = validate_tenant_or_client_id(tenant_id, "Tenant ID")
    client_id = validate_tenant_or_client_id(client_id, "Client ID")

    exp_dt: Optional[datetime] = None
    if secret_expires_at and secret_expires_at.strip():
        exp_dt = _parse_iso_dt(secret_expires_at)
        if exp_dt is None:
            raise ValueError("密钥到期日期格式无效，请使用 YYYY-MM-DD")

    existing = db.scalar(select(Organization).where(Organization.name == name))
    if existing:
        raise ValueError(f"组织名称「{name}」已存在")

    org = Organization(
        id=str(uuid.uuid4()),
        name=name,
        cloud_env=cloud_env,
        tenant_id=tenant_id,
        client_id=client_id,
        client_secret_enc=cipher.encrypt(client_secret),
        notes=notes.strip() if notes else "",
        api_status="untested",
        secret_expires_at=exp_dt,
    )
    db.add(org)
    db.commit()
    db.refresh(org)
    return org


def update_organization(
    db: Session,
    org_id: str,
    name: Optional[str] = None,
    cloud_env: Optional[str] = None,
    tenant_id: Optional[str] = None,
    client_id: Optional[str] = None,
    client_secret: Optional[str] = None,
    notes: Optional[str] = None,
    secret_expires_at: Optional[str] = None,
) -> Organization:
    org = db.get(Organization, org_id)
    if not org:
        raise ValueError("未找到指定组织")

    creds_changed = False
    if name is not None:
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("组织名称不能为空")
        if clean_name != org.name:
            dup = db.scalar(select(Organization).where(Organization.name == clean_name))
            if dup:
                raise ValueError(f"组织名称「{clean_name}」已存在")
            org.name = clean_name
    if cloud_env is not None:
        env = cloud_env.strip().lower()
        if env not in ("global", "china"):
            raise ValueError("cloud_env 仅支持 global 或 china")
        if env != org.cloud_env:
            org.cloud_env = env
            creds_changed = True
    if tenant_id is not None:
        clean_tid = validate_tenant_or_client_id(tenant_id, "Tenant ID")
        if clean_tid != org.tenant_id:
            org.tenant_id = clean_tid
            creds_changed = True
    if client_id is not None:
        clean_cid = validate_tenant_or_client_id(client_id, "Client ID")
        if clean_cid != org.client_id:
            org.client_id = clean_cid
            creds_changed = True
    if client_secret is not None and client_secret.strip():
        org.client_secret_enc = cipher.encrypt(client_secret.strip())
        creds_changed = True
    if notes is not None:
        org.notes = notes.strip()
    if secret_expires_at is not None:
        if not secret_expires_at.strip():
            org.secret_expires_at = None
        else:
            exp_dt = _parse_iso_dt(secret_expires_at)
            if exp_dt is None:
                raise ValueError("密钥到期日期格式无效，请使用 YYYY-MM-DD")
            org.secret_expires_at = exp_dt

    if creds_changed:
        check_org_tasks(db, org_id)
        org.api_status = "untested"
        org.api_last_error = None
        org.api_latency_ms = None
        org.api_checked_at = None
        org.perm_status = None
        org.perm_missing_json = None
        org.perm_checked_at = None
        graph_client.invalidate_org_token(org.id)
        invalidate_org_cache(org.id)

    org.updated_at = utcnow()
    db.commit()
    db.refresh(org)
    return org


def check_org_tasks(db: Session, org_id: str) -> None:
    linked = db.scalar(
        select(BatchTask.id)
        .where(BatchTask.org_id == org_id, BatchTask.status.in_(["pending", "paused", "running"]))
        .limit(1)
    )
    if linked is not None:
        raise ValueError(f"请先完成或终止关联任务 #{linked}，再更改组织凭证或移除组织")


def delete_organization(db: Session, org_id: str) -> Optional[str]:
    org = db.get(Organization, org_id)
    if not org:
        return None
    name = org.name
    check_org_tasks(db, org_id)
    db.delete(org)
    db.commit()
    graph_client.invalidate_org_token(org_id)
    invalidate_org_cache(org_id)
    return name


async def test_organization(org_id: str) -> Dict[str, Any]:
    creds, _name = get_org_credentials(org_id)
    start = time.monotonic()
    api_status = "error"
    err_msg: Optional[str] = None
    latency_ms: Optional[int] = None

    try:
        graph_client.invalidate_org_token(org_id)
        invalidate_org_cache(org_id)
        await graph_client.request(creds, "GET", "/subscribedSkus", params={"$select": "skuId"})
        latency_ms = int((time.monotonic() - start) * 1000)
        api_status = "ok"
    except GraphAPIError as exc:
        latency_ms = int((time.monotonic() - start) * 1000)
        err_msg = exc.message
    except Exception as exc:
        latency_ms = int((time.monotonic() - start) * 1000)
        err_msg = str(exc)

    with db_session() as db:
        warn_days = get_secret_warning_days(db)
        org = db.get(Organization, org_id)
        if org:
            org.api_status = api_status
            org.api_last_error = err_msg
            org.api_latency_ms = latency_ms
            org.api_checked_at = utcnow()
            db.flush()
            return serialize_org(org, secret_warn_days=warn_days)
    raise ValueError("未找到指定组织")


async def test_credentials(
    cloud_env: str,
    tenant_id: str,
    client_id: str,
    client_secret: Optional[str] = None,
    org_id: Optional[str] = None,
) -> Dict[str, Any]:
    env = (cloud_env or "global").strip().lower()
    if env not in ("global", "china"):
        raise ValueError("cloud_env 仅支持 global 或 china")
    tid = (tenant_id or "").strip()
    cid = (client_id or "").strip()
    secret = (client_secret or "").strip()
    if not tid or tid.lower() == "none" or not cid:
        raise ValueError("Tenant ID 和 Client ID 为必填")
    tid = validate_tenant_or_client_id(tid, "Tenant ID")
    cid = validate_tenant_or_client_id(cid, "Client ID")
    if not secret:
        if not org_id:
            raise ValueError("Client Secret 为必填")
        with db_session() as db:
            org = db.get(Organization, org_id)
            if not org:
                raise LookupError("未找到指定组织")
            secret = cipher.decrypt(org.client_secret_enc)

    probe_id = f"probe:{uuid.uuid4()}"
    creds = GraphCredentials(
        org_id=probe_id,
        cloud_env=env,
        tenant_id=tid,
        client_id=cid,
        client_secret=secret,
    )
    start = time.monotonic()
    try:
        await graph_client.request(creds, "GET", "/subscribedSkus", params={"$select": "skuId"})
        return {"ok": True, "latency_ms": int((time.monotonic() - start) * 1000), "error": None}
    except GraphAPIError as exc:
        return {"ok": False, "latency_ms": int((time.monotonic() - start) * 1000), "error": exc.message}
    except Exception as exc:
        return {"ok": False, "latency_ms": int((time.monotonic() - start) * 1000), "error": str(exc)}
    finally:
        graph_client.invalidate_org_token(probe_id)


async def test_all_organizations() -> Dict[str, Any]:
    with db_session() as db:
        org_ids = list(db.scalars(select(Organization.id)).all())

    if not org_ids:
        return {"total": 0, "ok": 0, "error": 0, "results": []}

    sem = asyncio.Semaphore(10)

    async def _run_one(oid: str) -> Dict[str, Any]:
        async with sem:
            return await test_organization(oid)

    results = await asyncio.gather(*[_run_one(oid) for oid in org_ids], return_exceptions=False)
    ok_count = sum(1 for r in results if r["api_status"] == "ok")
    err_count = sum(1 for r in results if r["api_status"] != "ok")
    return {"total": len(results), "ok": ok_count, "error": err_count, "results": results}


REQUIRED_GRAPH_APP_PERMISSIONS: List[Dict[str, Any]] = [
    {"name": "User.ReadWrite.All", "label": "用户读写（增删改/启停/许可）", "required": True},
    {"name": "Directory.ReadWrite.All", "label": "目录与回收站读写", "required": True},
    {"name": "RoleManagement.ReadWrite.Directory", "label": "目录角色读写与管理员保护", "required": True},
    {"name": "Organization.Read.All", "label": "租户信息与国家代码读取", "required": True},
    {"name": "Domain.Read.All", "label": "已验证域名读取", "required": True},
]

REQUIRED_DIRECTORY_ROLES: List[Dict[str, Any]] = [
    {
        "name": "User Administrator",
        "label": "用户管理员（应用级重置密码必填）",
        "required": True,
        "satisfied_by": ("User Administrator", "Global Administrator", "Password Administrator"),
    },
    {
        "name": "Privileged Role Administrator",
        "label": "特权角色管理员（管理角色推荐）",
        "required": False,
        "satisfied_by": ("Privileged Role Administrator", "Global Administrator"),
    },
]


def _decode_jwt_claims(token: str) -> Dict[str, Any]:
    """Safely decode JWT payload claims without signature verification (read-only inspection)."""
    try:
        parts = (token or "").split(".")
        if len(parts) < 2:
            return {}
        payload_b64 = parts[1]
        padding = "=" * (-len(payload_b64) % 4)
        raw = base64.urlsafe_b64decode(payload_b64 + padding)
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


async def _probe_app_secret_expiry(creds: GraphCredentials) -> Optional[datetime]:
    """Best-effort lookup of the Entra Application's nearest future/active passwordCredential expiry."""
    try:
        safe_cid = odata_quote(creds.client_id, "Client ID")
        resp = await graph_client.request(
            creds,
            "GET",
            "/applications",
            params={"$filter": f"appId eq {safe_cid}", "$select": "id,passwordCredentials"},
        )
        vals = resp.get("value") if isinstance(resp, dict) else None
        if not isinstance(vals, list) or not vals:
            return None
        creds_list = vals[0].get("passwordCredentials")
        if not isinstance(creds_list, list) or not creds_list:
            return None
        parsed = [_parse_iso_dt(c.get("endDateTime")) for c in creds_list if isinstance(c, dict)]
        valid_dts = [d for d in parsed if d is not None]
        if not valid_dts:
            return None
        now = datetime.now(timezone.utc)
        future = [d for d in valid_dts if d >= now]
        return min(future) if future else max(valid_dts)
    except Exception:
        return None


async def check_organization_permissions(org_id: str) -> Dict[str, Any]:
    """Verify Graph connectivity, granted app permissions (JWT roles), Entra directory roles, and secret expiry."""
    creds, org_name = get_org_credentials(org_id)
    start = time.monotonic()
    api_status = "error"
    err_msg: Optional[str] = None
    latency_ms: Optional[int] = None
    granted_app_perms: List[str] = []
    granted_dir_roles: List[str] = []
    dir_roles_unknown = False
    dir_roles_error: Optional[str] = None
    detected_secret_exp: Optional[datetime] = None

    try:
        graph_client.invalidate_org_token(org_id)
        invalidate_org_cache(org_id)
        token = await graph_client.get_access_token(creds, force_refresh=True)
        claims = _decode_jwt_claims(token)
        raw_roles = claims.get("roles")
        if isinstance(raw_roles, list):
            granted_app_perms = sorted({str(r).strip() for r in raw_roles if str(r).strip()})

        await graph_client.request(creds, "GET", "/subscribedSkus", params={"$select": "skuId"})
        latency_ms = int((time.monotonic() - start) * 1000)
        api_status = "ok"

        sp_oid = str(claims.get("oid") or "").strip()
        if not sp_oid:
            try:
                safe_cid = odata_quote(creds.client_id, "Client ID")
                sp_resp = await graph_client.request(
                    creds,
                    "GET",
                    "/servicePrincipals",
                    params={"$filter": f"appId eq {safe_cid}", "$select": "id"},
                )
                vals = sp_resp.get("value") if isinstance(sp_resp, dict) else None
                if isinstance(vals, list) and vals and vals[0].get("id"):
                    sp_oid = str(vals[0]["id"]).strip()
            except (GraphAPIError, ValueError) as exc:
                dir_roles_unknown = True
                dir_roles_error = exc.message if isinstance(exc, GraphAPIError) else str(exc)

        if sp_oid and not dir_roles_unknown:
            try:
                safe_sp_oid = odata_quote(sp_oid, "ServicePrincipal ID")
                assignments = await graph_client.get_all_pages(
                    creds,
                    "/roleManagement/directory/roleAssignments",
                    params={
                        "$filter": f"principalId eq {safe_sp_oid}",
                        "$expand": "roleDefinition($select=id,displayName)",
                    },
                )
                role_names = set()
                for a in assignments:
                    rd = a.get("roleDefinition") or {}
                    name = str(rd.get("displayName") or "").strip()
                    if name:
                        role_names.add(name)
                granted_dir_roles = sorted(role_names)
            except (GraphAPIError, ValueError) as exc:
                dir_roles_unknown = True
                dir_roles_error = exc.message if isinstance(exc, GraphAPIError) else str(exc)
        elif not dir_roles_unknown:
            dir_roles_unknown = True
            dir_roles_error = "未能解析企业应用程序对象 ID (oid)"

        detected_secret_exp = await _probe_app_secret_expiry(creds)
    except GraphAPIError as exc:
        latency_ms = int((time.monotonic() - start) * 1000)
        err_msg = exc.message
    except Exception as exc:
        latency_ms = int((time.monotonic() - start) * 1000)
        err_msg = str(exc)

    granted_app_set = set(granted_app_perms)
    app_permissions = [
        {
            "name": p["name"],
            "label": p["label"],
            "required": bool(p["required"]),
            "granted": p["name"] in granted_app_set,
        }
        for p in REQUIRED_GRAPH_APP_PERMISSIONS
    ]

    granted_dir_set = set(granted_dir_roles)
    directory_roles = []
    for r in REQUIRED_DIRECTORY_ROLES:
        satisfied_by = tuple(r["satisfied_by"])
        matched = next((n for n in satisfied_by if n in granted_dir_set), None)
        directory_roles.append(
            {
                "name": r["name"],
                "label": r["label"],
                "required": bool(r["required"]),
                "granted": bool(matched) if not dir_roles_unknown else False,
                "matched_role": matched,
                "unknown": dir_roles_unknown,
            }
        )

    missing_required: List[str] = []
    missing_recommended: List[str] = []
    if api_status == "ok":
        for p in app_permissions:
            if not p["granted"]:
                (missing_required if p["required"] else missing_recommended).append(p["name"])
        if not dir_roles_unknown:
            for r in directory_roles:
                if not r["granted"]:
                    (missing_required if r["required"] else missing_recommended).append(r["name"])

    fully_authorized = api_status == "ok" and not missing_required and not dir_roles_unknown
    status_key = "error" if api_status != "ok" else ("full" if fully_authorized else "partial")

    now = utcnow()
    with db_session() as db:
        warn_days = get_secret_warning_days(db)
        org = db.get(Organization, org_id)
        if org:
            org.api_status = api_status
            org.api_last_error = err_msg
            org.api_latency_ms = latency_ms
            org.api_checked_at = now
            org.perm_status = status_key
            org.perm_missing_json = json.dumps(missing_required, ensure_ascii=False)
            org.perm_checked_at = now
            if detected_secret_exp is not None:
                org.secret_expires_at = detected_secret_exp
            db.flush()
            org_serialized = serialize_org(org, secret_warn_days=warn_days)
        else:
            org_serialized = None

    return {
        "org_id": org_id,
        "org_name": org_name,
        "organization": org_serialized,
        "ok": api_status == "ok",
        "status": status_key,
        "fully_authorized": fully_authorized,
        "latency_ms": latency_ms,
        "error": err_msg,
        "app_permissions": app_permissions,
        "directory_roles": directory_roles,
        "granted_app_permissions": granted_app_perms,
        "granted_directory_roles": granted_dir_roles,
        "directory_roles_unknown": dir_roles_unknown,
        "directory_roles_error": dir_roles_error,
        "missing_required": missing_required,
        "missing_recommended": missing_recommended,
        "secret_expires_at": to_utc_iso(detected_secret_exp) if detected_secret_exp else (org_serialized or {}).get("secret_expires_at"),
        "checked_at": to_utc_iso(now),
    }


async def check_all_organizations_permissions() -> Dict[str, Any]:
    with db_session() as db:
        org_ids = list(db.scalars(select(Organization.id).order_by(Organization.name.asc())).all())
    if not org_ids:
        return {"total": 0, "ok": 0, "full": 0, "partial": 0, "error": 0, "results": []}

    sem = asyncio.Semaphore(8)

    async def _run(oid: str) -> Dict[str, Any]:
        async with sem:
            return await check_organization_permissions(oid)

    results = await asyncio.gather(*[_run(oid) for oid in org_ids], return_exceptions=False)
    ok_count = sum(1 for r in results if r["ok"])
    full_count = sum(1 for r in results if r["status"] == "full")
    partial_count = sum(1 for r in results if r["status"] == "partial")
    err_count = sum(1 for r in results if r["status"] == "error")
    return {
        "total": len(results),
        "ok": ok_count,
        "full": full_count,
        "partial": partial_count,
        "error": err_count,
        "results": results,
    }


def org_csv_template() -> str:
    return "name,cloud_env,client_id,tenant_id,client_secret,notes,secret_expires_at\n"


def _insert_org_records(db: Session, records: List[Dict[str, Any]]) -> Dict[str, Any]:
    added = 0
    errors: List[str] = []
    existing_names = set(db.scalars(select(Organization.name)).all())

    for idx, rec in enumerate(records, start=1):
        label = rec.get("_label") or f"第 {idx} 条"
        name = str(rec.get("name") or "").strip()
        cloud_env = str(rec.get("cloud_env") or "global").strip().lower() or "global"
        client_id = str(rec.get("client_id") or "").strip()
        tenant_id = str(rec.get("tenant_id") or "").strip()
        client_secret = str(rec.get("client_secret") or "").strip()
        notes = str(rec.get("notes") or "").strip()
        secret_exp_raw = str(rec.get("secret_expires_at") or "").strip()

        if not all([name, client_id, tenant_id, client_secret]):
            errors.append(f"{label}缺少必填字段")
            continue
        if client_secret == "********":
            errors.append(f"{label}包含脱敏占位密钥 ********，请使用完整密钥备份导入")
            continue
        if cloud_env not in ("global", "china"):
            errors.append(f"{label}云环境无效，请填 global 或 china")
            continue
        try:
            tenant_id = validate_tenant_or_client_id(tenant_id, "Tenant ID")
            client_id = validate_tenant_or_client_id(client_id, "Client ID")
        except ValueError as exc:
            errors.append(f"{label} {exc}")
            continue
        if name in existing_names:
            errors.append(f"{label}组织名称「{name}」已存在")
            continue

        exp_dt = _parse_iso_dt(secret_exp_raw) if secret_exp_raw else None
        db.add(
            Organization(
                id=str(uuid.uuid4()),
                name=name,
                cloud_env=cloud_env,
                tenant_id=tenant_id,
                client_id=client_id,
                client_secret_enc=cipher.encrypt(client_secret),
                notes=notes,
                secret_expires_at=exp_dt,
                api_status="untested",
            )
        )
        existing_names.add(name)
        added += 1

    if added > 0:
        db.commit()
    return {"added": added, "errors": errors}


def import_orgs_csv(db: Session, raw_bytes: bytes) -> Dict[str, Any]:
    """Import organizations from legacy 4-column CSV or new 6/7-column CSV."""
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw_bytes.decode("gb18030", errors="replace")

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("CSV 文件缺少表头")

    records: List[Dict[str, Any]] = []
    for idx, row in enumerate(reader, start=2):
        norm = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
        norm["_label"] = f"第 {idx} 行"
        records.append(norm)
    return _insert_org_records(db, records)


def import_orgs_json(db: Session, raw_bytes: bytes) -> Dict[str, Any]:
    """Import organizations from legacy office365-manager config.json or a JSON array."""
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw_bytes.decode("gb18030", errors="replace")

    try:
        data = json.loads(text)
    except Exception as exc:
        raise ValueError(f"JSON 解析失败: {exc}") from exc

    raw_list: Any
    if isinstance(data, dict) and isinstance(data.get("organizations"), list):
        raw_list = data["organizations"]
    elif isinstance(data, list):
        raw_list = data
    else:
        raise ValueError("JSON 格式无效：请提供旧版 config.json（含 organizations 数组）或组织对象数组")

    records: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_list, start=1):
        if not isinstance(item, dict):
            records.append({"_label": f"第 {idx} 项"})
            continue
        norm = {str(k).strip().lower(): v for k, v in item.items()}
        norm["_label"] = f"第 {idx} 项"
        records.append(norm)
    return _insert_org_records(db, records)


def import_orgs_file(db: Session, raw_bytes: bytes, filename: str = "") -> Dict[str, Any]:
    """Auto-detect JSON (legacy config.json / array) vs CSV and import organizations."""
    fn = (filename or "").strip().lower()
    head = raw_bytes.lstrip(b"\xef\xbb\xbf").lstrip()[:1]
    if fn.endswith(".json") or head in (b"{", b"["):
        return import_orgs_json(db, raw_bytes)
    return import_orgs_csv(db, raw_bytes)


def export_orgs_csv(db: Session, include_secrets: bool = False) -> str:
    """Export organization configuration as CSV (sanitized by default unless include_secrets=True)."""
    orgs = db.scalars(select(Organization).order_by(Organization.name.asc())).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["name", "cloud_env", "client_id", "tenant_id", "client_secret", "notes", "secret_expires_at"])
    for o in orgs:
        secret = (cipher.decrypt(o.client_secret_enc) if o.client_secret_enc else "") if include_secrets else "********"
        writer.writerow([
            sanitize_spreadsheet_cell(o.name),
            o.cloud_env,
            o.client_id,
            o.tenant_id,
            secret,
            sanitize_spreadsheet_cell(o.notes or ""),
            to_utc_iso(o.secret_expires_at) or "",
        ])
    return "\ufeff" + buf.getvalue()


def export_orgs_json(db: Session, include_secrets: bool = False) -> str:
    """Export organization configuration as JSON (sanitized by default unless include_secrets=True)."""
    orgs = db.scalars(select(Organization).order_by(Organization.name.asc())).all()
    payload = [
        {
            "name": o.name,
            "cloud_env": o.cloud_env,
            "client_id": o.client_id,
            "tenant_id": o.tenant_id,
            "client_secret": (cipher.decrypt(o.client_secret_enc) if o.client_secret_enc else "") if include_secrets else "********",
            "notes": o.notes or "",
            "secret_expires_at": to_utc_iso(o.secret_expires_at),
        }
        for o in orgs
    ]
    return json.dumps(payload, ensure_ascii=False, indent=2)


_FREE_OR_VIRAL_EXACT = {
    "FLOW_FREE",
    "POWER_BI_STANDARD",
    "POWER_BI_STANDARD_FACULTY",
    "POWER_BI_STANDARD_STUDENT",
    "WINDOWS_STORE",
    "POWERAPPS_DEV",
    "TEAMS_FREE",
    "TEAMS_EXPLORATORY",
    "SMB_APPS",
    "RMS_S_BASIC",
    "CLIPCHAMP_STANDARD",
    "STREAM",
    "MICROSOFT_BUSINESS_CENTER",
}

_CORE_SKU_PREFIXES = (
    "ENTERPRISEPACK",
    "ENTERPRISEPREMIUM",
    "SPE_E",
    "SPE_F",
    "SPB",
    "O365_BUSINESS",
    "STANDARDPACK",
    "STANDARDWOFFPACK",
    "EXCHANGESTANDARD",
    "EXCHANGEENTERPRISE",
    "M365_",
    "OFFICE365_",
)


def is_free_or_viral_sku(sku_part: str, product_name: str = "") -> bool:
    """Classify low-noise free / viral / self-service trial SKUs separately from core subscriptions."""
    part = (sku_part or "").strip().upper()
    name = (product_name or "").strip()
    if any(part.startswith(p) for p in _CORE_SKU_PREFIXES):
        return False
    if part in _FREE_OR_VIRAL_EXACT:
        return True
    if any(tok in part for tok in ("_FREE", "_VIRAL", "_TRIAL", "_DEV", "_IW")):
        return True
    if any(tok in name for tok in ("免费", "试用版", "病毒试用", "自助试用", "开发人员版")):
        return True
    return False


def enrich_skus_with_alerts(
    raw_skus: List[Dict[str, Any]],
    subscriptions: List[Dict[str, Any]],
    sku_map: Dict[str, str],
    alert_cfg: Dict[str, int],
) -> List[Dict[str, Any]]:
    renewal_info: Dict[str, Dict[str, Any]] = {}
    for sub in subscriptions:
        sid = sub.get("skuId")
        if sid:
            renewal_info[sid] = {
                "status": sub.get("status"),
                "renewal_date": sub.get("nextLifecycleDateTime"),
            }

    now = datetime.now(timezone.utc)
    result: List[Dict[str, Any]] = []
    for sku in raw_skus:
        sku_id = sku.get("skuId")
        sku_part = sku.get("skuPartNumber") or ""
        product_name = sku_map.get(sku_part) or sku_part.replace("_", " ").title()
        free_or_viral = is_free_or_viral_sku(sku_part, product_name)

        prepaid = sku.get("prepaidUnits") or {}
        enabled = int(prepaid.get("enabled") or 0)
        warning = int(prepaid.get("warning") or 0)
        suspended = int(prepaid.get("suspended") or 0)
        total = enabled + warning + suspended
        used = int(sku.get("consumedUnits") or 0)
        available = max(enabled - used, 0) if sku.get("capabilityStatus") == "Enabled" else 0
        capability = sku.get("capabilityStatus") or "Unknown"
        status_label = CAPABILITY_STATUS_LABELS.get(capability, capability)
        sub_meta = renewal_info.get(sku_id or "", {})
        renewal_raw = sub_meta.get("renewal_date")
        renewal_dt = _parse_iso_dt(renewal_raw)

        days_until_renewal: Optional[int] = None
        if renewal_dt is not None:
            days_until_renewal = (renewal_dt - now).days

        alerts: List[str] = []
        is_low_stock = False
        is_expiring_soon = False

        if capability == "Enabled" and total > 0 and not free_or_viral and total < 100_000:
            pct_avail = (available / total) * 100.0
            if available <= alert_cfg["low_threshold"] or pct_avail <= alert_cfg["low_percent"]:
                is_low_stock = True
                alerts.append(f"余量不足（剩余 {available}）")
        elif capability in ("Warning", "Suspended", "LockedOut", "Expired") and not free_or_viral:
            alerts.append(f"订阅状态异常（{status_label}）")

        if not free_or_viral:
            if days_until_renewal is not None and 0 <= days_until_renewal <= alert_cfg["expiry_days"]:
                is_expiring_soon = True
                alerts.append(f"将在 {days_until_renewal} 天后到期/续订")
            elif days_until_renewal is not None and days_until_renewal < 0:
                is_expiring_soon = True
                alerts.append("已过续订/到期日期")

        result.append(
            {
                "sku_id": sku_id,
                "sku_part_number": sku_part,
                "product_name": product_name,
                "is_free_or_viral": free_or_viral,
                "total": total,
                "suspended": suspended,
                "warning": warning,
                "enabled": enabled,
                "used": used,
                "available": available,
                "usage_percent": round((used / total) * 100, 1) if total > 0 else 0,
                "capability_status": capability,
                "status_label": status_label,
                "renewal_date": renewal_raw,
                "days_until_renewal": days_until_renewal,
                "is_low_stock": is_low_stock,
                "is_expiring_soon": is_expiring_soon,
                "alerts": alerts,
            }
        )

    result.sort(key=lambda x: (not bool(x["alerts"]), x["is_free_or_viral"], -x["total"], x["product_name"]))
    return result


async def get_org_domains(org_id: str, force_refresh: bool = False) -> Dict[str, Any]:
    cache_key = f"{org_id}:domains"

    async def _load() -> Dict[str, Any]:
        creds, _ = get_org_credentials(org_id)
        domains_raw = await graph_client.get_all_pages(creds, "/domains")
        domains = []
        default_domain = None
        for d in domains_raw:
            domain_id = d.get("id")
            if not domain_id:
                continue
            is_verified = bool(d.get("isVerified", False))
            is_default = bool(d.get("isDefault", False))
            domains.append(
                {
                    "id": domain_id,
                    "is_verified": is_verified,
                    "is_default": is_default,
                    "is_initial": bool(d.get("isInitial", False)),
                }
            )
            if is_verified and is_default:
                default_domain = domain_id

        if not default_domain:
            for d in domains:
                if d["is_verified"] and not d["id"].endswith(".onmicrosoft.com"):
                    default_domain = d["id"]
                    break
        if not default_domain:
            for d in domains:
                if d["is_verified"]:
                    default_domain = d["id"]
                    break
        return {"domains": domains, "default_domain": default_domain}

    return await get_or_load_async(org_cache, cache_key, 180.0, _load, force_refresh=force_refresh)


async def get_org_skus(org_id: str, force_refresh: bool = False) -> List[Dict[str, Any]]:
    cache_key = f"{org_id}:skus"

    async def _load() -> List[Dict[str, Any]]:
        creds, _ = get_org_credentials(org_id)
        skus_task = graph_client.get_all_pages(creds, "/subscribedSkus")
        subs_task = graph_client.get_all_pages(creds, "/directory/subscriptions")
        skus_raw, subs_raw = await asyncio.gather(skus_task, subs_task, return_exceptions=True)

        if isinstance(skus_raw, Exception):
            raise skus_raw
        subs_list = subs_raw if isinstance(subs_raw, list) else []

        with db_session() as db:
            sku_map = get_sku_map(db)
            alert_cfg = get_alert_settings(db)
        return enrich_skus_with_alerts(skus_raw, subs_list, sku_map, alert_cfg)

    return await get_or_load_async(org_cache, cache_key, 180.0, _load, force_refresh=force_refresh)


_SUMMARY_COUNTED_ROLES = {"Global Administrator", "Privileged Role Administrator"}


async def get_tenant_summary(org_id: str, force_refresh: bool = False) -> Dict[str, Any]:
    cache_key = f"{org_id}:summary"

    async def _load() -> Dict[str, Any]:
        creds, org_name = get_org_credentials(org_id)
        start = time.monotonic()

        async def _safe(coro, default):
            try:
                return await coro
            except Exception:
                return default

        licenses, domains_payload, org_info, total_users_raw, roles_raw = await asyncio.gather(
            get_org_skus(org_id, force_refresh=force_refresh),
            _safe(get_org_domains(org_id, force_refresh=force_refresh), {"domains": [], "default_domain": None}),
            _safe(
                graph_client.request(
                    creds, "GET", "/organization", params={"$select": "displayName,countryLetterCode,verifiedDomains"}
                ),
                {},
            ),
            _safe(
                graph_client.request(creds, "GET", "/users/$count", extra_headers={"ConsistencyLevel": "eventual"}),
                None,
            ),
            _safe(graph_client.get_all_pages(creds, "/directoryRoles"), None),
        )

        latency_ms = int((time.monotonic() - start) * 1000)

        if isinstance(roles_raw, list):
            activated_cached = [
                {
                    "id": r.get("roleTemplateId") or r.get("id"),
                    "role_template_id": r.get("roleTemplateId"),
                    "display_name": r.get("displayName") or "",
                    "description": r.get("description") or "",
                }
                for r in roles_raw
                if r.get("id")
            ]
            activated_cached.sort(
                key=lambda r: (
                    0
                    if r["display_name"] == "Global Administrator"
                    else (1 if r["display_name"] == "Privileged Role Administrator" else 2),
                    r["display_name"],
                )
            )
            org_cache.set(f"{org_id}:activated_roles", activated_cached, ttl_seconds=180.0)

        role_summary: List[Dict[str, Any]] = []
        global_admin_count: Optional[int] = 0
        privileged_admin_count: Optional[int] = 0
        sem = asyncio.Semaphore(4)

        async def _count_role(role: Dict[str, Any]) -> Dict[str, Any]:
            rid = role.get("id")
            rname = role.get("displayName") or ""
            if rname not in _SUMMARY_COUNTED_ROLES or not rid:
                return {
                    "id": rid,
                    "display_name": rname,
                    "role_template_id": role.get("roleTemplateId"),
                    "member_count": 0,
                }
            safe_rid = encode_graph_ref(str(rid), "角色 ID")
            async with sem:
                members = await _safe(
                    graph_client.get_all_pages(creds, f"/directoryRoles/{safe_rid}/members", params={"$select": "id"}),
                    None,
                )
            return {
                "id": rid,
                "display_name": rname,
                "role_template_id": role.get("roleTemplateId"),
                "member_count": len(members) if members is not None else None,
            }

        if roles_raw:
            role_summary = await asyncio.gather(*[_count_role(r) for r in roles_raw])
            role_summary.sort(key=lambda r: (-(r["member_count"] or 0), r["display_name"]))
            for r in role_summary:
                if r["display_name"] == "Global Administrator":
                    global_admin_count = r["member_count"]
                elif r["display_name"] == "Privileged Role Administrator":
                    privileged_admin_count = r["member_count"]

        roles_unknown = roles_raw is None or any(
            r["display_name"] in _SUMMARY_COUNTED_ROLES and r["member_count"] is None for r in role_summary
        )
        if roles_unknown:
            global_admin_count = privileged_admin_count = None

        total_users: Optional[int] = None
        if total_users_raw is not None:
            try:
                total_users = int(str(total_users_raw).strip())
            except ValueError:
                total_users = None
        if total_users is None:
            fallback = await _safe(
                graph_client.request(
                    creds,
                    "GET",
                    "/users",
                    params={"$top": "1", "$count": "true", "$select": "id"},
                    extra_headers={"ConsistencyLevel": "eventual"},
                ),
                None,
            )
            if isinstance(fallback, dict) and "@odata.count" in fallback:
                try:
                    total_users = int(fallback["@odata.count"])
                except (ValueError, TypeError):
                    total_users = None

        country_code = "US"
        tenant_display_name = org_name
        if isinstance(org_info, dict) and org_info.get("value"):
            org_rec = org_info["value"][0]
            country_code = org_rec.get("countryLetterCode") or "US"
            tenant_display_name = org_rec.get("displayName") or org_name

        verified_domains = [
            {"id": d.get("id"), "is_default": bool(d.get("is_default")), "is_initial": bool(d.get("is_initial"))}
            for d in (domains_payload or {}).get("domains", [])
            if d.get("is_verified") and d.get("id")
        ]

        alerts_count = sum(len(l["alerts"]) for l in licenses)

        with db_session() as db:
            alert_cfg = get_alert_settings(db)
            warn_days = alert_cfg.get("secret_expiry_days", 30)
            org = db.get(Organization, org_id)
            if org:
                # Connectivity succeeded (get_org_skus succeeded); decouple api_status from directory role read scope!
                org.api_status = "ok"
                org.api_last_error = None
                org.api_latency_ms = latency_ms
                org.api_checked_at = utcnow()
                if roles_unknown and org.perm_status != "partial":
                    org.perm_status = "partial"
                if total_users is not None:
                    org.cached_total_users = total_users
                org.cached_alerts_count = alerts_count
                db.flush()
            org_serialized = serialize_org(org, secret_warn_days=warn_days) if org else None

        return {
            "organization": org_serialized,
            "tenant_display_name": tenant_display_name,
            "country_code": country_code,
            "total_users": total_users,
            "global_admin_count": global_admin_count,
            "privileged_admin_count": privileged_admin_count,
            "active_roles_count": None if roles_unknown else len(role_summary),
            "roles_unknown": roles_unknown,
            "roles": role_summary,
            "verified_domains": verified_domains,
            "licenses": licenses,
            "alerts_count": alerts_count,
            "alert_settings": alert_cfg,
        }

    return await get_or_load_async(org_cache, cache_key, 180.0, _load, force_refresh=force_refresh)
