import asyncio
import base64
import csv
import io
import json
import random
import time
import uuid
import weakref
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.security import (
    cipher,
    encode_graph_ref,
    odata_quote,
    sanitize_spreadsheet_cell,
    validate_and_parse_certificate_pair,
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
    """Serialize an organization without ever exposing client_secret or cert_private_key."""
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

    auth_type = (org.auth_type or "secret").strip().lower()
    if auth_type not in ("secret", "certificate"):
        auth_type = "secret"

    return {
        "id": org.id,
        "name": org.name,
        "cloud_env": org.cloud_env,
        "cloud_env_label": "世纪互联" if org.cloud_env == "china" else "国际版",
        "tenant_id": org.tenant_id,
        "client_id": org.client_id,
        "auth_type": auth_type,
        "auth_type_label": "X.509 证书" if auth_type == "certificate" else "客户端密钥",
        "cert_thumbprint": org.cert_thumbprint,
        "has_certificate": bool(org.cert_pem and org.cert_private_key_enc),
        "notes": org.notes or "",
        "api_status": org.api_status,
        "api_last_error": org.api_last_error,
        "api_latency_ms": org.api_latency_ms,
        "api_checked_at": to_utc_iso(org.api_checked_at),
        "perm_status": org.perm_status,
        "privilege_mode": org.privilege_mode,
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
    """Load and decrypt organization credentials (secret or X.509 certificate) in a short-lived DB session."""
    with db_session() as db:
        org = db.get(Organization, org_id)
        if not org:
            raise ValueError("未找到指定组织")
        auth_type = (org.auth_type or "secret").strip().lower()
        secret = cipher.decrypt(org.client_secret_enc) if org.client_secret_enc else ""
        cert_key = cipher.decrypt(org.cert_private_key_enc) if org.cert_private_key_enc else None
        creds = GraphCredentials(
            org_id=org.id,
            cloud_env=org.cloud_env,
            tenant_id=org.tenant_id,
            client_id=org.client_id,
            client_secret=secret,
            auth_type="certificate" if auth_type == "certificate" else "secret",
            cert_pem=org.cert_pem,
            cert_private_key=cert_key,
            cert_thumbprint=org.cert_thumbprint,
        )
        return creds, org.name


def get_org_certificate_pem(db: Session, org_id: str) -> Tuple[str, str, str]:
    """Return (org_name, thumbprint, public_cert_pem) for public .cer download without exposing private key."""
    org = db.get(Organization, org_id)
    if not org:
        raise LookupError("未找到指定组织")
    if not org.cert_pem:
        raise ValueError("该组织尚未配置 X.509 公钥证书")
    return org.name, (org.cert_thumbprint or "cert"), org.cert_pem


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


class DuplicateTenantWarningError(ValueError):
    """Raised when saving another org with the same tenant_id in the same cloud without explicit confirmation."""


def _check_duplicate_org_credentials(
    db: Session,
    cloud_env: str,
    tenant_id: str,
    client_id: str,
    exclude_org_id: Optional[str] = None,
    allow_duplicate_tenant: bool = False,
) -> None:
    stmt = select(Organization).where(
        Organization.cloud_env == cloud_env,
        func.lower(Organization.tenant_id) == tenant_id.strip().lower(),
    )
    if exclude_org_id:
        stmt = stmt.where(Organization.id != exclude_org_id)
    same_tenant_orgs = list(db.scalars(stmt).all())
    if not same_tenant_orgs:
        return

    norm_cid = client_id.strip().lower()
    for other in same_tenant_orgs:
        if other.client_id.strip().lower() == norm_cid:
            raise ValueError(f"相同的 API 配置（Tenant ID + Client ID）已存在于组织「{other.name}」，请勿重复添加")

    if not allow_duplicate_tenant:
        names = "、".join(o.name for o in same_tenant_orgs[:3])
        raise DuplicateTenantWarningError(
            f"相同租户（Tenant ID）已存在于组织「{names}」，如确认需使用不同应用凭证接入请勾选确认后重试"
        )


def create_organization(
    db: Session,
    name: str,
    cloud_env: str,
    tenant_id: str,
    client_id: str,
    client_secret: Optional[str] = None,
    notes: str = "",
    secret_expires_at: Optional[str] = None,
    auth_type: str = "secret",
    cert_pem: Optional[str] = None,
    cert_private_key: Optional[str] = None,
    allow_duplicate_tenant: bool = False,
) -> Organization:
    name = name.strip()
    tenant_id = (tenant_id or "").strip()
    client_id = (client_id or "").strip()
    cloud_env = (cloud_env or "global").strip().lower()
    mode = (auth_type or "secret").strip().lower()
    if cloud_env not in ("global", "china"):
        raise ValueError("cloud_env 仅支持 global 或 china")
    if mode not in ("secret", "certificate"):
        raise ValueError("auth_type 仅支持 secret 或 certificate")
    if not all([name, tenant_id, client_id]):
        raise ValueError("组织名称、Tenant ID 和 Client ID 均为必填")
    tenant_id = validate_tenant_or_client_id(tenant_id, "Tenant ID")
    client_id = validate_tenant_or_client_id(client_id, "Client ID")

    exp_dt: Optional[datetime] = None
    if secret_expires_at and secret_expires_at.strip():
        exp_dt = _parse_iso_dt(secret_expires_at)
        if exp_dt is None:
            raise ValueError("凭证到期日期格式无效，请使用 YYYY-MM-DD")

    norm_cert: Optional[str] = None
    norm_key_enc: Optional[str] = None
    thumbprint: Optional[str] = None
    secret_clean = (client_secret or "").strip()

    if mode == "certificate":
        norm_cert, norm_key, thumbprint, cert_exp_dt = validate_and_parse_certificate_pair(
            cert_pem or "", cert_private_key or ""
        )
        norm_key_enc = cipher.encrypt(norm_key)
        if exp_dt is None:
            exp_dt = cert_exp_dt
    else:
        if not secret_clean:
            raise ValueError("组织名称、Tenant ID、Client ID 和 Client Secret 均为必填")

    existing = db.scalar(select(Organization).where(Organization.name == name))
    if existing:
        raise ValueError(f"组织名称「{name}」已存在")

    _check_duplicate_org_credentials(
        db,
        cloud_env=cloud_env,
        tenant_id=tenant_id,
        client_id=client_id,
        allow_duplicate_tenant=allow_duplicate_tenant,
    )

    org = Organization(
        id=str(uuid.uuid4()),
        name=name,
        cloud_env=cloud_env,
        tenant_id=tenant_id,
        client_id=client_id,
        auth_type=mode,
        client_secret_enc=cipher.encrypt(secret_clean),
        cert_pem=norm_cert,
        cert_private_key_enc=norm_key_enc,
        cert_thumbprint=thumbprint,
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
    auth_type: Optional[str] = None,
    cert_pem: Optional[str] = None,
    cert_private_key: Optional[str] = None,
    allow_duplicate_tenant: bool = False,
) -> Organization:
    org = db.get(Organization, org_id)
    if not org:
        raise ValueError("未找到指定组织")

    creds_changed = False
    identity_changed = False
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
            identity_changed = True
    if tenant_id is not None:
        clean_tid = validate_tenant_or_client_id(tenant_id, "Tenant ID")
        if clean_tid != org.tenant_id:
            if clean_tid.lower() != org.tenant_id.lower():
                identity_changed = True
            org.tenant_id = clean_tid
            creds_changed = True
    if client_id is not None:
        clean_cid = validate_tenant_or_client_id(client_id, "Client ID")
        if clean_cid != org.client_id:
            if clean_cid.lower() != org.client_id.lower():
                identity_changed = True
            org.client_id = clean_cid
            creds_changed = True

    target_mode = (auth_type or org.auth_type or "secret").strip().lower()
    if target_mode not in ("secret", "certificate"):
        raise ValueError("auth_type 仅支持 secret 或 certificate")
    if target_mode != (org.auth_type or "secret"):
        org.auth_type = target_mode
        creds_changed = True

    explicit_exp_provided = False
    if secret_expires_at is not None:
        if not secret_expires_at.strip():
            org.secret_expires_at = None
        else:
            exp_dt = _parse_iso_dt(secret_expires_at)
            if exp_dt is None:
                raise ValueError("凭证到期日期格式无效，请使用 YYYY-MM-DD")
            org.secret_expires_at = exp_dt
            explicit_exp_provided = True

    if target_mode == "certificate":
        has_new_cert = bool((cert_pem and cert_pem.strip()) or (cert_private_key and cert_private_key.strip()))
        if has_new_cert:
            eff_cert = (cert_pem or "").strip() or (org.cert_pem or "")
            eff_key = (cert_private_key or "").strip()
            norm_cert, norm_key, thumbprint, cert_exp_dt = validate_and_parse_certificate_pair(eff_cert, eff_key)
            org.cert_pem = norm_cert
            org.cert_private_key_enc = cipher.encrypt(norm_key)
            org.cert_thumbprint = thumbprint
            if not explicit_exp_provided:
                org.secret_expires_at = cert_exp_dt
            creds_changed = True
        elif not org.cert_pem or not org.cert_private_key_enc:
            raise ValueError("切换为 X.509 证书认证时，请先生成或粘贴公钥证书与私钥")
        if client_secret is not None and client_secret.strip():
            org.client_secret_enc = cipher.encrypt(client_secret.strip())
    else:
        if client_secret is not None and client_secret.strip():
            org.client_secret_enc = cipher.encrypt(client_secret.strip())
            creds_changed = True
        else:
            existing_sec = cipher.decrypt(org.client_secret_enc) if org.client_secret_enc else ""
            if not existing_sec:
                raise ValueError("切换为客户端密钥认证时，请填写有效的 Client Secret")

    if notes is not None:
        org.notes = notes.strip()

    if identity_changed:
        _check_duplicate_org_credentials(
            db,
            cloud_env=org.cloud_env,
            tenant_id=org.tenant_id,
            client_id=org.client_id,
            exclude_org_id=org.id,
            allow_duplicate_tenant=allow_duplicate_tenant,
        )

    if creds_changed:
        check_org_tasks(db, org_id)
        org.api_status = "untested"
        org.api_last_error = None
        org.api_latency_ms = None
        org.api_checked_at = None
        org.perm_status = None
        org.privilege_mode = None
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
    with db_session() as db:
        existing = db.get(Organization, org_id)
        prev_status = existing.api_status if existing else "untested"

    start = time.monotonic()
    api_status = "error"
    err_msg: Optional[str] = None
    latency_ms: Optional[int] = None

    try:
        if prev_status != "ok":
            graph_client.invalidate_org_token(org_id)
            invalidate_org_cache(org_id)
        await graph_client.request(creds, "GET", "/subscribedSkus", params={"$select": "skuId"})
        latency_ms = int((time.monotonic() - start) * 1000)
        api_status = "ok"
    except GraphAPIError as exc:
        latency_ms = int((time.monotonic() - start) * 1000)
        err_msg = exc.message
        graph_client.invalidate_org_token(org_id)
        invalidate_org_cache(org_id)
    except Exception as exc:
        latency_ms = int((time.monotonic() - start) * 1000)
        err_msg = str(exc)
        graph_client.invalidate_org_token(org_id)
        invalidate_org_cache(org_id)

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
    auth_type: str = "secret",
    cert_pem: Optional[str] = None,
    cert_private_key: Optional[str] = None,
) -> Dict[str, Any]:
    env = (cloud_env or "global").strip().lower()
    if env not in ("global", "china"):
        raise ValueError("cloud_env 仅支持 global 或 china")
    mode = (auth_type or "secret").strip().lower()
    if mode not in ("secret", "certificate"):
        raise ValueError("auth_type 仅支持 secret 或 certificate")
    tid = (tenant_id or "").strip()
    cid = (client_id or "").strip()
    secret = (client_secret or "").strip()
    raw_cert = (cert_pem or "").strip()
    raw_key = (cert_private_key or "").strip()
    thumbprint: Optional[str] = None

    if not tid or tid.lower() == "none" or not cid:
        raise ValueError("Tenant ID 和 Client ID 为必填")
    tid = validate_tenant_or_client_id(tid, "Tenant ID")
    cid = validate_tenant_or_client_id(cid, "Client ID")

    if mode == "certificate":
        if raw_cert or raw_key:
            if not raw_cert and org_id:
                with db_session() as db:
                    org = db.get(Organization, org_id)
                    if not org:
                        raise LookupError("未找到指定组织")
                    raw_cert = org.cert_pem or ""
            norm_cert, norm_key, thumbprint, _ = validate_and_parse_certificate_pair(raw_cert, raw_key)
            raw_cert, raw_key = norm_cert, norm_key
        else:
            if not org_id:
                raise ValueError("请提供 X.509 证书与对应的私钥")
            with db_session() as db:
                org = db.get(Organization, org_id)
                if not org:
                    raise LookupError("未找到指定组织")
                if not org.cert_pem or not org.cert_private_key_enc:
                    raise ValueError("该组织尚未保存 X.509 证书与私钥")
                raw_cert = org.cert_pem
                raw_key = cipher.decrypt(org.cert_private_key_enc)
                thumbprint = org.cert_thumbprint
    else:
        if not secret:
            if not org_id:
                raise ValueError("Client Secret 为必填")
            with db_session() as db:
                org = db.get(Organization, org_id)
                if not org:
                    raise LookupError("未找到指定组织")
                secret = cipher.decrypt(org.client_secret_enc) if org.client_secret_enc else ""
            if not secret:
                raise ValueError("Client Secret 为必填")

    probe_id = f"probe:{uuid.uuid4()}"
    creds = GraphCredentials(
        org_id=probe_id,
        cloud_env=env,
        tenant_id=tid,
        client_id=cid,
        client_secret=secret,
        auth_type=mode,
        cert_pem=raw_cert or None,
        cert_private_key=raw_key or None,
        cert_thumbprint=thumbprint,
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
    """Check all organizations using gentle low-concurrency staggered scheduling (safe for Dev/EDU tenants)."""
    with db_session() as db:
        org_ids = list(db.scalars(select(Organization.id)).all())

    if not org_ids:
        return {"total": 0, "ok": 0, "error": 0, "results": []}

    sem = asyncio.Semaphore(2)
    apply_stagger = len(org_ids) > 2

    async def _run_one(idx: int, oid: str) -> Dict[str, Any]:
        async with sem:
            if apply_stagger and idx > 0:
                await asyncio.sleep(random.uniform(0.15, 0.35))
            try:
                return await test_organization(oid)
            except Exception as exc:
                return {
                    "id": oid,
                    "name": oid,
                    "api_status": "error",
                    "api_last_error": str(exc),
                    "api_latency_ms": None,
                }

    results = await asyncio.gather(*[_run_one(idx, oid) for idx, oid in enumerate(org_ids)], return_exceptions=False)
    ok_count = sum(1 for r in results if r["api_status"] == "ok")
    err_count = sum(1 for r in results if r["api_status"] != "ok")
    return {"total": len(results), "ok": ok_count, "error": err_count, "results": results}


REQUIRED_GRAPH_APP_PERMISSIONS: List[Dict[str, Any]] = [
    {
        "name": "User.ReadWrite.All",
        "label": "用户与许可证读写（增删改/启停/分许可）",
        "required": True,
        "satisfied_by": ("User.ReadWrite.All",),
    },
    {
        "name": "User.DeleteRestore.All",
        "label": "用户回收站恢复与彻底删除（兼容 Directory.ReadWrite.All）",
        "required": True,
        "satisfied_by": ("User.DeleteRestore.All", "Directory.ReadWrite.All"),
    },
    {
        "name": "Directory.Read.All",
        "label": "目录与群组成员只读（最小权限推荐，兼容 Directory.ReadWrite.All）",
        "required": True,
        "satisfied_by": ("Directory.Read.All", "Directory.ReadWrite.All"),
    },
    {
        "name": "RoleManagement.Read.Directory",
        "label": "目录角色只读与管理员防误删保护（最小权限推荐，兼容 ReadWrite）",
        "required": True,
        "satisfied_by": ("RoleManagement.Read.Directory", "RoleManagement.ReadWrite.Directory"),
    },
    {
        "name": "Organization.Read.All",
        "label": "租户信息与订阅配额读取",
        "required": True,
        "satisfied_by": ("Organization.Read.All",),
    },
    {
        "name": "Domain.Read.All",
        "label": "已验证域名读取",
        "required": True,
        "satisfied_by": ("Domain.Read.All", "Domain.ReadWrite.All"),
    },
]

REQUIRED_DIRECTORY_ROLES: List[Dict[str, Any]] = [
    {
        "name": "User Administrator",
        "label": "用户管理员（应用级重置普通用户密码必填，无法篡改全局管理员）",
        "required": True,
        "satisfied_by": ("User Administrator", "Global Administrator", "Password Administrator"),
    },
    {
        "name": "Privileged Role Administrator",
        "label": "特权角色管理员（最小权限模式无需分配；仅面板内任免角色需要）",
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


def can_org_manage_roles(org_id: str, creds: Optional[GraphCredentials] = None) -> bool:
    """Zero-network-cost check of whether the organization's app registration holds role-assignment write permission."""
    try:
        eff_creds = creds or get_org_credentials(org_id)[0]
        cached_token = graph_client.peek_cached_token(eff_creds)
        if cached_token:
            claims = _decode_jwt_claims(cached_token)
            raw_roles = claims.get("roles")
            if isinstance(raw_roles, list) and raw_roles:
                role_set = {str(r).strip() for r in raw_roles if str(r).strip()}
                return "RoleManagement.ReadWrite.Directory" in role_set
    except Exception:
        pass

    with db_session() as db:
        org = db.get(Organization, org_id)
        if org and org.privilege_mode == "least_privilege":
            return False
    return True


async def _probe_app_secret_expiry(creds: GraphCredentials) -> Optional[datetime]:
    """Best-effort lookup of the Entra Application's nearest future/active secret or certificate expiry."""
    try:
        safe_cid = odata_quote(creds.client_id, "Client ID")
        resp = await graph_client.request(
            creds,
            "GET",
            "/applications",
            params={"$filter": f"appId eq {safe_cid}", "$select": "id,passwordCredentials,keyCredentials"},
        )
        vals = resp.get("value") if isinstance(resp, dict) else None
        if not isinstance(vals, list) or not vals:
            return None

        is_cert = (creds.auth_type or "secret").strip().lower() == "certificate"
        creds_list = vals[0].get("keyCredentials" if is_cert else "passwordCredentials")
        if not isinstance(creds_list, list) or not creds_list:
            return None

        if is_cert and creds.cert_thumbprint:
            want_hex = creds.cert_thumbprint.strip().upper()
            matched_dts: List[datetime] = []
            for item in creds_list:
                if not isinstance(item, dict):
                    continue
                kid_b64 = str(item.get("customKeyIdentifier") or "").strip()
                if kid_b64:
                    try:
                        pad = "=" * (-len(kid_b64) % 4)
                        kid_hex = base64.b64decode(kid_b64 + pad).hex().upper()
                        if kid_hex == want_hex:
                            dt = _parse_iso_dt(item.get("endDateTime"))
                            if dt is not None:
                                matched_dts.append(dt)
                    except Exception:
                        pass
            if matched_dts:
                return max(matched_dts)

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
    """Verify Graph connectivity, granted app permissions (least-privilege vs full), directory roles, and credential expiry."""
    creds, org_name = get_org_credentials(org_id)
    with db_session() as db:
        existing = db.get(Organization, org_id)
        prev_status = existing.api_status if existing else "untested"

    start = time.monotonic()
    api_status = "error"
    err_msg: Optional[str] = None
    latency_ms: Optional[int] = None
    granted_app_perms: List[str] = []
    granted_dir_roles: List[str] = []
    dir_roles_unknown = False
    dir_roles_error: Optional[str] = None
    detected_secret_exp: Optional[datetime] = None
    active_core_licenses: List[Dict[str, Any]] = []

    try:
        if prev_status != "ok":
            invalidate_org_cache(org_id)
        token = await graph_client.get_access_token(creds, force_refresh=True)
        claims = _decode_jwt_claims(token)
        raw_roles = claims.get("roles")
        if isinstance(raw_roles, list):
            granted_app_perms = sorted({str(r).strip() for r in raw_roles if str(r).strip()})

        skus_resp = await graph_client.request(
            creds,
            "GET",
            "/subscribedSkus",
            params={"$select": "skuId,skuPartNumber,capabilityStatus,prepaidUnits,consumedUnits"},
        )
        latency_ms = int((time.monotonic() - start) * 1000)
        api_status = "ok"

        skus_raw = skus_resp.get("value") if isinstance(skus_resp, dict) and isinstance(skus_resp.get("value"), list) else []
        if skus_raw:
            with db_session() as db:
                sku_map = get_sku_map(db)
            for sku in skus_raw:
                if not isinstance(sku, dict):
                    continue
                capability = sku.get("capabilityStatus") or "Unknown"
                if capability not in ("Enabled", "Warning"):
                    continue
                sku_id = sku.get("skuId") or ""
                sku_part = sku.get("skuPartNumber") or ""
                prepaid = sku.get("prepaidUnits") or {}
                enabled = int(prepaid.get("enabled") or 0)
                warning = int(prepaid.get("warning") or 0)
                suspended = int(prepaid.get("suspended") or 0)
                total = enabled + warning + suspended
                if total <= 0:
                    continue
                product_name = sku_map.get(sku_part) or sku_part.replace("_", " ").title()
                if is_free_or_viral_sku(sku_part, product_name):
                    continue
                used = int(sku.get("consumedUnits") or 0)
                active_seats = enabled if capability == "Enabled" else enabled + warning
                available = max(active_seats - used, 0)
                active_core_licenses.append(
                    {
                        "sku_id": sku_id,
                        "sku_part_number": sku_part,
                        "product_name": product_name,
                        "capability_status": capability,
                        "status_label": CAPABILITY_STATUS_LABELS.get(capability, capability),
                        "total": total,
                        "used": used,
                        "available": available,
                    }
                )
            active_core_licenses.sort(key=lambda x: (-x["total"], x["product_name"]))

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
        invalidate_org_cache(org_id)
    except Exception as exc:
        latency_ms = int((time.monotonic() - start) * 1000)
        err_msg = str(exc)
        invalidate_org_cache(org_id)

    granted_app_set = set(granted_app_perms)
    app_permissions = []
    for p in REQUIRED_GRAPH_APP_PERMISSIONS:
        satisfied_by = tuple(p.get("satisfied_by") or (p["name"],))
        matched_perm = next((cand for cand in satisfied_by if cand in granted_app_set), None)
        app_permissions.append(
            {
                "name": p["name"],
                "label": p["label"],
                "required": bool(p["required"]),
                "granted": bool(matched_perm),
                "matched_permission": matched_perm,
            }
        )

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

    can_manage_roles = "RoleManagement.ReadWrite.Directory" in granted_app_set
    has_high_privilege = (
        ("RoleManagement.ReadWrite.Directory" in granted_app_set)
        or ("Directory.ReadWrite.All" in granted_app_set)
        or ("Privileged Role Administrator" in granted_dir_set)
        or ("Global Administrator" in granted_dir_set)
    )
    if api_status != "ok":
        privilege_mode = "error"
    elif not fully_authorized:
        privilege_mode = "partial"
    elif not has_high_privilege:
        privilege_mode = "least_privilege"
    else:
        privilege_mode = "full_admin"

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
            org.privilege_mode = privilege_mode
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
        "privilege_mode": privilege_mode,
        "can_manage_roles": bool(can_manage_roles),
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
        "has_active_core_licenses": bool(active_core_licenses),
        "active_core_licenses": active_core_licenses,
        "secret_expires_at": to_utc_iso(detected_secret_exp)
        if detected_secret_exp
        else (org_serialized or {}).get("secret_expires_at"),
        "checked_at": to_utc_iso(now),
    }


async def check_all_organizations_permissions() -> Dict[str, Any]:
    """Check permissions across all organizations with gentle staggered concurrency (Semaphore 2)."""
    with db_session() as db:
        org_ids = list(db.scalars(select(Organization.id).order_by(Organization.name.asc())).all())
    if not org_ids:
        return {
            "total": 0,
            "ok": 0,
            "full": 0,
            "least_privilege": 0,
            "full_admin": 0,
            "partial": 0,
            "error": 0,
            "with_active_licenses": 0,
            "results": [],
        }

    sem = asyncio.Semaphore(2)
    apply_stagger = len(org_ids) > 2

    async def _run(idx: int, oid: str) -> Dict[str, Any]:
        async with sem:
            if apply_stagger and idx > 0:
                await asyncio.sleep(random.uniform(0.15, 0.35))
            try:
                return await check_organization_permissions(oid)
            except Exception as exc:
                return {
                    "org_id": oid,
                    "org_name": oid,
                    "organization": None,
                    "ok": False,
                    "status": "error",
                    "privilege_mode": "error",
                    "can_manage_roles": False,
                    "fully_authorized": False,
                    "latency_ms": None,
                    "error": str(exc),
                    "app_permissions": [],
                    "directory_roles": [],
                    "granted_app_permissions": [],
                    "granted_directory_roles": [],
                    "directory_roles_unknown": True,
                    "directory_roles_error": str(exc),
                    "missing_required": [],
                    "missing_recommended": [],
                    "has_active_core_licenses": False,
                    "active_core_licenses": [],
                    "checked_at": to_utc_iso(utcnow()),
                }

    results = await asyncio.gather(*[_run(idx, oid) for idx, oid in enumerate(org_ids)], return_exceptions=False)
    ok_count = sum(1 for r in results if r["ok"])
    full_count = sum(1 for r in results if r["status"] == "full")
    least_priv_count = sum(1 for r in results if r.get("privilege_mode") == "least_privilege")
    full_admin_count = sum(1 for r in results if r.get("privilege_mode") == "full_admin")
    partial_count = sum(1 for r in results if r["status"] == "partial")
    err_count = sum(1 for r in results if r["status"] == "error")
    with_active_licenses = sum(1 for r in results if r.get("has_active_core_licenses"))
    return {
        "total": len(results),
        "ok": ok_count,
        "full": full_count,
        "least_privilege": least_priv_count,
        "full_admin": full_admin_count,
        "partial": partial_count,
        "error": err_count,
        "with_active_licenses": with_active_licenses,
        "results": results,
    }


def org_csv_template() -> str:
    return "name,cloud_env,client_id,tenant_id,client_secret,notes,secret_expires_at,auth_type,cert_pem,cert_private_key\n"


def _insert_org_records(db: Session, records: List[Dict[str, Any]]) -> Dict[str, Any]:
    added = 0
    errors: List[str] = []
    existing_rows = list(db.scalars(select(Organization)).all())
    existing_names = {o.name for o in existing_rows}
    existing_apis = {
        (o.cloud_env, o.tenant_id.strip().lower(), o.client_id.strip().lower()): o.name
        for o in existing_rows
    }
    existing_tenants = {
        (o.cloud_env, o.tenant_id.strip().lower()): o.name
        for o in existing_rows
    }

    for idx, rec in enumerate(records, start=1):
        label = rec.get("_label") or f"第 {idx} 条"
        name = str(rec.get("name") or "").strip()
        cloud_env = str(rec.get("cloud_env") or "global").strip().lower() or "global"
        client_id = str(rec.get("client_id") or "").strip()
        tenant_id = str(rec.get("tenant_id") or "").strip()
        auth_type = str(rec.get("auth_type") or "secret").strip().lower() or "secret"
        client_secret = str(rec.get("client_secret") or "").strip()
        cert_pem = str(rec.get("cert_pem") or "").strip()
        cert_private_key = str(rec.get("cert_private_key") or "").strip()
        notes = str(rec.get("notes") or "").strip()
        secret_exp_raw = str(rec.get("secret_expires_at") or "").strip()

        if not all([name, client_id, tenant_id]):
            errors.append(f"{label}缺少必填字段")
            continue
        if auth_type not in ("secret", "certificate"):
            errors.append(f"{label}认证类型无效，请填 secret 或 certificate")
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

        norm_cert: Optional[str] = None
        norm_key_enc: Optional[str] = None
        thumbprint: Optional[str] = None
        exp_dt = _parse_iso_dt(secret_exp_raw) if secret_exp_raw else None

        if auth_type == "certificate":
            if not cert_pem or not cert_private_key:
                errors.append(f"{label}证书模式缺少 cert_pem 或 cert_private_key")
                continue
            if cert_private_key == "********":
                errors.append(f"{label}包含脱敏占位私钥 ********，请使用完整备份导入")
                continue
            try:
                norm_cert, norm_key, thumbprint, cert_exp_dt = validate_and_parse_certificate_pair(
                    cert_pem, cert_private_key
                )
                norm_key_enc = cipher.encrypt(norm_key)
                if exp_dt is None:
                    exp_dt = cert_exp_dt
            except ValueError as exc:
                errors.append(f"{label} {exc}")
                continue
        else:
            if not client_secret:
                errors.append(f"{label}缺少必填字段 client_secret")
                continue
            if client_secret == "********":
                errors.append(f"{label}包含脱敏占位密钥 ********，请使用完整密钥备份导入")
                continue

        if name in existing_names:
            errors.append(f"{label}组织名称「{name}」已存在")
            continue

        api_key = (cloud_env, tenant_id.lower(), client_id.lower())
        tenant_key = (cloud_env, tenant_id.lower())
        if api_key in existing_apis:
            errors.append(f"{label}相同的 API 配置已存在于组织「{existing_apis[api_key]}」，已跳过")
            continue
        if tenant_key in existing_tenants:
            errors.append(f"{label}相同租户（Tenant ID）已存在于组织「{existing_tenants[tenant_key]}」，已跳过以防重复添加")
            continue

        db.add(
            Organization(
                id=str(uuid.uuid4()),
                name=name,
                cloud_env=cloud_env,
                tenant_id=tenant_id,
                client_id=client_id,
                auth_type=auth_type,
                client_secret_enc=cipher.encrypt(client_secret if auth_type == "secret" else ""),
                cert_pem=norm_cert,
                cert_private_key_enc=norm_key_enc,
                cert_thumbprint=thumbprint,
                notes=notes,
                secret_expires_at=exp_dt,
                api_status="untested",
            )
        )
        existing_names.add(name)
        existing_apis[api_key] = name
        existing_tenants[tenant_key] = name
        added += 1

    if added > 0:
        db.commit()
    return {"added": added, "errors": errors}


def import_orgs_csv(db: Session, raw_bytes: bytes) -> Dict[str, Any]:
    """Import organizations from legacy 4-column CSV or new 7/10-column CSV."""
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
    writer.writerow([
        "name",
        "cloud_env",
        "client_id",
        "tenant_id",
        "client_secret",
        "notes",
        "secret_expires_at",
        "auth_type",
        "cert_pem",
        "cert_private_key",
    ])
    for o in orgs:
        mode = (o.auth_type or "secret").strip().lower()
        if mode == "certificate":
            secret = ""
            cert_pem = o.cert_pem or ""
            cert_key = (cipher.decrypt(o.cert_private_key_enc) if o.cert_private_key_enc else "") if include_secrets else "********"
        else:
            secret = (cipher.decrypt(o.client_secret_enc) if o.client_secret_enc else "") if include_secrets else "********"
            cert_pem = ""
            cert_key = ""
        writer.writerow([
            sanitize_spreadsheet_cell(o.name),
            o.cloud_env,
            o.client_id,
            o.tenant_id,
            secret,
            sanitize_spreadsheet_cell(o.notes or ""),
            to_utc_iso(o.secret_expires_at) or "",
            mode,
            cert_pem,
            cert_key,
        ])
    return "\ufeff" + buf.getvalue()


def export_orgs_json(db: Session, include_secrets: bool = False) -> str:
    """Export organization configuration as JSON (sanitized by default unless include_secrets=True)."""
    orgs = db.scalars(select(Organization).order_by(Organization.name.asc())).all()
    payload = []
    for o in orgs:
        mode = (o.auth_type or "secret").strip().lower()
        if mode == "certificate":
            secret_val = ""
            cert_pem_val = o.cert_pem or ""
            cert_key_val = (cipher.decrypt(o.cert_private_key_enc) if o.cert_private_key_enc else "") if include_secrets else "********"
        else:
            secret_val = (cipher.decrypt(o.client_secret_enc) if o.client_secret_enc else "") if include_secrets else "********"
            cert_pem_val = None
            cert_key_val = None
        payload.append(
            {
                "name": o.name,
                "cloud_env": o.cloud_env,
                "client_id": o.client_id,
                "tenant_id": o.tenant_id,
                "auth_type": mode,
                "client_secret": secret_val,
                "cert_thumbprint": o.cert_thumbprint,
                "cert_pem": cert_pem_val,
                "cert_private_key": cert_key_val,
                "notes": o.notes or "",
                "secret_expires_at": to_utc_iso(o.secret_expires_at),
            }
        )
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
    "DEVELOPERPACK",
    "M365EDU_",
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
        if not sid:
            continue
        sub_status = str(sub.get("status") or "")
        sub_active = sub_status in ("Enabled", "Warning")
        sub_date = sub.get("nextLifecycleDateTime")
        sub_dt = _parse_iso_dt(sub_date)
        existing = renewal_info.get(sid)
        if existing is None:
            renewal_info[sid] = {"status": sub_status, "renewal_date": sub_date, "_active": sub_active, "_dt": sub_dt}
        else:
            replace = False
            if sub_active and not existing["_active"]:
                replace = True
            elif sub_active == existing["_active"]:
                if sub_dt is not None and (existing["_dt"] is None or sub_dt < existing["_dt"]):
                    replace = True
            if replace:
                renewal_info[sid] = {"status": sub_status, "renewal_date": sub_date, "_active": sub_active, "_dt": sub_dt}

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
        capability = sku.get("capabilityStatus") or "Unknown"
        if capability == "Enabled":
            available = max(enabled - used, 0)
        elif capability == "Warning":
            available = max(enabled + warning - used, 0)
        else:
            available = 0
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

    return await get_or_load_async(org_cache, cache_key, 600.0, _load, force_refresh=force_refresh)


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
        enriched = enrich_skus_with_alerts(skus_raw, subs_list, sku_map, alert_cfg)
        org_cache.set(
            f"{org_id}:sku_names",
            {s["sku_id"]: s.get("product_name") or s["sku_id"] for s in enriched if s.get("sku_id")},
            ttl_seconds=600.0,
        )
        return enriched

    return await get_or_load_async(org_cache, cache_key, 300.0, _load, force_refresh=force_refresh)


_SUMMARY_COUNTED_ROLES = {"Global Administrator", "Privileged Role Administrator"}
_SUMMARY_LOOP_SEMS: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore]" = (
    weakref.WeakKeyDictionary()
)


def _get_summary_semaphore() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    sem = _SUMMARY_LOOP_SEMS.get(loop)
    if sem is None:
        sem = asyncio.Semaphore(2)
        _SUMMARY_LOOP_SEMS[loop] = sem
    return sem


async def get_tenant_summary(org_id: str, force_refresh: bool = False) -> Dict[str, Any]:
    cache_key = f"{org_id}:summary"

    async def _load_inner() -> Dict[str, Any]:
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
            org_cache.set(f"{org_id}:activated_roles", activated_cached, ttl_seconds=300.0)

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
            raw_cc = org_rec.get("countryLetterCode")
            if raw_cc and isinstance(raw_cc, str) and len(raw_cc.strip()) == 2:
                country_code = raw_cc.strip().upper()
                org_cache.set(f"{org_id}:country_code", country_code, ttl_seconds=3600.0)
            else:
                country_code = "US"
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

    async def _load() -> Dict[str, Any]:
        async with _get_summary_semaphore():
            return await _load_inner()

    return await get_or_load_async(org_cache, cache_key, 300.0, _load, force_refresh=force_refresh)
