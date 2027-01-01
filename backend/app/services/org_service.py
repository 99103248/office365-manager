import asyncio
import base64
import csv
import io
import json
import random
import re
import secrets
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

import httpx
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.security import (
    cipher,
    encode_graph_ref,
    generate_self_signed_certificate,
    odata_quote,
    sanitize_spreadsheet_cell,
    validate_and_parse_certificate_pair,
    validate_tenant_or_client_id,
)
from app.db.database import db_session
from app.db.models import (
    BatchTask,
    Organization,
    OrganizationSnapshot,
    RegistrationCampaign,
    RegistrationHold,
    SystemSetting,
    to_utc_iso,
    utcnow,
)
from app.services.cache import get_or_load_async, invalidate_org_cache, org_cache
from app.services.fleet import start_scan
from app.services.graph_client import GraphAPIError, GraphCredentials, graph_client
from app.services.overview import config_version, mark_unavailable, save_snapshot
from app.services.sku_service import get_product_name, get_sku_map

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


def serialize_org(
    org: Organization,
    secret_warn_days: int = 30,
    default_domain: Optional[str] = None,
) -> Dict[str, Any]:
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

    eff_perm_status = org.perm_status if org.perm_status is not None else org.permission_status
    eff_permission_status = org.permission_status if org.permission_status is not None else org.perm_status
    eff_perm_checked_at = org.perm_checked_at if org.perm_checked_at is not None else org.permission_checked_at
    eff_permission_checked_at = org.permission_checked_at if org.permission_checked_at is not None else org.perm_checked_at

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
        "default_domain": default_domain,
        "api_status": org.api_status,
        "api_last_error": org.api_last_error,
        "api_latency_ms": org.api_latency_ms,
        "api_checked_at": to_utc_iso(org.api_checked_at),
        "perm_status": eff_perm_status,
        "permission_status": eff_permission_status,
        "privilege_mode": org.privilege_mode,
        "perm_missing": perm_missing,
        "perm_checked_at": to_utc_iso(eff_perm_checked_at),
        "permission_checked_at": to_utc_iso(eff_permission_checked_at),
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
            config_version=config_version(org),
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
        if db.scalar(select(RegistrationHold.record_id).where(RegistrationHold.org_id == org_id).limit(1)):
            raise ValueError("请先核实此组织的注册记录，再更换租户或应用")
        _check_duplicate_org_credentials(
            db,
            cloud_env=org.cloud_env,
            tenant_id=org.tenant_id,
            client_id=org.client_id,
            exclude_org_id=org.id,
            allow_duplicate_tenant=allow_duplicate_tenant,
        )

        for campaign in db.scalars(select(RegistrationCampaign).where(RegistrationCampaign.org_id == org_id)):
            campaign.enabled = False
            campaign.updated_at = utcnow()

    if creds_changed:
        check_org_tasks(db, org_id)
        org.api_status = "untested"
        org.api_last_error = None
        org.api_latency_ms = None
        org.api_checked_at = None
        org.perm_status = None
        org.permission_status = None
        org.privilege_mode = None
        org.perm_missing_json = None
        org.perm_checked_at = None
        org.permission_checked_at = None
        db.execute(delete(OrganizationSnapshot).where(OrganizationSnapshot.org_id == org_id))

    org.updated_at = utcnow()
    db.commit()
    if creds_changed:
        graph_client.invalidate_org_token(org.id)
        invalidate_org_cache(org.id)
    else:
        org_cache.delete(f"{org.id}:summary")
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
    if db.scalar(select(RegistrationHold.record_id).where(RegistrationHold.org_id == org_id).limit(1)):
        raise ValueError("此组织仍有待核实的注册记录，暂时无法移除")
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
        if org and config_version(org) == creds.config_version:
            org.api_status = api_status
            org.api_last_error = err_msg
            org.api_latency_ms = latency_ms
            org.api_checked_at = utcnow()
            snap = db.get(OrganizationSnapshot, org_id)
            db.flush()
            return serialize_org(org, secret_warn_days=warn_days, default_domain=snap.default_domain if snap else None)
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
    return await asyncio.shield(start_scan("connection").task)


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
    {
        "name": "Application.ReadWrite.OwnedBy",
        "label": "应用自身凭证自管（可选：支持面板一键签发 2099 长效密钥/证书与在线无损轮换）",
        "required": False,
        "satisfied_by": ("Application.ReadWrite.OwnedBy", "Application.ReadWrite.All", "Directory.ReadWrite.All"),
    },
    {
        "name": "UserAuthenticationMethod.ReadWrite.All",
        "label": "用户 MFA 认证方式与 TAP 临时通行证管理（可选：支持查看/删除/重置 MFA 与签发一次性免密登录码）",
        "required": False,
        "satisfied_by": ("UserAuthenticationMethod.ReadWrite.All",),
    },
    {
        "name": "Files.Read.All",
        "label": "OneDrive 网盘站点与已用容量只读（可选：支持离职数据交接查询网盘链接与配额占用）",
        "required": False,
        "satisfied_by": ("Files.Read.All", "Files.ReadWrite.All", "Sites.Read.All", "Sites.ReadWrite.All"),
    },
    {
        "name": "AuditLog.Read.All",
        "label": "用户登录活动、IP/国家与风险审计只读（可选：支持查看最近登录时间、失败原因与风险状态）",
        "required": False,
        "satisfied_by": ("AuditLog.Read.All",),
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

    cached_flag = org_cache.get(f"{org_id}:can_manage_roles")
    if isinstance(cached_flag, bool):
        return cached_flag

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
    org_cache.set(f"{org_id}:can_manage_roles", bool(can_manage_roles), ttl_seconds=600.0)
    can_manage_own_credentials = bool(
        granted_app_set & {"Application.ReadWrite.OwnedBy", "Application.ReadWrite.All", "Directory.ReadWrite.All"}
    )
    can_manage_auth_methods = "UserAuthenticationMethod.ReadWrite.All" in granted_app_set
    can_read_onedrive = bool(
        granted_app_set & {"Files.Read.All", "Files.ReadWrite.All", "Sites.Read.All", "Sites.ReadWrite.All"}
    )
    can_read_audit_logs = "AuditLog.Read.All" in granted_app_set
    has_high_privilege = (
        ("RoleManagement.ReadWrite.Directory" in granted_app_set)
        or ("UserAuthenticationMethod.ReadWrite.All" in granted_app_set)
        or ("Directory.ReadWrite.All" in granted_app_set)
        or ("Application.ReadWrite.All" in granted_app_set)
        or ("Files.ReadWrite.All" in granted_app_set)
        or ("Sites.ReadWrite.All" in granted_app_set)
        or ("Privileged Role Administrator" in granted_dir_set)
        or ("Privileged Authentication Administrator" in granted_dir_set)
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
        if org and config_version(org) == creds.config_version:
            org.api_status = api_status
            org.api_last_error = err_msg
            org.api_latency_ms = latency_ms
            org.api_checked_at = now
            org.perm_status = status_key
            org.permission_status = status_key
            org.privilege_mode = privilege_mode
            org.perm_missing_json = json.dumps(missing_required, ensure_ascii=False)
            org.perm_checked_at = now
            org.permission_checked_at = now
            if detected_secret_exp is not None:
                org.secret_expires_at = detected_secret_exp
            snap = db.get(OrganizationSnapshot, org_id)
            db.flush()
            org_serialized = serialize_org(
                org,
                secret_warn_days=warn_days,
                default_domain=snap.default_domain if snap else None,
            )
        else:
            raise ValueError("组织配置已变化，请重新检测权限")

    return {
        "org_id": org_id,
        "org_name": org_name,
        "organization": org_serialized,
        "ok": api_status == "ok",
        "status": status_key,
        "privilege_mode": privilege_mode,
        "can_manage_roles": bool(can_manage_roles),
        "can_manage_own_credentials": bool(can_manage_own_credentials),
        "can_manage_auth_methods": bool(can_manage_auth_methods),
        "can_read_onedrive": bool(can_read_onedrive),
        "can_read_audit_logs": bool(can_read_audit_logs),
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


def _decode_thumbprint_from_b64(kid_b64: Optional[str]) -> Optional[str]:
    raw = str(kid_b64 or "").strip()
    if not raw:
        return None
    try:
        norm = raw.replace("-", "+").replace("_", "/")
        pad = "=" * (-len(norm) % 4)
        return base64.b64decode(norm + pad).hex().upper()
    except Exception:
        return None


def resolve_credential_target_end_dt(
    lifetime_preset: str = "2099",
    custom_end_date: Optional[str] = None,
) -> datetime:
    """Resolve a credential expiration preset or custom YYYY-MM-DD/ISO string into a UTC datetime."""
    now = datetime.now(timezone.utc)
    preset = (lifetime_preset or "2099").strip().lower()
    if preset == "2099":
        target = datetime(2099, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
    elif preset == "2299":
        target = datetime(2299, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
    elif preset == "10y":
        target = (now + timedelta(days=3650)).replace(microsecond=0)
    elif preset == "5y":
        target = (now + timedelta(days=1825)).replace(microsecond=0)
    elif preset == "3y":
        target = (now + timedelta(days=1095)).replace(microsecond=0)
    elif preset == "2y":
        # 729 days stays safely under P2Y / P730D tenant appManagementPolicy even with minor clock skew
        target = (now + timedelta(days=729)).replace(microsecond=0)
    elif preset == "1y":
        target = (now + timedelta(days=364)).replace(microsecond=0)
    elif preset == "custom":
        raw = (custom_end_date or "").strip()
        if not raw:
            raise ValueError("选择自定义到期日时，请填写有效的日期（如 2099-12-31）")
        if len(raw) == 10 and raw[4] == "-" and raw[7] == "-":
            parsed = _parse_iso_dt(f"{raw}T23:59:59Z")
        else:
            parsed = _parse_iso_dt(raw)
        if parsed is None:
            raise ValueError("自定义到期日期格式无效，请使用 YYYY-MM-DD 或 ISO-8601 UTC 时间")
        target = parsed.replace(microsecond=0)
    else:
        raise ValueError("不支持的有效期预设，可选 2099、2299、10y、5y、3y、2y、1y 或 custom")

    if target <= now + timedelta(hours=1):
        raise ValueError("凭证到期时间必须晚于当前时间至少 1 小时")
    if target.year > 2299:
        raise ValueError("凭证到期年份最高支持至 2299 年")
    return target


def _build_policy_fallback_candidates(requested_end_dt: datetime, auto_fallback: bool) -> List[datetime]:
    candidates: List[datetime] = [requested_end_dt]
    if not auto_fallback:
        return candidates
    now = datetime.now(timezone.utc).replace(microsecond=0)
    ladder = [
        datetime(2099, 12, 31, 23, 59, 59, tzinfo=timezone.utc),
        now + timedelta(days=3650),
        now + timedelta(days=1825),
        now + timedelta(days=1095),
        now + timedelta(days=729),
        now + timedelta(days=364),
        now + timedelta(days=179),
        now + timedelta(days=89),
    ]
    for step_dt in ladder:
        if step_dt > now + timedelta(days=1) and step_dt < requested_end_dt - timedelta(days=1):
            candidates.append(step_dt)
    return candidates


_APP_CRED_WRITE_ROLES = {"Application.ReadWrite.OwnedBy", "Application.ReadWrite.All", "Directory.ReadWrite.All"}

GRAPH_CLI_PUBLIC_CLIENT_ID = "14d82eec-204b-4c2f-b7e8-296a70dab67e"
GRAPH_RESOURCE_APP_ID = "00000003-0000-0000-c000-000000000000"
GLOBAL_ADMIN_TEMPLATE_ID = "62e90394-69f5-4237-9190-012177145e10"
PRIV_ROLE_ADMIN_TEMPLATE_ID = "e8611ab8-c189-46e8-94e1-60213ab1f814"
USER_ADMIN_TEMPLATE_ID = "fe930be7-5e62-47db-91af-98c3a49a38b1"
ONE_STOP_APP_PERMISSIONS: Tuple[str, ...] = (
    "User.ReadWrite.All",
    "User.DeleteRestore.All",
    "Directory.Read.All",
    "RoleManagement.Read.Directory",
    "Organization.Read.All",
    "Domain.Read.All",
    "Application.ReadWrite.OwnedBy",
)
_TRUSTED_DEVICE_AUTH_HOSTS = (
    "microsoft.com",
    "www.microsoft.com",
    "aka.ms",
    "login.microsoftonline.com",
    "login.live.com",
    "login.partner.microsoftonline.cn",
    "login.chinacloudapi.cn",
)


@dataclass
class _DeviceAuthSession:
    session_id: str
    org_id: str
    admin: str
    cloud_env: str
    tenant_id: str
    client_id: str
    device_code: str
    user_code: str
    verification_uri: str
    verification_uri_complete: Optional[str]
    message: str
    interval: int
    expires_at: float
    include_role_write: bool = False
    include_auth_methods: bool = False
    include_onedrive_read: bool = False
    include_audit_read: bool = False
    next_poll_at: float = 0.0
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


_DEVICE_AUTH_SESSIONS: Dict[str, _DeviceAuthSession] = {}
_MAX_DEVICE_AUTH_SESSIONS = 64


def _purge_expired_device_auth_sessions() -> None:
    now_mono = time.monotonic()
    expired = [sid for sid, sess in list(_DEVICE_AUTH_SESSIONS.items()) if now_mono >= sess.expires_at]
    for sid in expired:
        old = _DEVICE_AUTH_SESSIONS.pop(sid, None)
        if old is not None:
            old.device_code = ""


def _get_device_auth_endpoints(cloud_env: str) -> Tuple[str, str, str]:
    is_china = (cloud_env or "global").strip().lower() == "china"
    auth_host = "https://login.partner.microsoftonline.cn" if is_china else "https://login.microsoftonline.com"
    graph_resource = "https://microsoftgraph.chinacloudapi.cn" if is_china else "https://graph.microsoft.com"
    return auth_host, graph_resource, f"{graph_resource}/v1.0"


def _sanitize_verification_uri(raw_uri: Optional[str], cloud_env: str, *, allow_none: bool = False) -> Optional[str]:
    from urllib.parse import urlparse

    fallback = (
        "https://login.partner.microsoftonline.cn/common/oauth2/deviceauth"
        if (cloud_env or "global").strip().lower() == "china"
        else "https://microsoft.com/devicelogin"
    )
    candidate = str(raw_uri or "").strip()
    if not candidate:
        return None if allow_none else fallback
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()
        if (
            parsed.scheme == "https"
            and not parsed.username
            and not parsed.password
            and (
                host in _TRUSTED_DEVICE_AUTH_HOSTS
                or host.endswith(".microsoftonline.com")
                or host.endswith(".microsoftonline.cn")
                or host.endswith(".microsoft.com")
            )
        ):
            return candidate
    except Exception:
        pass
    return None if allow_none else fallback


async def _delegated_http_request(
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    data: Optional[Dict[str, str]] = None,
    json_body: Optional[Dict[str, Any]] = None,
) -> Tuple[int, Any, str]:
    req_headers: Dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": "MicrosoftGraph-EnterpriseAdmin/2.9",
    }
    if headers:
        req_headers.update(headers)
    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.request(method, url, headers=req_headers, data=data, json=json_body)
        raw_text = resp.text or ""
        try:
            parsed = resp.json() if raw_text.strip() else {}
        except Exception:
            parsed = {}
        return resp.status_code, parsed, raw_text


def _extract_graph_http_error(status_code: int, parsed: Any, raw_text: str) -> str:
    if isinstance(parsed, dict):
        if isinstance(parsed.get("error"), dict):
            err_obj = parsed["error"]
            msg = err_obj.get("message") or err_obj.get("code")
            if msg:
                return str(msg).strip()
        if parsed.get("error_description"):
            return str(parsed["error_description"]).strip()
        if isinstance(parsed.get("error"), str) and parsed["error"].strip():
            return str(parsed["error"]).strip()
    clean = (raw_text or "").strip()
    return clean[:280] if clean else f"HTTP {status_code}"


async def _fetch_entra_application_for_org(
    creds: GraphCredentials,
    *,
    force_refresh_token: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, Any], set]:
    token = await graph_client.get_access_token(creds, force_refresh=force_refresh_token)
    claims = _decode_jwt_claims(token)
    raw_roles = claims.get("roles")
    role_set = {str(r).strip() for r in raw_roles if str(r).strip()} if isinstance(raw_roles, list) else set()

    safe_cid = odata_quote(creds.client_id, "Client ID")
    resp = await graph_client.request(
        creds,
        "GET",
        "/applications",
        params={
            "$filter": f"appId eq {safe_cid}",
            "$select": "id,appId,displayName,passwordCredentials,keyCredentials",
        },
    )
    vals = resp.get("value") if isinstance(resp, dict) else None
    if not isinstance(vals, list) or not vals or not vals[0].get("id"):
        raise ValueError("未在当前租户中找到对应的 Entra 应用注册 (Application)，请确认该应用为本租户单租户注册且已授予 Directory.Read.All")
    return vals[0], claims, role_set


async def _request_app_write_with_fresh_token(
    creds: GraphCredentials,
    method: str,
    endpoint: str,
    *,
    json_body: Optional[Dict[str, Any]] = None,
    already_refreshed: bool = False,
) -> Tuple[Any, bool]:
    """Execute an Entra Application credential write, refreshing a stale cached JWT once on HTTP 403."""
    try:
        resp = await graph_client.request(creds, method, endpoint, json_body=json_body)
        return resp, already_refreshed
    except GraphAPIError as exc:
        if exc.status_code == 403 and not already_refreshed:
            await graph_client.get_access_token(creds, force_refresh=True)
            resp = await graph_client.request(creds, method, endpoint, json_body=json_body)
            return resp, True
        raise


def _serialize_entra_credentials(
    app_obj: Dict[str, Any],
    current_auth_type: str,
    current_thumbprint: Optional[str],
    current_client_secret: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    now = datetime.now(timezone.utc)
    want_thumb = (current_thumbprint or "").strip().upper()
    cur_sec = current_client_secret or ""

    secrets_list: List[Dict[str, Any]] = []
    for pc in app_obj.get("passwordCredentials") or []:
        if not isinstance(pc, dict):
            continue
        start_dt = _parse_iso_dt(pc.get("startDateTime"))
        end_dt = _parse_iso_dt(pc.get("endDateTime"))
        days_rem = (end_dt - now).days if end_dt is not None else None
        is_exp = bool(end_dt is not None and end_dt < now)
        hint = str(pc.get("hint") or "")
        is_active_sec = bool(
            current_auth_type == "secret" and not is_exp and hint and cur_sec.startswith(hint)
        )
        secrets_list.append(
            {
                "key_id": str(pc.get("keyId") or ""),
                "display_name": str(pc.get("displayName") or "未命名密钥"),
                "hint": hint,
                "start_date_time": to_utc_iso(start_dt) if start_dt else pc.get("startDateTime"),
                "end_date_time": to_utc_iso(end_dt) if end_dt else pc.get("endDateTime"),
                "days_remaining": days_rem,
                "is_expired": is_exp,
                "is_active_in_panel": is_active_sec,
            }
        )
    secrets_list.sort(key=lambda x: (x["is_active_in_panel"], not x["is_expired"], x["end_date_time"] or ""), reverse=True)

    certificates: List[Dict[str, Any]] = []
    for kc in app_obj.get("keyCredentials") or []:
        if not isinstance(kc, dict):
            continue
        start_dt = _parse_iso_dt(kc.get("startDateTime"))
        end_dt = _parse_iso_dt(kc.get("endDateTime"))
        days_rem = (end_dt - now).days if end_dt is not None else None
        is_exp = bool(end_dt is not None and end_dt < now)
        thumb = _decode_thumbprint_from_b64(kc.get("customKeyIdentifier"))
        is_active = bool(current_auth_type == "certificate" and want_thumb and thumb == want_thumb)
        certificates.append(
            {
                "key_id": str(kc.get("keyId") or ""),
                "display_name": str(kc.get("displayName") or "未命名证书"),
                "thumbprint": thumb,
                "type": str(kc.get("type") or "AsymmetricX509Cert"),
                "start_date_time": to_utc_iso(start_dt) if start_dt else kc.get("startDateTime"),
                "end_date_time": to_utc_iso(end_dt) if end_dt else kc.get("endDateTime"),
                "days_remaining": days_rem,
                "is_expired": is_exp,
                "is_active_in_panel": is_active,
            }
        )
    certificates.sort(key=lambda x: (x["is_active_in_panel"], not x["is_expired"], x["end_date_time"] or ""), reverse=True)
    return secrets_list, certificates


async def list_org_app_credentials(org_id: str, *, force_refresh: bool = False) -> Dict[str, Any]:
    """Inspect live Microsoft Entra passwordCredentials & keyCredentials and self-rotation capability."""
    creds, org_name = get_org_credentials(org_id)
    if force_refresh:
        invalidate_org_cache(org_id)
    app_obj, claims, role_set = await _fetch_entra_application_for_org(creds, force_refresh_token=force_refresh)
    app_object_id = str(app_obj["id"]).strip()
    safe_app_obj_id = encode_graph_ref(app_object_id, "Application Object ID")

    has_tenant_wide_write = bool(role_set & {"Application.ReadWrite.All", "Directory.ReadWrite.All"})
    has_owned_by = "Application.ReadWrite.OwnedBy" in role_set
    sp_oid = str(claims.get("oid") or "").strip()

    is_owner = False
    if has_tenant_wide_write:
        write_mode = "tenant_wide"
        is_owner = True
        can_manage = True
    elif has_owned_by:
        try:
            owners_resp = await graph_client.request(
                creds,
                "GET",
                f"/applications/{safe_app_obj_id}/owners",
                params={"$select": "id,appId"},
            )
            owners_list = owners_resp.get("value") if isinstance(owners_resp, dict) else []
            norm_cid = creds.client_id.strip().lower()
            for ow in owners_list or []:
                if not isinstance(ow, dict):
                    continue
                if (sp_oid and str(ow.get("id") or "").strip() == sp_oid) or (
                    str(ow.get("appId") or "").strip().lower() == norm_cid
                ):
                    is_owner = True
                    break
        except Exception:
            is_owner = False
        write_mode = "owned_by" if is_owner else "missing_owner"
        can_manage = is_owner
    else:
        write_mode = "read_only"
        can_manage = False

    secrets_list, certificates = _serialize_entra_credentials(
        app_obj,
        creds.auth_type,
        creds.cert_thumbprint,
        creds.client_secret,
    )
    return {
        "org_id": org_id,
        "org_name": org_name,
        "cloud_env": creds.cloud_env,
        "tenant_id": creds.tenant_id,
        "client_id": creds.client_id,
        "app_object_id": app_object_id,
        "service_principal_id": sp_oid or None,
        "app_display_name": str(app_obj.get("displayName") or ""),
        "current_auth_type": creds.auth_type,
        "current_cert_thumbprint": creds.cert_thumbprint,
        "can_manage_credentials": can_manage,
        "write_permission_mode": write_mode,
        "is_app_owner": is_owner,
        "secrets": secrets_list,
        "certificates": certificates,
    }


async def start_org_device_code_auth(
    org_id: str,
    admin: str,
    *,
    include_role_write: bool = False,
    include_auth_methods: bool = False,
    include_onedrive_read: bool = False,
    include_audit_read: bool = False,
) -> Dict[str, Any]:
    """Initiate an official Microsoft OAuth2 Device Code session scoped to the target organization's tenant
    to provision all missing least-privilege Graph permissions, OwnedBy + self-Owner, User Administrator,
    and optionally RoleManagement.ReadWrite.Directory / UserAuthenticationMethod.ReadWrite.All / Files.Read.All / AuditLog.Read.All.
    """
    _purge_expired_device_auth_sessions()
    creds, org_name = get_org_credentials(org_id)
    default_domain: Optional[str] = None
    with db_session() as db:
        snap = db.get(OrganizationSnapshot, org_id)
        if snap and snap.default_domain:
            default_domain = snap.default_domain

    # Evict any prior pending session for the same (admin, org_id)
    for sid, existing in list(_DEVICE_AUTH_SESSIONS.items()):
        if existing.admin == admin and existing.org_id == org_id:
            old = _DEVICE_AUTH_SESSIONS.pop(sid, None)
            if old is not None:
                old.device_code = ""

    while len(_DEVICE_AUTH_SESSIONS) >= _MAX_DEVICE_AUTH_SESSIONS:
        oldest_sid = min(_DEVICE_AUTH_SESSIONS, key=lambda k: _DEVICE_AUTH_SESSIONS[k].expires_at)
        old = _DEVICE_AUTH_SESSIONS.pop(oldest_sid, None)
        if old is not None:
            old.device_code = ""

    auth_host, graph_resource, _graph_base = _get_device_auth_endpoints(creds.cloud_env)
    tenant_seg = encode_graph_ref(creds.tenant_id.strip(), "Tenant ID")
    scopes = " ".join(
        [
            "openid",
            "profile",
            f"{graph_resource}/User.Read",
            f"{graph_resource}/Directory.Read.All",
            f"{graph_resource}/Organization.Read.All",
            f"{graph_resource}/Application.ReadWrite.All",
            f"{graph_resource}/AppRoleAssignment.ReadWrite.All",
            f"{graph_resource}/RoleManagement.ReadWrite.Directory",
        ]
    )

    status_code, body, raw_text = await _delegated_http_request(
        "POST",
        f"{auth_host}/{tenant_seg}/oauth2/v2.0/devicecode",
        data={"client_id": GRAPH_CLI_PUBLIC_CLIENT_ID, "scope": scopes},
    )
    if status_code != 200 or not isinstance(body, dict) or not body.get("device_code") or not body.get("user_code"):
        detail = _extract_graph_http_error(status_code, body, raw_text)
        raise ValueError(f"向微软发起设备码授权请求失败：{detail}")

    try:
        interval = max(2, min(int(body.get("interval") or 5), 15))
    except (TypeError, ValueError):
        interval = 5
    try:
        expires_in = max(60, min(int(body.get("expires_in") or 900), 1800))
    except (TypeError, ValueError):
        expires_in = 900

    verification_uri = _sanitize_verification_uri(
        body.get("verification_uri") or body.get("verification_url"), creds.cloud_env
    )
    assert verification_uri is not None
    verification_uri_complete = _sanitize_verification_uri(
        body.get("verification_uri_complete"), creds.cloud_env, allow_none=True
    )

    session_id = secrets.token_urlsafe(24)
    user_code = str(body["user_code"]).strip()
    message = str(body.get("message") or "").strip()
    target_permissions = list(ONE_STOP_APP_PERMISSIONS)
    if include_role_write and "RoleManagement.ReadWrite.Directory" not in target_permissions:
        target_permissions.append("RoleManagement.ReadWrite.Directory")
    if include_auth_methods and "UserAuthenticationMethod.ReadWrite.All" not in target_permissions:
        target_permissions.append("UserAuthenticationMethod.ReadWrite.All")
    if include_onedrive_read and "Files.Read.All" not in target_permissions:
        target_permissions.append("Files.Read.All")
    if include_audit_read and "AuditLog.Read.All" not in target_permissions:
        target_permissions.append("AuditLog.Read.All")

    _DEVICE_AUTH_SESSIONS[session_id] = _DeviceAuthSession(
        session_id=session_id,
        org_id=org_id,
        admin=admin,
        cloud_env=creds.cloud_env,
        tenant_id=creds.tenant_id.strip(),
        client_id=creds.client_id.strip(),
        device_code=str(body["device_code"]).strip(),
        user_code=user_code,
        verification_uri=verification_uri,
        verification_uri_complete=verification_uri_complete,
        message=message,
        interval=interval,
        expires_at=time.monotonic() + expires_in,
        include_role_write=bool(include_role_write),
        include_auth_methods=bool(include_auth_methods),
        include_onedrive_read=bool(include_onedrive_read),
        include_audit_read=bool(include_audit_read),
    )

    return {
        "session_id": session_id,
        "org_id": org_id,
        "org_name": org_name,
        "cloud_env": creds.cloud_env,
        "tenant_id": creds.tenant_id.strip(),
        "default_domain": default_domain,
        "client_id": creds.client_id.strip(),
        "user_code": user_code,
        "verification_uri": verification_uri,
        "verification_uri_complete": verification_uri_complete,
        "expires_in": expires_in,
        "interval": interval,
        "message": message,
        "include_role_write": bool(include_role_write),
        "include_auth_methods": bool(include_auth_methods),
        "include_onedrive_read": bool(include_onedrive_read),
        "include_audit_read": bool(include_audit_read),
        "target_permissions": target_permissions,
        "target_directory_role": "User Administrator",
    }


async def _provision_org_all_permissions_via_delegated_token(
    org_id: str,
    *,
    delegated_token: str,
    include_role_write: bool = False,
    include_auth_methods: bool = False,
    include_onedrive_read: bool = False,
    include_audit_read: bool = False,
) -> Dict[str, Any]:
    """Use a transient, in-memory Global Admin delegated token to one-shot grant all 6+1 least-privilege
    Graph application permissions, optional governance permissions, self-Owner binding, and User Administrator role.
    """
    from urllib.parse import urlencode

    creds, org_name = get_org_credentials(org_id)
    _auth_host, _graph_resource, graph_base = _get_device_auth_endpoints(creds.cloud_env)

    try:
        headers = {
            "Authorization": f"Bearer {delegated_token}",
            "Content-Type": "application/json",
        }
        claims = _decode_jwt_claims(delegated_token)
        admin_upn = str(claims.get("upn") or claims.get("preferred_username") or "").strip()
        jwt_tid = str(claims.get("tid") or "").strip().lower()
        raw_scp = str(claims.get("scp") or "").strip()
        granted_scopes = set(raw_scp.split()) if raw_scp else set()

        if granted_scopes and (
            "Application.ReadWrite.All" not in granted_scopes
            or "AppRoleAssignment.ReadWrite.All" not in granted_scopes
        ):
            raise PermissionError(
                f"当前访问令牌缺少应用授权委托范围（已获取：{raw_scp}），请在浏览器微软授权页点击「接受 / Accept」完成确认。"
            )

        # Resolve signed-in user UPN & roles for clear diagnostics if any Graph call returns 403
        role_names: List[str] = []
        me_code, me_body, _ = await _delegated_http_request(
            "GET", f"{graph_base}/me?$select=id,displayName,userPrincipalName", headers=headers
        )
        if me_code == 200 and isinstance(me_body, dict) and me_body.get("userPrincipalName"):
            admin_upn = str(me_body["userPrincipalName"]).strip()

        wids = {str(w).strip().lower() for w in (claims.get("wids") or []) if str(w).strip()}
        if GLOBAL_ADMIN_TEMPLATE_ID in wids:
            role_names.append("Global Administrator")
        if PRIV_ROLE_ADMIN_TEMPLATE_ID in wids:
            role_names.append("Privileged Role Administrator")

        # Verify tenant isolation against /organization so a multi-tenant admin cannot authorize the wrong tenant
        configured_tid = creds.tenant_id.strip().lower()
        org_code, org_body, org_raw = await _delegated_http_request(
            "GET", f"{graph_base}/organization?$select=id,displayName,verifiedDomains", headers=headers
        )
        if org_code == 200 and isinstance(org_body, dict) and isinstance(org_body.get("value"), list) and org_body["value"]:
            t_obj = org_body["value"][0]
            actual_tid = str(t_obj.get("id") or "").strip().lower()
            t_display = str(t_obj.get("displayName") or "").strip()
            verified_domains = {
                str(d.get("name") or "").strip().lower()
                for d in (t_obj.get("verifiedDomains") or [])
                if isinstance(d, dict) and d.get("name")
            }
            if configured_tid and configured_tid not in ({actual_tid, jwt_tid} | verified_domains):
                raise PermissionError(
                    f"当前浏览器登录的账号所属租户「{t_display or actual_tid}」与面板目标组织「{org_name} ({creds.tenant_id})」不一致，"
                    f"请在无痕窗口中使用该组织对应的全局管理员账号登录。"
                )
        elif configured_tid:
            if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", configured_tid):
                if not jwt_tid or jwt_tid != configured_tid:
                    raise PermissionError(
                        f"当前登录账号所属租户 ({jwt_tid or 'unknown'}) 与目标组织 Tenant ID ({creds.tenant_id}) 不一致，请切换为该组织的全局管理员账号。"
                    )
            else:
                raise PermissionError(
                    f"无法核验当前登录账号是否归属目标组织域名 ({creds.tenant_id})，请确认账号具备目录读取权限或使用全局管理员账号重试。"
                )

        def _raise_403_or_error(step_label: str, sc: int, body_obj: Any, raw: str) -> None:
            detail = _extract_graph_http_error(sc, body_obj, raw)
            if sc in (401, 403):
                who = f"「{admin_upn}」" if admin_upn else ""
                role_hint = f"（检测到角色：{', '.join(role_names)}）" if role_names else ""
                raise PermissionError(
                    f"{step_label}被拒绝 (HTTP {sc})：当前登录账号{who}{role_hint}权限不足。"
                    f"请务必使用该租户的【全局管理员 (Global Administrator)】或【特权角色管理员】账号登录（若启用了 PIM 请先激活角色）。原始详情：{detail}"
                )
            raise ValueError(f"{step_label}失败 (HTTP {sc})：{detail}")

        # 1. Lookup Microsoft Graph Service Principal & appRoles
        gsp_qs = urlencode(
            {"$filter": f"appId eq '{GRAPH_RESOURCE_APP_ID}'", "$select": "id,appId,appRoles"}
        )
        gsp_code, gsp_body, gsp_raw = await _delegated_http_request(
            "GET", f"{graph_base}/servicePrincipals?{gsp_qs}", headers=headers
        )
        if gsp_code != 200 or not isinstance(gsp_body, dict) or not gsp_body.get("value"):
            _raise_403_or_error("读取 Microsoft Graph 服务主体权限清单", gsp_code, gsp_body, gsp_raw)
        graph_sp = gsp_body["value"][0]
        graph_sp_id = str(graph_sp["id"]).strip()
        role_id_map: Dict[str, str] = {}
        for ar in graph_sp.get("appRoles") or []:
            if not isinstance(ar, dict):
                continue
            allowed = ar.get("allowedMemberTypes") or []
            if ar.get("value") and ar.get("id") and "Application" in allowed:
                role_id_map[str(ar["value"]).strip()] = str(ar["id"]).strip()

        # 2. Lookup target Application Registration & sync requiredResourceAccess
        safe_cid = odata_quote(creds.client_id, "Client ID")
        app_qs = urlencode(
            {"$filter": f"appId eq {safe_cid}", "$select": "id,appId,displayName,requiredResourceAccess"}
        )
        app_code, app_body, app_raw = await _delegated_http_request(
            "GET", f"{graph_base}/applications?{app_qs}", headers=headers
        )
        if app_code != 200 or not isinstance(app_body, dict) or not app_body.get("value"):
            if app_code in (401, 403):
                _raise_403_or_error("查询目标 Entra 应用注册", app_code, app_body, app_raw)
            raise ValueError(
                f"未在当前租户中找到 Client ID 为 {creds.client_id} 的应用注册，请确认您登录的是该组织所属的正确租户。"
            )
        target_app = app_body["value"][0]
        app_obj_id = str(target_app["id"]).strip()
        safe_app_obj_id = encode_graph_ref(app_obj_id, "Application Object ID")

        requested_perms = list(ONE_STOP_APP_PERMISSIONS)
        if include_role_write and "RoleManagement.ReadWrite.Directory" not in requested_perms:
            requested_perms.append("RoleManagement.ReadWrite.Directory")
        if include_auth_methods and "UserAuthenticationMethod.ReadWrite.All" not in requested_perms:
            requested_perms.append("UserAuthenticationMethod.ReadWrite.All")
        if include_onedrive_read and "Files.Read.All" not in requested_perms:
            requested_perms.append("Files.Read.All")
        if include_audit_read and "AuditLog.Read.All" not in requested_perms:
            requested_perms.append("AuditLog.Read.All")
        target_perms = [p for p in requested_perms if p in role_id_map]
        existing_rra = [
            dict(item) for item in (target_app.get("requiredResourceAccess") or []) if isinstance(item, dict)
        ]
        graph_rra_entry = next(
            (
                item
                for item in existing_rra
                if str(item.get("resourceAppId") or "").strip().lower() == GRAPH_RESOURCE_APP_ID
            ),
            None,
        )
        rra_changed = False
        if graph_rra_entry is None:
            graph_rra_entry = {"resourceAppId": GRAPH_RESOURCE_APP_ID, "resourceAccess": []}
            existing_rra.append(graph_rra_entry)
            rra_changed = True
        cur_ra_list = [
            dict(x) for x in (graph_rra_entry.get("resourceAccess") or []) if isinstance(x, dict)
        ]
        seen_ra_ids = {
            str(x.get("id") or "").strip().lower()
            for x in cur_ra_list
            if str(x.get("type") or "Role").strip().lower() == "role"
        }
        for perm_name in target_perms:
            rid = role_id_map[perm_name]
            if rid.lower() not in seen_ra_ids:
                cur_ra_list.append({"id": rid, "type": "Role"})
                seen_ra_ids.add(rid.lower())
                rra_changed = True
        if rra_changed:
            graph_rra_entry["resourceAccess"] = cur_ra_list
            await _delegated_http_request(
                "PATCH",
                f"{graph_base}/applications/{safe_app_obj_id}",
                headers=headers,
                json_body={"requiredResourceAccess": existing_rra},
            )

        # 3. Lookup (or auto-create) target Service Principal
        sp_qs = urlencode({"$filter": f"appId eq {safe_cid}", "$select": "id,appId"})
        sp_code, sp_body, sp_raw = await _delegated_http_request(
            "GET", f"{graph_base}/servicePrincipals?{sp_qs}", headers=headers
        )
        app_sp_id = ""
        if sp_code == 200 and isinstance(sp_body, dict) and sp_body.get("value"):
            app_sp_id = str(sp_body["value"][0]["id"]).strip()
        else:
            cr_code, cr_body, cr_raw = await _delegated_http_request(
                "POST",
                f"{graph_base}/servicePrincipals",
                headers=headers,
                json_body={"appId": creds.client_id.strip()},
            )
            if cr_code in (200, 201) and isinstance(cr_body, dict) and cr_body.get("id"):
                app_sp_id = str(cr_body["id"]).strip()
            else:
                _raise_403_or_error("解析或创建企业应用服务主体", cr_code, cr_body, cr_raw)
        safe_sp_id = encode_graph_ref(app_sp_id, "Service Principal ID")

        # 4. Grant all missing Graph Application Permissions (6 core + OwnedBy + optional RoleManagement.ReadWrite.Directory)
        ara_code, ara_body, ara_raw = await _delegated_http_request(
            "GET",
            f"{graph_base}/servicePrincipals/{safe_sp_id}/appRoleAssignments?$select=id,appRoleId,resourceId",
            headers=headers,
        )
        if ara_code != 200 or not isinstance(ara_body, dict):
            _raise_403_or_error("读取企业应用现有权限授予记录", ara_code, ara_body, ara_raw)
        granted_role_ids = {
            str(item.get("appRoleId") or "").strip().lower()
            for item in (ara_body.get("value") or [])
            if isinstance(item, dict)
            and str(item.get("resourceId") or "").strip().lower() == graph_sp_id.lower()
            and item.get("appRoleId")
        }

        newly_granted_permissions: List[str] = []
        already_granted_permissions: List[str] = []
        for perm_name in target_perms:
            rid = role_id_map[perm_name]
            if rid.lower() in granted_role_ids:
                already_granted_permissions.append(perm_name)
                continue
            post_code, post_body, post_raw = await _delegated_http_request(
                "POST",
                f"{graph_base}/servicePrincipals/{safe_sp_id}/appRoleAssignments",
                headers=headers,
                json_body={"principalId": app_sp_id, "resourceId": graph_sp_id, "appRoleId": rid},
            )
            if post_code in (200, 201):
                newly_granted_permissions.append(perm_name)
                granted_role_ids.add(rid.lower())
            else:
                err_msg = _extract_graph_http_error(post_code, post_body, post_raw)
                if post_code == 400 and "already exist" in err_msg.lower():
                    already_granted_permissions.append(perm_name)
                    granted_role_ids.add(rid.lower())
                else:
                    _raise_403_or_error(f"授予应用权限 {perm_name}", post_code, post_body, post_raw)

        # 5. Bind Service Principal as self-Owner of the Application Registration
        owner_bound = False
        owner_newly_added = False
        ow_code, ow_body, _ = await _delegated_http_request(
            "GET", f"{graph_base}/applications/{safe_app_obj_id}/owners?$select=id,appId", headers=headers
        )
        if ow_code == 200 and isinstance(ow_body, dict):
            for ow in ow_body.get("value") or []:
                if isinstance(ow, dict) and (
                    str(ow.get("id") or "").strip().lower() == app_sp_id.lower()
                    or str(ow.get("appId") or "").strip().lower() == creds.client_id.strip().lower()
                ):
                    owner_bound = True
                    break
        if not owner_bound:
            safe_owner_sp_id = encode_graph_ref(app_sp_id, "服务主体 ID")
            ref_code, ref_body, ref_raw = await _delegated_http_request(
                "POST",
                f"{graph_base}/applications/{safe_app_obj_id}/owners/$ref",
                headers=headers,
                json_body={"@odata.id": f"{graph_base}/directoryObjects/{safe_owner_sp_id}"},
            )
            if ref_code in (200, 201, 204):
                owner_bound = True
                owner_newly_added = True
            else:
                ref_err = _extract_graph_http_error(ref_code, ref_body, ref_raw)
                if ref_code == 400 and "already exist" in ref_err.lower():
                    owner_bound = True
                else:
                    _raise_403_or_error("绑定企业应用为自身应用注册 Owner", ref_code, ref_body, ref_raw)

        # 6. Ensure User Administrator directory role (required for resetting standard user passwords)
        user_admin_assigned = False
        user_admin_newly_added = False
        user_admin_warning: Optional[str] = None
        ua_role_def_id = USER_ADMIN_TEMPLATE_ID
        rd_qs = urlencode({"$filter": "displayName eq 'User Administrator'", "$select": "id,displayName"})
        rd_code, rd_body, _ = await _delegated_http_request(
            "GET", f"{graph_base}/roleManagement/directory/roleDefinitions?{rd_qs}", headers=headers
        )
        if rd_code == 200 and isinstance(rd_body, dict) and rd_body.get("value"):
            cand_id = str(rd_body["value"][0].get("id") or "").strip()
            if cand_id:
                ua_role_def_id = cand_id

        safe_sp_q = odata_quote(app_sp_id, "ServicePrincipal ID")
        ra_qs = urlencode(
            {
                "$filter": f"principalId eq {safe_sp_q}",
                "$expand": "roleDefinition($select=id,displayName)",
            }
        )
        ra_code, ra_body, _ = await _delegated_http_request(
            "GET", f"{graph_base}/roleManagement/directory/roleAssignments?{ra_qs}", headers=headers
        )
        satisfied_ua_roles = {"User Administrator", "Global Administrator", "Password Administrator"}
        if ra_code == 200 and isinstance(ra_body, dict):
            for item in ra_body.get("value") or []:
                if not isinstance(item, dict):
                    continue
                rd_obj = item.get("roleDefinition") or {}
                if (
                    str(item.get("roleDefinitionId") or "").strip().lower() == ua_role_def_id.lower()
                    or str(rd_obj.get("displayName") or "").strip() in satisfied_ua_roles
                ):
                    user_admin_assigned = True
                    break

        if not user_admin_assigned:
            assign_code, assign_body, assign_raw = await _delegated_http_request(
                "POST",
                f"{graph_base}/roleManagement/directory/roleAssignments",
                headers=headers,
                json_body={
                    "principalId": app_sp_id,
                    "roleDefinitionId": ua_role_def_id,
                    "directoryScopeId": "/",
                },
            )
            if assign_code in (200, 201):
                user_admin_assigned = True
                user_admin_newly_added = True
            else:
                assign_err = _extract_graph_http_error(assign_code, assign_body, assign_raw)
                if "roleassignmentexists" in assign_err.lower() or "conflicting object" in assign_err.lower():
                    user_admin_assigned = True
                else:
                    user_admin_warning = f"自动分配 User Administrator 角色未完成：{assign_err}"
    finally:
        delegated_token = ""

    # 7. Flush panel's cached app JWT & wait briefly for Entra STS to include newly granted appRoles
    graph_client.invalidate_org_token(org_id)
    invalidate_org_cache(org_id)

    sts_has_owned_by = False
    sts_has_role_write = not include_role_write
    sts_has_auth_methods = not include_auth_methods
    sts_has_onedrive = not include_onedrive_read
    sts_has_audit = not include_audit_read
    max_attempts = 5 if newly_granted_permissions else 1
    for attempt in range(max_attempts):
        try:
            fresh_tok = await graph_client.get_access_token(creds, force_refresh=True)
            fresh_roles = set(_decode_jwt_claims(fresh_tok).get("roles") or [])
            if fresh_roles & _APP_CRED_WRITE_ROLES:
                sts_has_owned_by = True
            if "RoleManagement.ReadWrite.Directory" in fresh_roles:
                sts_has_role_write = True
            if "UserAuthenticationMethod.ReadWrite.All" in fresh_roles:
                sts_has_auth_methods = True
            if fresh_roles & {"Files.Read.All", "Files.ReadWrite.All", "Sites.Read.All", "Sites.ReadWrite.All"}:
                sts_has_onedrive = True
            if "AuditLog.Read.All" in fresh_roles:
                sts_has_audit = True
            if (
                sts_has_owned_by
                and sts_has_role_write
                and sts_has_auth_methods
                and sts_has_onedrive
                and sts_has_audit
            ):
                break
        except Exception:
            pass
        if attempt < max_attempts - 1:
            await asyncio.sleep(1.0)

    perm_check = await check_organization_permissions(org_id)
    inventory = await list_org_app_credentials(org_id, force_refresh=False)

    # If Graph directory already confirmed OwnedBy + Owner, ensure a transitional STS JWT isn't cached for 58m
    owned_by_in_dir = (
        "Application.ReadWrite.OwnedBy" in newly_granted_permissions
        or "Application.ReadWrite.OwnedBy" in already_granted_permissions
    )
    if owned_by_in_dir and owner_bound:
        if not sts_has_owned_by:
            graph_client.invalidate_org_token(org_id)
        inventory["can_manage_credentials"] = True
        inventory["is_app_owner"] = True
        if inventory.get("write_permission_mode") in ("read_only", "missing_owner"):
            inventory["write_permission_mode"] = "owned_by"

    all_confirmed = set(newly_granted_permissions) | set(already_granted_permissions)
    role_write_in_dir = "RoleManagement.ReadWrite.Directory" in all_confirmed
    if include_role_write and role_write_in_dir:
        if not sts_has_role_write:
            graph_client.invalidate_org_token(org_id)
            with db_session() as db:
                org_row = db.get(Organization, org_id)
                if org_row and org_row.privilege_mode == "least_privilege":
                    org_row.privilege_mode = "full_admin"
        org_cache.set(f"{org_id}:can_manage_roles", True, ttl_seconds=600.0)
        perm_check["can_manage_roles"] = True
        if perm_check.get("privilege_mode") == "least_privilege":
            perm_check["privilege_mode"] = "full_admin"
        if isinstance(perm_check.get("organization"), dict) and perm_check["organization"].get("privilege_mode") == "least_privilege":
            perm_check["organization"]["privilege_mode"] = "full_admin"

    if include_auth_methods and "UserAuthenticationMethod.ReadWrite.All" in all_confirmed:
        if not sts_has_auth_methods:
            graph_client.invalidate_org_token(org_id)
        perm_check["can_manage_auth_methods"] = True
    if include_onedrive_read and "Files.Read.All" in all_confirmed:
        if not sts_has_onedrive:
            graph_client.invalidate_org_token(org_id)
        perm_check["can_read_onedrive"] = True
    if include_audit_read and "AuditLog.Read.All" in all_confirmed:
        if not sts_has_audit:
            graph_client.invalidate_org_token(org_id)
        perm_check["can_read_audit_logs"] = True

    return {
        "status": "completed",
        "org_id": org_id,
        "org_name": org_name,
        "admin_upn": admin_upn or None,
        "include_role_write": bool(include_role_write),
        "include_auth_methods": bool(include_auth_methods),
        "include_onedrive_read": bool(include_onedrive_read),
        "include_audit_read": bool(include_audit_read),
        "can_manage_roles": bool(perm_check.get("can_manage_roles")),
        "can_manage_auth_methods": bool(perm_check.get("can_manage_auth_methods")),
        "can_read_onedrive": bool(perm_check.get("can_read_onedrive")),
        "can_read_audit_logs": bool(perm_check.get("can_read_audit_logs")),
        "newly_granted_permissions": newly_granted_permissions,
        "already_granted_permissions": already_granted_permissions,
        "owner_bound": owner_bound,
        "owner_newly_added": owner_newly_added,
        "user_admin_assigned": user_admin_assigned,
        "user_admin_newly_added": user_admin_newly_added,
        "user_admin_warning": user_admin_warning,
        "organization": perm_check.get("organization"),
        "permission_check": perm_check,
        "inventory": inventory,
    }


async def poll_org_device_code_auth(org_id: str, session_id: str, admin: str) -> Dict[str, Any]:
    """Poll a pending OAuth2 Device Code session once and execute one-stop permission provisioning on completion."""
    _purge_expired_device_auth_sessions()
    clean_sid = (session_id or "").strip()
    sess = _DEVICE_AUTH_SESSIONS.get(clean_sid)
    if sess is None or sess.org_id != org_id or sess.admin != admin:
        raise LookupError("设备码会话已过期或不存在，请重新点击生成验证码")

    async with sess.lock:
        if clean_sid not in _DEVICE_AUTH_SESSIONS:
            raise LookupError("该设备码授权会话已处理完成，请刷新查看最新状态")

        now_mono = time.monotonic()
        remaining = max(1, int(sess.expires_at - now_mono))
        if now_mono < sess.next_poll_at - 0.3:
            return {"status": "pending", "interval": sess.interval, "expires_in": remaining}

        auth_host, _graph_resource, _graph_base = _get_device_auth_endpoints(sess.cloud_env)
        tenant_seg = encode_graph_ref(sess.tenant_id, "Tenant ID")
        status_code, tok_body, raw_text = await _delegated_http_request(
            "POST",
            f"{auth_host}/{tenant_seg}/oauth2/v2.0/token",
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "client_id": GRAPH_CLI_PUBLIC_CLIENT_ID,
                "device_code": sess.device_code,
            },
        )
        sess.next_poll_at = time.monotonic() + max(2, sess.interval - 1)

        if status_code != 200 or not isinstance(tok_body, dict) or not tok_body.get("access_token"):
            err_code = str((tok_body or {}).get("error") or "").strip() if isinstance(tok_body, dict) else ""
            if err_code == "authorization_pending":
                return {
                    "status": "pending",
                    "interval": sess.interval,
                    "expires_in": max(1, int(sess.expires_at - time.monotonic())),
                }
            if err_code == "slow_down":
                sess.interval = min(sess.interval + 5, 20)
                sess.next_poll_at = time.monotonic() + sess.interval
                return {
                    "status": "pending",
                    "interval": sess.interval,
                    "expires_in": max(1, int(sess.expires_at - time.monotonic())),
                }

            popped = _DEVICE_AUTH_SESSIONS.pop(clean_sid, None)
            if popped is not None:
                popped.device_code = ""
            if err_code == "authorization_declined":
                raise ValueError("你在浏览器中拒绝了授权请求，如需开启请重新生成设备码")
            if err_code in ("expired_token", "bad_verification_code"):
                raise ValueError("设备码已超时过期，请点击重新生成验证码")
            detail = _extract_graph_http_error(status_code, tok_body, raw_text)
            raise ValueError(f"设备码换取授权令牌失败：{detail}")

        access_token = str(tok_body.get("access_token") or "")
        include_rw = bool(sess.include_role_write)
        include_am = bool(sess.include_auth_methods)
        include_od = bool(sess.include_onedrive_read)
        include_al = bool(sess.include_audit_read)
        tok_body.clear()
        popped = _DEVICE_AUTH_SESSIONS.pop(clean_sid, None)
        if popped is not None:
            popped.device_code = ""

        try:
            return await _provision_org_all_permissions_via_delegated_token(
                org_id,
                delegated_token=access_token,
                include_role_write=include_rw,
                include_auth_methods=include_am,
                include_onedrive_read=include_od,
                include_audit_read=include_al,
            )
        finally:
            access_token = ""


async def issue_org_app_credential(
    org_id: str,
    credential_type: str = "secret",
    lifetime_preset: str = "2099",
    custom_end_date: Optional[str] = None,
    display_name: Optional[str] = None,
    auto_apply: bool = True,
    auto_fallback_policy: bool = True,
    prune_expired: bool = False,
    include_secret_once: bool = False,
) -> Dict[str, Any]:
    """Issue a long-lived Client Secret (POST /applications/{id}/addPassword) or X.509 Certificate
    on Microsoft Entra ID, with automatic appManagementPolicy lifetime fallback and zero-downtime switchover.
    """
    cred_mode = (credential_type or "secret").strip().lower()
    if cred_mode not in ("secret", "certificate"):
        raise ValueError("credential_type 仅支持 secret 或 certificate")

    requested_end_dt = resolve_credential_target_end_dt(lifetime_preset, custom_end_date)
    candidates = _build_policy_fallback_candidates(requested_end_dt, auto_fallback_policy)

    tag = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    clean_display = re.sub(r"[\x00-\x1f\x7f]+", "", (display_name or "").strip())[:60] or f"O365Mgr-{tag}"

    creds, org_name = get_org_credentials(org_id)
    app_obj, _claims, _role_set = await _fetch_entra_application_for_org(creds)
    token_refreshed = False
    if not (_role_set & _APP_CRED_WRITE_ROLES):
        app_obj, _claims, _role_set = await _fetch_entra_application_for_org(creds, force_refresh_token=True)
        token_refreshed = True
    app_object_id = str(app_obj["id"]).strip()
    safe_app_obj_id = encode_graph_ref(app_object_id, "Application Object ID")
    now = datetime.now(timezone.utc)

    issued_key_id: str = ""
    issued_hint: Optional[str] = None
    issued_secret_text: Optional[str] = None
    issued_cert_bundle: Optional[Dict[str, Any]] = None
    effective_end_dt: Optional[datetime] = None
    policy_fallback_applied = False
    policy_rejection_detail: Optional[str] = None

    if cred_mode == "secret":
        last_exc: Optional[Exception] = None
        for idx, cand_dt in enumerate(candidates):
            try:
                add_resp, token_refreshed = await _request_app_write_with_fresh_token(
                    creds,
                    "POST",
                    f"/applications/{safe_app_obj_id}/addPassword",
                    json_body={
                        "passwordCredential": {
                            "displayName": clean_display,
                            "endDateTime": to_utc_iso(cand_dt),
                        }
                    },
                    already_refreshed=token_refreshed,
                )
                if not isinstance(add_resp, dict) or not add_resp.get("secretText"):
                    raise ValueError("Microsoft Graph addPassword 未返回有效的 secretText")
                issued_secret_text = str(add_resp["secretText"])
                issued_key_id = str(add_resp.get("keyId") or "")
                issued_hint = str(add_resp.get("hint") or "")
                effective_end_dt = _parse_iso_dt(add_resp.get("endDateTime")) or cand_dt
                if idx > 0:
                    policy_fallback_applied = True
                break
            except GraphAPIError as exc:
                if exc.status_code == 403:
                    raise PermissionError(
                        "当前应用缺少自管写入权限 (HTTP 403)：请在当前弹窗点击「在线设备码一键授权」，或运行最新本地初始化脚本授予 "
                        "Application.ReadWrite.OwnedBy 应用权限并将该企业应用添加为自身应用注册的 Owner（所有者）。"
                    ) from exc
                last_exc = exc
                if exc.status_code == 400 and idx < len(candidates) - 1:
                    if policy_rejection_detail is None:
                        policy_rejection_detail = exc.message
                    continue
                raise ValueError(f"签发客户端密钥被 Entra 拒绝：{exc.message}") from exc
        if not issued_secret_text or effective_end_dt is None:
            raise ValueError(f"签发客户端密钥失败：{last_exc}")

        if prune_expired:
            for pc in app_obj.get("passwordCredentials") or []:
                if not isinstance(pc, dict):
                    continue
                old_kid = str(pc.get("keyId") or "").strip()
                old_end = _parse_iso_dt(pc.get("endDateTime"))
                if old_kid and old_kid != issued_key_id and old_end is not None and old_end < now:
                    try:
                        await graph_client.request(
                            creds,
                            "POST",
                            f"/applications/{safe_app_obj_id}/removePassword",
                            json_body={"keyId": old_kid},
                        )
                    except Exception:
                        pass
    else:
        existing_kcs = [kc for kc in (app_obj.get("keyCredentials") or []) if isinstance(kc, dict)]
        if prune_expired:
            kept_kcs = [
                kc for kc in existing_kcs if (_parse_iso_dt(kc.get("endDateTime")) or datetime.max.replace(tzinfo=timezone.utc)) >= now
            ]
        else:
            kept_kcs = existing_kcs

        last_exc = None
        for idx, cand_dt in enumerate(candidates):
            bundle = generate_self_signed_certificate(
                common_name=f"O365Mgr-{org_name}"[:60],
                expires_at=cand_dt,
            )
            key_b64 = re.sub(r"-----.*?-----|\s+", "", bundle["cert_pem"])
            new_kc = {
                "type": "AsymmetricX509Cert",
                "usage": "Verify",
                "displayName": clean_display,
                "key": key_b64,
            }
            try:
                _patch_resp, token_refreshed = await _request_app_write_with_fresh_token(
                    creds,
                    "PATCH",
                    f"/applications/{safe_app_obj_id}",
                    json_body={"keyCredentials": kept_kcs + [new_kc]},
                    already_refreshed=token_refreshed,
                )
                issued_cert_bundle = bundle
                effective_end_dt = bundle["expires_at"]
                issued_key_id = bundle["thumbprint"]
                if idx > 0:
                    policy_fallback_applied = True
                break
            except GraphAPIError as exc:
                if exc.status_code == 403:
                    raise PermissionError(
                        "当前应用缺少自管写入权限 (HTTP 403)：请在当前弹窗点击「在线设备码一键授权」，或运行最新本地初始化脚本授予 "
                        "Application.ReadWrite.OwnedBy 应用权限并将该企业应用添加为自身应用注册的 Owner（所有者）。"
                    ) from exc
                last_exc = exc
                if exc.status_code == 400 and idx < len(candidates) - 1:
                    if policy_rejection_detail is None:
                        policy_rejection_detail = exc.message
                    continue
                raise ValueError(f"上传长效 X.509 证书被 Entra 拒绝：{exc.message}") from exc
        if not issued_cert_bundle or effective_end_dt is None:
            raise ValueError(f"签发并上传 X.509 证书失败：{last_exc}")

    # Verify newly issued credential against Entra STS token endpoint (tolerant of brief replication delay)
    token_verified = False
    probe_id = f"probe:{uuid.uuid4()}"
    probe_creds = GraphCredentials(
        org_id=probe_id,
        cloud_env=creds.cloud_env,
        tenant_id=creds.tenant_id,
        client_id=creds.client_id,
        client_secret=issued_secret_text or "",
        auth_type=cred_mode,
        cert_pem=issued_cert_bundle["cert_pem"] if issued_cert_bundle else None,
        cert_private_key=issued_cert_bundle["private_key_pem"] if issued_cert_bundle else None,
        cert_thumbprint=issued_cert_bundle["thumbprint"] if issued_cert_bundle else None,
    )
    try:
        for attempt in range(3):
            try:
                tok = await graph_client.get_access_token(probe_creds, force_refresh=True)
                if tok:
                    token_verified = True
                    break
            except Exception:
                if attempt < 2:
                    await asyncio.sleep(0.8)
    finally:
        graph_client.invalidate_org_token(probe_id)

    org_serialized: Optional[Dict[str, Any]] = None
    if auto_apply:
        with db_session() as db:
            warn_days = get_secret_warning_days(db)
            org = db.get(Organization, org_id)
            if not org:
                raise ValueError("未找到指定组织")
            if cred_mode == "secret" and issued_secret_text:
                org.auth_type = "secret"
                org.client_secret_enc = cipher.encrypt(issued_secret_text)
            elif cred_mode == "certificate" and issued_cert_bundle:
                org.auth_type = "certificate"
                org.cert_pem = issued_cert_bundle["cert_pem"]
                org.cert_private_key_enc = cipher.encrypt(issued_cert_bundle["private_key_pem"])
                org.cert_thumbprint = issued_cert_bundle["thumbprint"]
            org.secret_expires_at = effective_end_dt
            org.updated_at = utcnow()
            if token_verified:
                org.api_status = "ok"
                org.api_last_error = None
                org.api_checked_at = utcnow()
            snap = db.get(OrganizationSnapshot, org_id)
            if snap is not None:
                snap.config_version = config_version(org)
            db.flush()
            org_serialized = serialize_org(
                org,
                secret_warn_days=warn_days,
                default_domain=snap.default_domain if snap else None,
            )
        graph_client.invalidate_org_token(org_id)
        invalidate_org_cache(org_id)

    refreshed = await list_org_app_credentials(org_id)
    return {
        "ok": True,
        "credential_type": cred_mode,
        "display_name": clean_display,
        "key_id": issued_key_id,
        "hint": issued_hint,
        "cert_thumbprint": issued_cert_bundle["thumbprint"] if issued_cert_bundle else None,
        "requested_end_date_time": to_utc_iso(requested_end_dt),
        "effective_end_date_time": to_utc_iso(effective_end_dt),
        "policy_fallback_applied": policy_fallback_applied,
        "policy_rejection_detail": policy_rejection_detail,
        "token_verified": token_verified,
        "auto_applied": auto_apply,
        "secret_text_once": issued_secret_text if (cred_mode == "secret" and include_secret_once) else None,
        "organization": org_serialized,
        "inventory": refreshed,
    }


async def delete_org_app_credential(
    org_id: str,
    credential_type: str,
    key_id: str,
) -> Dict[str, Any]:
    """Safely remove an unused or expired passwordCredential / keyCredential from Entra ID."""
    cred_mode = (credential_type or "").strip().lower()
    clean_kid = (key_id or "").strip()
    if cred_mode not in ("secret", "certificate") or not clean_kid:
        raise ValueError("请指定有效的凭证类型与 key_id")

    creds, _org_name = get_org_credentials(org_id)
    app_obj, _claims, _role_set = await _fetch_entra_application_for_org(creds)
    token_refreshed = False
    if not (_role_set & _APP_CRED_WRITE_ROLES):
        app_obj, _claims, _role_set = await _fetch_entra_application_for_org(creds, force_refresh_token=True)
        token_refreshed = True
    app_object_id = str(app_obj["id"]).strip()
    safe_app_obj_id = encode_graph_ref(app_object_id, "Application Object ID")
    now = datetime.now(timezone.utc)

    if cred_mode == "secret":
        pcs = [pc for pc in (app_obj.get("passwordCredentials") or []) if isinstance(pc, dict)]
        target = next((pc for pc in pcs if str(pc.get("keyId") or "").strip().lower() == clean_kid.lower()), None)
        if not target:
            raise LookupError("未在云端找到指定 keyId 的客户端密钥")
        active_remaining = [
            pc
            for pc in pcs
            if str(pc.get("keyId") or "").strip().lower() != clean_kid.lower()
            and ((_parse_iso_dt(pc.get("endDateTime")) or now) > now)
        ]
        if creds.auth_type == "secret" and not active_remaining:
            raise ValueError("安全保护：不能删除当前面板唯一有效的客户端密钥，请先签发并切换至新密钥或 X.509 证书后再移除旧密钥")
        target_end = _parse_iso_dt(target.get("endDateTime"))
        target_hint = str(target.get("hint") or "")
        if (
            creds.auth_type == "secret"
            and (target_end is None or target_end > now)
            and target_hint
            and creds.client_secret.startswith(target_hint)
        ):
            other_matching = [
                pc
                for pc in active_remaining
                if str(pc.get("hint") or "") and creds.client_secret.startswith(str(pc.get("hint") or ""))
            ]
            if not other_matching:
                raise ValueError("安全保护：该密钥前缀与当前面板正在使用的活跃密钥匹配，请先签发并切换至新凭证后再移除旧密钥")
        try:
            await _request_app_write_with_fresh_token(
                creds,
                "POST",
                f"/applications/{safe_app_obj_id}/removePassword",
                json_body={"keyId": target.get("keyId")},
                already_refreshed=token_refreshed,
            )
        except GraphAPIError as exc:
            if exc.status_code == 403:
                raise PermissionError("当前应用缺少移除云端密钥权限 (HTTP 403)") from exc
            raise ValueError(f"移除客户端密钥失败：{exc.message}") from exc
    else:
        kcs = [kc for kc in (app_obj.get("keyCredentials") or []) if isinstance(kc, dict)]
        target = next((kc for kc in kcs if str(kc.get("keyId") or "").strip().lower() == clean_kid.lower()), None)
        if not target:
            raise LookupError("未在云端找到指定 keyId 的公钥证书")
        target_thumb = _decode_thumbprint_from_b64(target.get("customKeyIdentifier"))
        if creds.auth_type == "certificate" and creds.cert_thumbprint and target_thumb == creds.cert_thumbprint.upper():
            raise ValueError("安全保护：不能删除当前面板正在使用的活跃 X.509 证书，请先签发并切换至新凭证后再移除旧证书")
        remaining_kcs = [kc for kc in kcs if str(kc.get("keyId") or "").strip().lower() != clean_kid.lower()]
        try:
            await _request_app_write_with_fresh_token(
                creds,
                "PATCH",
                f"/applications/{safe_app_obj_id}",
                json_body={"keyCredentials": remaining_kcs},
                already_refreshed=token_refreshed,
            )
        except GraphAPIError as exc:
            if exc.status_code == 403:
                raise PermissionError("当前应用缺少更新云端证书权限 (HTTP 403)") from exc
            raise ValueError(f"移除公钥证书失败：{exc.message}") from exc

    return await list_org_app_credentials(org_id)


async def check_all_organizations_permissions() -> Dict[str, Any]:
    return await asyncio.shield(start_scan("permissions").task)


def org_csv_template() -> str:
    return "name,cloud_env,client_id,tenant_id,client_secret,notes,secret_expires_at,auth_type,cert_pem,cert_private_key\n"


def _insert_org_records(db: Session, records: List[Dict[str, Any]], preview: bool = False) -> Dict[str, Any]:
    added = 0
    names = []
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
        names.append(name)
        existing_names.add(name)
        existing_apis[api_key] = name
        existing_tenants[tenant_key] = name
        added += 1

    if preview:
        db.rollback()
        return {"added": added, "errors": errors, "names": names}
    if added > 0:
        db.commit()
    return {"added": added, "errors": errors, "names": names}


def import_orgs_csv(db: Session, raw_bytes: bytes, preview: bool = False) -> Dict[str, Any]:
    """Import organizations from legacy 4-column CSV or new 6/7/10-column CSV."""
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
    return _insert_org_records(db, records, preview)


def import_orgs_json(db: Session, raw_bytes: bytes, preview: bool = False) -> Dict[str, Any]:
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
    return _insert_org_records(db, records, preview)


def import_orgs_file(db: Session, raw_bytes: bytes, filename: str = "", preview: bool = False) -> Dict[str, Any]:
    """Auto-detect JSON (legacy config.json / array) vs CSV and import organizations."""
    fn = (filename or "").strip().lower()
    head = raw_bytes.lstrip(b"\xef\xbb\xbf").lstrip()[:1]
    if fn.endswith(".json") or head in (b"{", b"["):
        return import_orgs_json(db, raw_bytes, preview)
    return import_orgs_csv(db, raw_bytes, preview)


def export_inventory(db: Session, fmt: str) -> str:
    fields = ["name", "cloud_env", "client_id", "tenant_id", "notes"]
    items = [dict(row) for row in db.execute(select(*(getattr(Organization, col) for col in fields))
                                           .order_by(Organization.name)).mappings()]
    if fmt == "json":
        return json.dumps(items, ensure_ascii=False, indent=2)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(fields)
    for row in items:
        writer.writerow([sanitize_spreadsheet_cell(row[col] or "") for col in fields])
    return "\ufeff" + buf.getvalue()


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


SERVICE_PLAN_LABELS: Dict[str, str] = {
    "EXCHANGE_S_ENTERPRISE": "Exchange Online (计划 2)",
    "EXCHANGE_S_STANDARD": "Exchange Online (计划 1)",
    "EXCHANGE_S_DESKLESS": "Exchange Online Kiosk",
    "EXCHANGE_S_FOUNDATION": "Exchange Online 基础版",
    "OFFICESUBSCRIPTION": "Microsoft 365 桌面应用",
    "SHAREPOINTENTERPRISE": "SharePoint Online & OneDrive (计划 2)",
    "SHAREPOINTSTANDARD": "SharePoint Online & OneDrive (计划 1)",
    "SHAREPOINTWAC": "Office 网页版 (Web Apps)",
    "TEAMS1": "Microsoft Teams",
    "MCOSTANDARD": "Teams 商务语音 / Skype",
    "MCOMEETADV": "Teams 音频会议",
    "MCOPSTN1": "Teams 国内通话计划",
    "COPILOT_M365": "Microsoft 365 Copilot",
    "AAD_PREMIUM_P2": "Microsoft Entra ID P2",
    "AAD_PREMIUM": "Microsoft Entra ID P1",
    "INTUNE_A": "Microsoft Intune",
    "RMS_S_ENTERPRISE": "Azure 信息保护 (AIP)",
    "WINDEFATP": "Defender for Endpoint P2",
    "DEFENDER_ENDPOINT_P1": "Defender for Endpoint P1",
    "POWER_BI_PRO": "Power BI Pro",
    "POWER_BI_STANDARD": "Power BI (免费版)",
    "FLOW_O365_P2": "Power Automate (O365 P2)",
    "FLOW_O365_P3": "Power Automate (O365 P3)",
    "POWERAPPS_O365_P2": "Power Apps (O365 P2)",
    "POWERAPPS_O365_P3": "Power Apps (O365 P3)",
    "PROJECTWORKMANAGEMENT": "Microsoft Planner",
    "FORMS_PLAN_E5": "Microsoft Forms (E5)",
    "FORMS_PLAN_E3": "Microsoft Forms (E3)",
    "FORMS_PLAN_E1": "Microsoft Forms (E1)",
    "WHITEBOARD_PLAN3": "Microsoft Whiteboard (计划 3)",
    "WHITEBOARD_PLAN2": "Microsoft Whiteboard (计划 2)",
    "WHITEBOARD_PLAN1": "Microsoft Whiteboard (计划 1)",
    "BPOS_S_TODO_3": "Microsoft To Do (计划 3)",
    "BPOS_S_TODO_2": "Microsoft To Do (计划 2)",
    "BPOS_S_TODO_1": "Microsoft To Do (计划 1)",
    "STREAM_O365_E5": "Microsoft Stream (E5)",
    "STREAM_O365_E3": "Microsoft Stream (E3)",
    "YAMMER_ENTERPRISE": "Viva Engage (Yammer 企业版)",
    "YAMMER_EDU": "Viva Engage (教育版)",
    "VIVA_LEARNING_SEEDED": "Microsoft Viva Learning",
    "MYANALYTICS_P2": "Viva Insights (MyAnalytics)",
    "MICROSOFT_LOOP": "Microsoft Loop",
    "SWAY": "Microsoft Sway",
}

_SERVICE_PLAN_PRIORITY: Dict[str, int] = {k: idx for idx, k in enumerate(SERVICE_PLAN_LABELS.keys())}


def _extract_sku_service_plans(sku: Dict[str, Any]) -> List[Dict[str, Any]]:
    raw_plans = sku.get("servicePlans")
    if not isinstance(raw_plans, list) or not raw_plans:
        return []
    candidates: List[Tuple[int, int, str, Dict[str, Any]]] = []
    for sp in raw_plans:
        if not isinstance(sp, dict):
            continue
        sp_name = str(sp.get("servicePlanName") or "").strip()
        if not sp_name:
            continue
        sp_id = str(sp.get("servicePlanId") or "").strip()
        applies_to = str(sp.get("appliesTo") or "User").strip() or "User"
        upper_name = sp_name.upper()
        mapped = SERVICE_PLAN_LABELS.get(upper_name)
        label = mapped or sp_name.replace("_", " ").title()
        tier = 0 if mapped else 1
        prio = _SERVICE_PLAN_PRIORITY.get(upper_name, 999)
        candidates.append(
            (
                tier,
                prio,
                sp_name,
                {
                    "id": sp_id,
                    "name": sp_name,
                    "label": label,
                    "status": str(sp.get("provisioningStatus") or "Success"),
                    "applies_to": applies_to,
                    "can_toggle": bool(sp_id) and applies_to.lower() == "user",
                },
            )
        )
    candidates.sort(key=lambda x: (x[0], x[1], x[2]))
    return [c[3] for c in candidates]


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
                "service_plans": _extract_sku_service_plans(sku),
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
                    "authentication_type": str(d.get("authenticationType") or "Managed"),
                    "supported_services": [str(s) for s in (d.get("supportedServices") or []) if s],
                }
            )
            if is_verified and is_default:
                default_domain = domain_id

        if not default_domain:
            for d in domains:
                if d["is_verified"] and not d["id"].endswith(".onmicrosoft.com") and not d["id"].endswith(".onmschina.cn"):
                    default_domain = d["id"]
                    break
        if not default_domain:
            for d in domains:
                if d["is_verified"]:
                    default_domain = d["id"]
                    break
        return {"domains": domains, "default_domain": default_domain}

    return await get_or_load_async(org_cache, cache_key, 600.0, _load, force_refresh=force_refresh)


async def get_subscribed(creds, force_refresh=False):
    return await get_or_load_async(
        org_cache, f"{creds.org_id}:subscribed", 300,
        lambda: graph_client.get_all_pages(creds, "/subscribedSkus"), force_refresh=force_refresh,
    )


async def get_org_skus(org_id: str, force_refresh: bool = False) -> List[Dict[str, Any]]:
    cache_key = f"{org_id}:skus"

    async def _load() -> List[Dict[str, Any]]:
        creds, _ = get_org_credentials(org_id)
        skus_task = get_subscribed(creds, force_refresh)
        subs_task = get_or_load_async(
            org_cache, f"{org_id}:subscriptions", 600,
            lambda: graph_client.get_all_pages(creds, "/directory/subscriptions"), force_refresh=force_refresh,
        )
        skus_raw, subs_raw = await asyncio.gather(skus_task, subs_task, return_exceptions=True)

        if isinstance(skus_raw, Exception):
            raise skus_raw
        subs_list = subs_raw if isinstance(subs_raw, list) else []

        with db_session() as db:
            sku_map = get_sku_map(db)
            alert_cfg = get_alert_settings(db)
        enriched = enrich_skus_with_alerts(skus_raw, subs_list, sku_map, alert_cfg)
        if not isinstance(subs_raw, list):
            for item in enriched:
                item["renewal_unknown"] = True
        return enriched

    return await get_or_load_async(org_cache, cache_key, 300.0, _load, force_refresh=force_refresh)


_SUMMARY_COUNTED_ROLES = {"Global Administrator", "Privileged Role Administrator"}


def _build_security_posture(
    *,
    privilege_mode: Optional[str],
    perm_status: Optional[str],
    auth_type: str,
    secret_expires_at: Optional[datetime],
    secret_warn_days: int,
    global_admin_count: Optional[int],
    ga_members: Optional[List[Dict[str, Any]]],
    directory_quota: Optional[Dict[str, Any]],
    licenses: List[Dict[str, Any]],
    alerts_count: int,
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    checks: List[Dict[str, Any]] = []

    # 1. Least privilege app governance
    if privilege_mode == "least_privilege":
        lp_status, lp_pts, lp_detail = "pass", 20, "已采用最小权限模式（未授予高危角色任免或全目录写权限）"
    elif privilege_mode == "full_admin":
        lp_status, lp_pts, lp_detail = "warn", 12, "应用持有高特权角色或全目录写权限，建议收敛至最小权限模式"
    elif privilege_mode in ("partial", "error") or perm_status in ("partial", "error"):
        lp_status, lp_pts, lp_detail = "fail", 5, "应用授权不完整或权限检测异常，请运行权限检测修复"
    else:
        lp_status, lp_pts, lp_detail = "unknown", 14, "尚未执行应用权限健康检测，建议前往组织列表执行权限检测"
    checks.append(
        {
            "key": "least_privilege",
            "label": "应用最小权限治理",
            "status": lp_status,
            "detail": lp_detail,
            "score": lp_pts,
            "max_score": 20,
        }
    )

    # 2. Credential hygiene (X.509 certificate vs client secret & expiration)
    days_rem: Optional[int] = None
    if secret_expires_at is not None:
        exp_dt = secret_expires_at if secret_expires_at.tzinfo else secret_expires_at.replace(tzinfo=timezone.utc)
        days_rem = (exp_dt - now).days

    norm_auth = (auth_type or "secret").strip().lower()
    if days_rem is not None and days_rem < 0:
        ch_status, ch_pts, ch_detail = "fail", 0, "应用凭据已过期，请立即轮换密钥或 X.509 证书"
    elif days_rem is not None and days_rem <= secret_warn_days:
        ch_status, ch_pts, ch_detail = "warn", 8, f"应用凭据将在 {days_rem} 天内到期，请及时轮换"
    elif norm_auth == "certificate":
        suffix = f"（剩余 {days_rem} 天）" if days_rem is not None else ""
        ch_status, ch_pts, ch_detail = "pass", 20, f"已启用高安全 X.509 非对称证书认证{suffix}"
    elif days_rem is not None:
        ch_status, ch_pts, ch_detail = "pass", 18, f"客户端密钥在有效期内（剩余 {days_rem} 天），推荐升级 X.509 证书"
    else:
        ch_status, ch_pts, ch_detail = "warn", 12, "使用客户端密钥且未登记到期时间，建议运行权限检测同步到期日或切换 X.509 证书"
    checks.append(
        {
            "key": "credential_hygiene",
            "label": "应用凭据与证书健康",
            "status": ch_status,
            "detail": ch_detail,
            "score": ch_pts,
            "max_score": 20,
        }
    )

    # 3. Global Administrator count (Microsoft recommended 2-4)
    if global_admin_count is None:
        ga_status, ga_pts, ga_detail = "unknown", 12, "未能读取全局管理员数量，请核查角色读取权限"
    elif global_admin_count == 0:
        ga_status, ga_pts, ga_detail = "fail", 0, "未检测到活跃的全局管理员，目录存在管理失控风险"
    elif 2 <= global_admin_count <= 4:
        ga_status, ga_pts, ga_detail = "pass", 20, f"全局管理员数量为 {global_admin_count} 人，符合微软推荐的 2–4 人最佳实践"
    elif global_admin_count == 1:
        ga_status, ga_pts, ga_detail = "warn", 10, "仅有 1 名全局管理员，存在单点故障锁定风险（建议配置 2–4 人）"
    else:
        ga_status, ga_pts, ga_detail = "warn", 10, f"全局管理员达 {global_admin_count} 人，特权面过大（建议收敛至 2–4 人）"
    checks.append(
        {
            "key": "global_admin_count",
            "label": "全局管理员冗余与收敛",
            "status": ga_status,
            "detail": ga_detail,
            "score": ga_pts,
            "max_score": 20,
        }
    )

    # 4. Cloud-native emergency / break-glass Global Administrator (.onmicrosoft.com / .onmschina.cn)
    if global_admin_count is None or ga_members is None:
        cn_status, cn_pts, cn_detail = "unknown", 14, "未能核实全局管理员 UPN 域名类型"
    elif global_admin_count == 0:
        cn_status, cn_pts, cn_detail = "fail", 0, "未检测到可用的云原生全局管理员账号"
    else:
        has_upn_field = any(isinstance(m, dict) and bool(m.get("userPrincipalName")) for m in ga_members)
        if not has_upn_field:
            cn_status, cn_pts, cn_detail = "unknown", 14, "未能核实全局管理员 UPN 域名类型"
        else:
            cloud_native_count = 0
            for m in ga_members:
                if not isinstance(m, dict) or m.get("accountEnabled") is False:
                    continue
                upn = str(m.get("userPrincipalName") or "").strip().lower()
                if upn and "#ext#" not in upn and (upn.endswith(".onmicrosoft.com") or upn.endswith(".onmschina.cn")):
                    cloud_native_count += 1
            if cloud_native_count >= 1:
                cn_status, cn_pts, cn_detail = (
                    "pass",
                    20,
                    f"已保留 {cloud_native_count} 个启用的云原生 (.onmicrosoft.com/.onmschina.cn) 全局管理员账号",
                )
            else:
                cn_status, cn_pts, cn_detail = (
                    "warn",
                    8,
                    "未发现启用的云原生 (.onmicrosoft.com/.onmschina.cn) 全局管理员，建议预留应急防锁死账号",
                )
    checks.append(
        {
            "key": "cloud_native_admin",
            "label": "云原生应急管理员账号",
            "status": cn_status,
            "detail": cn_detail,
            "score": cn_pts,
            "max_score": 20,
        }
    )

    # 5. Directory quota & core subscriptions health
    quota_pct = float(directory_quota["usage_percent"]) if isinstance(directory_quota, dict) and "usage_percent" in directory_quota else None
    critical_skus = [
        lic
        for lic in licenses
        if not lic.get("is_free_or_viral") and lic.get("capability_status") in ("Suspended", "LockedOut", "Expired")
    ]
    if (quota_pct is not None and quota_pct >= 95.0) or critical_skus:
        qs_status, qs_pts, qs_detail = "fail", 5, "存在已停用/过期订阅或目录对象配额即将耗尽，请立即核查"
    elif (quota_pct is not None and quota_pct >= 80.0) or alerts_count > 0:
        qs_status, qs_pts, qs_detail = "warn", 12, f"存在 {alerts_count} 项订阅预警或目录配额占用较高，请关注席位与续期"
    else:
        q_suffix = f"，目录配额已用 {quota_pct}%" if quota_pct is not None else ""
        qs_status, qs_pts, qs_detail = "pass", 20, f"核心订阅状态正常{q_suffix}"
    checks.append(
        {
            "key": "quota_and_subscriptions",
            "label": "目录配额与订阅健康",
            "status": qs_status,
            "detail": qs_detail,
            "score": qs_pts,
            "max_score": 20,
        }
    )

    score = max(0, min(100, sum(c["score"] for c in checks)))
    if score >= 85:
        grade, grade_label = "excellent", "优秀"
    elif score >= 70:
        grade, grade_label = "good", "良好"
    elif score >= 50:
        grade, grade_label = "warning", "需关注"
    else:
        grade, grade_label = "critical", "高危"

    return {
        "score": score,
        "grade": grade,
        "grade_label": grade_label,
        "passed_count": sum(1 for c in checks if c["status"] == "pass"),
        "warning_count": sum(1 for c in checks if c["status"] == "warn"),
        "failed_count": sum(1 for c in checks if c["status"] == "fail"),
        "unknown_count": sum(1 for c in checks if c["status"] == "unknown"),
        "checks": checks,
    }


async def get_tenant_summary(org_id: str, force_refresh: bool = False, *, background=False) -> Dict[str, Any]:
    cache_key = f"{org_id}:summary"
    retry_key = f"{org_id}:inventory_backoff"
    if background and not force_refresh and org_cache.get(retry_key):
        raise GraphAPIError("上次更新未成功，请稍后刷新概况")
    pending: Dict[str, Any] = {}

    def failed(exc):
        creds = pending.get("creds")
        if not creds or not isinstance(exc, GraphAPIError):
            return
        # Back off repeated automatic reads, but let a manual check recover immediately
        # when credentials or permissions have been corrected. Graph keeps its own gate.
        delay = max(60, graph_client.cooldown(creds))
        with db_session() as db:
            org = db.get(Organization, org_id)
            if not org or config_version(org) != creds.config_version:
                return
            mark_unavailable(db, org, utcnow() + timedelta(seconds=min(delay, 86400)))
        org_cache.delete(cache_key)
        org_cache.set(retry_key, True, ttl_seconds=delay)

    def publish():
        result = pending["result"]
        with db_session() as db:
            warn_days = get_secret_warning_days(db)
            org = db.get(Organization, org_id)
            if not org or config_version(org) != pending["version"]:
                raise ValueError("组织配置已变化，请刷新")
            org.api_status = "ok"
            org.api_last_error = None
            org.api_latency_ms = pending["latency"]
            org.api_checked_at = utcnow()
            if result["total_users"] is not None:
                org.cached_total_users = result["total_users"]
            org.cached_alerts_count = result["alerts_count"]
            result["overview"] = save_snapshot(db, org, result)
            db.flush()
            result["organization"] = serialize_org(
                org,
                secret_warn_days=warn_days,
                default_domain=result["overview"].get("default_domain"),
            )
        org_cache.delete(retry_key)
        if "activated" in pending:
            org_cache.set(f"{org_id}:activated_roles", pending["activated"], ttl_seconds=300.0)
        if result["country_code"]:
            org_cache.set(f"{org_id}:country_code", result["country_code"], ttl_seconds=3600.0)

    async def _load() -> Dict[str, Any]:
        creds, org_name = get_org_credentials(org_id)
        pending["creds"] = creds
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
                    creds,
                    "GET",
                    "/organization",
                    params={"$select": "displayName,countryLetterCode,verifiedDomains,directorySizeQuota"},
                ),
                {},
            ),
            _safe(
                graph_client.request(creds, "GET", "/users/$count", extra_headers={"ConsistencyLevel": "eventual"}),
                None,
            ),
            _safe(graph_client.get_all_pages(creds, "/directoryRoles"), None),
            return_exceptions=True,
        )
        if isinstance(licenses, BaseException):
            raise licenses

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
            pending["activated"] = activated_cached

        role_summary: List[Dict[str, Any]] = []
        global_admin_count: Optional[int] = 0
        privileged_admin_count: Optional[int] = 0
        ga_members: Optional[List[Dict[str, Any]]] = []
        sem = asyncio.Semaphore(4)

        async def _count_role(role: Dict[str, Any]) -> Dict[str, Any]:
            nonlocal ga_members
            rid = role.get("id")
            rname = role.get("displayName") or ""
            if rname not in _SUMMARY_COUNTED_ROLES or not rid:
                return {
                    "id": rid,
                    "display_name": rname,
                    "role_template_id": role.get("roleTemplateId"),
                    "member_count": None,
                }
            safe_rid = encode_graph_ref(str(rid), "角色 ID")
            select_param = "id,userPrincipalName,accountEnabled" if rname == "Global Administrator" else "id"
            async with sem:
                members = await _safe(
                    graph_client.get_all_pages(
                        creds, f"/directoryRoles/{safe_rid}/members", params={"$select": select_param}
                    ),
                    None,
                )
            if rname == "Global Administrator":
                ga_members = members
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
            ga_members = None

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

        country_code = ""
        tenant_display_name = org_name
        directory_quota: Optional[Dict[str, Any]] = None
        if isinstance(org_info, dict) and org_info.get("value"):
            org_rec = org_info["value"][0]
            raw_cc = org_rec.get("countryLetterCode")
            if raw_cc and isinstance(raw_cc, str) and len(raw_cc.strip()) == 2:
                country_code = raw_cc.strip().upper()
            tenant_display_name = org_rec.get("displayName") or org_name
            raw_quota = org_rec.get("directorySizeQuota")
            if isinstance(raw_quota, dict):
                try:
                    total_q = int(raw_quota.get("total") or 0)
                    used_q = max(0, int(raw_quota.get("used") or 0))
                    if total_q > 0:
                        directory_quota = {
                            "used": used_q,
                            "total": total_q,
                            "usage_percent": round((used_q / total_q) * 100, 1),
                        }
                except (TypeError, ValueError):
                    directory_quota = None

        verified_domains = [
            {
                "id": d.get("id"),
                "is_default": bool(d.get("is_default")),
                "is_initial": bool(d.get("is_initial")),
                "authentication_type": str(
                    d.get("authentication_type") or d.get("authenticationType") or "Managed"
                ),
                "supported_services": [
                    str(s)
                    for s in (
                        d.get("supported_services")
                        if "supported_services" in d
                        else (d.get("supportedServices") or [])
                    )
                    if s
                ],
            }
            for d in (domains_payload or {}).get("domains", [])
            if d.get("is_verified") and d.get("id")
        ]

        with db_session() as db:
            alert_cfg = get_alert_settings(db)
            org_row = db.get(Organization, org_id)
            org_priv_mode = org_row.privilege_mode if org_row else None
            org_perm_status = (org_row.perm_status or org_row.permission_status) if org_row else None
            org_auth_type = (org_row.auth_type or "secret") if org_row else "secret"
            org_secret_exp = org_row.secret_expires_at if org_row else None

        incomplete = []
        if roles_unknown:
            incomplete.append("角色")
        if total_users is None:
            incomplete.append("用户数")
        if not verified_domains:
            incomplete.append("域名")
        if not country_code:
            incomplete.append("地区")
        if any(s.get("renewal_unknown") for s in licenses):
            incomplete.append("续期")
        alerts_count = sum(len(l["alerts"]) for l in licenses)

        security_posture = _build_security_posture(
            privilege_mode=org_priv_mode,
            perm_status=org_perm_status,
            auth_type=org_auth_type,
            secret_expires_at=org_secret_exp,
            secret_warn_days=alert_cfg.get("secret_expiry_days", 30),
            global_admin_count=global_admin_count,
            ga_members=ga_members,
            directory_quota=directory_quota,
            licenses=licenses,
            alerts_count=alerts_count,
        )

        result = {
            "incomplete": incomplete,
            "tenant_display_name": tenant_display_name,
            "country_code": country_code,
            "directory_quota": directory_quota,
            "security_posture": security_posture,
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
        pending.update(result=result, version=creds.config_version, latency=int((time.monotonic() - start) * 1000))
        return result

    response = await get_or_load_async(
        org_cache, cache_key, 300.0, _load, force_refresh=force_refresh, on_store=publish, on_failure=failed
    )
    if "organization" not in response:
        raise ValueError("组织数据已变化，请刷新查看最新概况")
    return response


# ---------------------------------------------------------------------------
# Domain DNS Configuration & Live DoH Health Diagnostics
# ---------------------------------------------------------------------------

_DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query"
_DNS_TYPE_CODES: Dict[str, int] = {"CNAME": 5, "MX": 15, "TXT": 16, "SRV": 33}


def _norm_dns_token(val: str) -> str:
    s = (val or "").strip()
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        segments = re.findall(r'"([^"]*)"', s)
        s = "".join(segments) if segments else s.strip('"')
    return s.strip().strip('"').rstrip(".").strip().lower()


def _parse_graph_dns_record(rec: Dict[str, Any], dom_id: str, is_verified: bool) -> Optional[Dict[str, Any]]:
    if not isinstance(rec, dict):
        return None
    rtype = str(rec.get("recordType") or "").strip().upper()
    if not rtype:
        odata = str(rec.get("@odata.type") or "").lower()
        if "mxrecord" in odata:
            rtype = "MX"
        elif "txtrecord" in odata:
            rtype = "TXT"
        elif "cnamerecord" in odata:
            rtype = "CNAME"
        elif "srvrecord" in odata:
            rtype = "SRV"
    if rtype not in ("MX", "TXT", "CNAME", "SRV"):
        return None

    raw_label = str(rec.get("label") or dom_id).strip().rstrip(".")
    if raw_label in ("", "@"):
        fqdn = dom_id
    elif not raw_label.lower().endswith(dom_id.lower()) and "." not in raw_label:
        fqdn = f"{raw_label}.{dom_id}"
    else:
        fqdn = raw_label

    if rtype == "SRV":
        srv_service = str(rec.get("service") or "").strip()
        srv_proto = str(rec.get("protocol") or "").strip()
        if srv_service and srv_proto and not fqdn.lower().startswith(f"{srv_service.lower()}."):
            fqdn = f"{srv_service}.{srv_proto}.{fqdn}"

    supported_service = str(rec.get("supportedService") or ("DomainVerification" if not is_verified else "")).strip()
    is_optional = bool(rec.get("isOptional", False))
    try:
        ttl = int(rec.get("ttl") or 3600)
    except (TypeError, ValueError):
        ttl = 3600

    expected_value = ""
    match_meta: Dict[str, Any] = {}
    if rtype == "MX":
        mx_host = str(rec.get("mailExchange") or "").strip().rstrip(".")
        pref = rec.get("preference")
        expected_value = f"{pref} {mx_host}".strip() if pref is not None else mx_host
        match_meta["mx_host"] = mx_host
    elif rtype == "TXT":
        txt_val = str(rec.get("text") or "").strip()
        expected_value = txt_val
        match_meta["text"] = txt_val
    elif rtype == "CNAME":
        cname_val = str(rec.get("canonicalName") or "").strip().rstrip(".")
        expected_value = cname_val
        match_meta["cname"] = cname_val
    elif rtype == "SRV":
        target = str(rec.get("nameTarget") or "").strip().rstrip(".")
        port = rec.get("port")
        prio = rec.get("priority")
        weight = rec.get("weight")
        expected_value = (
            f"{prio if prio is not None else 100} "
            f"{weight if weight is not None else 1} "
            f"{port if port is not None else 443} "
            f"{target}"
        ).strip()
        match_meta["target"] = target
        match_meta["port"] = str(port) if port is not None else ""

    if not expected_value:
        return None

    return {
        "id": str(rec.get("id") or f"{rtype}:{fqdn}"),
        "record_type": rtype,
        "label": fqdn,
        "supported_service": supported_service,
        "is_optional": is_optional,
        "ttl": ttl,
        "expected_value": expected_value,
        "_match_meta": match_meta,
    }


def _evaluate_dns_record_match(rec: Dict[str, Any], doh_ok: bool, live_values: List[str]) -> str:
    if not doh_ok:
        return "skipped"
    if not live_values:
        return "missing"

    rtype = rec["record_type"]
    meta = rec.get("_match_meta") or {}
    norm_live = [_norm_dns_token(v) for v in live_values if v]
    if not norm_live:
        return "missing"

    if rtype == "MX":
        want_mx = _norm_dns_token(meta.get("mx_host") or rec["expected_value"])
        for lv in norm_live:
            parts = lv.split()
            if lv == want_mx or (parts and _norm_dns_token(parts[-1]) == want_mx):
                return "matched"
        return "mismatch"

    if rtype == "CNAME":
        want_cname = _norm_dns_token(meta.get("cname") or rec["expected_value"])
        return "matched" if any(lv == want_cname for lv in norm_live) else "mismatch"

    if rtype == "TXT":
        want_txt = _norm_dns_token(meta.get("text") or rec["expected_value"])
        for lv in norm_live:
            if lv == want_txt:
                return "matched"
            if want_txt.startswith("v=spf1") and lv.startswith("v=spf1"):
                if want_txt in lv:
                    return "matched"
                if "spf.protection.outlook.com" in want_txt and "include:spf.protection.outlook.com" in lv:
                    return "matched"
                if "spf.protection.partner.outlook.cn" in want_txt and "include:spf.protection.partner.outlook.cn" in lv:
                    return "matched"
        return "mismatch"

    if rtype == "SRV":
        want_expected = _norm_dns_token(rec["expected_value"])
        want_target = _norm_dns_token(meta.get("target") or "")
        want_port = str(meta.get("port") or "").strip()
        for lv in norm_live:
            if lv == want_expected:
                return "matched"
            if want_target and lv.endswith(want_target):
                if not want_port or want_port in lv.split():
                    return "matched"
        return "mismatch"

    return "mismatch"


async def get_org_domains_diagnostics(
    org_id: str,
    domain: str = "",
    live_dns: bool = True,
    force_refresh: bool = False,
) -> Dict[str, Any]:
    creds, org_name = get_org_credentials(org_id)
    dom_payload = await get_org_domains(org_id, force_refresh=force_refresh)
    all_domains = list((dom_payload or {}).get("domains") or [])

    clean_domain = (domain or "").strip().lower()
    if clean_domain:
        selected = [d for d in all_domains if str(d.get("id") or "").strip().lower() == clean_domain]
        if not selected:
            raise ValueError(f"未在当前组织中找到域名: {clean_domain}")
    else:
        sorted_domains = sorted(
            all_domains,
            key=lambda d: (
                not bool(d.get("is_default")),
                bool(d.get("is_initial")),
                not bool(d.get("is_verified")),
                str(d.get("id") or "").lower(),
            ),
        )
        selected = sorted_domains[:5]

    graph_sem = asyncio.Semaphore(4)

    async def _fetch_domain_records(d: Dict[str, Any]) -> Tuple[Dict[str, Any], List[Dict[str, Any]], Optional[str]]:
        dom_id = str(d.get("id") or "").strip()
        safe_dom = encode_graph_ref(dom_id, "域名")
        is_verified = bool(d.get("is_verified"))
        endpoint = (
            f"/domains/{safe_dom}/serviceConfigurationRecords"
            if is_verified
            else f"/domains/{safe_dom}/verificationDnsRecords"
        )
        async with graph_sem:
            try:
                raw_recs = await graph_client.get_all_pages(creds, endpoint)
            except GraphAPIError as exc:
                if exc.status_code in (400, 403, 404):
                    return d, [], exc.message
                raise
        parsed: List[Dict[str, Any]] = []
        for r in raw_recs or []:
            p = _parse_graph_dns_record(r, dom_id, is_verified)
            if p is not None:
                parsed.append(p)
        return d, parsed, None

    fetched_domains = await asyncio.gather(*[_fetch_domain_records(d) for d in selected])

    doh_cache: Dict[Tuple[str, str], Tuple[bool, List[str]]] = {}
    if live_dns:
        unique_queries = sorted(
            {
                (rec["label"].lower(), rec["record_type"])
                for _, recs, _ in fetched_domains
                for rec in recs
            }
        )
        if unique_queries:
            dns_sem = asyncio.Semaphore(4)
            try:
                async with httpx.AsyncClient(timeout=2.5) as dns_client:
                    async def _resolve_one(q_name: str, q_type: str) -> None:
                        async with dns_sem:
                            try:
                                resp = await dns_client.get(
                                    _DOH_ENDPOINT,
                                    params={"name": q_name, "type": q_type},
                                    headers={"Accept": "application/dns-json"},
                                )
                                if resp.status_code != 200:
                                    doh_cache[(q_name, q_type)] = (False, [])
                                    return
                                body = resp.json()
                                if not isinstance(body, dict):
                                    doh_cache[(q_name, q_type)] = (False, [])
                                    return
                                want_code = _DNS_TYPE_CODES.get(q_type)
                                vals: List[str] = []
                                for ans in body.get("Answer") or []:
                                    if not isinstance(ans, dict):
                                        continue
                                    ans_type = ans.get("type")
                                    if ans_type is None or ans_type == want_code or str(ans_type).upper() == q_type:
                                        raw_data = str(ans.get("data") or "").strip()
                                        if raw_data:
                                            if raw_data.startswith('"') and raw_data.endswith('"') and len(raw_data) >= 2:
                                                segs = re.findall(r'"([^"]*)"', raw_data)
                                                clean_data = "".join(segs) if segs else raw_data.strip('"')
                                            else:
                                                clean_data = raw_data.rstrip(".")
                                            vals.append(clean_data)
                                doh_cache[(q_name, q_type)] = (True, vals)
                            except Exception:
                                doh_cache[(q_name, q_type)] = (False, [])

                    await asyncio.gather(*[_resolve_one(qn, qt) for qn, qt in unique_queries])
            except Exception:
                pass

    domain_results: List[Dict[str, Any]] = []
    for d, parsed_recs, rec_err in fetched_domains:
        dom_id = str(d.get("id") or "").strip()
        is_verified = bool(d.get("is_verified"))
        out_records: List[Dict[str, Any]] = []
        for rec in parsed_recs:
            if live_dns:
                doh_ok, live_vals = doh_cache.get((rec["label"].lower(), rec["record_type"]), (False, []))
            else:
                doh_ok, live_vals = False, []
            dns_status = _evaluate_dns_record_match(rec, doh_ok, live_vals)
            out_records.append(
                {
                    "id": rec["id"],
                    "record_type": rec["record_type"],
                    "label": rec["label"],
                    "supported_service": rec["supported_service"],
                    "is_optional": rec["is_optional"],
                    "ttl": rec["ttl"],
                    "expected_value": rec["expected_value"],
                    "live_values": live_vals,
                    "dns_status": dns_status,
                }
            )

        if not is_verified:
            health_status = "unverified"
        elif rec_err:
            health_status = "unknown"
        elif not out_records:
            health_status = "healthy" if bool(d.get("is_initial")) else ("unknown" if not live_dns else "healthy")
        else:
            eval_set = [r for r in out_records if not r["is_optional"]] or out_records
            if any(r["dns_status"] in ("missing", "mismatch") for r in eval_set):
                health_status = "warning"
            elif all(r["dns_status"] == "skipped" for r in eval_set):
                health_status = "unknown"
            else:
                health_status = "healthy"

        domain_results.append(
            {
                "id": dom_id,
                "is_verified": is_verified,
                "is_default": bool(d.get("is_default")),
                "is_initial": bool(d.get("is_initial")),
                "authentication_type": str(d.get("authentication_type") or "Managed"),
                "supported_services": list(d.get("supported_services") or []),
                "health_status": health_status,
                "records_error": rec_err,
                "error": rec_err,
                "records_total": len(out_records),
                "matched_count": sum(1 for r in out_records if r["dns_status"] == "matched"),
                "issue_count": sum(1 for r in out_records if r["dns_status"] in ("missing", "mismatch")),
                "records": out_records,
            }
        )

    return {
        "org_id": org_id,
        "org_name": org_name,
        "default_domain": (dom_payload or {}).get("default_domain"),
        "live_dns": bool(live_dns),
        "live_dns_checked": bool(live_dns),
        "checked_at": to_utc_iso(utcnow()),
        "total_domains": len(domain_results),
        "healthy_count": sum(1 for item in domain_results if item["health_status"] == "healthy"),
        "warning_count": sum(1 for item in domain_results if item["health_status"] == "warning"),
        "unverified_count": sum(1 for item in domain_results if item["health_status"] == "unverified"),
        "domains": domain_results,
    }


# ---------------------------------------------------------------------------
# Directory Groups & Group-Based Licensing Explorer
# ---------------------------------------------------------------------------


def _classify_org_group(g: Dict[str, Any]) -> Tuple[str, str, bool]:
    gtypes = {str(t) for t in (g.get("groupTypes") or [])}
    is_dynamic = ("DynamicMembership" in gtypes) or bool(g.get("membershipRule"))
    if "Unified" in gtypes:
        return ("m365", "Microsoft 365 群组", is_dynamic)
    if g.get("mailEnabled") and g.get("securityEnabled"):
        return ("mail_security", "邮件安全组", is_dynamic)
    if g.get("securityEnabled"):
        return ("security", "安全组", is_dynamic)
    return ("distribution", "通讯组", is_dynamic)


async def list_org_groups(org_id: str, search: str = "", force_refresh: bool = False) -> Dict[str, Any]:
    cache_key = f"{org_id}:groups"

    async def _load_all() -> List[Dict[str, Any]]:
        creds, _ = get_org_credentials(org_id)

        async def _safe_skus() -> List[Dict[str, Any]]:
            try:
                return await get_org_skus(org_id, force_refresh=force_refresh)
            except Exception:
                return []

        grp_params = {
            "$select": (
                "id,displayName,description,mail,groupTypes,mailEnabled,"
                "securityEnabled,assignedLicenses,membershipRule,createdDateTime"
            ),
            "$top": "100",
        }

        async def _fetch_groups() -> List[Dict[str, Any]]:
            try:
                return await graph_client.get_all_pages(creds, "/groups", params=grp_params, max_pages=3)
            except GraphAPIError as exc:
                if "目录分页未完成" not in (exc.message or ""):
                    raise
                collected: List[Dict[str, Any]] = []
                next_url: Optional[str] = "/groups"
                cur_params: Optional[Dict[str, Any]] = grp_params
                for _ in range(3):
                    if not next_url:
                        break
                    page_data = await graph_client.request(creds, "GET", next_url, params=cur_params)
                    cur_params = None
                    if not isinstance(page_data, dict) or not isinstance(page_data.get("value"), list):
                        break
                    collected.extend(page_data["value"])
                    nxt = page_data.get("@odata.nextLink")
                    next_url = str(nxt) if nxt else None
                return collected

        raw_groups, skus_list = await asyncio.gather(
            _fetch_groups(),
            _safe_skus(),
        )
        sku_name_by_id = {
            str(s["sku_id"]): str(s.get("product_name") or s["sku_id"])
            for s in (skus_list or [])
            if isinstance(s, dict) and s.get("sku_id")
        }
        sku_part_by_id = {
            str(s["sku_id"]): str(s.get("sku_part_number") or s["sku_id"])
            for s in (skus_list or [])
            if isinstance(s, dict) and s.get("sku_id")
        }

        items: List[Dict[str, Any]] = []
        for g in raw_groups or []:
            if not isinstance(g, dict) or not g.get("id"):
                continue
            gid = str(g["id"])
            gtype, glabel, is_dyn = _classify_org_group(g)
            raw_lics = g.get("assignedLicenses") if isinstance(g.get("assignedLicenses"), list) else []
            licenses: List[Dict[str, Any]] = []
            for lic in raw_lics:
                if not isinstance(lic, dict) or not lic.get("skuId"):
                    continue
                sid = str(lic["skuId"])
                licenses.append(
                    {
                        "sku_id": sid,
                        "sku_part_number": sku_part_by_id.get(sid, sid),
                        "product_name": sku_name_by_id.get(sid, sid),
                        "disabled_plans_count": len(lic.get("disabledPlans") or []),
                    }
                )
            items.append(
                {
                    "id": gid,
                    "display_name": g.get("displayName") or gid,
                    "description": g.get("description") or "",
                    "mail": g.get("mail") or "",
                    "group_type": gtype,
                    "group_type_label": glabel,
                    "mail_enabled": bool(g.get("mailEnabled")),
                    "security_enabled": bool(g.get("securityEnabled")),
                    "is_dynamic": is_dyn,
                    "membership_rule": g.get("membershipRule") or "",
                    "has_licenses": bool(licenses),
                    "licenses": licenses,
                    "created_at": g.get("createdDateTime"),
                }
            )
        items.sort(key=lambda x: (not x["has_licenses"], -len(x["licenses"]), (x["display_name"] or "").lower()))
        return items

    all_items = await get_or_load_async(org_cache, cache_key, 120.0, _load_all, force_refresh=force_refresh)
    q = (search or "").strip().lower()
    if q:
        filtered = [
            it
            for it in all_items
            if q
            in " ".join([
                it["display_name"],
                it["description"],
                it["mail"],
                it["group_type_label"],
                " ".join(lic["product_name"] for lic in it["licenses"]),
            ]).lower()
        ]
    else:
        filtered = list(all_items)

    return {
        "org_id": org_id,
        "total": len(filtered),
        "licensed_groups_count": sum(1 for it in filtered if it["has_licenses"]),
        "dynamic_groups_count": sum(1 for it in filtered if it["is_dynamic"]),
        "items": filtered,
    }
