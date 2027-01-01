import asyncio
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session, defer

from app.core.security import (
    LoginRateLimiter,
    build_content_disposition,
    cipher,
    consume_admin_totp_step,
    generate_self_signed_certificate,
    get_client_ip,
    get_current_admin,
    login_rate_limiter,
    verify_password,
)
from app.db.database import begin_sqlite_tx, get_db
from app.db.models import (
    AdminUser,
    BatchTask,
    Organization,
    OrganizationSnapshot,
    RegistrationCampaign,
    RegistrationHold,
    to_utc_iso,
)
from app.services.audit_service import record_audit
from app.services.fleet import background_org, get_scan, running_scans, start_scan
from app.services.graph_client import GraphAPIError, graph_client
from app.services.org_service import (
    DuplicateTenantWarningError,
    can_org_manage_roles,
    check_all_organizations_permissions,
    check_organization_permissions,
    create_organization,
    delete_org_app_credential,
    delete_organization,
    export_orgs_csv,
    export_orgs_json,
    get_org_certificate_pem,
    get_org_credentials,
    get_org_domains,
    get_org_domains_diagnostics,
    get_org_skus,
    get_secret_warning_days,
    get_tenant_summary,
    import_orgs_file,
    issue_org_app_credential,
    list_org_app_credentials,
    list_org_groups,
    org_csv_template,
    poll_org_device_code_auth,
    resolve_credential_target_end_dt,
    serialize_org,
    start_org_device_code_auth,
    test_all_organizations,
    test_credentials,
    test_organization,
    update_organization,
)
from app.services.overview import list_overview
from app.services.user_service import list_activated_roles, list_directory_roles

router = APIRouter(prefix="/api/orgs", tags=["组织管理"])


class OrgCreateRequest(BaseModel):
    name: str
    cloud_env: str = "global"
    tenant_id: str
    client_id: str
    auth_type: str = "secret"
    client_secret: Optional[str] = None
    cert_pem: Optional[str] = None
    cert_private_key: Optional[str] = None
    notes: str = ""
    secret_expires_at: Optional[str] = None
    allow_duplicate_tenant: bool = False


class OrgUpdateRequest(BaseModel):
    name: Optional[str] = None
    cloud_env: Optional[str] = None
    tenant_id: Optional[str] = None
    client_id: Optional[str] = None
    auth_type: Optional[str] = None
    client_secret: Optional[str] = None
    cert_pem: Optional[str] = None
    cert_private_key: Optional[str] = None
    notes: Optional[str] = None
    secret_expires_at: Optional[str] = None
    allow_duplicate_tenant: bool = False


class GenerateCertificateRequest(BaseModel):
    common_name: str = Field(default="Office365-Manager", max_length=64)
    validity_days: int = Field(default=365, ge=1, le=110000)
    lifetime_preset: Optional[str] = Field(default=None, max_length=32)
    custom_end_date: Optional[str] = Field(default=None, max_length=64)


class IssueAppCredentialRequest(BaseModel):
    credential_type: str = Field(default="secret", max_length=32)
    lifetime_preset: str = Field(default="2099", max_length=32)
    custom_end_date: Optional[str] = Field(default=None, max_length=64)
    display_name: Optional[str] = Field(default=None, max_length=80)
    auto_apply: bool = True
    auto_fallback_policy: bool = True
    prune_expired: bool = False
    reveal_secret_once: bool = False
    password: Optional[str] = Field(default=None, max_length=256)
    totp_code: Optional[str] = Field(default=None, max_length=16)


class DeviceCodeStartRequest(BaseModel):
    include_role_write: bool = False
    include_auth_methods: bool = False
    include_onedrive_read: bool = False
    include_audit_read: bool = False


class DeviceCodePollRequest(BaseModel):
    session_id: str = Field(..., min_length=8, max_length=128)


class OrgExportRequest(BaseModel):
    fmt: str = "csv"
    include_secrets: bool = False
    count: Optional[int] = None
    password: Optional[str] = Field(default=None, max_length=256)
    totp_code: Optional[str] = Field(default=None, max_length=16)


class BackupRequest(BaseModel):
    password: str = Field(..., max_length=256)
    fmt: str = "json"
    count: Optional[int] = None
    totp_code: Optional[str] = Field(default=None, max_length=16)


class TestCredentialsRequest(BaseModel):
    cloud_env: str = "global"
    tenant_id: str
    client_id: str
    auth_type: str = "secret"
    client_secret: Optional[str] = None
    cert_pem: Optional[str] = None
    cert_private_key: Optional[str] = None
    org_id: Optional[str] = None


def _verify_admin_secret_export(
    db: Session,
    *,
    admin: str,
    ip: str,
    rate_key: str,
    password: Optional[str],
    totp_code: Optional[str],
    audit_prefix: str,
    org_id: Optional[str] = None,
    password_fail_suffix: str = "验证失败",
    password_error_detail: str = "需要输入正确的当前管理员密码以导出应用密钥",
) -> None:
    login_rate_limiter.check(rate_key)
    account = db.scalar(select(AdminUser).where(AdminUser.username == admin))
    if not password or not account or not verify_password(password, account.password_hash):
        login_rate_limiter.record_failure(rate_key)
        record_audit(
            "organization",
            f"{audit_prefix}{password_fail_suffix}",
            status="failed",
            actor=admin,
            org_id=org_id,
            ip_address=ip,
            db=db,
        )
        raise HTTPException(status_code=400, detail=password_error_detail)
    verified_hash = account.password_hash
    begin_sqlite_tx(db, immediate=True)
    db.refresh(account)
    if account.password_hash != verified_hash:
        db.rollback()
        raise HTTPException(status_code=401, detail="密码已更新，请重新登录")
    if account.totp_enabled and account.totp_secret_enc:
        if not consume_admin_totp_step(db, account, totp_code, commit=True):
            login_rate_limiter.record_failure(rate_key)
            record_audit(
                "organization",
                f"{audit_prefix}两步验证失败",
                status="failed",
                actor=admin,
                org_id=org_id,
                ip_address=ip,
                db=db,
            )
            raise HTTPException(status_code=400, detail="请输入有效的 6 位两步验证动态口令")
    else:
        db.commit()
    login_rate_limiter.reset(rate_key)


@router.get("")
def list_orgs(admin: str = Depends(get_current_admin), db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    # The switcher and search index never read encrypted credentials or large summary payloads.
    warn_days = get_secret_warning_days(db)
    rows = db.execute(
        select(Organization, OrganizationSnapshot.default_domain)
        .options(defer(Organization.client_secret_enc), defer(Organization.cert_private_key_enc))
        .outerjoin(OrganizationSnapshot)
        .order_by(Organization.name)
    )
    return [serialize_org(org, secret_warn_days=warn_days, default_domain=domain) for org, domain in rows]


@router.post("/generate-certificate")
def generate_org_certificate(
    payload: GenerateCertificateRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        target_exp = (
            resolve_credential_target_end_dt(payload.lifetime_preset, payload.custom_end_date)
            if payload.lifetime_preset
            else None
        )
        cert_bundle = generate_self_signed_certificate(
            common_name=payload.common_name,
            validity_days=payload.validity_days,
            expires_at=target_exp,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    exp_iso = to_utc_iso(cert_bundle["expires_at"])
    record_audit(
        "organization",
        "生成 X.509 自签名证书密钥对",
        actor=admin,
        detail=f"thumbprint={cert_bundle['thumbprint']}, expires_at={exp_iso}",
        ip_address=get_client_ip(request),
        db=db,
    )
    return {
        "cert_pem": cert_bundle["cert_pem"],
        "private_key_pem": cert_bundle["private_key_pem"],
        "thumbprint": cert_bundle["thumbprint"],
        "expires_at": exp_iso,
    }


@router.get("/overview")
def overview(ids: str, admin: str = Depends(get_current_admin), db: Session = Depends(get_db)):
    selected = list(dict.fromkeys(i for i in ids.split(",") if i))
    if not 1 <= len(selected) <= 25:
        raise HTTPException(400, "每页最多 25 个组织")
    return {"items": list_overview(db, selected), "scans": running_scans()}


@router.post("/scans/{kind}")
@router.post("/fleet/{kind}", include_in_schema=False)
async def scan_start(kind: str, admin: str = Depends(get_current_admin)):
    try:
        return start_scan(kind, admin).progress()
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.get("/scans/{kind}")
@router.get("/fleet/{kind}", include_in_schema=False)
async def scan_status(kind: str, admin: str = Depends(get_current_admin)):
    scan = get_scan(kind)
    if not scan:
        raise HTTPException(404, "检测记录已过期，请刷新组织列表")
    return scan.progress()


class FleetCancelRequest(BaseModel):
    run_id: Optional[str] = None


@router.delete("/scans/{kind}")
@router.delete("/fleet/{kind}", include_in_schema=False)
async def scan_stop(kind: str, run_id: str, admin: str = Depends(get_current_admin)):
    scan = get_scan(kind)
    if not scan or scan.id != run_id:
        raise HTTPException(409, "检测任务已变化，请刷新")
    if not scan.task.done():
        scan.cancelled = True
    return scan.progress()


@router.post("/fleet/{kind}/cancel", include_in_schema=False)
async def scan_cancel_alias(
    kind: str,
    run_id: Optional[str] = None,
    payload: Optional[FleetCancelRequest] = None,
    admin: str = Depends(get_current_admin),
):
    scan = get_scan(kind)
    eff_run_id = run_id or (payload.run_id if payload else None)
    if not scan or (eff_run_id is not None and scan.id != eff_run_id):
        raise HTTPException(409 if eff_run_id is not None else 404, "检测任务已变化，请刷新")
    if not scan.task.done():
        scan.cancelled = True
    return scan.progress()


@router.post("")
def create_org(
    payload: OrgCreateRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        org = create_organization(
            db,
            name=payload.name,
            cloud_env=payload.cloud_env,
            tenant_id=payload.tenant_id,
            client_id=payload.client_id,
            client_secret=payload.client_secret,
            notes=payload.notes,
            secret_expires_at=payload.secret_expires_at,
            auth_type=payload.auth_type,
            cert_pem=payload.cert_pem,
            cert_private_key=payload.cert_private_key,
            allow_duplicate_tenant=payload.allow_duplicate_tenant,
        )
    except DuplicateTenantWarningError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    record_audit(
        "organization",
        "新增组织",
        actor=admin,
        org_id=org.id,
        org_name=org.name,
        detail=f"cloud_env={org.cloud_env}, auth_type={org.auth_type}",
        ip_address=get_client_ip(request),
        db=db,
    )
    return serialize_org(org, secret_warn_days=get_secret_warning_days(db))


@router.get("/search-users")
async def search_users_across_orgs(
    q: str = "",
    admin: str = Depends(get_current_admin),
) -> List[Dict[str, Any]]:
    from app.services.user_service import global_search_users

    return await global_search_users(q, limit_per_org=5)


@router.get("/template")
def download_template(admin: str = Depends(get_current_admin)) -> Response:
    return Response(
        content=org_csv_template().encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=organizations_template.csv"},
    )


@router.get("/export")
def export_orgs_sanitized(
    request: Request,
    fmt: str = "csv",
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Response:
    fmt_clean = (fmt or "csv").strip().lower()
    if fmt_clean not in ("csv", "json"):
        raise HTTPException(status_code=400, detail="导出格式仅支持 csv 或 json")
    content = (
        export_orgs_json(db, include_secrets=False)
        if fmt_clean == "json"
        else export_orgs_csv(db, include_secrets=False)
    )
    record_audit(
        "organization",
        "导出组织脱敏清单",
        actor=admin,
        detail=f"格式 {fmt_clean.upper()} · 已脱敏（不含密钥）",
        ip_address=get_client_ip(request),
        db=db,
    )
    media = "application/json; charset=utf-8" if fmt_clean == "json" else "text/csv; charset=utf-8"
    return Response(
        content=content.encode("utf-8"),
        media_type=media,
        headers={"Content-Disposition": f"attachment; filename=organizations_sanitized.{fmt_clean}"},
    )


@router.post("/export")
def export_orgs(
    payload: OrgExportRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Response:
    fmt_clean = (payload.fmt or "csv").strip().lower()
    if fmt_clean not in ("csv", "json"):
        raise HTTPException(status_code=400, detail="导出格式仅支持 csv 或 json")

    ip = get_client_ip(request)
    if payload.include_secrets:
        _verify_admin_secret_export(
            db,
            admin=admin,
            ip=ip,
            rate_key=f"org_export:{ip}:{admin}",
            password=payload.password,
            totp_code=payload.totp_code,
            audit_prefix="导出组织密钥备份",
        )

    begin_sqlite_tx(db)
    actual_count = db.scalar(select(func.count(Organization.id))) or 0
    if payload.count is not None and payload.count != actual_count:
        raise HTTPException(status_code=409, detail="组织数量已变化，请刷新后重新确认")
    content = (
        export_orgs_json(db, include_secrets=payload.include_secrets)
        if fmt_clean == "json"
        else export_orgs_csv(db, include_secrets=payload.include_secrets)
    )
    db.commit()

    record_audit(
        "organization",
        "导出组织迁移备份（含密钥）" if payload.include_secrets else "导出组织脱敏清单",
        status="warning" if payload.include_secrets else "success",
        actor=admin,
        detail=f"格式 {fmt_clean.upper()} · {'包含密钥' if payload.include_secrets else '已脱敏'}，共 {actual_count} 个组织",
        ip_address=ip,
        db=db,
    )
    suffix = "backup" if payload.include_secrets else "sanitized"
    media = "application/json; charset=utf-8" if fmt_clean == "json" else "text/csv; charset=utf-8"
    return Response(
        content=content.encode("utf-8"),
        media_type=media,
        headers={"Content-Disposition": f"attachment; filename=organizations_{suffix}.{fmt_clean}"},
    )


@router.post("/backup")
def backup_orgs(
    payload: BackupRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Response:
    fmt_clean = (payload.fmt or "json").strip().lower()
    if fmt_clean not in ("json", "csv"):
        raise HTTPException(status_code=400, detail="请选择 CSV 或 JSON")
    ip = get_client_ip(request)
    _verify_admin_secret_export(
        db,
        admin=admin,
        ip=ip,
        rate_key=f"org_backup:{ip}:{admin}",
        password=payload.password,
        totp_code=payload.totp_code,
        audit_prefix="迁移备份",
    )
    # Keep count and encrypted rows in one SQLite snapshot.
    begin_sqlite_tx(db)
    actual_count = db.scalar(select(func.count(Organization.id))) or 0
    if payload.count is not None and payload.count != actual_count:
        raise HTTPException(status_code=409, detail="组织数量已变化，请刷新后重新确认")
    content = (
        export_orgs_json(db, include_secrets=True)
        if fmt_clean == "json"
        else export_orgs_csv(db, include_secrets=True)
    )
    db.commit()
    record_audit(
        "organization",
        "导出组织迁移备份（含密钥）",
        status="warning",
        actor=admin,
        detail=f"格式 {fmt_clean.upper()}，共 {actual_count} 个组织",
        ip_address=ip,
        db=db,
    )
    media = "application/json; charset=utf-8" if fmt_clean == "json" else "text/csv; charset=utf-8"
    return Response(
        content=content.encode("utf-8"),
        media_type=media,
        headers={"Content-Disposition": f"attachment; filename=organizations_{suffix}.{fmt_clean}" if (suffix := "backup") else ""},
    )


@router.get("/{org_id}/impact")
def org_impact(org_id: str, admin: str = Depends(get_current_admin), db: Session = Depends(get_db)):
    if not db.scalar(select(Organization.id).where(Organization.id == org_id)):
        raise HTTPException(404, "组织不存在")
    return {
        "campaigns": db.scalar(
            select(func.count()).select_from(RegistrationCampaign).where(RegistrationCampaign.org_id == org_id)
        ),
        "pending": db.scalar(
            select(func.count()).select_from(RegistrationHold).where(RegistrationHold.org_id == org_id)
        ),
        "tasks": db.scalar(
            select(func.count())
            .select_from(BatchTask)
            .where(BatchTask.org_id == org_id, BatchTask.status.in_(["pending", "running", "paused"]))
        ),
    }


MAX_UPLOAD_BYTES = 10 * 1024 * 1024


@router.post("/import")
def import_orgs(
    request: Request,
    preview: bool = False,
    file: UploadFile = File(...),
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    raw = file.file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="上传文件大小不能超过 10 MB")
    try:
        result = import_orgs_file(db, raw, file.filename or "", preview)
        if preview:
            return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit(
        "organization",
        "批量导入组织 (CSV/JSON)",
        actor=admin,
        detail=f"成功 {result['added']} 个，错误 {len(result['errors'])} 条",
        ip_address=get_client_ip(request),
        db=db,
    )
    return result


@router.post("/test-credentials")
async def test_org_credentials(
    payload: TestCredentialsRequest,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        return await test_credentials(
            cloud_env=payload.cloud_env,
            tenant_id=payload.tenant_id,
            client_id=payload.client_id,
            client_secret=payload.client_secret,
            org_id=payload.org_id,
            auth_type=payload.auth_type,
            cert_pem=payload.cert_pem,
            cert_private_key=payload.cert_private_key,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/test-all")
async def test_all(request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    res = await test_all_organizations()
    record_audit(
        "organization",
        "批量检测全部组织 API",
        actor=admin,
        detail=f"共 {res['total']} 个，可用 {res['ok']}，异常 {res['error']}",
        ip_address=get_client_ip(request),
    )
    return res


@router.post("/check-permissions-all")
async def check_permissions_all(request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    res = await check_all_organizations_permissions()
    record_audit(
        "organization",
        "批量检测组织连接与权限",
        status="success" if res["error"] == 0 and res["partial"] == 0 else "warning",
        actor=admin,
        detail=(
            f"共 {res['total']} 个，就绪 {res['full']}（最小权限 {res.get('least_privilege', 0)} / "
            f"高权 {res.get('full_admin', 0)}），缺权 {res['partial']}，异常 {res['error']}"
        ),
        ip_address=get_client_ip(request),
    )
    return res


@router.get("/{org_id}/certificate.cer")
def download_org_public_certificate(
    org_id: str,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Response:
    try:
        org_name, thumb, cert_pem = get_org_certificate_pem(db, org_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    filename = f"{org_name}_{thumb[:12]}.cer"
    return Response(
        content=cert_pem.encode("ascii"),
        media_type="application/x-x509-ca-cert",
        headers={"Content-Disposition": build_content_disposition(filename)},
    )


@router.put("/{org_id}")
def edit_org(
    org_id: str,
    payload: OrgUpdateRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        org = update_organization(
            db,
            org_id,
            name=payload.name,
            cloud_env=payload.cloud_env,
            tenant_id=payload.tenant_id,
            client_id=payload.client_id,
            client_secret=payload.client_secret,
            notes=payload.notes,
            secret_expires_at=payload.secret_expires_at,
            auth_type=payload.auth_type,
            cert_pem=payload.cert_pem,
            cert_private_key=payload.cert_private_key,
            allow_duplicate_tenant=payload.allow_duplicate_tenant,
        )
    except DuplicateTenantWarningError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    record_audit(
        "organization",
        "更新组织配置",
        actor=admin,
        org_id=org.id,
        org_name=org.name,
        detail=f"auth_type={org.auth_type}",
        ip_address=get_client_ip(request),
        db=db,
    )
    return serialize_org(org, secret_warn_days=get_secret_warning_days(db))


@router.delete("/{org_id}")
def remove_org(
    org_id: str,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        name = delete_organization(db, org_id)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    if not name:
        raise HTTPException(status_code=404, detail="组织不存在")
    record_audit(
        "organization",
        "删除组织",
        actor=admin,
        org_id=org_id,
        org_name=name,
        ip_address=get_client_ip(request),
        db=db,
    )
    return {"ok": True}


@router.post("/{org_id}/test")
async def test_one(org_id: str, request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    try:
        res = await test_organization(org_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    record_audit(
        "organization",
        "检测组织 API 连通性",
        status="success" if res["api_status"] == "ok" else "failed",
        actor=admin,
        org_id=org_id,
        org_name=res["name"],
        detail=res.get("api_last_error") or f"延迟 {res.get('api_latency_ms')} ms",
        ip_address=get_client_ip(request),
    )
    return res


@router.post("/{org_id}/check-permissions")
async def check_one_permissions(org_id: str, request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    try:
        res = await check_organization_permissions(org_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    mode_label = "最小权限安全就绪" if res.get("privilege_mode") == "least_privilege" else "全量授权完整"
    detail = res.get("error") or (
        mode_label
        if res["fully_authorized"]
        else f"缺失必填项: {', '.join(res['missing_required']) or '角色未核实'}"
    )
    record_audit(
        "organization",
        "检测组织授权权限",
        status="success" if res["fully_authorized"] else ("failed" if not res["ok"] else "warning"),
        actor=admin,
        org_id=org_id,
        org_name=res["org_name"],
        detail=detail,
        ip_address=get_client_ip(request),
    )
    return res


@router.get("/{org_id}/meta")
async def org_meta(
    org_id: str,
    refresh: bool = False,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        creds, _ = get_org_credentials(org_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    async def _run(coro):
        try:
            return await coro, None
        except GraphAPIError as exc:
            return None, exc.message
        except Exception as exc:
            return None, str(exc)

    (dom_res, dom_err), (sku_res, sku_err), (role_res, role_err) = await asyncio.gather(
        _run(get_org_domains(org_id, force_refresh=refresh)),
        _run(get_org_skus(org_id, force_refresh=refresh)),
        _run(list_activated_roles(org_id, force_refresh=refresh)),
    )
    errors: Dict[str, str] = {}
    if dom_err:
        errors["domains"] = dom_err
    if sku_err:
        errors["skus"] = sku_err
    if role_err:
        errors["roles"] = role_err

    return {
        "domains": (dom_res or {}).get("domains", []),
        "default_domain": (dom_res or {}).get("default_domain"),
        "skus": sku_res or [],
        "roles": role_res or [],
        "can_manage_roles": can_org_manage_roles(org_id, creds),
        "errors": errors,
    }


@router.get("/{org_id}/summary")
async def org_summary(
    org_id: str,
    request: Request,
    refresh: bool = False,
    background: bool = False,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        if background:
            async with background_org():
                if await request.is_disconnected():
                    raise HTTPException(499, "请求已取消")
                return await get_tenant_summary(org_id, force_refresh=refresh, background=True)
        return await get_tenant_summary(org_id, force_refresh=refresh)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
        if exc.status_code == 429:
            creds, _ = get_org_credentials(org_id)
            raise HTTPException(429, exc.message, headers={"Retry-After": str(int(graph_client.cooldown(creds)) + 1)})
        raise HTTPException(status_code=502, detail=exc.message)


@router.get("/{org_id}/domains")
async def org_domains(
    org_id: str,
    refresh: bool = False,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        return await get_org_domains(org_id, force_refresh=refresh)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
        raise HTTPException(status_code=502, detail=exc.message)


@router.get("/{org_id}/domains/diagnostics")
async def org_domains_diagnostics(
    org_id: str,
    domain: str = "",
    live_dns: bool = True,
    refresh: bool = False,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        return await get_org_domains_diagnostics(
            org_id, domain=domain, live_dns=live_dns, force_refresh=refresh
        )
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=404 if "未找到" in msg else 400, detail=msg)
    except GraphAPIError as exc:
        raise HTTPException(status_code=502, detail=exc.message)


@router.get("/{org_id}/groups")
async def org_groups(
    org_id: str,
    search: str = "",
    refresh: bool = False,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        return await list_org_groups(org_id, search=search, force_refresh=refresh)
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=404 if "未找到指定组织" in msg else 400, detail=msg)
    except GraphAPIError as exc:
        raise HTTPException(status_code=502, detail=exc.message)


@router.get("/{org_id}/skus")
async def org_skus(
    org_id: str,
    refresh: bool = False,
    admin: str = Depends(get_current_admin),
) -> List[Dict[str, Any]]:
    try:
        return await get_org_skus(org_id, force_refresh=refresh)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
        raise HTTPException(status_code=502, detail=exc.message)


@router.get("/{org_id}/roles")
async def org_roles(
    org_id: str,
    activated_only: bool = False,
    refresh: bool = False,
    admin: str = Depends(get_current_admin),
) -> List[Dict[str, Any]]:
    try:
        if activated_only:
            return await list_activated_roles(org_id, force_refresh=refresh)
        return await list_directory_roles(org_id, force_refresh=refresh)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
        raise HTTPException(status_code=502, detail=exc.message)


@router.get("/{org_id}/app-credentials")
async def get_org_app_credentials(
    org_id: str,
    response: Response,
    refresh: bool = False,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    try:
        return await list_org_app_credentials(org_id, force_refresh=refresh)
    except ValueError as exc:
        code = 404 if "未找到指定组织" in str(exc) else 400
        raise HTTPException(status_code=code, detail=str(exc))
    except GraphAPIError as exc:
        code = 403 if exc.status_code == 403 else 502
        raise HTTPException(status_code=code, detail=exc.message)


_device_auth_start_limiter = LoginRateLimiter(
    max_attempts=15,
    window_seconds=60,
    error_detail="生成设备验证码过于频繁，请 1 分钟后再试",
)
_device_auth_acct_limiter = LoginRateLimiter(
    max_attempts=20,
    window_seconds=60,
    error_detail="生成设备验证码过于频繁，请 1 分钟后再试",
)


@router.post("/{org_id}/app-credentials/device-auth/start")
async def start_org_credential_device_auth(
    org_id: str,
    request: Request,
    response: Response,
    payload: Optional[DeviceCodeStartRequest] = None,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    ip = get_client_ip(request)
    rate_key = f"dev_auth_start:{org_id}:{ip}:{admin.lower()}"
    acct_key = f"dev_auth_acct:{admin.lower()}"
    _device_auth_start_limiter.check(rate_key, error_detail="生成设备验证码过于频繁，请 1 分钟后再试")
    _device_auth_acct_limiter.check(acct_key, error_detail="生成设备验证码过于频繁，请 1 分钟后再试")
    _device_auth_start_limiter.record_failure(rate_key)
    _device_auth_acct_limiter.record_failure(acct_key)
    want_role_write = bool(payload.include_role_write) if payload is not None else False
    want_auth_methods = bool(payload.include_auth_methods) if payload is not None else False
    want_onedrive_read = bool(payload.include_onedrive_read) if payload is not None else False
    want_audit_read = bool(payload.include_audit_read) if payload is not None else False
    try:
        res = await start_org_device_code_auth(
            org_id=org_id,
            admin=admin,
            include_role_write=want_role_write,
            include_auth_methods=want_auth_methods,
            include_onedrive_read=want_onedrive_read,
            include_audit_read=want_audit_read,
        )
    except ValueError as exc:
        code = 404 if "未找到指定组织" in str(exc) else 400
        raise HTTPException(status_code=code, detail=str(exc))
    except GraphAPIError as exc:
        raise HTTPException(status_code=502, detail=exc.message)

    record_audit(
        "organization",
        "发起在线设备码权限补齐会话",
        actor=admin,
        org_id=org_id,
        org_name=res.get("org_name") or org_id,
        detail=(
            f"cloud_env={res.get('cloud_env')}, user_code={res.get('user_code')}, "
            f"include_role_write={want_role_write}, include_auth_methods={want_auth_methods}, "
            f"include_onedrive_read={want_onedrive_read}, include_audit_read={want_audit_read}"
        ),
        ip_address=ip,
        db=db,
    )
    return res


@router.post("/{org_id}/app-credentials/device-auth/poll")
async def poll_org_credential_device_auth(
    org_id: str,
    payload: DeviceCodePollRequest,
    request: Request,
    response: Response,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    ip = get_client_ip(request)
    try:
        res = await poll_org_device_code_auth(
            org_id=org_id,
            session_id=payload.session_id,
            admin=admin,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except PermissionError as exc:
        record_audit(
            "organization",
            "在线设备码补齐权限缺权拒绝",
            status="failed",
            actor=admin,
            org_id=org_id,
            detail=str(exc),
            ip_address=ip,
            db=db,
        )
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        code = 404 if "未找到指定组织" in str(exc) else 400
        raise HTTPException(status_code=code, detail=str(exc))
    except GraphAPIError as exc:
        raise HTTPException(status_code=502, detail=exc.message)

    if res.get("status") == "completed":
        granted = res.get("newly_granted_permissions") or []
        detail_parts = [
            f"admin_upn={res.get('admin_upn') or 'unknown'}",
            f"new_perms={','.join(granted) if granted else 'none'}",
            f"owner_bound={res.get('owner_bound')}",
            f"user_admin={res.get('user_admin_assigned')}",
            f"can_manage_roles={res.get('can_manage_roles')}",
        ]
        if res.get("user_admin_warning"):
            detail_parts.append("ua_warning=true")
        record_audit(
            "organization",
            "在线设备码一键补齐应用权限与 OwnedBy 自管授权",
            status="warning" if res.get("user_admin_warning") else "success",
            actor=admin,
            org_id=org_id,
            org_name=res.get("org_name") or org_id,
            detail=", ".join(detail_parts),
            ip_address=ip,
            db=db,
        )
    return res


@router.post("/{org_id}/app-credentials/issue")
async def issue_org_credential(
    org_id: str,
    payload: IssueAppCredentialRequest,
    request: Request,
    response: Response,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    ip = get_client_ip(request)
    cred_mode = (payload.credential_type or "secret").strip().lower()

    if payload.reveal_secret_once and cred_mode == "secret":
        _verify_admin_secret_export(
            db,
            admin=admin,
            ip=ip,
            rate_key=f"org_cred_reveal:{ip}:{admin}",
            password=payload.password,
            totp_code=payload.totp_code,
            audit_prefix="签发密钥单次明文查看",
            org_id=org_id,
            password_fail_suffix="密码校验失败",
            password_error_detail="需要输入正确的当前管理员密码以单次查看新签发的密钥明文",
        )

    try:
        res = await issue_org_app_credential(
            org_id=org_id,
            credential_type=payload.credential_type,
            lifetime_preset=payload.lifetime_preset,
            custom_end_date=payload.custom_end_date,
            display_name=payload.display_name,
            auto_apply=payload.auto_apply,
            auto_fallback_policy=payload.auto_fallback_policy,
            prune_expired=payload.prune_expired,
            include_secret_once=bool(payload.reveal_secret_once and cred_mode == "secret"),
        )
    except PermissionError as exc:
        record_audit(
            "organization",
            "签发 Entra 应用长效凭证缺权拒绝",
            status="failed",
            actor=admin,
            org_id=org_id,
            detail=str(exc),
            ip_address=ip,
            db=db,
        )
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        code = 404 if "未找到指定组织" in str(exc) else 400
        raise HTTPException(status_code=code, detail=str(exc))
    except GraphAPIError as exc:
        raise HTTPException(status_code=502, detail=exc.message)

    org_name = (res.get("inventory") or {}).get("org_name") or org_id
    detail_parts = [
        f"type={res['credential_type']}",
        f"expires={res['effective_end_date_time']}",
        f"auto_applied={res['auto_applied']}",
    ]
    if res.get("policy_fallback_applied"):
        detail_parts.append("policy_fallback=true")
    if res.get("secret_text_once"):
        detail_parts.append("revealed_once=true")

    record_audit(
        "organization",
        "签发并轮换 Entra 应用长效凭证" if res.get("auto_applied") else "签发 Entra 应用长效凭证",
        status="warning" if res.get("secret_text_once") else "success",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        detail=", ".join(detail_parts),
        ip_address=ip,
        db=db,
    )
    return res


@router.delete("/{org_id}/app-credentials/{credential_type}/{key_id}")
async def remove_org_credential(
    org_id: str,
    credential_type: str,
    key_id: str,
    request: Request,
    response: Response,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    ip = get_client_ip(request)
    try:
        inv = await delete_org_app_credential(org_id=org_id, credential_type=credential_type, key_id=key_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        code = 404 if "未找到指定组织" in str(exc) else 400
        raise HTTPException(status_code=code, detail=str(exc))
    except GraphAPIError as exc:
        raise HTTPException(status_code=502, detail=exc.message)

    record_audit(
        "organization",
        "移除 Entra 应用旧凭证",
        actor=admin,
        org_id=org_id,
        org_name=inv.get("org_name") or org_id,
        detail=f"type={credential_type}, key_id={key_id}",
        ip_address=ip,
        db=db,
    )
    return inv

