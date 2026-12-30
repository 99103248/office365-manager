import asyncio
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import (
    build_content_disposition,
    cipher,
    generate_self_signed_certificate,
    get_client_ip,
    get_current_admin,
    login_rate_limiter,
    verify_password,
    verify_totp_code,
)
from app.db.database import get_db
from app.db.models import AdminUser, Organization, to_utc_iso
from app.services.audit_service import record_audit
from app.services.graph_client import GraphAPIError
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
    get_org_skus,
    get_secret_warning_days,
    get_tenant_summary,
    import_orgs_file,
    issue_org_app_credential,
    list_org_app_credentials,
    org_csv_template,
    resolve_credential_target_end_dt,
    serialize_org,
    test_all_organizations,
    test_credentials,
    test_organization,
    update_organization,
)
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


class OrgExportRequest(BaseModel):
    fmt: str = "csv"
    include_secrets: bool = False
    password: Optional[str] = Field(default=None, max_length=256)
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


@router.get("")
def list_orgs(admin: str = Depends(get_current_admin), db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    warn_days = get_secret_warning_days(db)
    orgs = db.scalars(select(Organization).order_by(Organization.name.asc())).all()
    return [serialize_org(o, secret_warn_days=warn_days) for o in orgs]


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
        rate_key = f"org_export:{ip}:{admin}"
        login_rate_limiter.check(rate_key)
        account = db.scalar(select(AdminUser).where(AdminUser.username == admin))
        if not payload.password or not account or not verify_password(payload.password, account.password_hash):
            login_rate_limiter.record_failure(rate_key)
            record_audit(
                "organization",
                "导出组织密钥备份验证失败",
                status="failed",
                actor=admin,
                ip_address=ip,
                db=db,
            )
            raise HTTPException(status_code=400, detail="需要输入正确的当前管理员密码以导出应用密钥")
        if account.totp_enabled and account.totp_secret_enc:
            secret = cipher.decrypt(account.totp_secret_enc)
            if not verify_totp_code(secret, payload.totp_code):
                login_rate_limiter.record_failure(rate_key)
                record_audit(
                    "organization",
                    "导出组织密钥备份两步验证失败",
                    status="failed",
                    actor=admin,
                    ip_address=ip,
                    db=db,
                )
                raise HTTPException(status_code=400, detail="请输入有效的 6 位两步验证动态口令")
        login_rate_limiter.reset(rate_key)

    record_audit(
        "organization",
        "导出组织迁移备份（含密钥）" if payload.include_secrets else "导出组织脱敏清单",
        status="warning" if payload.include_secrets else "success",
        actor=admin,
        detail=f"格式 {fmt_clean.upper()} · {'包含密钥' if payload.include_secrets else '已脱敏'}",
        ip_address=ip,
        db=db,
    )
    suffix = "backup" if payload.include_secrets else "sanitized"
    if fmt_clean == "json":
        json_text = export_orgs_json(db, include_secrets=payload.include_secrets)
        return Response(
            content=json_text.encode("utf-8"),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename=organizations_{suffix}.json"},
        )
    csv_text = export_orgs_csv(db, include_secrets=payload.include_secrets)
    return Response(
        content=csv_text.encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename=organizations_{suffix}.csv"},
    )


MAX_UPLOAD_BYTES = 10 * 1024 * 1024


@router.post("/import")
async def import_orgs(
    request: Request,
    file: UploadFile = File(...),
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="上传文件大小不能超过 10 MB")
    try:
        result = import_orgs_file(db, raw, file.filename or "")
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
    refresh: bool = False,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        return await get_tenant_summary(org_id, force_refresh=refresh)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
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
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    try:
        return await list_org_app_credentials(org_id)
    except ValueError as exc:
        code = 404 if "未找到指定组织" in str(exc) else 400
        raise HTTPException(status_code=code, detail=str(exc))
    except GraphAPIError as exc:
        code = 403 if exc.status_code == 403 else 502
        raise HTTPException(status_code=code, detail=exc.message)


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
        rate_key = f"org_cred_reveal:{ip}:{admin}"
        login_rate_limiter.check(rate_key)
        account = db.scalar(select(AdminUser).where(AdminUser.username == admin))
        if not payload.password or not account or not verify_password(payload.password, account.password_hash):
            login_rate_limiter.record_failure(rate_key)
            record_audit(
                "organization",
                "签发密钥单次明文查看密码校验失败",
                status="failed",
                actor=admin,
                org_id=org_id,
                ip_address=ip,
                db=db,
            )
            raise HTTPException(status_code=400, detail="需要输入正确的当前管理员密码以单次查看新签发的密钥明文")
        if account.totp_enabled and account.totp_secret_enc:
            secret = cipher.decrypt(account.totp_secret_enc)
            if not verify_totp_code(secret, payload.totp_code):
                login_rate_limiter.record_failure(rate_key)
                record_audit(
                    "organization",
                    "签发密钥单次明文查看两步验证失败",
                    status="failed",
                    actor=admin,
                    org_id=org_id,
                    ip_address=ip,
                    db=db,
                )
                raise HTTPException(status_code=400, detail="请输入有效的 6 位两步验证动态口令")
        login_rate_limiter.reset(rate_key)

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

