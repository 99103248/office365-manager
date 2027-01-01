import asyncio
import csv
import io
import re
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from openpyxl import Workbook
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.core.security import (
    LoginRateLimiter,
    check_password_complexity,
    consume_admin_totp_step,
    encode_graph_ref,
    get_client_ip,
    get_current_admin,
    login_rate_limiter,
    sanitize_spreadsheet_cell,
    validate_graph_object_id,
    validate_graph_ref,
    verify_password,
)
from app.db.database import begin_sqlite_tx, get_session
from app.db.models import AdminUser
from app.services.audit_service import record_audit
from app.services.cache import TTLCache, invalidate_org_user_cache
from app.services.graph_gate import background_reads
from app.services.graph_client import GraphAPIError, extract_batch_error_message, graph_client
from app.services.org_service import get_org_credentials, get_org_domains
from app.services.user_governance_service import (
    delete_user_auth_method,
    get_user_onedrive_info,
    get_user_sign_in_activity,
    get_user_tier0_roles,
    issue_user_tap,
    list_user_auth_methods,
    reset_user_mfa_methods,
)
from app.services.user_service import (
    DirectoryConflict,
    _check_high_privilege_guard,
    _ensure_org_can_manage_roles,
    _read_by_id,
    assign_licenses_with_retry,
    batch_deleted_users_action,
    create_user,
    delete_user,
    get_tenant_country_code,
    get_user_detail,
    is_ref_in_protected,
    list_deleted_users,
    list_protected_admin_principals,
    list_users,
    merge_password_policies,
    permanent_delete_user,
    read_changed_users,
    removal_exclusions,
    resolve_tier0_roles_in_list,
    restore_deleted_user,
    revoke_user_sessions,
    update_user,
    update_user_licenses,
    update_user_roles,
    validate_new_upn,
)

router = APIRouter(prefix="/api/orgs/{org_id}", tags=["用户与回收站"])

_tier0_account_limiter = LoginRateLimiter(max_attempts=12, window_seconds=300)
_gov_mfa_write_limiter = LoginRateLimiter(
    max_attempts=25,
    window_seconds=60,
    error_detail="治理写操作过于频繁，请 1 分钟后再试",
)


def _check_gov_mfa_rate_limit(org_id: str, admin: str) -> None:
    key = f"gov_mfa:{org_id}:{admin.lower()}"
    _gov_mfa_write_limiter.check(key, error_detail="治理写操作过于频繁，请 1 分钟后再试")
    _gov_mfa_write_limiter.record_failure(key)


def _verify_tier0_role_step_up(
    *,
    admin: str,
    ip: str,
    password: Optional[str],
    totp_code: Optional[str],
    org_id: str,
    org_name: str,
    target_label: str,
    role_labels: List[str],
    action_label: str = "特权目录角色变更",
) -> None:
    """Enforce mandatory website-admin password + anti-replay 2FA TOTP verification before Tier-0 mutations."""
    rate_key = f"tier0_role:{ip}:{admin.lower()}"
    acct_key = f"tier0_role_acct:{admin.lower()}"
    login_rate_limiter.check(rate_key)
    _tier0_account_limiter.check(acct_key)
    roles_str = "、".join(role_labels)
    db = get_session()
    try:
        account = db.scalar(select(AdminUser).where(AdminUser.username == admin))
        if not account:
            raise HTTPException(status_code=401, detail="当前管理员会话无效，请重新登录")
        if not (account.totp_enabled and account.totp_secret_enc):
            record_audit(
                "user",
                f"{action_label}拦截（未开启2FA）",
                status="failed",
                actor=admin,
                org_id=org_id,
                org_name=org_name,
                target=target_label,
                detail=f"涉及最高特权角色: {roles_str}",
                ip_address=ip,
                db=db,
            )
            raise HTTPException(
                status_code=403,
                detail="安全策略要求：针对「全局管理员」等最高特权账号或角色执行敏感操作前，请先在「系统设置 → 安全设置」中为当前网站管理员开启两步验证（2FA 二次验证码）",
            )

        clean_pw = password or ""
        clean_totp = (totp_code or "").strip()
        if not clean_pw.strip() and not clean_totp:
            raise HTTPException(
                status_code=400,
                detail=f"目标账号涉及最高特权角色（{roles_str}），执行{action_label}需要验证网站管理员密码与 2FA 二次验证码",
            )

        if not clean_pw or not verify_password(clean_pw, account.password_hash):
            login_rate_limiter.record_failure(rate_key)
            _tier0_account_limiter.record_failure(acct_key)
            record_audit(
                "user",
                f"{action_label}管理员密码校验失败",
                status="failed",
                actor=admin,
                org_id=org_id,
                org_name=org_name,
                target=target_label,
                detail=f"涉及最高特权角色: {roles_str}",
                ip_address=ip,
                db=db,
            )
            raise HTTPException(status_code=400, detail=f"网站管理员密码不正确，已拦截{action_label}")

        if not clean_totp:
            raise HTTPException(status_code=400, detail="请输入当前网站管理员的 6 位二次验证码 (2FA)")

        verified_hash = account.password_hash
        begin_sqlite_tx(db, immediate=True)
        db.refresh(account)
        if account.password_hash != verified_hash:
            db.rollback()
            raise HTTPException(status_code=401, detail="管理员密码已更新，请重新登录")

        if not consume_admin_totp_step(db, account, clean_totp, commit=True):
            login_rate_limiter.record_failure(rate_key)
            _tier0_account_limiter.record_failure(acct_key)
            record_audit(
                "user",
                f"{action_label}二次验证码校验失败",
                status="failed",
                actor=admin,
                org_id=org_id,
                org_name=org_name,
                target=target_label,
                detail=f"涉及最高特权角色: {roles_str}",
                ip_address=ip,
                db=db,
            )
            raise HTTPException(status_code=400, detail="二次验证码 (2FA) 错误、已过期或已使用，请等待下一个 30 秒周期后重试")

        login_rate_limiter.reset(rate_key)
        _tier0_account_limiter.reset(acct_key)
    finally:
        db.close()


class CreateUserRequest(BaseModel):
    display_name: str
    local_part: str
    domain: str
    given_name: Optional[str] = None
    surname: Optional[str] = None
    password: Optional[str] = None
    force_change_password: bool = True
    password_never_expires: bool = False
    department: Optional[str] = None
    job_title: Optional[str] = None
    office_location: Optional[str] = None
    mobile_phone: Optional[str] = None
    usage_location: Optional[str] = None
    account_enabled: bool = True
    sku_ids: List[str] = []
    role_definition_ids: List[str] = []
    admin_password: Optional[str] = Field(default=None, max_length=256)
    totp_code: Optional[str] = Field(default=None, max_length=16)


class UpdateUserRequest(BaseModel):
    display_name: Optional[str] = None
    given_name: Optional[str] = None
    surname: Optional[str] = None
    department: Optional[str] = None
    job_title: Optional[str] = None
    office_location: Optional[str] = None
    mobile_phone: Optional[str] = None
    user_principal_name: Optional[str] = Field(default=None, max_length=256)
    other_mails: Optional[List[str]] = None
    password_never_expires: Optional[bool] = None
    usage_location: Optional[str] = None
    account_enabled: Optional[bool] = None
    new_password: Optional[str] = None
    force_change_password: bool = False
    revoke_sessions: bool = False
    allow_privileged: bool = False
    target_upn: Optional[str] = None
    original: Optional[Dict[str, Any]] = None
    admin_password: Optional[str] = Field(default=None, max_length=256)
    totp_code: Optional[str] = Field(default=None, max_length=16)


class UpdateLicensesRequest(BaseModel):
    original_sku_ids: Optional[List[str]] = None
    target_sku_ids: Optional[List[str]] = None
    add_sku_ids: Optional[List[str]] = None
    remove_sku_ids: Optional[List[str]] = None
    ensure_usage_location: Optional[str] = None
    disabled_plans_by_sku: Optional[Dict[str, List[str]]] = None
    original_disabled_plans_by_sku: Optional[Dict[str, List[str]]] = None


class UpdateRolesRequest(BaseModel):
    original_role_ids: Optional[List[str]] = None
    role_definition_ids: List[str]
    target_upn: Optional[str] = Field(default=None, max_length=256)
    admin_password: Optional[str] = Field(default=None, max_length=256)
    password: Optional[str] = Field(default=None, max_length=256)
    totp_code: Optional[str] = Field(default=None, max_length=16)


class AuthMethodDeleteRequest(BaseModel):
    target_upn: Optional[str] = Field(default=None, max_length=256)
    admin_password: Optional[str] = Field(default=None, max_length=256)
    totp_code: Optional[str] = Field(default=None, max_length=16)


class ResetMfaRequest(BaseModel):
    include_tap: bool = False
    revoke_sessions: bool = True
    target_upn: Optional[str] = Field(default=None, max_length=256)
    admin_password: Optional[str] = Field(default=None, max_length=256)
    totp_code: Optional[str] = Field(default=None, max_length=16)


class IssueTapRequest(BaseModel):
    lifetime_in_minutes: int = Field(default=60, ge=10, le=43200)
    is_usable_once: bool = True
    target_upn: Optional[str] = Field(default=None, max_length=256)
    admin_password: Optional[str] = Field(default=None, max_length=256)
    totp_code: Optional[str] = Field(default=None, max_length=16)


class QuickBatchUsersRequest(BaseModel):
    user_ids: List[str]
    action: str  # enable | disable | delete | assign_licenses | remove_licenses | revoke_sessions | disable_password_expiration | enable_password_expiration | switch_upn_domain
    sku_ids: List[str] = []
    target_domain: Optional[str] = Field(default=None, max_length=255)
    revoke_sessions: bool = False
    allow_privileged: bool = False
    admin_password: Optional[str] = Field(default=None, max_length=256)
    totp_code: Optional[str] = Field(default=None, max_length=16)


class DeletedBatchRequest(BaseModel):
    user_ids: List[str]
    action: str  # restore | permanent_delete


@router.get("/users")
async def get_users(
    org_id: str,
    search: str = "",
    role_id: str = "",
    domain: str = "",
    sku_id: str = "",
    account_enabled: Optional[bool] = None,
    expanded: bool = True,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=10, le=200),
    refresh: bool = False,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        return await list_users(
            org_id,
            search=search,
            expanded=expanded,
            role_id=role_id,
            domain=domain,
            sku_id=sku_id,
            account_enabled=account_enabled,
            page=page,
            page_size=page_size,
            force_refresh=refresh,
        )
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=404 if "未找到指定组织" in msg else 400, detail=msg)
    except GraphAPIError as exc:
        raise HTTPException(status_code=502, detail=exc.message)


@router.post("/users")
async def add_user(
    org_id: str,
    payload: CreateUserRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    ip = get_client_ip(request)
    clean_password = payload.password.strip() if payload.password else None
    if payload.password and not clean_password:
        raise HTTPException(status_code=400, detail="初始密码不能仅包含空格")
    if clean_password:
        ok, msg = check_password_complexity(clean_password)
        if not ok:
            raise HTTPException(status_code=400, detail=msg or "密码不符合复杂度要求")
    tier0_roles: List[str] = []
    try:
        creds, org_name = get_org_credentials(org_id)
        clean_req_roles = [r.strip() for r in (payload.role_definition_ids or []) if r and r.strip()]
        if clean_req_roles:
            if not await _ensure_org_can_manage_roles(org_id, creds):
                raise GraphAPIError(
                    "当前组织处于最小权限安全模式（未授予 RoleManagement.ReadWrite.Directory），可在角色面板点击「在线设备码开启角色管理权限」或前往微软 Entra 管理中心调整",
                    status_code=403,
                )
            tier0_roles = await resolve_tier0_roles_in_list(org_id, clean_req_roles)
            if tier0_roles:
                _verify_tier0_role_step_up(
                    admin=admin,
                    ip=ip,
                    password=payload.admin_password,
                    totp_code=payload.totp_code,
                    org_id=org_id,
                    org_name=org_name,
                    target_label=f"{payload.local_part.strip()}@{payload.domain.strip()}",
                    role_labels=tier0_roles,
                )
        result = await create_user(
            org_id,
            display_name=payload.display_name,
            local_part=payload.local_part,
            domain=payload.domain,
            given_name=payload.given_name,
            surname=payload.surname,
            password=clean_password,
            force_change_password=payload.force_change_password,
            password_never_expires=payload.password_never_expires,
            department=payload.department,
            job_title=payload.job_title,
            office_location=payload.office_location,
            mobile_phone=payload.mobile_phone,
            usage_location=payload.usage_location,
            account_enabled=payload.account_enabled,
            sku_ids=payload.sku_ids,
            role_definition_ids=payload.role_definition_ids,
        )
    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except GraphAPIError as exc:
        raise HTTPException(status_code=400, detail=exc.message)

    detail_msg = f"账号已创建，许可={result['license_status']}，角色={result['role_status']}"
    if tier0_roles:
        detail_msg += f"，已通过密码+2FA授权最高特权角色: {'、'.join(tier0_roles)}"
    record_audit(
        "user",
        "创建用户（含最高特权角色）" if tier0_roles else "创建用户",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=result["user_principal_name"],
        status="warning" if (result["warnings"] or tier0_roles) else "success",
        detail=detail_msg,
        ip_address=ip,
    )
    return result


@router.post("/users/quick-batch")
async def quick_batch_users(
    org_id: str,
    payload: QuickBatchUsersRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    if not payload.user_ids:
        raise HTTPException(status_code=400, detail="请至少选择一个用户")
    valid_actions = {
        "enable",
        "disable",
        "delete",
        "assign_licenses",
        "remove_licenses",
        "revoke_sessions",
        "disable_password_expiration",
        "enable_password_expiration",
        "switch_upn_domain",
    }
    if payload.action not in valid_actions:
        raise HTTPException(status_code=400, detail="不支持的批量操作")
    if payload.action in ("assign_licenses", "remove_licenses") and not payload.sku_ids:
        raise HTTPException(status_code=400, detail="请选择至少一个许可证")
    raw_target_dom = (payload.target_domain or "").strip().lstrip("@")
    if payload.action == "switch_upn_domain" and not raw_target_dom:
        raise HTTPException(status_code=400, detail="请选择要切换的目标主域名后缀")

    try:
        creds, org_name = get_org_credentials(org_id)
    except ValueError as exc:
        raise HTTPException(404, str(exc))
    try:
        clean_user_ids = [validate_graph_ref(uid, "用户标识") for uid in payload.user_ids]
        encoded_ids = [encode_graph_ref(uid, "用户标识") for uid in clean_user_ids]
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if len(set(u.lower() for u in clean_user_ids)) != len(clean_user_ids):
        raise HTTPException(400, "请勿重复选择同一账号")

    canonical_target_dom: Optional[str] = None
    if payload.action == "switch_upn_domain":
        try:
            verified_map = {
                str(d["id"]).lower(): str(d["id"])
                for d in (await get_org_domains(org_id)).get("domains", [])
                if isinstance(d, dict) and d.get("id") and d.get("is_verified")
            }
        except GraphAPIError as exc:
            raise HTTPException(status_code=502, detail=exc.message)
        canonical_target_dom = verified_map.get(raw_target_dom.lower())
        if not canonical_target_dom:
            raise HTTPException(status_code=400, detail="所选目标域名未通过当前组织验证，请刷新后重新选择")

    if payload.action == "delete":
        try:
            checked = await list_protected_admin_principals(creds)
        except GraphAPIError as exc:
            raise HTTPException(409, "角色未核实，已停止删除。" + exc.message)
        if any(is_ref_in_protected(uid, checked[0], checked[1]) for uid in clean_user_ids):
            raise HTTPException(409, "所选用户包含管理员，请取消勾选后重试")
    elif payload.action == "disable" and not payload.allow_privileged:
        priv_sem = asyncio.Semaphore(6)

        async def _guard_disable(target_uid: str) -> None:
            async with priv_sem:
                await _check_high_privilege_guard(creds, target_uid)

        try:
            await asyncio.gather(*(_guard_disable(uid) for uid in clean_user_ids))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except GraphAPIError as exc:
            raise HTTPException(status_code=502, detail="核实管理员特权角色失败：" + exc.message)
    elif payload.action == "switch_upn_domain":
        ip = get_client_ip(request)
        batch_tier0_roles: List[str] = []
        priv_sem = asyncio.Semaphore(6)

        async def _guard_upn_switch(target_uid: str) -> List[str]:
            async with priv_sem:
                t0 = await get_user_tier0_roles(org_id, creds, target_uid)
                if not payload.allow_privileged and not t0:
                    await _check_high_privilege_guard(creds, target_uid, block_any_admin_role=True)
                return t0

        try:
            per_user_t0 = await asyncio.gather(*(_guard_upn_switch(uid) for uid in clean_user_ids))
            for t0 in per_user_t0:
                for lbl in t0:
                    if lbl not in batch_tier0_roles:
                        batch_tier0_roles.append(lbl)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except GraphAPIError as exc:
            raise HTTPException(status_code=502, detail="核实管理员特权角色失败：" + exc.message)

        if batch_tier0_roles:
            _verify_tier0_role_step_up(
                admin=admin,
                ip=ip,
                password=payload.admin_password,
                totp_code=payload.totp_code,
                org_id=org_id,
                org_name=org_name,
                target_label=f"batch({len(clean_user_ids)} users -> @{canonical_target_dom})",
                role_labels=batch_tier0_roles,
                action_label="批量切换特权管理员主域名 (UPN)",
            )

    results: List[Dict[str, Any]] = []
    switched_upns: Dict[str, str] = {}
    if payload.action == "switch_upn_domain":
        assert canonical_target_dom is not None
        id_only_uids = [uid for uid in clean_user_ids if "@" not in uid]
        try:
            live_rows = await _read_by_id(creds, id_only_uids, "id,userPrincipalName,onPremisesSyncEnabled") if id_only_uids else {}
        except GraphAPIError as exc:
            raise HTTPException(status_code=502, detail="读取所选用户当前登录名失败：" + exc.message)

        by_idx_upn: Dict[int, Dict[str, Any]] = {}
        planned_upn: Dict[int, str] = {}
        seen_planned_low: Dict[str, str] = {}
        upn_specs: List[Dict[str, Any]] = []
        for idx, uid in enumerate(clean_user_ids):
            row = live_rows.get(uid)
            if "@" in uid:
                try:
                    row = await graph_client.request(
                        creds,
                        "GET",
                        f"/users/{encoded_ids[idx]}",
                        params={"$select": "id,userPrincipalName,onPremisesSyncEnabled"},
                    )
                except GraphAPIError as exc:
                    by_idx_upn[idx] = {"id": uid, "success": False, "message": exc.message}
                    continue
            if not isinstance(row, dict) or not row.get("userPrincipalName"):
                by_idx_upn[idx] = {"id": uid, "success": False, "message": "未能核实当前登录名"}
                continue
            if bool(row.get("onPremisesSyncEnabled")):
                by_idx_upn[idx] = {"id": uid, "success": False, "message": "本地 AD 同步账号不支持云端切换主域名"}
                continue
            cur_upn = str(row["userPrincipalName"]).strip()
            if "@" not in cur_upn:
                by_idx_upn[idx] = {"id": uid, "success": False, "message": "当前登录名格式异常"}
                continue
            local_part, cur_dom = cur_upn.split("@", 1)
            if cur_dom.lower() == canonical_target_dom.lower():
                by_idx_upn[idx] = {"id": uid, "success": True, "message": "已是目标主域名", "user_principal_name": cur_upn}
                switched_upns[uid] = cur_upn
                seen_planned_low[cur_upn.lower()] = uid
                continue
            candidate_upn = f"{local_part}@{canonical_target_dom}"
            try:
                candidate_upn = await validate_new_upn(org_id, candidate_upn)
            except ValueError as exc:
                by_idx_upn[idx] = {"id": uid, "success": False, "message": str(exc)}
                continue
            cand_low = candidate_upn.lower()
            if cand_low in seen_planned_low:
                by_idx_upn[idx] = {
                    "id": uid,
                    "success": False,
                    "message": f"与同批次另一账号的目标登录名 ({candidate_upn}) 冲突，请先单独修改用户名",
                }
                continue
            seen_planned_low[cand_low] = uid
            planned_upn[idx] = candidate_upn
            patch_ref = encoded_ids[idx]
            if row.get("id"):
                try:
                    canonical_obj_id = validate_graph_object_id(str(row["id"]), "用户 ID")
                    patch_ref = encode_graph_ref(canonical_obj_id, "用户 ID")
                except ValueError as exc:
                    by_idx_upn[idx] = {"id": uid, "success": False, "message": str(exc)}
                    continue
            upn_specs.append(
                {
                    "id": str(idx),
                    "method": "PATCH",
                    "url": f"/users/{patch_ref}",
                    "headers": {"Content-Type": "application/json"},
                    "body": {"userPrincipalName": candidate_upn},
                }
            )

        upn_batch_res = (
            await graph_client.batch_request(creds, upn_specs, chunk_size=20, max_concurrency=3)
            if upn_specs
            else {}
        )
        for idx, uid in enumerate(clean_user_ids):
            if idx in by_idx_upn:
                results.append(by_idx_upn[idx])
                continue
            sc, b_obj = upn_batch_res.get(str(idx), (500, None))
            if 200 <= sc < 300:
                new_val = planned_upn[idx]
                switched_upns[uid] = new_val
                results.append({"id": uid, "success": True, "message": "成功", "user_principal_name": new_val})
            else:
                results.append(
                    {
                        "id": uid,
                        "success": False,
                        "pending": sc >= 500,
                        "message": extract_batch_error_message(sc, b_obj),
                    }
                )
    elif payload.action in (
        "delete",
        "enable",
        "disable",
        "revoke_sessions",
        "disable_password_expiration",
        "enable_password_expiration",
    ):
        existing_rows: Dict[str, Any] = {}
        if payload.action in ("disable_password_expiration", "enable_password_expiration"):
            pol_sem = asyncio.Semaphore(5)

            async def _fetch_user_policy(idx: int, uid: str) -> None:
                async with pol_sem:
                    row = await graph_client.request(
                        creds,
                        "GET",
                        f"/users/{encoded_ids[idx]}",
                        params={"$select": "id,passwordPolicies"},
                    )
                    existing_rows[uid] = row if isinstance(row, dict) else {}

            try:
                await asyncio.gather(*[_fetch_user_policy(idx, uid) for idx, uid in enumerate(clean_user_ids)])
            except GraphAPIError as exc:
                raise HTTPException(status_code=502, detail="读取所选用户当前密码策略失败：" + exc.message)

        specs: List[Dict[str, Any]] = []
        for idx, safe_uid in enumerate(encoded_ids):
            uid = clean_user_ids[idx]
            if payload.action == "delete":
                specs.append({"id": str(idx), "method": "DELETE", "url": f"/users/{safe_uid}"})
            elif payload.action == "enable":
                specs.append({
                    "id": str(idx),
                    "method": "PATCH",
                    "url": f"/users/{safe_uid}",
                    "headers": {"Content-Type": "application/json"},
                    "body": {"accountEnabled": True},
                })
            elif payload.action == "disable":
                specs.append({
                    "id": str(idx),
                    "method": "PATCH",
                    "url": f"/users/{safe_uid}",
                    "headers": {"Content-Type": "application/json"},
                    "body": {"accountEnabled": False},
                })
            elif payload.action in ("disable_password_expiration", "enable_password_expiration"):
                merged_pol = merge_password_policies(
                    (existing_rows.get(uid) or {}).get("passwordPolicies"),
                    payload.action == "disable_password_expiration",
                )
                specs.append({
                    "id": str(idx),
                    "method": "PATCH",
                    "url": f"/users/{safe_uid}",
                    "headers": {"Content-Type": "application/json"},
                    "body": {"passwordPolicies": merged_pol},
                })
            elif payload.action == "revoke_sessions":
                specs.append({"id": str(idx), "method": "POST", "url": f"/users/{safe_uid}/revokeSignInSessions"})

        batch_res = await graph_client.batch_request(creds, specs, chunk_size=20, max_concurrency=3)
        revoke_res: Dict[str, Any] = {}
        if payload.action == "disable" and payload.revoke_sessions:
            revoke_specs = [
                {"id": str(idx), "method": "POST", "url": f"/users/{safe_uid}/revokeSignInSessions"}
                for idx, safe_uid in enumerate(encoded_ids)
                if 200 <= batch_res.get(str(idx), (500, None))[0] < 300
            ]
            if revoke_specs:
                revoke_res = await graph_client.batch_request(creds, revoke_specs, chunk_size=20, max_concurrency=3)

        for idx, uid in enumerate(clean_user_ids):
            status_code, body = batch_res.get(str(idx), (500, None))
            if 200 <= status_code < 300:
                if payload.action == "disable" and payload.revoke_sessions and str(idx) in revoke_res:
                    r_code, r_body = revoke_res[str(idx)]
                    if not (200 <= r_code < 300):
                        results.append({
                            "id": uid,
                            "success": False,
                            "pending": r_code >= 500, "completed_step": "disable",
                            "message": "已禁用，会话撤销结果需检查。" + extract_batch_error_message(r_code, r_body),
                        })
                        continue
                results.append({"id": uid, "success": True, "message": "成功"})
            else:
                results.append({"id": uid, "success": False, "pending": status_code >= 500,
                                "message": extract_batch_error_message(status_code, body)})
    else:
        # Check the source of removals first. Never mix protected rows into a write batch.
        to_add = [s for s in payload.sku_ids if s] if payload.action == "assign_licenses" else []
        to_rem = [s for s in payload.sku_ids if s] if payload.action == "remove_licenses" else []
        try:
            by_idx = await removal_exclusions(creds, clean_user_ids, to_rem) if to_rem else {}
        except GraphAPIError as exc:
            raise HTTPException(409, "许可来源未核实，已停止回收。" + exc.message)
        body_payload = {
            "addLicenses": [{"skuId": sid, "disabledPlans": []} for sid in to_add],
            "removeLicenses": to_rem,
        }
        specs = [
            {
                "id": str(idx),
                "method": "POST",
                "url": f"/users/{safe_uid}/assignLicense",
                "headers": {"Content-Type": "application/json"},
                "body": body_payload,
            }
            for idx, safe_uid in enumerate(encoded_ids)
            if idx not in by_idx
        ]
        batch_res = await graph_client.batch_request(creds, specs, chunk_size=20, max_concurrency=3) if specs else {}
        need_loc: List[tuple[int, str]] = []
        retry_concurrency: List[tuple[int, str]] = []

        for idx, uid in enumerate(clean_user_ids):
            if idx in by_idx:
                continue
            status_code, body = batch_res.get(str(idx), (500, None))
            if 200 <= status_code < 300:
                by_idx[idx] = {"id": uid, "success": True, "message": "成功"}
                continue
            msg = extract_batch_error_message(status_code, body)
            msg_lower = msg.lower()
            err_code = ""
            if isinstance(body, dict) and isinstance(body.get("error"), dict):
                err_code = str(body["error"].get("code") or "").lower()
            if to_add and status_code == 400 and ("usage location" in msg_lower or "usagelocation" in msg_lower):
                need_loc.append((idx, uid))
            elif status_code in (409, 412, 423) or (
                status_code == 400 and ("concurrency" in err_code or "concurrency" in msg_lower or "try again" in msg_lower)
            ):
                retry_concurrency.append((idx, uid))
            else:
                by_idx[idx] = {"id": uid, "success": False, "pending": status_code >= 500, "message": msg}

        sem = asyncio.Semaphore(6)

        if need_loc:
            try:
                default_loc = await get_tenant_country_code(creds)
            except GraphAPIError as exc:
                for idx, uid in need_loc:
                    by_idx[idx] = {"id": uid, "success": False, "pending": exc.error_code == "WriteUncertain", "message": exc.message}
                need_loc = []
        if need_loc:
            patch_specs = [
                {
                    "id": str(idx),
                    "method": "PATCH",
                    "url": f"/users/{encoded_ids[idx]}",
                    "headers": {"Content-Type": "application/json"},
                    "body": {"usageLocation": default_loc},
                }
                for idx, uid in need_loc
            ]
            patch_res = await graph_client.batch_request(creds, patch_specs, chunk_size=20, max_concurrency=3)

            async def _retry_after_loc(idx: int, uid: str) -> None:
                p_code, p_body = patch_res.get(str(idx), (500, None))
                if not (200 <= p_code < 300):
                    by_idx[idx] = {"id": uid, "success": False, "pending": p_code >= 500,
                                   "message": extract_batch_error_message(p_code, p_body)}
                    return
                async with sem:
                    try:
                        await assign_licenses_with_retry(
                            creds,
                            uid,
                            add_sku_ids=to_add,
                            remove_sku_ids=to_rem,
                            usage_location_just_set=True,
                        )
                        by_idx[idx] = {"id": uid, "success": True, "message": "成功"}
                    except GraphAPIError as exc:
                        by_idx[idx] = {"id": uid, "success": False, "pending": exc.error_code == "WriteUncertain", "message": exc.message}

            await asyncio.gather(*[_retry_after_loc(idx, uid) for idx, uid in need_loc])

        if retry_concurrency:
            async def _retry_conc(idx: int, uid: str) -> None:
                async with sem:
                    try:
                        await assign_licenses_with_retry(
                            creds,
                            uid,
                            add_sku_ids=to_add,
                            remove_sku_ids=to_rem,
                        )
                        by_idx[idx] = {"id": uid, "success": True, "message": "成功"}
                    except GraphAPIError as exc:
                        by_idx[idx] = {"id": uid, "success": False, "pending": exc.error_code == "WriteUncertain", "message": exc.message}

            await asyncio.gather(*[_retry_conc(idx, uid) for idx, uid in retry_concurrency])

        results = [by_idx[idx] for idx in range(len(clean_user_ids))]

    ok_count = sum(1 for r in results if r["success"])
    fail_count = len(results) - ok_count
    pending = sum(1 for r in results if r.get("pending"))
    invalidate_org_user_cache(org_id, include_roles=bool(switched_upns))

    batch_detail = f"共 {len(results)} 个，成功 {ok_count}，失败 {fail_count - pending}，待核实 {pending}"
    if canonical_target_dom:
        batch_detail += f", target_domain={canonical_target_dom}"

    record_audit(
        "user",
        f"列表快捷批量操作: {payload.action}",
        status="success" if fail_count == 0 else "warning",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        detail=batch_detail,
        ip_address=get_client_ip(request),
    )
    resp_payload: Dict[str, Any] = {
        "total": len(results),
        "success": ok_count,
        "fail": fail_count,
        "pending": pending,
        "results": results,
    }
    if switched_upns:
        resp_payload["switched_upns"] = switched_upns
    return resp_payload


@router.get("/users/export")
async def export_users(
    org_id: str,
    request: Request,
    fmt: str = "csv",
    search: str = "",
    role_id: str = "",
    domain: str = "",
    sku_id: str = "",
    account_enabled: Optional[bool] = None,
    expanded: bool = True,
    page: int = Query(1, ge=1),
    page_size: int = Query(200, ge=10, le=200),
    scope: str = "page",
    ids: str = "",
    admin: str = Depends(get_current_admin),
) -> Response:
    try:
        _, org_name = get_org_credentials(org_id)
        # Exports own their cursors. They never extend or invalidate an interactive list.
        options: Dict[str, Any] = dict(
            search=search,
            role_id=role_id,
            domain=domain,
            sku_id=sku_id,
            account_enabled=account_enabled,
            page_size=200 if scope == "all" else page_size,
            expanded=expanded,
        )
        if scope == "all":
            options["page_cache"] = TTLCache(32)
        with background_reads():
            data = await list_users(org_id, page=page, **options)
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=404 if "未找到指定组织" in msg else 400, detail=msg)
    except GraphAPIError as exc:
        raise HTTPException(status_code=502, detail=exc.message)

    if scope not in ("all", "page", "selected"):
        raise HTTPException(400, "请选择导出范围")
    items = list(data.get("items", []))
    if scope == "selected":
        selected = {x.strip() for x in ids.split(",") if x.strip()}
        if not selected:
            raise HTTPException(400, "请至少选择一个用户")
        items = [r for r in items if r["id"] in selected]
        if len(items) != len(selected):
            raise HTTPException(409, "本页名单已变化，请刷新后重新选择")
    elif scope == "all":
        if page != 1:
            raise HTTPException(400, "导出全部请从第一页开始")
        try:
            with background_reads():
                page_num = 1
                while len(items) < data["total"]:
                    page_num += 1
                    part = await list_users(org_id, page=page_num, **options)
                    if not part["items"] or part["total"] != data["total"]:
                        raise HTTPException(409, "名单已变化，请刷新后重新导出")
                    items.extend(part["items"])
        except GraphAPIError as exc:
            raise HTTPException(502, exc.message)
        if len(items) != data["total"] or len({r["id"] for r in items}) != data["total"]:
            raise HTTPException(409, "名单已变化，请刷新后重新导出")
    record_audit(
        "user",
        "导出用户",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        detail=f"{fmt} · {len(items)} 人",
        ip_address=get_client_ip(request),
    )
    return await asyncio.to_thread(_render_user_export, items, fmt, page)


def _render_user_export(items: List[Dict[str, Any]], fmt: str, page: int) -> Response:
    headers = [
        "显示名称",
        "姓",
        "名",
        "登录名 (UPN)",
        "邮箱",
        "状态",
        "密码策略",
        "部门",
        "职位",
        "地区",
        "目录角色",
        "许可证",
        "创建时间",
    ]
    rows = (
        [
            sanitize_spreadsheet_cell(u["display_name"]),
            sanitize_spreadsheet_cell(u["surname"]),
            sanitize_spreadsheet_cell(u["given_name"]),
            sanitize_spreadsheet_cell(u["user_principal_name"]),
            sanitize_spreadsheet_cell(u["mail"]),
            "未核实" if u["account_enabled"] is None else ("启用" if u["account_enabled"] else "禁用"),
            "永不过期" if u.get("password_never_expires") else "默认过期",
            sanitize_spreadsheet_cell(u.get("department") or ""),
            sanitize_spreadsheet_cell(u.get("job_title") or ""),
            sanitize_spreadsheet_cell(u["usage_location"]),
            "未核实" if u.get("roles_unknown") else sanitize_spreadsheet_cell("; ".join(r["display_name"] for r in u["roles"])),
            "未核实" if u.get("licenses_unknown") else sanitize_spreadsheet_cell("; ".join(l["product_name"] for l in u["licenses"])),
            sanitize_spreadsheet_cell(u.get("created_at") or ""),
        ]
        for u in items
    )

    fmt_clean = fmt.lower().strip()
    if fmt_clean == "txt":
        text = "\n".join(u["user_principal_name"] for u in items) + ("\n" if items else "")
        return Response(
            content=text.encode("utf-8"),
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename=users_page{page}.txt"},
        )
    if fmt_clean == "xlsx":
        wb = Workbook(write_only=True)
        ws = wb.create_sheet("用户列表")
        ws.append(headers)
        for r in rows:
            ws.append(r)
        out = io.BytesIO()
        wb.save(out)
        return Response(
            content=out.getvalue(),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": f"attachment; filename=users_page{page}.xlsx"},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(headers)
    writer.writerows(rows)
    return Response(
        content=("\ufeff" + buf.getvalue()).encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename=users_page{page}.csv"},
    )


@router.get("/users/verify")
async def verify_users(org_id: str, ids: str = Query(..., max_length=1700),
                       admin: str = Depends(get_current_admin)) -> List[Dict[str, Any]]:
    user_ids = list(dict.fromkeys(ids.split(",")))
    if len(user_ids) > 20 or not all(re.fullmatch(r"[A-Za-z0-9_-]{1,80}", uid) for uid in user_ids):
        raise HTTPException(400, "一次可核实 1–20 个目录对象 ID")
    try:
        with background_reads():
            return await read_changed_users(org_id, user_ids)
    except ValueError as exc:
        raise HTTPException(404, str(exc))
    except GraphAPIError as exc:
        raise HTTPException(502, exc.message)


@router.get("/users/{user_id}")
async def user_detail(org_id: str, user_id: str, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    try:
        return await get_user_detail(org_id, user_id)
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=404 if "未找到指定组织" in msg else 400, detail=msg)
    except GraphAPIError as exc:
        status_code = 404 if exc.status_code == 404 else 502
        raise HTTPException(status_code=status_code, detail=exc.message)


@router.patch("/users/{user_id}")
async def patch_user(
    org_id: str,
    user_id: str,
    payload: UpdateUserRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    ip = get_client_ip(request)
    raw_target_upn = (payload.target_upn or "").strip()
    audit_target = raw_target_upn[:256] if raw_target_upn else user_id

    clean_new_password: Optional[str] = None
    if payload.new_password is not None:
        clean_new_password = payload.new_password.strip()
        if not clean_new_password:
            raise HTTPException(status_code=400, detail="新密码不能为空或仅包含空格")
        ok, msg = check_password_complexity(clean_new_password)
        if not ok:
            raise HTTPException(status_code=400, detail=msg or "密码不符合复杂度要求")

    tier0_upn_verified = False
    try:
        creds, org_name = get_org_credentials(org_id)
        before_upn_cb = None
        if payload.user_principal_name is not None:
            # Validate UPN syntax & verified domain first before reading Graph or checking Tier-0 step-up
            await validate_new_upn(org_id, payload.user_principal_name)

            async def _before_upn_write(resolved_uid: str, cur_upn: str) -> bool:
                tier0_roles = await get_user_tier0_roles(org_id, creds, resolved_uid)
                if not tier0_roles:
                    return False
                _verify_tier0_role_step_up(
                    admin=admin,
                    ip=ip,
                    password=payload.admin_password,
                    totp_code=payload.totp_code,
                    org_id=org_id,
                    org_name=org_name,
                    target_label=cur_upn or audit_target,
                    role_labels=tier0_roles,
                    action_label="修改特权管理员登录名 (UPN)",
                )
                return True

            before_upn_cb = _before_upn_write

        res = await update_user(
            org_id,
            user_id,
            display_name=payload.display_name,
            given_name=payload.given_name,
            surname=payload.surname,
            department=payload.department,
            job_title=payload.job_title,
            office_location=payload.office_location,
            mobile_phone=payload.mobile_phone,
            user_principal_name=payload.user_principal_name,
            other_mails=payload.other_mails,
            password_never_expires=payload.password_never_expires,
            usage_location=payload.usage_location,
            account_enabled=payload.account_enabled,
            new_password=clean_new_password,
            force_change_password=payload.force_change_password,
            revoke_sessions=payload.revoke_sessions,
            allow_privileged=payload.allow_privileged,
            original=payload.original,
            on_before_upn_write=before_upn_cb,
        )
    except HTTPException:
        raise
    except DirectoryConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except GraphAPIError as exc:
        raise HTTPException(status_code=400, detail=exc.message)

    if not res.get("updated"):
        return res

    tier0_upn_verified = bool(res.get("tier0_verified"))
    real_uid = str(res.get("user_id") or user_id)
    fields = res.get("fields", [])
    if fields == ["passwordProfile"]:
        audit_action = "重置用户密码"
    elif "userPrincipalName" in fields:
        audit_action = "修改特权用户登录名 (UPN)（已通过密码+2FA验证）" if tier0_upn_verified else "修改用户登录名 (UPN)"
    else:
        audit_action = "更新用户信息"
    detail_parts = [f"fields={','.join(fields)}", f"revoked={bool(res.get('sessions_revoked'))}"]
    if res.get("user_principal_name"):
        detail_parts.append(f"new_upn={res['user_principal_name']}")
    if "other_mails" in res:
        detail_parts.append(f"other_mails_count={len(res.get('other_mails') or [])}")
    if res.get("revoke_warning"):
        detail_parts.append("revoke_failed=true")
    if audit_target != real_uid:
        detail_parts.append(f"user_id={real_uid}")
    record_audit(
        "user",
        audit_action,
        status="warning" if (tier0_upn_verified or res.get("revoke_warning")) else "success",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=audit_target,
        detail=", ".join(detail_parts),
        ip_address=ip,
    )
    return res


@router.put("/users/{user_id}/licenses")
async def put_user_licenses(
    org_id: str,
    user_id: str,
    payload: UpdateLicensesRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        _, org_name = get_org_credentials(org_id)
        res = await update_user_licenses(
            org_id,
            user_id,
            target_sku_ids=payload.target_sku_ids,
            add_sku_ids=payload.add_sku_ids,
            remove_sku_ids=payload.remove_sku_ids,
            ensure_usage_location=payload.ensure_usage_location,
            original_sku_ids=payload.original_sku_ids,
            disabled_plans_by_sku=payload.disabled_plans_by_sku,
            original_disabled_plans_by_sku=payload.original_disabled_plans_by_sku,
        )
    except DirectoryConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except GraphAPIError as exc:
        raise HTTPException(status_code=400, detail=exc.message)

    upd_plans = res.get("updated_plans") or []
    if not res.get("added") and not res.get("removed") and not upd_plans:
        return res

    detail_str = f"+{len(res['added'])} / -{len(res['removed'])}"
    if upd_plans:
        detail_str += f" / 子服务调整 {len(upd_plans)}"
    record_audit(
        "user",
        "变更用户许可证与子服务" if upd_plans else "变更用户许可证",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=user_id,
        detail=detail_str,
        ip_address=get_client_ip(request),
    )
    return res


@router.put("/users/{user_id}/roles")
async def put_user_roles(
    org_id: str,
    user_id: str,
    payload: UpdateRolesRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    ip = get_client_ip(request)
    raw_target_upn = (payload.target_upn or "").strip()
    audit_target = raw_target_upn[:256] if raw_target_upn else user_id
    eff_password = payload.admin_password if payload.admin_password is not None else payload.password
    try:
        _, org_name = get_org_credentials(org_id)
        res = await update_user_roles(
            org_id,
            user_id,
            payload.role_definition_ids,
            payload.original_role_ids,
            on_tier0_verification=lambda tier0_labels: _verify_tier0_role_step_up(
                admin=admin,
                ip=ip,
                password=eff_password,
                totp_code=payload.totp_code,
                org_id=org_id,
                org_name=org_name,
                target_label=audit_target,
                role_labels=tier0_labels,
            ),
        )
    except HTTPException:
        raise
    except DirectoryConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except GraphAPIError as exc:
        raise HTTPException(status_code=400, detail=exc.message)

    tier0_verified = bool(res.get("tier0_verified"))
    tier0_roles = res.get("tier0_roles") or []
    detail_parts = [f"+{len(res['added'])} / -{len(res['removed'])}"]
    if tier0_roles:
        detail_parts.append(f"tier0={'、'.join(tier0_roles)}")
    if audit_target != user_id:
        detail_parts.append(f"user_id={user_id}")

    record_audit(
        "user",
        "变更用户最高特权目录角色（已通过密码+2FA验证）" if tier0_verified else "变更用户目录角色",
        status="warning" if tier0_verified else "success",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=audit_target,
        detail=", ".join(detail_parts),
        ip_address=ip,
    )
    return res


@router.post("/users/{user_id}/revoke-sessions")
async def revoke_sessions(
    org_id: str,
    user_id: str,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        _, org_name = get_org_credentials(org_id)
        res = await revoke_user_sessions(org_id, user_id)
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=404 if "未找到指定组织" in msg else 400, detail=msg)
    except GraphAPIError as exc:
        raise HTTPException(status_code=400, detail=exc.message)

    record_audit(
        "user",
        "撤销用户登录会话",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=user_id,
        ip_address=get_client_ip(request),
    )
    return res


@router.delete("/users/{user_id}")
async def remove_user(
    org_id: str,
    user_id: str,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        _, org_name = get_org_credentials(org_id)
        res = await delete_user(org_id, user_id)
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=404 if "未找到指定组织" in msg else 400, detail=msg)
    except GraphAPIError as exc:
        raise HTTPException(status_code=400, detail=exc.message)

    record_audit(
        "user",
        "删除用户（移入回收站）",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=user_id,
        ip_address=get_client_ip(request),
    )
    return res


# ---------------------------------------------------------------------------
# User Authentication / MFA / TAP / OneDrive / Sign-In Risk Audit
# ---------------------------------------------------------------------------

@router.get("/users/{user_id}/authentication")
async def get_user_authentication(
    org_id: str,
    user_id: str,
    response: Response,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    try:
        return await list_user_auth_methods(org_id, user_id)
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=404 if "未找到指定组织" in msg else 400, detail=msg)
    except GraphAPIError as exc:
        code = 404 if exc.status_code == 404 else 502
        raise HTTPException(status_code=code, detail=exc.message)


@router.delete("/users/{user_id}/authentication/{method_segment}/{method_id}")
async def remove_user_authentication_method(
    org_id: str,
    user_id: str,
    method_segment: str,
    method_id: str,
    request: Request,
    response: Response,
    payload: Optional[AuthMethodDeleteRequest] = Body(default=None),
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    _check_gov_mfa_rate_limit(org_id, admin)
    ip = get_client_ip(request)
    raw_upn = ((payload.target_upn if payload else None) or "").strip()
    audit_target = raw_upn[:256] if raw_upn else user_id
    try:
        _, org_name = get_org_credentials(org_id)
        res = await delete_user_auth_method(
            org_id,
            user_id,
            method_segment,
            method_id,
            on_tier0_verification=lambda tier0_labels: _verify_tier0_role_step_up(
                admin=admin,
                ip=ip,
                password=payload.admin_password if payload else None,
                totp_code=payload.totp_code if payload else None,
                org_id=org_id,
                org_name=org_name,
                target_label=audit_target,
                role_labels=tier0_labels,
                action_label="删除特权管理员 MFA 认证方式",
            ),
        )
    except HTTPException:
        raise
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=404 if "未找到指定组织" in msg else 400, detail=msg)
    except GraphAPIError as exc:
        code = 403 if exc.status_code == 403 else (404 if exc.status_code == 404 else 400)
        raise HTTPException(status_code=code, detail=exc.message)

    tier0_verified = bool(res.get("tier0_verified"))
    real_uid = str(res.get("user_id") or user_id)
    detail_parts = [
        f"type={res.get('type_label')}",
        f"segment={method_segment}",
        f"method_id={res.get('method_id') or method_id}",
    ]
    if res.get("tier0_roles"):
        detail_parts.append(f"tier0={'、'.join(res['tier0_roles'])}")
    if audit_target != real_uid:
        detail_parts.append(f"user_id={real_uid}")
    record_audit(
        "user",
        "删除特权用户 MFA 认证方式（已通过密码+2FA验证）" if tier0_verified else "删除用户 MFA 认证方式",
        status="warning" if tier0_verified else "success",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=audit_target,
        detail=", ".join(detail_parts),
        ip_address=ip,
    )
    return res


@router.post("/users/{user_id}/authentication/reset-mfa")
async def reset_user_mfa(
    org_id: str,
    user_id: str,
    request: Request,
    response: Response,
    payload: Optional[ResetMfaRequest] = Body(default=None),
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    _check_gov_mfa_rate_limit(org_id, admin)
    ip = get_client_ip(request)
    eff = payload or ResetMfaRequest()
    raw_upn = (eff.target_upn or "").strip()
    audit_target = raw_upn[:256] if raw_upn else user_id
    try:
        _, org_name = get_org_credentials(org_id)
        res = await reset_user_mfa_methods(
            org_id,
            user_id,
            include_tap=bool(eff.include_tap),
            revoke_sessions=bool(eff.revoke_sessions),
            on_tier0_verification=lambda tier0_labels: _verify_tier0_role_step_up(
                admin=admin,
                ip=ip,
                password=eff.admin_password,
                totp_code=eff.totp_code,
                org_id=org_id,
                org_name=org_name,
                target_label=audit_target,
                role_labels=tier0_labels,
                action_label="重置特权管理员 MFA 认证方式",
            ),
        )
    except HTTPException:
        raise
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=404 if "未找到指定组织" in msg else 400, detail=msg)
    except GraphAPIError as exc:
        code = 403 if exc.status_code == 403 else 400
        raise HTTPException(status_code=code, detail=exc.message)

    tier0_verified = bool(res.get("tier0_verified"))
    real_uid = str(res.get("user_id") or user_id)
    detail_parts = [
        f"deleted={res['deleted_count']}",
        f"failed={res['failed_count']}",
        f"revoked={bool(res.get('sessions_revoked'))}",
    ]
    if res.get("revoke_warning"):
        detail_parts.append("revoke_failed=true")
    if res.get("tier0_roles"):
        detail_parts.append(f"tier0={'、'.join(res['tier0_roles'])}")
    if audit_target != real_uid:
        detail_parts.append(f"user_id={real_uid}")
    record_audit(
        "user",
        "重置特权用户全部 MFA 认证方式（已通过密码+2FA验证）" if tier0_verified else "重置用户全部 MFA 认证方式",
        status="warning" if (tier0_verified or res["failed_count"] > 0 or res.get("revoke_warning")) else "success",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=audit_target,
        detail=", ".join(detail_parts),
        ip_address=ip,
    )
    return res


@router.post("/users/{user_id}/authentication/tap")
async def create_user_tap_endpoint(
    org_id: str,
    user_id: str,
    payload: IssueTapRequest,
    request: Request,
    response: Response,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    _check_gov_mfa_rate_limit(org_id, admin)
    ip = get_client_ip(request)
    raw_upn = (payload.target_upn or "").strip()
    audit_target = raw_upn[:256] if raw_upn else user_id
    try:
        _, org_name = get_org_credentials(org_id)
        res = await issue_user_tap(
            org_id,
            user_id,
            lifetime_in_minutes=payload.lifetime_in_minutes,
            is_usable_once=payload.is_usable_once,
            on_tier0_verification=lambda tier0_labels: _verify_tier0_role_step_up(
                admin=admin,
                ip=ip,
                password=payload.admin_password,
                totp_code=payload.totp_code,
                org_id=org_id,
                org_name=org_name,
                target_label=audit_target,
                role_labels=tier0_labels,
                action_label="签发特权管理员 TAP 临时通行证",
            ),
        )
    except HTTPException:
        raise
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=404 if "未找到指定组织" in msg else 400, detail=msg)
    except GraphAPIError as exc:
        code = 403 if exc.status_code == 403 else 400
        raise HTTPException(status_code=code, detail=exc.message)

    # Security invariant: NEVER write temporary_access_pass plaintext code into AuditLog!
    tier0_verified = bool(res.get("tier0_verified"))
    real_uid = str(res.get("user_id") or user_id)
    detail_parts = [
        f"lifetime_min={res['lifetime_in_minutes']}",
        f"usable_once={res['is_usable_once']}",
        f"expires={res.get('expires_at')}",
    ]
    if res.get("tier0_roles"):
        detail_parts.append(f"tier0={'、'.join(res['tier0_roles'])}")
    if audit_target != real_uid:
        detail_parts.append(f"user_id={real_uid}")
    record_audit(
        "user",
        "签发特权用户 TAP 临时访问通行证（已通过密码+2FA验证）" if tier0_verified else "签发用户 TAP 临时访问通行证",
        status="warning",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=audit_target,
        detail=", ".join(detail_parts),
        ip_address=ip,
    )
    return res


@router.get("/users/{user_id}/onedrive")
async def get_user_onedrive(
    org_id: str,
    user_id: str,
    response: Response,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    try:
        return await get_user_onedrive_info(org_id, user_id)
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=404 if "未找到指定组织" in msg else 400, detail=msg)
    except GraphAPIError as exc:
        code = 404 if exc.status_code == 404 else 502
        raise HTTPException(status_code=code, detail=exc.message)


@router.get("/users/{user_id}/sign-ins")
async def get_user_sign_ins(
    org_id: str,
    user_id: str,
    response: Response,
    top: int = Query(15, ge=1, le=30),
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    try:
        return await get_user_sign_in_activity(org_id, user_id, top=top)
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=404 if "未找到指定组织" in msg else 400, detail=msg)
    except GraphAPIError as exc:
        code = 404 if exc.status_code == 404 else 502
        raise HTTPException(status_code=code, detail=exc.message)


# ---------------------------------------------------------------------------
# Recycle Bin (Deleted Users)
# ---------------------------------------------------------------------------

@router.get("/deleted-users")
async def get_deleted_users(
    org_id: str,
    refresh: bool = False,
    admin: str = Depends(get_current_admin),
) -> List[Dict[str, Any]]:
    try:
        return await list_deleted_users(org_id, force_refresh=refresh)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
        raise HTTPException(status_code=502, detail=exc.message)


@router.post("/deleted-users/{user_id}/restore")
async def restore_user(
    org_id: str,
    user_id: str,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        _, org_name = get_org_credentials(org_id)
        res = await restore_deleted_user(org_id, user_id)
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=404 if "未找到指定组织" in msg else 400, detail=msg)
    except GraphAPIError as exc:
        raise HTTPException(status_code=400, detail=exc.message)

    record_audit(
        "recycle_bin",
        "恢复已删除用户",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=user_id,
        ip_address=get_client_ip(request),
    )
    return res


@router.delete("/deleted-users/{user_id}")
async def purge_user(
    org_id: str,
    user_id: str,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        _, org_name = get_org_credentials(org_id)
        res = await permanent_delete_user(org_id, user_id)
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=404 if "未找到指定组织" in msg else 400, detail=msg)
    except GraphAPIError as exc:
        raise HTTPException(status_code=400, detail=exc.message)

    record_audit(
        "recycle_bin",
        "彻底清除已删除用户",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=user_id,
        ip_address=get_client_ip(request),
    )
    return res


@router.post("/deleted-users/batch")
async def batch_deleted(
    org_id: str,
    payload: DeletedBatchRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        _, org_name = get_org_credentials(org_id)
        res = await batch_deleted_users_action(org_id, payload.user_ids, payload.action)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except GraphAPIError as exc:
        raise HTTPException(status_code=400, detail=exc.message)

    record_audit(
        "recycle_bin",
        f"回收站批量操作: {payload.action}",
        status="success" if res["fail"] == 0 else "warning",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        detail=f"共 {res['total']} 个，成功 {res['success']}，失败 {res['fail']}",
        ip_address=get_client_ip(request),
    )
    return res
