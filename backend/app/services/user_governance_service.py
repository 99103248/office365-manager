import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable, Dict, List, Optional, Set, Tuple, TypeVar
from urllib.parse import urlparse

from app.core.security import encode_graph_ref, odata_quote, validate_graph_object_id, validate_graph_ref
from app.db.models import to_utc_iso
from app.services.cache import org_cache
from app.services.graph_client import GraphAPIError, GraphCredentials, graph_client
from app.services.org_service import _decode_jwt_claims, _parse_iso_dt, get_org_credentials
from app.services.user_service import (
    BUILTIN_ROLE_ZH_LABELS,
    _HIGH_PRIVILEGE_ROLE_TEMPLATE_IDS,
    is_tier0_privileged_role,
)

_T = TypeVar("_T")
_MFA_RESET_RETRY_DELAY_SECONDS: float = 0.25

_TRUSTED_SHAREPOINT_HOST_SUFFIXES: Tuple[str, ...] = (
    ".sharepoint.com",
    ".sharepoint.cn",
    ".sharepoint.us",
    ".sharepoint.de",
    ".sharepoint-df.com",
    ".onedrive.live.com",
    ".1drv.com",
    ".office.com",
    ".microsoft.com",
    ".partner.onmschina.cn",
)

# Strictly whitelisted Graph v1.0 removable authentication method collection segments.
# Note: passwordMethods is intentionally excluded because Graph prohibits deleting a user's primary password method.
_DELETABLE_AUTH_SEGMENTS: Dict[str, str] = {
    "phoneMethods": "手机短信 / 语音电话",
    "passwordlessMicrosoftAuthenticatorMethods": "Microsoft Authenticator 免密登录",
    "microsoftAuthenticatorMethods": "Microsoft Authenticator 应用",
    "fido2Methods": "FIDO2 安全密钥 / 通行密钥",
    "emailMethods": "备用邮箱验证码",
    "softwareOathMethods": "第三方 TOTP 验证器 (Software OATH)",
    "temporaryAccessPassMethods": "TAP 临时访问通行证",
    "windowsHelloForBusinessMethods": "Windows Hello 企业版",
}

_ODATA_AUTH_TYPE_META: Dict[str, Tuple[str, str, str, bool]] = {
    "#microsoft.graph.passwordauthenticationmethod": ("password", "passwordMethods", "主登录密码", False),
    "#microsoft.graph.phoneauthenticationmethod": ("phone", "phoneMethods", "手机短信 / 语音电话", True),
    "#microsoft.graph.passwordlessmicrosoftauthenticatorauthenticationmethod": (
        "authenticator_passwordless",
        "passwordlessMicrosoftAuthenticatorMethods",
        "Microsoft Authenticator 免密登录",
        True,
    ),
    "#microsoft.graph.microsoftauthenticatorauthenticationmethod": (
        "authenticator",
        "microsoftAuthenticatorMethods",
        "Microsoft Authenticator 应用",
        True,
    ),
    "#microsoft.graph.fido2authenticationmethod": ("fido2", "fido2Methods", "FIDO2 安全密钥 / 通行密钥", True),
    "#microsoft.graph.emailauthenticationmethod": ("email", "emailMethods", "备用邮箱验证码", True),
    "#microsoft.graph.softwareoathauthenticationmethod": (
        "software_oath",
        "softwareOathMethods",
        "第三方 TOTP 验证器 (Software OATH)",
        True,
    ),
    "#microsoft.graph.temporaryaccesspassauthenticationmethod": (
        "tap",
        "temporaryAccessPassMethods",
        "TAP 临时访问通行证",
        True,
    ),
    "#microsoft.graph.windowshelloforbusinessauthenticationmethod": (
        "windows_hello",
        "windowsHelloForBusinessMethods",
        "Windows Hello 企业版",
        True,
    ),
    "#microsoft.graph.platformcredentialauthenticationmethod": (
        "platform_credential",
        "platformCredentialMethods",
        "设备平台通行密钥",
        False,
    ),
}

_PHONE_TYPE_LABELS: Dict[str, str] = {
    "mobile": "移动手机",
    "alternateMobile": "备用手机",
    "office": "办公座机",
}

_QUOTA_STATE_LABELS: Dict[str, str] = {
    "normal": "正常",
    "nearing": "接近配额上限",
    "critical": "配额即将耗尽",
    "exceeded": "已超出配额",
}

_RISK_LEVEL_LABELS: Dict[str, str] = {
    "none": "正常",
    "hidden": "正常",
    "low": "低风险",
    "medium": "中风险",
    "high": "高风险",
}

_RISK_STATE_LABELS: Dict[str, str] = {
    "none": "无风险",
    "atRisk": "存在风险",
    "confirmedCompromised": "确认失陷",
    "remediated": "已修复",
    "dismissed": "已忽略",
    "confirmedSafe": "确认安全",
    "unknownFutureValue": "未知",
}

_CA_STATUS_LABELS: Dict[str, str] = {
    "success": "条件访问通过",
    "failure": "条件访问拦截",
    "notApplied": "未触发策略",
    "unknownFutureValue": "未知",
}

_COMMON_SIGNIN_ERROR_ZH: Dict[int, str] = {
    0: "登录成功",
    50034: "用户账号不存在于当前目录",
    50053: "账号因多次密码错误或风险触发智能锁定 (Smart Lockout)",
    50055: "用户密码已过期，需更新密码",
    50057: "该用户账号已被管理员禁用",
    50072: "需要注册多因素身份验证 (MFA)",
    50074: "需要完成强身份验证 (MFA)",
    50076: "策略变更或异地登录，需完成多因素身份验证 (MFA)",
    50079: "需要引导用户注册多因素身份验证 (MFA)",
    50126: "用户名或密码输入错误",
    50133: "会话已过期或已被管理员撤销",
    50158: "外部安全质询未通过",
    53003: "被条件访问策略 (Conditional Access) 阻止访问",
    70044: "会话令牌已过期，需重新登录",
}


def _app_token_roles(creds: GraphCredentials) -> Set[str]:
    cached = graph_client.peek_cached_token(creds)
    if not cached:
        return set()
    raw = _decode_jwt_claims(cached).get("roles")
    if isinstance(raw, list):
        return {str(r).strip() for r in raw if str(r).strip()}
    return set()


def _is_permission_403(exc: GraphAPIError) -> bool:
    if exc.status_code == 403:
        return True
    code = (exc.error_code or "").lower()
    msg = (exc.message or "").lower()
    return (
        "authorization_requestdenied" in code
        or "accessdenied" in code
        or "insufficient privileges" in msg
        or "access denied" in msg
        or "missing scope" in msg
        or "authentication_msgraphpermissionmissing" in code
        or ("permission" in msg and exc.status_code in (401, 403))
    )


async def _run_with_fresh_token_retry_on_403(
    creds: GraphCredentials,
    expected_roles: Set[str],
    op: Callable[[], Awaitable[_T]],
) -> _T:
    """If a cached 58-minute JWT causes a 403 right after portal consent, refresh the token once and retry."""
    try:
        return await op()
    except GraphAPIError as exc:
        if not _is_permission_403(exc) or not graph_client.peek_cached_token(creds):
            raise
        if _app_token_roles(creds) & expected_roles:
            raise
        try:
            fresh_tok = await graph_client.get_access_token(creds, force_refresh=True)
            raw_roles = _decode_jwt_claims(fresh_tok).get("roles")
            new_roles = {str(r).strip() for r in raw_roles if str(r).strip()} if isinstance(raw_roles, list) else set()
        except Exception:
            raise exc
        if new_roles & expected_roles:
            return await op()
        raise


def _sanitize_https_url(raw_url: Any, *, trusted_sharepoint_only: bool = False) -> Optional[str]:
    cand = str(raw_url or "").strip()
    if not cand:
        return None
    try:
        parsed = urlparse(cand)
        host = (parsed.hostname or "").lower()
        if parsed.scheme.lower() != "https" or not host or parsed.username or parsed.password:
            return None
        if trusted_sharepoint_only and not any(host.endswith(suf) for suf in _TRUSTED_SHAREPOINT_HOST_SUFFIXES):
            return None
        return cand
    except Exception:
        return None


async def _resolve_canonical_user_guid(creds: GraphCredentials, user_id: str) -> str:
    clean = validate_graph_ref(user_id, "用户 ID")
    if "@" not in clean:
        return validate_graph_object_id(clean, "用户 ID")
    safe_uid = encode_graph_ref(clean, "用户 ID")
    resp = await graph_client.request(creds, "GET", f"/users/{safe_uid}", params={"$select": "id"})
    resolved = str((resp or {}).get("id") or "").strip() if isinstance(resp, dict) else ""
    if not resolved:
        raise GraphAPIError("未能核实目标用户唯一对象 ID", status_code=404)
    return validate_graph_object_id(resolved, "用户 ID")


async def get_user_tier0_roles(org_id: str, creds: GraphCredentials, user_id: str) -> List[str]:
    """Verify live direct, Role-Assignable-Group-inherited, and PIM-Eligible directory roles to detect Tier-0 admins.
    Fails closed if Graph role assignments or transitive memberships cannot be verified.
    """
    canonical_uid = await _resolve_canonical_user_guid(creds, user_id)
    safe_uid = encode_graph_ref(canonical_uid, "用户 ID")
    safe_lit = odata_quote(canonical_uid, "用户 ID")

    direct_task = graph_client.get_all_pages(
        creds,
        "/roleManagement/directory/roleAssignments",
        params={
            "$filter": f"principalId eq {safe_lit}",
            "$expand": "roleDefinition($select=id,displayName,templateId)",
        },
    )
    transitive_task = graph_client.get_all_pages(
        creds,
        f"/users/{safe_uid}/transitiveMemberOf",
        params={"$select": "id,displayName,roleTemplateId,isAssignableToRole"},
    )
    assignments, transitive_items = await asyncio.gather(direct_task, transitive_task)

    matched: List[str] = []
    seen: Set[str] = set()

    def _record_if_tier0(rid: str, dname: str, tid: str = "") -> None:
        eff_name = (
            dname
            or _HIGH_PRIVILEGE_ROLE_TEMPLATE_IDS.get(rid.lower(), "")
            or _HIGH_PRIVILEGE_ROLE_TEMPLATE_IDS.get(tid.lower(), "")
        )
        if is_tier0_privileged_role(rid, eff_name, tid):
            zh = BUILTIN_ROLE_ZH_LABELS.get(eff_name, "")
            lbl = f"{zh} ({eff_name})" if (zh and eff_name) else (eff_name or rid)
            if lbl not in seen:
                seen.add(lbl)
                matched.append(lbl)

    for a in assignments:
        if not isinstance(a, dict):
            continue
        rd = a.get("roleDefinition") or {}
        rid = str(rd.get("id") or a.get("roleDefinitionId") or "").strip()
        dname = str(rd.get("displayName") or "").strip()
        tid = str(rd.get("templateId") or "").strip()
        _record_if_tier0(rid, dname, tid)

    group_ids: List[str] = []
    for item in transitive_items:
        if not isinstance(item, dict) or not item.get("id"):
            continue
        otype = str(item.get("@odata.type") or "").strip().lower()
        if otype == "#microsoft.graph.directoryrole" or item.get("roleTemplateId"):
            _record_if_tier0(
                str(item.get("id") or "").strip(),
                str(item.get("displayName") or "").strip(),
                str(item.get("roleTemplateId") or "").strip(),
            )
        elif otype in ("", "#microsoft.graph.group") and item.get("isAssignableToRole") is not False:
            gid_clean = str(item.get("id") or "").strip()
            if gid_clean:
                try:
                    group_ids.append(validate_graph_object_id(gid_clean, "群组 ID"))
                except ValueError:
                    pass

    # Live Fail-Closed check of Role-Assignable Group assignments on cold cache (with 400 per-group fallback for sovereign clouds)
    if group_ids:
        grp_sem = asyncio.Semaphore(5)

        async def _query_single_group_roles(gid: str) -> List[Dict[str, Any]]:
            async with grp_sem:
                return await graph_client.get_all_pages(
                    creds,
                    "/roleManagement/directory/roleAssignments",
                    params={
                        "$filter": f"principalId eq {odata_quote(gid, '群组 ID')}",
                        "$expand": "roleDefinition($select=id,displayName,templateId)",
                    },
                )

        for idx in range(0, len(group_ids), 15):
            chunk = group_ids[idx : idx + 15]
            g_filter = (
                f"principalId eq {odata_quote(chunk[0], '群组 ID')}"
                if len(chunk) == 1
                else f"principalId in ({','.join(odata_quote(gid, '群组 ID') for gid in chunk)})"
            )
            try:
                grp_assignments = await graph_client.get_all_pages(
                    creds,
                    "/roleManagement/directory/roleAssignments",
                    params={
                        "$filter": g_filter,
                        "$expand": "roleDefinition($select=id,displayName,templateId)",
                    },
                )
            except GraphAPIError as exc:
                if exc.status_code != 400 or len(chunk) <= 1:
                    raise
                per_grp = await asyncio.gather(*[_query_single_group_roles(gid) for gid in chunk])
                grp_assignments = [row for sub in per_grp for row in sub]
            for a in grp_assignments:
                if not isinstance(a, dict):
                    continue
                rd = a.get("roleDefinition") or {}
                _record_if_tier0(
                    str(rd.get("id") or a.get("roleDefinitionId") or "").strip(),
                    str(rd.get("displayName") or "").strip(),
                    str(rd.get("templateId") or "").strip(),
                )

    # Check PIM Eligible Tier-0 roles (including group-scoped PIM eligibility) when app holds role/PIM read scopes
    token_roles = _app_token_roles(creds)
    if not token_roles or (
        token_roles
        & {
            "RoleManagement.ReadWrite.Directory",
            "RoleManagement.Read.Directory",
            "RoleEligibilitySchedule.Read.Directory",
            "RoleEligibilitySchedule.ReadWrite.Directory",
        }
    ):
        pim_sem = asyncio.Semaphore(5)

        async def _query_single_pim(pid: str) -> Tuple[bool, List[Dict[str, Any]]]:
            async with pim_sem:
                try:
                    rows = await graph_client.get_all_pages(
                        creds,
                        "/roleManagement/directory/roleEligibilityScheduleInstances",
                        params={
                            "$filter": f"principalId eq {odata_quote(pid, '主体 ID')}",
                            "$expand": "roleDefinition($select=id,displayName,templateId)",
                        },
                    )
                    return True, rows
                except GraphAPIError as exc:
                    if exc.status_code in (400, 403, 404, 501):
                        return False, []
                    raise

        pim_principals = [canonical_uid] + list(group_ids)
        for idx in range(0, len(pim_principals), 15):
            p_chunk = pim_principals[idx : idx + 15]
            p_filter = (
                f"principalId eq {odata_quote(p_chunk[0], '主体 ID')}"
                if len(p_chunk) == 1
                else f"principalId in ({','.join(odata_quote(pid, '主体 ID') for pid in p_chunk)})"
            )
            try:
                pim_items = await graph_client.get_all_pages(
                    creds,
                    "/roleManagement/directory/roleEligibilityScheduleInstances",
                    params={
                        "$filter": p_filter,
                        "$expand": "roleDefinition($select=id,displayName,templateId)",
                    },
                )
            except GraphAPIError as exc:
                if exc.status_code == 400 and len(p_chunk) > 1:
                    per_pim = await asyncio.gather(*[_query_single_pim(pid) for pid in p_chunk])
                    if not any(ok for ok, _ in per_pim):
                        break
                    pim_items = [row for _, sub in per_pim for row in sub]
                elif exc.status_code in (400, 403, 404, 501):
                    # Non-P2 tenants or apps without optional RoleEligibilitySchedule scope return 400/403/404/501 here
                    break
                else:
                    raise
            for pim in pim_items:
                if not isinstance(pim, dict):
                    continue
                rd = pim.get("roleDefinition") or {}
                _record_if_tier0(
                    str(rd.get("id") or pim.get("roleDefinitionId") or "").strip(),
                    str(rd.get("displayName") or "").strip(),
                    str(rd.get("templateId") or "").strip(),
                )

    # Also check group-expanded role assignment cache if populated
    cached = org_cache.get(f"{org_id}:role_assignments")
    if isinstance(cached, tuple) and len(cached) == 2 and isinstance(cached[0], dict):
        for r in (cached[0].get(canonical_uid) or cached[0].get(canonical_uid.lower()) or []):
            if isinstance(r, dict):
                _record_if_tier0(str(r.get("id") or ""), str(r.get("display_name") or ""))

    return matched


def _format_auth_method_item(raw: Dict[str, Any]) -> Dict[str, Any]:
    odata_type = str(raw.get("@odata.type") or "").strip().lower()
    kind, segment, type_label, deletable = _ODATA_AUTH_TYPE_META.get(
        odata_type, ("other", "", "其他认证方式", False)
    )
    mid = str(raw.get("id") or "").strip()
    created_at = raw.get("createdDateTime")
    detail = ""
    sub_detail = ""
    extra: Dict[str, Any] = {}

    if kind == "password":
        detail = "主登录密码"
        sub_detail = "不可直接删除，可通过「重置密码」修改"
    elif kind == "phone":
        phone_num = str(raw.get("phoneNumber") or "").strip()
        ptype_raw = str(raw.get("phoneType") or "").strip()
        ptype_zh = _PHONE_TYPE_LABELS.get(ptype_raw, ptype_raw or "手机")
        sms_state = str(raw.get("smsSignInState") or "").strip()
        detail = f"{phone_num or '已绑定号码'} ({ptype_zh})"
        if sms_state == "ready":
            sub_detail = "已启用短信免密登录"
        extra = {"phone_number": phone_num, "phone_type": ptype_raw, "sms_sign_in_state": sms_state}
    elif kind in ("authenticator", "authenticator_passwordless"):
        dev_name = str(raw.get("displayName") or "").strip() or "Authenticator 设备"
        app_ver = str(raw.get("phoneAppVersion") or "").strip()
        dev_tag = str(raw.get("deviceTag") or "").strip()
        detail = dev_name
        parts = [
            p
            for p in (
                "手机免密登录已开启" if kind == "authenticator_passwordless" else "",
                f"版本 {app_ver}" if app_ver else "",
                dev_tag,
            )
            if p
        ]
        sub_detail = " · ".join(parts)
        extra = {"display_name": dev_name, "phone_app_version": app_ver, "device_tag": dev_tag}
    elif kind == "fido2":
        dname = str(raw.get("displayName") or "").strip()
        model = str(raw.get("model") or "").strip()
        attest = str(raw.get("attestationLevel") or "").strip()
        detail = " · ".join([p for p in (dname, model) if p]) or "FIDO2 硬件安全密钥"
        sub_detail = f"认证级别: {attest}" if attest else ""
        extra = {"display_name": dname, "model": model, "attestation_level": attest}
    elif kind == "email":
        email_addr = str(raw.get("emailAddress") or "").strip()
        detail = email_addr or "已绑定自助密码重置/验证邮箱"
        extra = {"email_address": email_addr}
    elif kind == "software_oath":
        detail = "TOTP 动态口令验证器"
    elif kind == "tap":
        lifetime = int(raw.get("lifetimeInMinutes") or 0)
        once = bool(raw.get("isUsableOnce"))
        usable = raw.get("isUsable")
        start_dt = raw.get("startDateTime")
        reason = str(raw.get("methodUsabilityReason") or "").strip()
        detail = f"{'一次性' if once else '有效期内多次'} · 有效期 {lifetime} 分钟"
        status_txt = "当前可用" if usable is True else ("已失效/已使用" if usable is False else "已签发")
        sub_detail = f"{status_txt}{f' ({reason})' if reason and not usable else ''}"
        expires_at: Optional[str] = None
        parsed_start = _parse_iso_dt(start_dt or created_at)
        if parsed_start is not None and lifetime > 0:
            expires_at = to_utc_iso(parsed_start + timedelta(minutes=lifetime))
        extra = {
            "lifetime_in_minutes": lifetime,
            "is_usable_once": once,
            "is_usable": usable,
            "start_date_time": start_dt,
            "expires_at": expires_at,
            "usability_reason": reason,
        }
    elif kind == "windows_hello":
        dname = str(raw.get("displayName") or "").strip() or "Windows Hello 设备"
        strength = str(raw.get("keyStrength") or "").strip()
        detail = dname
        sub_detail = f"密钥强度: {strength}" if strength else ""
    else:
        detail = str(raw.get("displayName") or odata_type or "认证方式")

    return {
        "id": mid,
        "kind": kind,
        "segment": segment,
        "type_label": type_label,
        "detail": detail,
        "sub_detail": sub_detail,
        "created_at": created_at,
        "deletable": bool(deletable and mid and segment in _DELETABLE_AUTH_SEGMENTS),
        "extra": extra,
    }


async def list_user_auth_methods(org_id: str, user_id: str) -> Dict[str, Any]:
    """List all authentication & MFA methods registered on a user via Graph v1.0 /users/{id}/authentication/methods."""
    creds, _ = get_org_credentials(org_id)
    canonical_uid = await _resolve_canonical_user_guid(creds, user_id)
    safe_uid = encode_graph_ref(canonical_uid, "用户 ID")
    try:
        raw_items = await _run_with_fresh_token_retry_on_403(
            creds,
            {"UserAuthenticationMethod.ReadWrite.All", "UserAuthenticationMethod.Read.All"},
            lambda: graph_client.get_all_pages(creds, f"/users/{safe_uid}/authentication/methods"),
        )
    except GraphAPIError as exc:
        if _is_permission_403(exc):
            roles = _app_token_roles(creds)
            has_perm = bool(roles & {"UserAuthenticationMethod.ReadWrite.All", "UserAuthenticationMethod.Read.All"})
            return {
                "permission_missing": not has_perm,
                "target_admin_restricted": has_perm,
                "required_permission": "UserAuthenticationMethod.ReadWrite.All",
                "error": (
                    "目标账号拥有 Entra 特权角色，Microsoft Graph 要求应用服务主体额外具备「特权身份验证管理员 (Privileged Authentication Administrator)」角色方可读取其认证方式。"
                    if has_perm
                    else "当前组织尚未授予用户认证方式管理权限 (UserAuthenticationMethod.ReadWrite.All)，可点击「在线设备码开启认证管理权限」一键授权。"
                ),
                "methods": [],
                "mfa_registered_count": 0,
                "sspr_email_count": 0,
                "removable_mfa_count": 0,
                "active_tap": None,
            }
        raise

    methods = [_format_auth_method_item(item) for item in raw_items if isinstance(item, dict) and item.get("id")]
    # Sort: active TAP first, passwordless Authenticator BEFORE standard Authenticator (required by Entra deletion order!), then other MFA, then password last
    order_map = {
        "tap": 0,
        "authenticator_passwordless": 1,
        "authenticator": 2,
        "phone": 3,
        "fido2": 4,
        "software_oath": 5,
        "email": 6,
        "windows_hello": 7,
        "platform_credential": 8,
        "password": 9,
    }
    methods.sort(key=lambda m: (order_map.get(m["kind"], 8), m["type_label"]))

    # Exclude SSPR-only backup email ("email") from strong 2FA MFA count while reporting it separately
    mfa_count = sum(1 for m in methods if m["kind"] not in ("password", "tap", "email"))
    sspr_email_count = sum(1 for m in methods if m["kind"] == "email")
    removable_mfa_count = sum(1 for m in methods if m["deletable"] and m["kind"] != "tap")
    active_tap = next((m for m in methods if m["kind"] == "tap"), None)

    return {
        "permission_missing": False,
        "target_admin_restricted": False,
        "required_permission": "UserAuthenticationMethod.ReadWrite.All",
        "error": None,
        "methods": methods,
        "mfa_registered_count": mfa_count,
        "sspr_email_count": sspr_email_count,
        "removable_mfa_count": removable_mfa_count,
        "active_tap": active_tap,
    }


def _translate_auth_write_error(creds: GraphCredentials, action_label: str, exc: GraphAPIError) -> GraphAPIError:
    msg_low = (exc.message or "").lower()
    if _is_permission_403(exc):
        roles = _app_token_roles(creds)
        if "UserAuthenticationMethod.ReadWrite.All" not in roles:
            return GraphAPIError(
                f"{action_label}失败：当前组织尚未授予 UserAuthenticationMethod.ReadWrite.All 应用权限，请在 MFA 面板点击「在线设备码开启认证管理权限」一键补齐。",
                status_code=403,
                error_code=exc.error_code,
            )
        return GraphAPIError(
            f"{action_label}被拒绝：目标用户可能持有 Entra 管理员角色，微软安全策略要求企业应用额外拥有「特权身份验证管理员 (Privileged Authentication Administrator)」目录角色后方可修改管理员的 MFA/TAP。原始详情：{exc.message}",
            status_code=403,
            error_code=exc.error_code,
        )
    if exc.status_code == 400 and ("policy" in msg_low or "temporaryaccesspass" in msg_low or "disabled" in msg_low or "lifetime" in msg_low):
        return GraphAPIError(
            f"{action_label}未通过租户策略校验：请确认已在 Microsoft Entra 管理中心「保护 → 身份验证方法 → 临时访问通行证 (TAP)」中启用策略，且请求的有效时长/单次使用设置符合租户策略范围。原始详情：{exc.message}",
            status_code=400,
            error_code=exc.error_code,
        )
    if exc.status_code == 400 and ("default" in msg_low and "authentication" in msg_low):
        return GraphAPIError(
            f"{action_label}受阻：该方式当前被设为用户的默认 MFA 首选方式，请先移除其他备用方式或使用「一键重置全部 MFA」（系统将自动按依赖顺序重试移除）。原始详情：{exc.message}",
            status_code=400,
            error_code=exc.error_code,
        )
    return exc


async def delete_user_auth_method(
    org_id: str,
    user_id: str,
    method_segment: str,
    method_id: str,
    *,
    on_tier0_verification: Optional[Callable[[List[str]], None]] = None,
) -> Dict[str, Any]:
    """Delete a single user MFA / authentication method after enforcing Tier-0 2FA step-up if target is a Tier-0 admin."""
    seg = (method_segment or "").strip()
    if seg not in _DELETABLE_AUTH_SEGMENTS:
        raise ValueError(f"不支持删除该类型的认证方式: {seg or 'unknown'}")
    clean_mid = validate_graph_object_id(method_id, "认证方式 ID")
    safe_mid = encode_graph_ref(clean_mid, "认证方式 ID")

    creds, _ = get_org_credentials(org_id)
    canonical_uid = await _resolve_canonical_user_guid(creds, user_id)
    safe_uid = encode_graph_ref(canonical_uid, "用户 ID")

    tier0_roles = await get_user_tier0_roles(org_id, creds, canonical_uid)
    if tier0_roles:
        if on_tier0_verification is None:
            raise PermissionError("移除最高特权管理员的 MFA 认证方式前，必须验证网站管理员密码与 2FA 二次验证码")
        on_tier0_verification(tier0_roles)

    try:
        await _run_with_fresh_token_retry_on_403(
            creds,
            {"UserAuthenticationMethod.ReadWrite.All"},
            lambda: graph_client.request(
                creds,
                "DELETE",
                f"/users/{safe_uid}/authentication/{seg}/{safe_mid}",
            ),
        )
    except GraphAPIError as exc:
        raise _translate_auth_write_error(creds, f"删除{_DELETABLE_AUTH_SEGMENTS[seg]}", exc) from exc

    return {
        "deleted": True,
        "user_id": canonical_uid,
        "segment": seg,
        "type_label": _DELETABLE_AUTH_SEGMENTS[seg],
        "method_id": clean_mid,
        "tier0_verified": bool(tier0_roles),
        "tier0_roles": tier0_roles,
    }


async def reset_user_mfa_methods(
    org_id: str,
    user_id: str,
    *,
    include_tap: bool = False,
    revoke_sessions: bool = True,
    on_tier0_verification: Optional[Callable[[List[str]], None]] = None,
) -> Dict[str, Any]:
    """Batch-remove all removable MFA methods on a user (retrying default-method dependencies) so the user re-enrolls MFA."""
    creds, _ = get_org_credentials(org_id)
    canonical_uid = await _resolve_canonical_user_guid(creds, user_id)
    safe_uid = encode_graph_ref(canonical_uid, "用户 ID")

    tier0_roles = await get_user_tier0_roles(org_id, creds, canonical_uid)
    if tier0_roles:
        if on_tier0_verification is None:
            raise PermissionError("重置最高特权管理员的 MFA 认证方式前，必须验证网站管理员密码与 2FA 二次验证码")
        on_tier0_verification(tier0_roles)

    listing = await list_user_auth_methods(org_id, canonical_uid)
    if listing.get("permission_missing") or listing.get("target_admin_restricted"):
        raise GraphAPIError(str(listing.get("error") or "缺少认证方式管理权限"), status_code=403)

    targets = [
        m
        for m in (listing.get("methods") or [])
        if m.get("deletable")
        and m.get("segment") in _DELETABLE_AUTH_SEGMENTS
        and (include_tap or m.get("kind") != "tap")
    ]
    if not targets:
        return {
            "user_id": canonical_uid,
            "deleted_count": 0,
            "failed_count": 0,
            "deleted_labels": [],
            "errors": [],
            "sessions_revoked": False,
            "revoke_warning": None,
            "tier0_verified": bool(tier0_roles),
            "tier0_roles": tier0_roles,
        }

    # Up to 3 passes with brief backoff: handles passwordless Authenticator -> standard Authenticator -> default Phone dependencies
    pending = list(targets)
    deleted_labels: List[str] = []
    last_errors: Dict[str, str] = {}

    for pass_idx in range(3):
        if pass_idx > 0 and _MFA_RESET_RETRY_DELAY_SECONDS > 0:
            await asyncio.sleep(_MFA_RESET_RETRY_DELAY_SECONDS)
        still_remaining: List[Dict[str, Any]] = []
        progressed = False
        for m in pending:
            seg = m["segment"]
            clean_mid = validate_graph_object_id(str(m["id"]), "认证方式 ID")
            safe_mid = encode_graph_ref(clean_mid, "认证方式 ID")
            del_path = f"/users/{safe_uid}/authentication/{seg}/{safe_mid}"
            try:
                await _run_with_fresh_token_retry_on_403(
                    creds,
                    {"UserAuthenticationMethod.ReadWrite.All"},
                    lambda p=del_path: graph_client.request(creds, "DELETE", p),
                )
                deleted_labels.append(f"{m['type_label']} ({m['detail']})")
                last_errors.pop(m["id"], None)
                progressed = True
            except GraphAPIError as exc:
                if exc.status_code == 404:
                    deleted_labels.append(f"{m['type_label']} ({m['detail']})")
                    last_errors.pop(m["id"], None)
                    progressed = True
                else:
                    translated = _translate_auth_write_error(creds, f"移除{m['type_label']}", exc)
                    last_errors[m["id"]] = f"{m['type_label']}: {translated.message}"
                    still_remaining.append(m)
        pending = still_remaining
        if not pending or not progressed:
            break

    sessions_revoked = False
    revoke_warning: Optional[str] = None
    if revoke_sessions and deleted_labels:
        try:
            await graph_client.request(creds, "POST", f"/users/{safe_uid}/revokeSignInSessions")
            sessions_revoked = True
        except Exception as exc:
            sessions_revoked = False
            revoke_warning = exc.message if isinstance(exc, GraphAPIError) else str(exc)

    return {
        "user_id": canonical_uid,
        "deleted_count": len(deleted_labels),
        "failed_count": len(pending),
        "deleted_labels": deleted_labels,
        "errors": list(last_errors.values()),
        "sessions_revoked": sessions_revoked,
        "revoke_warning": revoke_warning,
        "tier0_verified": bool(tier0_roles),
        "tier0_roles": tier0_roles,
    }


async def issue_user_tap(
    org_id: str,
    user_id: str,
    *,
    lifetime_in_minutes: int = 60,
    is_usable_once: bool = True,
    on_tier0_verification: Optional[Callable[[List[str]], None]] = None,
) -> Dict[str, Any]:
    """Issue a Temporary Access Pass (TAP) via POST /users/{id}/authentication/temporaryAccessPassMethods.
    Enforces Tier-0 admin password + 2FA TOTP step-up if the target user holds any Tier-0 privileged role.
    """
    if lifetime_in_minutes < 10 or lifetime_in_minutes > 43200:
        raise ValueError("TAP 临时通行证有效时长必须在 10 分钟至 43200 分钟（30 天）之间")

    creds, _ = get_org_credentials(org_id)
    canonical_uid = await _resolve_canonical_user_guid(creds, user_id)
    safe_uid = encode_graph_ref(canonical_uid, "用户 ID")

    tier0_roles = await get_user_tier0_roles(org_id, creds, canonical_uid)
    if tier0_roles:
        if on_tier0_verification is None:
            raise PermissionError("为最高特权管理员签发免密 TAP 临时访问通行证前，必须验证网站管理员密码与 2FA 二次验证码")
        on_tier0_verification(tier0_roles)

    body = {
        "lifetimeInMinutes": int(lifetime_in_minutes),
        "isUsableOnce": bool(is_usable_once),
    }
    try:
        resp = await _run_with_fresh_token_retry_on_403(
            creds,
            {"UserAuthenticationMethod.ReadWrite.All"},
            lambda: graph_client.request(
                creds,
                "POST",
                f"/users/{safe_uid}/authentication/temporaryAccessPassMethods",
                json_body=body,
            ),
        )
    except GraphAPIError as exc:
        raise _translate_auth_write_error(creds, "签发 TAP 临时访问通行证", exc) from exc

    if not isinstance(resp, dict) or not resp.get("temporaryAccessPass"):
        raise GraphAPIError("Microsoft Graph 未返回有效的临时访问通行证码，请核查租户身份验证方法策略")

    eff_lifetime = int(resp.get("lifetimeInMinutes") or lifetime_in_minutes)
    eff_once = bool(resp.get("isUsableOnce") if "isUsableOnce" in resp else is_usable_once)
    start_raw = resp.get("startDateTime") or resp.get("createdDateTime")
    start_dt = _parse_iso_dt(start_raw) or datetime.now(timezone.utc)
    expires_at = to_utc_iso(start_dt + timedelta(minutes=eff_lifetime))

    return {
        "id": str(resp.get("id") or ""),
        "user_id": canonical_uid,
        "temporary_access_pass": str(resp["temporaryAccessPass"]),
        "lifetime_in_minutes": eff_lifetime,
        "is_usable_once": eff_once,
        "start_date_time": to_utc_iso(start_dt),
        "expires_at": expires_at,
        "tier0_verified": bool(tier0_roles),
        "tier0_roles": tier0_roles,
    }


async def get_user_onedrive_info(org_id: str, user_id: str) -> Dict[str, Any]:
    """Query user's OneDrive for Business site URL & storage quota via GET /users/{id}/drive."""
    creds, _ = get_org_credentials(org_id)
    canonical_uid = await _resolve_canonical_user_guid(creds, user_id)
    safe_uid = encode_graph_ref(canonical_uid, "用户 ID")
    unprovisioned_msg = "该用户尚未初始化 OneDrive 个人网盘（通常在首次登录 OneDrive 或分配 SharePoint 许可后自动就绪）"
    try:
        drive = await _run_with_fresh_token_retry_on_403(
            creds,
            {"Files.Read.All", "Files.ReadWrite.All", "Sites.Read.All", "Sites.ReadWrite.All"},
            lambda: graph_client.request(
                creds,
                "GET",
                f"/users/{safe_uid}/drive",
                params={"$select": "id,name,driveType,webUrl,quota,owner,lastModifiedDateTime"},
                allow_404=True,
            ),
        )
    except GraphAPIError as exc:
        msg_low = (exc.message or "").lower()
        code_low = (exc.error_code or "").lower()
        no_spo_lic = "spo license" in msg_low or ("sharepoint" in msg_low and "license" in msg_low)
        is_unprovisioned = (
            exc.status_code == 404
            or no_spo_lic
            or "mysite" in msg_low
            or "unable to find target address" in msg_low
            or "does not have a valid" in msg_low
            or "itemnotfound" in code_low
            or "resourcenotfound" in code_low
        )
        if is_unprovisioned:
            if no_spo_lic:
                unprovisioned_msg = "该用户或当前租户尚未分配 SharePoint Online 许可证，暂未开通 OneDrive 个人网盘"
            drive = None
        elif _is_permission_403(exc):
            roles = _app_token_roles(creds)
            has_perm = bool(roles & {"Files.Read.All", "Files.ReadWrite.All", "Sites.Read.All", "Sites.ReadWrite.All"})
            return {
                "provisioned": False,
                "permission_missing": not has_perm,
                "required_permission": "Files.Read.All",
                "error": (
                    f"读取该用户 OneDrive 站点被 SharePoint 策略拒绝：{exc.message}"
                    if has_perm
                    else "当前组织尚未授予 OneDrive 网盘只读权限 (Files.Read.All)，可点击「在线设备码开启网盘与审计权限」一键授权。"
                ),
                "web_url": None,
                "quota": None,
            }
        else:
            raise

    if not isinstance(drive, dict) or not drive.get("id"):
        return {
            "provisioned": False,
            "permission_missing": False,
            "required_permission": "Files.Read.All",
            "error": None,
            "message": unprovisioned_msg,
            "web_url": None,
            "quota": None,
        }

    q = drive.get("quota") if isinstance(drive.get("quota"), dict) else {}
    used = max(0, int(q.get("used") or 0))
    total = max(0, int(q.get("total") or 0))
    remaining = max(0, int(q.get("remaining") or 0))
    deleted = max(0, int(q.get("deleted") or 0))
    raw_state = str(q.get("state") or "normal").strip()
    usage_percent = round(min(100.0, (used / total) * 100.0), 2) if total > 0 else 0.0

    return {
        "provisioned": True,
        "permission_missing": False,
        "required_permission": "Files.Read.All",
        "error": None,
        "drive_id": str(drive.get("id") or ""),
        "name": str(drive.get("name") or "OneDrive"),
        "drive_type": str(drive.get("driveType") or "business"),
        "web_url": _sanitize_https_url(drive.get("webUrl"), trusted_sharepoint_only=True),
        "last_modified_at": drive.get("lastModifiedDateTime"),
        "quota": {
            "used": used,
            "total": total,
            "remaining": remaining,
            "deleted": deleted,
            "state": raw_state,
            "state_label": _QUOTA_STATE_LABELS.get(raw_state, raw_state),
            "usage_percent": usage_percent,
        },
    }


def _classify_signin_audit_error(creds: GraphCredentials, exc: GraphAPIError) -> Tuple[bool, bool, str]:
    """Return (permission_missing, license_unsupported, friendly_message)."""
    msg_low = (exc.message or "").lower()
    code_low = (exc.error_code or "").lower()
    if (
        "nonpremiumtenant" in code_low
        or "b2c tenant" in msg_low
        or "premium license" in msg_low
        or "aad premium" in msg_low
        or "entra id p1" in msg_low
        or "entra id p2" in msg_low
    ):
        return (
            False,
            True,
            "当前租户未包含 Microsoft Entra ID P1 / P2 订阅许可；微软官方限制登录活动与风险审计日志仅向具备 Entra ID P1/P2（如 M365 E3/E5/商业高级版）的租户开放。",
        )
    if _is_permission_403(exc) or "authentication_msgraphpermissionmissing" in code_low or "auditlog.read.all" in msg_low:
        roles = _app_token_roles(creds)
        if "AuditLog.Read.All" not in roles:
            return (
                True,
                False,
                "当前组织尚未授予登录活动与审计日志只读权限 (AuditLog.Read.All)，可点击「在线设备码开启网盘与审计权限」一键授权。",
            )
    return (False, False, exc.message)


async def get_user_sign_in_activity(org_id: str, user_id: str, top: int = 15) -> Dict[str, Any]:
    """Fetch user's recent signInActivity summary timestamps + recent /auditLogs/signIns events (IP, country, failure reason, risk)."""
    creds, _ = get_org_credentials(org_id)
    canonical_uid = await _resolve_canonical_user_guid(creds, user_id)
    safe_uid = encode_graph_ref(canonical_uid, "用户 ID")
    eff_top = max(1, min(int(top or 15), 30))

    activity_task = _run_with_fresh_token_retry_on_403(
        creds,
        {"AuditLog.Read.All"},
        lambda: graph_client.request(
            creds,
            "GET",
            f"/users/{safe_uid}",
            params={"$select": "id,userPrincipalName,signInActivity"},
        ),
    )
    logs_task = _run_with_fresh_token_retry_on_403(
        creds,
        {"AuditLog.Read.All"},
        lambda: graph_client.request(
            creds,
            "GET",
            "/auditLogs/signIns",
            params={
                "$filter": f"userId eq {odata_quote(canonical_uid, '用户 ID')}",
                "$top": eff_top,
                "$orderby": "createdDateTime desc",
            },
        ),
    )

    act_res, logs_res = await asyncio.gather(activity_task, logs_task, return_exceptions=True)

    if isinstance(act_res, GraphAPIError) and act_res.status_code == 404:
        raise act_res

    permission_missing = False
    license_unsupported = False
    warnings: List[str] = []

    summary = {
        "last_sign_in_at": None,
        "last_non_interactive_sign_in_at": None,
        "last_successful_sign_in_at": None,
    }
    if isinstance(act_res, BaseException):
        if isinstance(act_res, GraphAPIError):
            pm, lu, msg = _classify_signin_audit_error(creds, act_res)
            permission_missing = permission_missing or pm
            license_unsupported = license_unsupported or lu
            if msg and msg not in warnings:
                warnings.append(msg)
        else:
            warnings.append(str(act_res))
    elif isinstance(act_res, dict):
        sa = act_res.get("signInActivity")
        if isinstance(sa, dict):
            summary["last_sign_in_at"] = sa.get("lastSignInDateTime")
            summary["last_non_interactive_sign_in_at"] = sa.get("lastNonInteractiveSignInDateTime")
            summary["last_successful_sign_in_at"] = sa.get("lastSuccessfulSignInDateTime")

    items: List[Dict[str, Any]] = []
    if isinstance(logs_res, BaseException):
        if isinstance(logs_res, GraphAPIError):
            pm, lu, msg = _classify_signin_audit_error(creds, logs_res)
            permission_missing = permission_missing or pm
            license_unsupported = license_unsupported or lu
            if msg and msg not in warnings:
                warnings.append(msg)
        else:
            warnings.append(str(logs_res))
    elif isinstance(logs_res, dict):
        for ev in logs_res.get("value") or []:
            if not isinstance(ev, dict):
                continue
            st = ev.get("status") if isinstance(ev.get("status"), dict) else {}
            err_code = int(st.get("errorCode") or 0)
            raw_reason = str(st.get("failureReason") or "").strip()
            add_detail = str(st.get("additionalDetails") or "").strip()
            zh_hint = _COMMON_SIGNIN_ERROR_ZH.get(err_code, "")
            if err_code == 0:
                failure_reason = ""
            elif zh_hint and raw_reason and zh_hint not in raw_reason:
                failure_reason = f"{zh_hint}（{raw_reason}）"
            else:
                failure_reason = zh_hint or raw_reason or f"登录失败 (AADSTS{err_code})"

            loc = ev.get("location") if isinstance(ev.get("location"), dict) else {}
            country = str(loc.get("countryOrRegion") or "").strip()
            state = str(loc.get("state") or "").strip()
            city = str(loc.get("city") or "").strip()
            loc_parts = [x for x in (country, state if state != city else "", city) if x]

            dev = ev.get("deviceDetail") if isinstance(ev.get("deviceDetail"), dict) else {}
            os_name = str(dev.get("operatingSystem") or "").strip()
            browser = str(dev.get("browser") or "").strip()

            raw_risk_level = str(ev.get("riskLevelDuringSignIn") or ev.get("riskLevelAggregated") or "none").strip()
            raw_risk_state = str(ev.get("riskState") or "none").strip()
            raw_ca = str(ev.get("conditionalAccessStatus") or "notApplied").strip()

            items.append(
                {
                    "id": str(ev.get("id") or ""),
                    "created_at": ev.get("createdDateTime"),
                    "ip_address": str(ev.get("ipAddress") or ""),
                    "country": country,
                    "city": city,
                    "location_label": " · ".join(loc_parts) or "未知位置",
                    "app_display_name": str(ev.get("appDisplayName") or ""),
                    "client_app_used": str(ev.get("clientAppUsed") or ""),
                    "os": os_name,
                    "browser": browser,
                    "is_interactive": bool(ev.get("isInteractive", True)),
                    "status_ok": err_code == 0,
                    "error_code": err_code,
                    "failure_reason": failure_reason,
                    "additional_details": add_detail,
                    "risk_level": raw_risk_level,
                    "risk_level_label": _RISK_LEVEL_LABELS.get(raw_risk_level, raw_risk_level),
                    "risk_state": raw_risk_state,
                    "risk_state_label": _RISK_STATE_LABELS.get(raw_risk_state, raw_risk_state),
                    "conditional_access_status": raw_ca,
                    "conditional_access_label": _CA_STATUS_LABELS.get(raw_ca, raw_ca),
                }
            )

    # Backfill summary timestamps from fetched items if signInActivity was empty
    if not summary["last_sign_in_at"] and items:
        first_interactive = next((x["created_at"] for x in items if x["is_interactive"] and x["created_at"]), None)
        summary["last_sign_in_at"] = first_interactive or items[0].get("created_at")
    if not summary["last_successful_sign_in_at"] and items:
        first_ok = next((x["created_at"] for x in items if x["status_ok"] and x["created_at"]), None)
        if first_ok:
            summary["last_successful_sign_in_at"] = first_ok

    return {
        "permission_missing": permission_missing,
        "license_unsupported": license_unsupported,
        "required_permission": "AuditLog.Read.All",
        "error": warnings[0] if warnings else None,
        "warnings": warnings,
        "summary": summary,
        "items": items,
    }
