import asyncio
import random
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import unquote

from sqlalchemy import select

from app.core.security import (
    encode_graph_ref,
    generate_strong_password,
    odata_quote,
    validate_graph_object_id,
    validate_graph_ref,
)
from app.db.database import db_session
from app.db.models import Organization
from app.services.cache import (
    get_or_load_async,
    invalidate_org_cache,
    invalidate_org_user_cache,
    org_cache,
    user_cache,
)
from app.services.graph_client import GraphAPIError, GraphCredentials, extract_batch_error_message, graph_client
from app.services.org_service import (
    _decode_jwt_claims,
    can_org_manage_roles,
    get_org_credentials,
    get_org_domains,
    get_subscribed,
)
from app.services.sku_service import get_sku_map

_ROLE_CACHE_TTL = 1800.0
_LICENSE_RETRY_DELAYS: Tuple[float, ...] = (1.5, 2.5, 4.0, 5.0, 6.0, 7.0, 8.0)
_LICENSE_INITIAL_DELAY_RANGE: Tuple[float, float] = (0.6, 1.1)
GLOBAL_ADMIN_ROLE_TEMPLATE_ID = "62e90394-69f5-4237-9190-012177145e10"
_HIGH_PRIVILEGE_ROLE_TEMPLATE_IDS: Dict[str, str] = {
    "62e90394-69f5-4237-9190-012177145e10": "Global Administrator",
    "e8611ab8-c189-46e8-94e1-60213ab1f814": "Privileged Role Administrator",
    "7be44c8a-adaf-4e2a-84d6-ab2649e08a13": "Privileged Authentication Administrator",
}
_HIGH_PRIVILEGE_ROLE_NAMES = {
    "global administrator",
    "company administrator",
    "privileged role administrator",
    "privileged authentication administrator",
}

BUILTIN_ROLE_ZH_LABELS: Dict[str, str] = {
    "Global Administrator": "全局管理员",
    "Privileged Role Administrator": "特权角色管理员",
    "Privileged Authentication Administrator": "特权身份验证管理员",
    "User Administrator": "用户管理员",
    "Password Administrator": "密码管理员",
    "Authentication Administrator": "身份验证管理员",
    "Helpdesk Administrator": "技术支持管理员",
    "Exchange Administrator": "Exchange 邮箱管理员",
    "SharePoint Administrator": "SharePoint 管理员",
    "Teams Administrator": "Teams 管理员",
    "Teams Communications Administrator": "Teams 通信管理员",
    "License Administrator": "许可证管理员",
    "Billing Administrator": "账单管理员",
    "Security Administrator": "安全管理员",
    "Security Reader": "安全只读管理员",
    "Security Operator": "安全操作员",
    "Global Reader": "全局只读管理员",
    "Directory Readers": "目录读取者",
    "Directory Writers": "目录写入者",
    "Application Administrator": "应用程序管理员",
    "Cloud Application Administrator": "云应用程序管理员",
    "Groups Administrator": "群组管理员",
    "Conditional Access Administrator": "条件访问管理员",
    "Intune Administrator": "Intune 设备管理员",
    "Compliance Administrator": "合规性管理员",
    "Power BI Administrator": "Power BI 管理员",
    "AI Administrator": "AI 与 Copilot 管理员",
    "Service Support Administrator": "服务支持管理员",
}


def is_tier0_privileged_role(role_id: str = "", display_name: str = "", template_id: str = "") -> bool:
    rid = (role_id or "").strip().lower()
    tid = (template_id or "").strip().lower()
    dname = (display_name or "").strip().lower()
    return (
        rid in _HIGH_PRIVILEGE_ROLE_TEMPLATE_IDS
        or tid in _HIGH_PRIVILEGE_ROLE_TEMPLATE_IDS
        or rid in _HIGH_PRIVILEGE_ROLE_NAMES
        or dname in _HIGH_PRIVILEGE_ROLE_NAMES
    )


class DirectoryConflict(ValueError):
    """The submitted editor snapshot no longer matches Microsoft Graph."""


def _check_baseline(label, expected, current, removing):
    if (expected is None and removing) or (expected is not None and set(expected) != current):
        added = len(current - set(expected or []))
        removed = len(set(expected or []) - current)
        raise DirectoryConflict(f"{label}已变化（新增 {added}，移除 {removed}）。未覆盖，请刷新后重新核对。")


def _safe_mail_nickname(local_part: str, fallback: str = "user") -> str:
    """Sanitize a UPN local part into a Graph/Exchange-compatible mailNickname."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "", (local_part or "").strip()).strip(".")
    if not cleaned:
        cleaned = re.sub(r"[^A-Za-z0-9._-]", "", (fallback or "user").strip()).strip(".") or "user"
    return cleaned[:64]


def is_ref_in_protected(raw_ref: str, protected_ids: Set[str], protected_upns: Set[str]) -> bool:
    clean = validate_graph_ref(raw_ref, "用户标识")
    combined = protected_ids | protected_upns
    lowered = clean.lower()
    decoded = unquote(clean).strip().lower()
    return lowered in combined or decoded in combined


def _is_retryable_license_error(
    exc: GraphAPIError,
    *,
    newly_created: bool,
    usage_location_just_set: bool,
) -> bool:
    if exc.error_code == "WriteUncertain" or exc.status_code not in (400, 404, 409, 412, 423):
        return False
    code = (exc.error_code or "").lower()
    msg = (exc.message or "").lower()
    if exc.status_code in (409, 412, 423) or "concurrency" in code or "concurrency" in msg or "try again" in msg:
        return True
    if newly_created and (
        exc.status_code == 404
        or code == "request_resourcenotfound"
        or "does not exist" in msg
        or "not present" in msg
        or "not found" in msg
        or "cannot find" in msg
    ):
        return True
    if (newly_created or usage_location_just_set) and exc.status_code == 400 and (
        "usage location" in msg or "usagelocation" in msg
    ):
        return True
    return False


_EMAIL_ALIAS_RE = re.compile(r"^[A-Za-z0-9_!#%^+~.'-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")


async def validate_new_upn(org_id: str, raw_upn: str) -> str:
    """Validate local_part@domain syntax and verify domain belongs to organization's verified domains."""
    candidate = (raw_upn or "").strip()
    if not candidate or candidate.count("@") != 1:
        raise ValueError("登录名 (UPN) 格式无效，需为「用户名@已验证域名」格式")
    local_part, raw_dom = candidate.split("@", 1)
    local_part = local_part.strip()
    raw_dom = raw_dom.strip()
    if (
        not local_part
        or "@" in local_part
        or len(local_part) > 64
        or local_part.startswith(".")
        or local_part.endswith(".")
        or ".." in local_part
        or not re.fullmatch(r"[A-Za-z0-9_!#%^+~.'-]+", local_part)
    ):
        raise ValueError("登录名用户名部分格式无效（请勿以圆点开头或结尾、包含空格、连续圆点或非法特殊字符）")
    validate_graph_ref(local_part, "用户名")

    verified_map = {
        str(d["id"]).lower(): str(d["id"])
        for d in (await get_org_domains(org_id)).get("domains", [])
        if isinstance(d, dict) and d.get("id") and d.get("is_verified")
    }
    canonical_dom = verified_map.get(raw_dom.lower())
    if not canonical_dom:
        raise ValueError("所选主域名后缀未通过当前组织验证，请刷新域名列表后重新选择")
    full_upn = f"{local_part}@{canonical_dom}"
    if len(full_upn) > 113:
        raise ValueError("登录名 (UPN) 总长度不能超过 113 个字符")
    return full_upn


def normalize_other_mails(raw_list: List[str]) -> List[str]:
    """Validate and case-insensitively deduplicate user alternate email aliases (otherMails)."""
    cleaned: List[str] = []
    seen_low: Set[str] = set()
    for item in raw_list or []:
        addr = str(item or "").strip()
        if not addr:
            continue
        if len(addr) > 254 or ".." in addr or not _EMAIL_ALIAS_RE.fullmatch(addr):
            raise ValueError(f"备用邮箱 / 别名格式无效：{addr[:80]}")
        local_p, dom_p = addr.split("@", 1)
        if (
            local_p.startswith(".")
            or local_p.endswith(".")
            or any(lbl.startswith("-") or lbl.endswith("-") for lbl in dom_p.split("."))
        ):
            raise ValueError(f"备用邮箱 / 别名格式无效：{addr[:80]}")
        low = addr.lower()
        if low not in seen_low:
            seen_low.add(low)
            cleaned.append(addr)
    if len(cleaned) > 25:
        raise ValueError("单个用户最多支持配置 25 个备用邮箱地址")
    return cleaned


async def assign_licenses_with_retry(
    creds: GraphCredentials,
    user_ref: str,
    add_sku_ids: List[str],
    remove_sku_ids: Optional[List[str]] = None,
    *,
    disabled_plans_by_sku: Optional[Dict[str, List[str]]] = None,
    newly_created: bool = False,
    usage_location_just_set: bool = False,
    stagger_newly_created: bool = False,
    cancel_event: Optional[asyncio.Event] = None,
    retry_delays: Optional[Tuple[float, ...]] = None,
) -> Any:
    """Call /assignLicense with optional stagger, per-SKU disabledPlans, and bounded retry for Entra eventual consistency."""
    delays = _LICENSE_RETRY_DELAYS if retry_delays is None else retry_delays
    safe_ref = encode_graph_ref(user_ref, "用户标识")
    dp_lookup: Dict[str, List[str]] = {}
    for raw_sid, raw_plans in (disabled_plans_by_sku or {}).items():
        if not raw_sid:
            continue
        norm_plans: List[str] = []
        seen_p: Set[str] = set()
        for pid in raw_plans or []:
            clean_pid = validate_graph_ref(str(pid).strip(), "子服务 Plan ID")
            if clean_pid.lower() not in seen_p:
                seen_p.add(clean_pid.lower())
                norm_plans.append(clean_pid)
        dp_lookup[str(raw_sid).strip().lower()] = norm_plans

    body = {
        "addLicenses": [
            {"skuId": sid, "disabledPlans": dp_lookup.get(str(sid).strip().lower(), [])}
            for sid in add_sku_ids
            if sid
        ],
        "removeLicenses": [sid for sid in (remove_sku_ids or []) if sid],
    }

    async def _wait(wait_s: float, from_exc: Optional[BaseException] = None) -> None:
        if cancel_event is not None:
            if wait_s > 0:
                try:
                    await asyncio.wait_for(cancel_event.wait(), timeout=wait_s)
                except asyncio.TimeoutError:
                    pass
            if cancel_event.is_set():
                if from_exc is not None:
                    raise GraphAPIError("任务已终止，许可未分配", error_code="TaskCancelled") from from_exc
                raise GraphAPIError("任务已终止，许可未分配", error_code="TaskCancelled")
        elif wait_s > 0:
            await asyncio.sleep(wait_s)

    if newly_created and stagger_newly_created and _LICENSE_INITIAL_DELAY_RANGE[1] > 0:
        lo, hi = _LICENSE_INITIAL_DELAY_RANGE
        await _wait(random.uniform(lo, hi))

    max_attempts = len(delays) + 1
    for attempt in range(max_attempts):
        if cancel_event is not None and cancel_event.is_set():
            raise GraphAPIError("任务已终止，许可未分配", error_code="TaskCancelled")
        try:
            return await graph_client.request(
                creds,
                "POST",
                f"/users/{safe_ref}/assignLicense",
                json_body=body,
            )
        except GraphAPIError as exc:
            if attempt >= len(delays) or not _is_retryable_license_error(
                exc,
                newly_created=newly_created,
                usage_location_just_set=usage_location_just_set,
            ):
                raise
            base_wait = delays[attempt]
            wait_s = base_wait + random.uniform(0.05, 0.35) if base_wait > 0 else 0.0
            await _wait(wait_s, from_exc=exc)


async def get_tenant_country_code(creds: GraphCredentials) -> str:
    cache_key = f"{creds.org_id}:country_code"
    cached = org_cache.get(cache_key)
    if isinstance(cached, str) and len(cached) == 2:
        return cached
    try:
        info = await graph_client.request(creds, "GET", "/organization", params={"$select": "countryLetterCode"})
        if isinstance(info, dict) and info.get("value"):
            code = info["value"][0].get("countryLetterCode")
            if code and isinstance(code, str) and len(code.strip()) == 2:
                normalized = code.strip().upper()
                org_cache.set(cache_key, normalized, ttl_seconds=3600.0)
                return normalized
    except GraphAPIError:
        raise
    except (AttributeError, IndexError, TypeError):
        pass
    raise GraphAPIError("未能核实组织地区，请手动指定使用地区后重试")


async def list_directory_roles(org_id: str, force_refresh: bool = False) -> List[Dict[str, Any]]:
    """Return all directory role definitions merged with active role info for an organization."""
    cache_key = f"{org_id}:role_defs"

    async def _load():
        creds, _ = get_org_credentials(org_id)
        role_defs = await graph_client.get_all_pages(
            creds,
            "/roleManagement/directory/roleDefinitions",
            params={"$select": "id,templateId,displayName,description,isBuiltIn,isEnabled"},
        )
        roles = []
        for r in role_defs:
            rid = str(r.get("id") or "").strip()
            if not rid or not r.get("isEnabled", True):
                continue
            dname = str(r.get("displayName") or "").strip()
            tid = str(r.get("templateId") or rid).strip()
            roles.append(
                {
                    "id": rid,
                    "template_id": tid,
                    "display_name": dname,
                    "zh_name": BUILTIN_ROLE_ZH_LABELS.get(dname, ""),
                    "description": r.get("description") or "",
                    "is_built_in": bool(r.get("isBuiltIn", True)),
                    "is_enabled": bool(r.get("isEnabled", True)),
                    "is_privileged": is_tier0_privileged_role(rid, dname, tid),
                }
            )
        roles.sort(
            key=lambda r: (
                0
                if r["display_name"] == "Global Administrator"
                else (
                    1
                    if r["is_privileged"]
                    else (2 if r["display_name"] == "User Administrator" else 3)
                ),
                r["display_name"],
            )
        )
        return roles

    return await get_or_load_async(org_cache, cache_key, _ROLE_CACHE_TTL, _load, force_refresh=force_refresh)


async def list_activated_roles(org_id: str, force_refresh: bool = False) -> List[Dict[str, Any]]:
    """Return activated directory roles currently holding members in the tenant (cached)."""
    cache_key = f"{org_id}:activated_roles"

    async def _load() -> List[Dict[str, Any]]:
        creds, _ = get_org_credentials(org_id)
        activated = await graph_client.get_all_pages(creds, "/directoryRoles")
        roles = []
        for r in activated:
            if not r.get("id"):
                continue
            rid = str(r.get("roleTemplateId") or r.get("id")).strip()
            tid = str(r.get("roleTemplateId") or "").strip()
            dname = str(r.get("displayName") or "").strip()
            roles.append(
                {
                    "id": rid,
                    "role_template_id": tid or None,
                    "display_name": dname,
                    "zh_name": BUILTIN_ROLE_ZH_LABELS.get(dname, ""),
                    "description": r.get("description") or "",
                    "is_privileged": is_tier0_privileged_role(rid, dname, tid),
                }
            )
        roles.sort(
            key=lambda r: (
                0
                if r["display_name"] == "Global Administrator"
                else (1 if r["is_privileged"] else 2),
                r["display_name"],
            )
        )
        return roles

    return await get_or_load_async(org_cache, cache_key, 300.0, _load, force_refresh=force_refresh)


async def resolve_tier0_roles_in_list(org_id: str, role_ids: List[str]) -> List[str]:
    """Identify any Tier-0 privileged roles (Global Admin / Privileged Role Admin / Privileged Auth Admin)
    among the given role IDs, returning human-readable role labels.
    """
    cleaned = [str(r or "").strip() for r in role_ids if str(r or "").strip()]
    if not cleaned:
        return []

    needs_live_lookup = any(raw_id.lower() not in _HIGH_PRIVILEGE_ROLE_TEMPLATE_IDS for raw_id in cleaned)
    role_lookup: Dict[str, Dict[str, Any]] = {}
    try:
        defs = await list_directory_roles(org_id)
        for d in defs:
            rid = str(d.get("id") or "").strip().lower()
            tid = str(d.get("template_id") or "").strip().lower()
            if rid:
                role_lookup[rid] = d
            if tid:
                role_lookup[tid] = d
    except Exception:
        if needs_live_lookup:
            raise
        role_lookup = {}

    matched: List[str] = []
    seen: Set[str] = set()
    for raw_id in cleaned:
        low = raw_id.lower()
        meta = role_lookup.get(low)
        dname = str((meta or {}).get("display_name") or _HIGH_PRIVILEGE_ROLE_TEMPLATE_IDS.get(low) or "")
        tid = str((meta or {}).get("template_id") or "")
        if is_tier0_privileged_role(raw_id, dname, tid):
            zh = BUILTIN_ROLE_ZH_LABELS.get(dname, "")
            label = f"{zh} ({dname})" if (zh and dname) else (dname or raw_id)
            if label not in seen:
                seen.add(label)
                matched.append(label)
    return matched


async def _get_role_assignment_map(
    creds: GraphCredentials, force_refresh: bool = False
) -> Tuple[Dict[str, List[Dict[str, str]]], Dict[str, str]]:
    """Fetch all role assignments expanded with roleDefinition (and group members) to map principalId -> list of roles."""
    cache_key = f"{creds.org_id}:role_assignments"

    async def _load():
        assignments = await graph_client.get_all_pages(
            creds,
            "/roleManagement/directory/roleAssignments",
            params={"$expand": "roleDefinition($select=id,displayName),principal"},
        )
        user_roles: Dict[str, List[Dict[str, str]]] = {}
        role_names: Dict[str, str] = {}
        group_roles: Dict[str, List[Dict[str, str]]] = {}
        for a in assignments:
            pid = a.get("principalId")
            rd = a.get("roleDefinition") or {}
            rid = rd.get("id") or a.get("roleDefinitionId")
            rname = rd.get("displayName") or rid or ""
            if rid and rname:
                role_names[rid] = rname
            if not pid or not rid:
                continue
            entry = {"id": rid, "display_name": rname, "assignment_id": a.get("id", "")}
            principal = a.get("principal") or {}
            ptype = str(principal.get("@odata.type") or "").lower()
            if ptype == "#microsoft.graph.group":
                group_roles.setdefault(str(pid), []).append(entry)
            elif ptype != "#microsoft.graph.serviceprincipal":
                user_roles.setdefault(str(pid), []).append(entry)
                pupn = str(principal.get("userPrincipalName") or "").strip().lower()
                if pupn:
                    user_roles.setdefault(pupn, []).append(entry)

        if group_roles:
            async def _expand_grp(gid: str) -> Tuple[str, List[Dict[str, Any]]]:
                try:
                    safe_gid = encode_graph_ref(gid, "组 ID")
                    members = await graph_client.get_all_pages(
                        creds,
                        f"/groups/{safe_gid}/transitiveMembers",
                        params={"$select": "id,userPrincipalName"},
                    )
                    return gid, members
                except GraphAPIError as exc:
                    if exc.status_code == 404:
                        return gid, []
                    raise

            expanded = await asyncio.gather(*[_expand_grp(gid) for gid in group_roles])
            for gid, members in expanded:
                entries = group_roles[gid]
                for m in members:
                    if str(m.get("@odata.type") or "").lower() == "#microsoft.graph.serviceprincipal":
                        continue
                    mid = str(m.get("id") or "").strip()
                    mupn = str(m.get("userPrincipalName") or "").strip().lower()
                    for key in (mid, mupn):
                        if not key:
                            continue
                        existing_rids = {r["id"] for r in user_roles.get(key, [])}
                        for entry in entries:
                            if entry["id"] not in existing_rids:
                                user_roles.setdefault(key, []).append(entry)
                                existing_rids.add(entry["id"])

        return (user_roles, role_names)

    return await get_or_load_async(org_cache, cache_key, 300.0, _load, force_refresh=force_refresh)


_GUID_SKU_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_SAFE_SKU_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def has_password_never_expires(raw: Optional[str]) -> bool:
    return "disablepasswordexpiration" in {
        p.strip().lower() for p in str(raw or "").split(",") if p.strip()
    }


def merge_password_policies(current_raw: Optional[str], never_expires: bool) -> str:
    tokens: List[str] = []
    seen_lower: Set[str] = set()
    has_exp = False
    for part in str(current_raw or "").split(","):
        tok = part.strip()
        if not tok:
            continue
        low = tok.lower()
        if low == "none":
            continue
        if low == "disablepasswordexpiration":
            if never_expires and not has_exp:
                tokens.append("DisablePasswordExpiration")
                has_exp = True
            continue
        if low not in seen_lower:
            seen_lower.add(low)
            tokens.append(tok)
    if never_expires and not has_exp:
        tokens.append("DisablePasswordExpiration")
    return ", ".join(tokens) if tokens else "None"


def _classify_directory_group(g: Dict[str, Any]) -> Tuple[str, str, bool]:
    gtypes = {str(t) for t in (g.get("groupTypes") or [])}
    is_dynamic = ("DynamicMembership" in gtypes) or bool(g.get("membershipRule"))
    if "Unified" in gtypes:
        return ("m365", "Microsoft 365 群组", is_dynamic)
    if g.get("mailEnabled") and g.get("securityEnabled"):
        return ("mail_security", "邮件安全组", is_dynamic)
    if g.get("securityEnabled"):
        return ("security", "安全组", is_dynamic)
    return ("distribution", "通讯组", is_dynamic)


def _account_state(user: Dict[str, Any]) -> Optional[bool]:
    enabled = user.get("accountEnabled")
    return enabled if type(enabled) is bool else None


def _read_licenses(user: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    entries = user.get("assignedLicenses")
    if isinstance(entries, list) and all(isinstance(x, dict) and isinstance(x.get("skuId"), str)
                                         and x.get("skuId") for x in entries):
        return entries
    return None


def _format_user_row(
    u: Dict[str, Any],
    user_roles_map: Optional[Dict[str, List[Dict[str, str]]]],
    sku_id_to_name: Dict[str, str],
) -> Dict[str, Any]:
    uid = u.get("id") or ""
    assigned = _read_licenses(u)
    license_labels = [
        {
            "sku_id": lic.get("skuId"),
            "product_name": sku_id_to_name.get(lic.get("skuId") or "", lic.get("skuId") or ""),
        }
        for lic in assigned or []
    ]
    roles = (user_roles_map or {}).get(uid, [])
    return {
        "id": uid,
        "roles_unknown": user_roles_map is None,
        "licenses_unknown": assigned is None,
        "display_name": u.get("displayName") or "",
        "given_name": u.get("givenName") or "",
        "surname": u.get("surname") or "",
        "user_principal_name": u.get("userPrincipalName") or "",
        "mail": u.get("mail") or "",
        "account_enabled": _account_state(u),
        "usage_location": u.get("usageLocation") or "",
        "created_at": u.get("createdDateTime"),
        "password_never_expires": has_password_never_expires(u.get("passwordPolicies")),
        "department": u.get("department") or "",
        "job_title": u.get("jobTitle") or "",
        "on_premises_sync_enabled": bool(u.get("onPremisesSyncEnabled")),
        "roles": [{"id": r["id"], "display_name": r["display_name"]} for r in roles],
        "licenses": license_labels,
    }


async def _get_sku_id_to_product_name(creds: GraphCredentials, force_refresh: bool = False) -> Dict[str, str]:
    cache_key = f"{creds.org_id}:sku_names"

    if not force_refresh:
        cached_names = org_cache.get(cache_key)
        if isinstance(cached_names, dict):
            return cached_names
        cached_skus = org_cache.get(f"{creds.org_id}:skus")
        if isinstance(cached_skus, list):
            derived = {
                s["sku_id"]: s.get("product_name") or s["sku_id"]
                for s in cached_skus
                if isinstance(s, dict) and s.get("sku_id")
            }
            org_cache.set(cache_key, derived, ttl_seconds=600.0)
            return derived

    async def _load():
        with db_session() as db:
            sku_map = get_sku_map(db)
        skus = await get_subscribed(creds, force_refresh)
        out: Dict[str, str] = {}
        parts: Dict[str, str] = {}
        for s in skus:
            sid = s.get("skuId")
            part = s.get("skuPartNumber") or ""
            if sid:
                out[sid] = sku_map.get(part) or part.replace("_", " ").title()
                parts[sid] = part
        org_cache.set(f"{creds.org_id}:sku_parts", parts, ttl_seconds=120.0)
        return out

    try:
        return await get_or_load_async(org_cache, cache_key, 600.0, _load, force_refresh=force_refresh)
    except Exception:
        return {}


_USER_LIST_FIELDS = (
    "id,displayName,givenName,surname,userPrincipalName,mail,accountEnabled,"
    "usageLocation,createdDateTime,assignedLicenses,passwordPolicies,department,jobTitle,onPremisesSyncEnabled"
)


async def _read_by_id(creds: GraphCredentials, user_ids: List[str], fields: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    seen_low: Set[str] = set()
    for start in range(0, len(user_ids), 15):
        chunk = user_ids[start:start + 15]
        chunk_map = {str(uid).lower(): str(uid) for uid in chunk}
        values = ",".join(odata_quote(str(uid), "用户 ID") for uid in chunk)
        response = await graph_client.request(
            creds, "GET", "/users",
            params={"$filter": f"id in ({values})", "$select": fields, "$top": len(chunk)},
        )
        rows = response.get("value") if isinstance(response, dict) else None
        if not isinstance(rows, list) or response.get("@odata.nextLink"):
            raise GraphAPIError("目录结果不完整，请稍后刷新")
        for row in rows:
            rid_raw = row.get("id") if isinstance(row, dict) else None
            rid_low = str(rid_raw or "").strip().lower()
            if not isinstance(row, dict) or not rid_low or rid_low not in chunk_map or rid_low in seen_low:
                raise GraphAPIError("目录包含重复或未知记录，请稍后刷新")
            seen_low.add(rid_low)
            caller_key = chunk_map[rid_low]
            result[caller_key] = row
    return result


async def read_changed_users(org_id: str, user_ids: List[str]) -> List[Dict[str, Any]]:
    """Reconcile display state after *acknowledged* writes. Never authorize a write with these rows."""
    creds, _ = get_org_credentials(org_id)
    rows = await _read_by_id(creds, user_ids, _USER_LIST_FIELDS)
    results = []
    for row in rows.values():
        if _account_state(row) is None or not row.get("userPrincipalName") or _read_licenses(row) is None:
            raise GraphAPIError("账号状态或许可不完整，请稍后刷新")
        results.append(_format_user_row(row, None, {}))
    return results


async def list_users(
    org_id: str,
    search: str = "",
    role_id: str = "",
    domain: str = "",
    sku_id: str = "",
    account_enabled: Optional[bool] = None,
    page: int = 1,
    page_size: int = 50,
    force_refresh: bool = False,
    expanded: bool = True,
    page_cache=None,
) -> Dict[str, Any]:
    page = max(1, page)
    page_size = max(10, min(page_size, 200))
    search_clean = search.strip()
    role_clean = role_id.strip()
    domain_clean = domain.strip().lstrip("@").lower()
    if domain_clean and not re.fullmatch(r"[a-z0-9.-]+", domain_clean):
        domain_clean = ""

    raw_sku = (sku_id or "").strip()
    sku_odata_expr: Optional[str] = None
    if not raw_sku:
        sku_clean = ""
    elif raw_sku.lower() == "unlicensed":
        sku_clean = "unlicensed"
        sku_odata_expr = "assignedLicenses/$count eq 0"
    elif _GUID_SKU_RE.fullmatch(raw_sku):
        sku_clean = raw_sku.lower()
        sku_odata_expr = f"assignedLicenses/any(x:x/skuId eq {sku_clean})"
    elif _SAFE_SKU_ID_RE.fullmatch(raw_sku):
        sku_clean = raw_sku
        sku_odata_expr = f"assignedLicenses/any(x:x/skuId eq {odata_quote(raw_sku, '许可证 SKU ID')})"
    else:
        raise ValueError("许可证 SKU ID 格式无效")

    def _matches_sku(u_obj: Dict[str, Any]) -> bool:
        if not sku_clean:
            return True
        lics = _read_licenses(u_obj)
        if lics is None:
            return False
        if sku_clean == "unlicensed":
            return len(lics) == 0
        want = sku_clean.lower()
        return any(str(lic.get("skuId") or "").lower() == want for lic in lics)

    pages = page_cache if page_cache is not None else user_cache
    page_cache_key = (
        f"{org_id}:users_page:{expanded}:{search_clean.lower()}:{role_clean}:{domain_clean}:{sku_clean.lower()}:{account_enabled}:{page}:{page_size}"
    )
    cursor_key = (
        f"{org_id}:users_cursor:{expanded}:{search_clean.lower()}:{domain_clean}:{sku_clean.lower()}:{account_enabled}:{page_size}"
    )
    updated_cursor: Dict[str, Any] = {}

    def store_cursor() -> None:
        if updated_cursor:
            pages.set(cursor_key, updated_cursor, ttl_seconds=60.0)

    async def _load() -> Dict[str, Any]:
        creds, _ = get_org_credentials(org_id)
        select_fields = _USER_LIST_FIELDS

        async def _safe(coro, default):
            try:
                return await coro
            except Exception:
                return default

        meta = asyncio.gather(
            _safe(_get_role_assignment_map(creds, force_refresh=force_refresh), (None, {})),
            _get_sku_id_to_product_name(creds, force_refresh=force_refresh),
        )

        # Mode 1: Filtering by a specific directory role ID
        if role_clean:
            safe_role_lit = odata_quote(role_clean, "角色 ID")
            role_assignments = await graph_client.get_all_pages(
                creds,
                "/roleManagement/directory/roleAssignments",
                params={"$filter": f"roleDefinitionId eq {safe_role_lit}", "$expand": "principal($select=id)"},
            )
            principal_ids_set: Set[str] = set()
            group_ids: Set[str] = set()
            for a in role_assignments:
                pid = a.get("principalId")
                if not pid:
                    continue
                principal = a.get("principal")
                if isinstance(principal, dict) and "@odata.type" in principal:
                    ptype = str(principal.get("@odata.type") or "")
                    if ptype == "#microsoft.graph.user":
                        principal_ids_set.add(pid)
                    elif ptype == "#microsoft.graph.group":
                        group_ids.add(pid)
                else:
                    principal_ids_set.add(pid)

            for gid in group_ids:
                safe_gid = encode_graph_ref(str(gid), "群组 ID")
                members = await _safe(
                    graph_client.get_all_pages(
                        creds, f"/groups/{safe_gid}/transitiveMembers", params={"$select": "id"}
                    ),
                    [],
                )
                for m in members:
                    mid = m.get("id")
                    mtype = str(m.get("@odata.type") or "")
                    if mid and (not mtype or mtype == "#microsoft.graph.user"):
                        principal_ids_set.add(mid)

            principal_ids = list(principal_ids_set)
            if not principal_ids:
                await meta
                return {"items": [], "total": 0, "page": 1, "page_size": page_size, "total_pages": 1}

            chunks = [principal_ids[i : i + 15] for i in range(0, len(principal_ids), 15)]
            sem = asyncio.Semaphore(4)

            async def _fetch_chunk(ids: List[str]) -> List[Dict[str, Any]]:
                async with sem:
                    escaped = ",".join(odata_quote(str(uid), "用户 ID") for uid in ids)
                    try:
                        resp = await graph_client.request(
                            creds,
                            "GET",
                            "/users",
                            params={"$filter": f"id in ({escaped})", "$select": select_fields},
                        )
                        return resp.get("value", []) if isinstance(resp, dict) else []
                    except GraphAPIError as exc:
                        if exc.status_code == 404 or "does not exist" in (exc.message or "").lower():
                            recovered: List[Dict[str, Any]] = []
                            for uid in ids:
                                safe_uid = encode_graph_ref(str(uid), "用户 ID")
                                one = await graph_client.request(
                                    creds,
                                    "GET",
                                    f"/users/{safe_uid}",
                                    params={"$select": select_fields},
                                    allow_404=True,
                                )
                                if isinstance(one, dict) and one.get("id"):
                                    recovered.append(one)
                            return recovered
                        raise

            chunk_results = await asyncio.gather(*[_fetch_chunk(c) for c in chunks])
            fetched = [u for batch in chunk_results for u in batch]
            filtered: List[Dict[str, Any]] = []
            q = search_clean.lower()
            for u in fetched:
                if not u:
                    continue
                if account_enabled is not None and _account_state(u) != account_enabled:
                    continue
                if domain_clean and not (u.get("userPrincipalName") or "").lower().endswith(f"@{domain_clean}"):
                    continue
                if not _matches_sku(u):
                    continue
                if q:
                    hay = " ".join([
                        u.get("displayName") or "",
                        u.get("userPrincipalName") or "",
                        u.get("givenName") or "",
                        u.get("surname") or "",
                        u.get("mail") or "",
                    ]).lower()
                    if q not in hay:
                        continue
                filtered.append(u)

            (roles_by_user, _), sku_id_map = await meta
            total = len(filtered)
            total_pages = max(1, (total + page_size - 1) // page_size)
            eff_page = min(page, total_pages)
            slice_users = filtered[(eff_page - 1) * page_size : eff_page * page_size]
            return {
                "items": [_format_user_row(u, roles_by_user, sku_id_map) for u in slice_users],
                "total": total,
                "page": eff_page,
                "page_size": page_size,
                "total_pages": total_pages,
            }

        # Mode 2: Standard listing with optional search, domain, sku, and status filter
        filters: List[str] = []
        base_filters_no_sku: List[str] = []
        headers: Dict[str, str] = {"ConsistencyLevel": "eventual"}
        if domain_clean:
            safe_dom = domain_clean.replace("'", "''")
            dom_flt = f"endswith(userPrincipalName,'@{safe_dom}')"
            filters.append(dom_flt)
            base_filters_no_sku.append(dom_flt)
        if search_clean:
            safe_q = search_clean.replace("'", "''")
            if search_clean.startswith("@") and len(search_clean) > 1:
                s_flt = f"endswith(userPrincipalName,'{safe_q}')"
            else:
                s_flt = (
                    f"(startswith(displayName,'{safe_q}') or startswith(userPrincipalName,'{safe_q}') "
                    f"or startswith(givenName,'{safe_q}') or startswith(surname,'{safe_q}') or startswith(mail,'{safe_q}'))"
                )
            filters.append(s_flt)
            base_filters_no_sku.append(s_flt)
        if account_enabled is not None:
            ae_flt = f"accountEnabled eq {'true' if account_enabled else 'false'}"
            filters.append(ae_flt)
            base_filters_no_sku.append(ae_flt)
        if sku_odata_expr:
            filters.append(sku_odata_expr)

        params: Dict[str, Any] = {"$select": select_fields, "$top": str(page_size), "$count": "true"}
        if filters:
            params["$filter"] = " and ".join(filters)

        # Walk nextLink to reach the requested page using cached cursors to avoid re-crawling from page 1
        cursor_state = None if force_refresh else pages.get(cursor_key)
        if not isinstance(cursor_state, dict):
            cursor_state = {"links": {}, "total": None}
        cursor_state = dict(cursor_state)
        links: Dict[int, str] = dict(cursor_state.get("links") or {})
        total_count: Optional[int] = cursor_state.get("total")

        start_page = 1
        next_url: Optional[str] = "/users"
        current_params: Optional[Dict[str, Any]] = params

        if page > 1 and "matches" in cursor_state:
            matches = cursor_state["matches"]
            (roles_by_user, _), sku_id_map = await meta
            offset = (page - 1) * page_size
            return {
                "items": [_format_user_row(u, roles_by_user, sku_id_map) for u in matches[offset : offset + page_size]],
                "total": len(matches),
                "page": page,
                "page_size": page_size,
                "total_pages": max(1, (len(matches) + page_size - 1) // page_size),
            }

        if page > 1 and links:
            best_prev = max((p for p in links.keys() if p < page), default=0)
            if best_prev >= 1 and links.get(best_prev):
                start_page = best_prev + 1
                next_url = links[best_prev]
                current_params = None

        current_data: Dict[str, Any] = {}
        unlicensed_client_fallback_used = False
        for p_idx in range(start_page, page + 1):
            try:
                resp = await graph_client.request(creds, "GET", next_url, params=current_params, extra_headers=headers)
            except GraphAPIError as exc:
                if sku_clean == "unlicensed" and exc.status_code == 400 and p_idx == 1:
                    fb_params: Dict[str, Any] = {"$select": select_fields, "$top": "200", "$count": "true"}
                    if base_filters_no_sku:
                        fb_params["$filter"] = " and ".join(base_filters_no_sku)
                    scanned = await graph_client.get_all_pages(
                        creds, "/users", params=fb_params, extra_headers=headers, max_pages=25
                    )
                    matched_unlicensed = [u for u in scanned if _matches_sku(u)]
                    links.clear()
                    cursor_state["matches"] = matched_unlicensed
                    offset = (page - 1) * page_size
                    current_data = {"value": matched_unlicensed[offset : offset + page_size]}
                    total_count = len(matched_unlicensed)
                    unlicensed_client_fallback_used = True
                    break
                raise
            current_params = None
            if not isinstance(resp, dict) or not isinstance(resp.get("value"), list):
                raise GraphAPIError("用户列表响应不完整，请重试")
            if p_idx == 1:
                links.clear()
                total_count = None
                cursor_state.pop("matches", None)
            if total_count is None and "@odata.count" in resp:
                try:
                    total_count = int(resp["@odata.count"])
                except Exception:
                    pass
            current_data = resp
            next_link = resp.get("@odata.nextLink")
            if next_link:
                links[p_idx] = str(next_link)
            if p_idx < page:
                if not next_link:
                    current_data = {"value": []}
                    break
                next_url = str(next_link)
            else:
                next_url = str(next_link) if next_link else None

        raw_items = current_data.get("value", []) if isinstance(current_data, dict) else []

        if (
            not unlicensed_client_fallback_used
            and expanded
            and start_page == 1
            and not links
            and not raw_items
            and search_clean
            and not search_clean.startswith("@")
            and re.search(r"[A-Za-z0-9\u4e00-\u9fff._+-]", search_clean)
        ):
            q_tok = re.sub(r'["\\]', "", search_clean).strip()
            if q_tok:
                fallback_filters: List[str] = []
                if domain_clean:
                    safe_dom = domain_clean.replace("'", "''")
                    fallback_filters.append(f"endswith(userPrincipalName,'@{safe_dom}')")
                if account_enabled is not None:
                    fallback_filters.append(f"accountEnabled eq {'true' if account_enabled else 'false'}")
                if sku_odata_expr:
                    fallback_filters.append(sku_odata_expr)
                search_params: Dict[str, Any] = {
                    "$select": select_fields,
                    "$top": str(page_size),
                    "$count": "true",
                    "$search": f'"displayName:{q_tok}" OR "userPrincipalName:{q_tok}" OR "mail:{q_tok}"',
                }
                if fallback_filters:
                    search_params["$filter"] = " and ".join(fallback_filters)
                try:
                    s_resp = await graph_client.request(
                        creds,
                        "GET",
                        "/users",
                        params=search_params,
                        extra_headers={"ConsistencyLevel": "eventual"},
                    )
                    if isinstance(s_resp, dict) and isinstance(s_resp.get("value"), list) and s_resp["value"]:
                        current_data = s_resp
                        count = s_resp.get("@odata.count")
                        total_count = int(count) if count is not None else None
                        for idx in range(1, page + 1):
                            link = current_data.get("@odata.nextLink")
                            if link:
                                links[idx] = str(link)
                            if idx == page:
                                break
                            if not link:
                                current_data = {"value": []}
                                break
                            current_data = await graph_client.request(
                                creds, "GET", str(link), extra_headers=headers
                            )
                        raw_items = current_data["value"]
                    elif search_clean.lower() not in ("", "true", "false"):
                        try:
                            scan_resp = await graph_client.request(
                                creds,
                                "GET",
                                "/users",
                                params={"$top": "1", "$count": "true", "$select": "id"},
                                extra_headers={"ConsistencyLevel": "eventual"},
                            )
                            approx_total = (
                                int(scan_resp.get("@odata.count", 9999)) if isinstance(scan_resp, dict) else 9999
                            )
                        except Exception:
                            approx_total = 9999
                        if approx_total <= 1000:
                            all_users_key = f"{org_id}:all_users_scan"
                            all_users = await get_or_load_async(
                                pages,
                                all_users_key,
                                60.0,
                                lambda: graph_client.get_all_pages(
                                    creds, "/users", params={"$select": select_fields}, max_pages=12
                                ),
                                force_refresh=force_refresh,
                            )
                            ql = search_clean.lower()
                            matched = [
                                u
                                for u in all_users
                                if (account_enabled is None or _account_state(u) == account_enabled)
                                and _matches_sku(u)
                                and (
                                    not domain_clean
                                    or (u.get("userPrincipalName") or "").lower().endswith(f"@{domain_clean}")
                                )
                                and ql
                                in " ".join([
                                    u.get("displayName") or "",
                                    u.get("userPrincipalName") or "",
                                    u.get("givenName") or "",
                                    u.get("surname") or "",
                                    u.get("mail") or "",
                                ]).lower()
                            ]
                            cursor_state["matches"] = matched
                            offset = (page - 1) * page_size
                            raw_items = matched[offset : offset + page_size]
                            total_count = len(matched)
                            current_data = {"value": raw_items}
                except GraphAPIError as exc:
                    if exc.status_code != 400 or links:
                        raise
                except (KeyError, TypeError, ValueError) as exc:
                    raise GraphAPIError("搜索响应不完整，请重试") from exc

        cursor_state["links"] = links
        cursor_state["total"] = total_count
        updated_cursor.update(cursor_state)

        (roles_by_user, _), sku_id_map = await meta
        if total_count is None:
            has_next = bool(current_data.get("@odata.nextLink")) if isinstance(current_data, dict) else False
            total_count = (page - 1) * page_size + len(raw_items) + (page_size if has_next else 0)
        total_pages = max(1, (total_count + page_size - 1) // page_size)

        return {
            "items": [_format_user_row(u, roles_by_user, sku_id_map) for u in raw_items],
            "total": total_count,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
        }

    return await get_or_load_async(
        pages, page_cache_key, 25.0, _load, force_refresh=force_refresh, on_store=store_cursor
    )


async def global_search_users(query: str, limit_per_org: int = 5) -> List[Dict[str, Any]]:
    """Search for users matching query across all configured organizations concurrently."""
    q = (query or "").strip()
    if len(q) < 2:
        return []
    with db_session() as db:
        orgs = [(o.id, o.name, o.cloud_env) for o in db.scalars(select(Organization).order_by(Organization.name.asc())).all()]
    if not orgs:
        return []

    sem = asyncio.Semaphore(2)
    apply_stagger = len(orgs) > 2

    async def _search_one(idx: int, oid: str, oname: str, env: str) -> List[Dict[str, Any]]:
        async with sem:
            if apply_stagger and idx > 0:
                await asyncio.sleep(random.uniform(0.08, 0.2))
            try:
                page_data = await list_users(oid, search=q, page=1, page_size=10)
                items = (page_data or {}).get("items") or []
                return [
                    {
                        "org_id": oid,
                        "org_name": oname,
                        "cloud_env": env,
                        "id": u["id"],
                        "display_name": u["display_name"],
                        "user_principal_name": u["user_principal_name"],
                        "account_enabled": u["account_enabled"],
                    }
                    for u in items[:limit_per_org]
                ]
            except Exception:
                return []

    batches = await asyncio.gather(*[_search_one(idx, oid, oname, env) for idx, (oid, oname, env) in enumerate(orgs)])
    return [hit for batch in batches for hit in batch][:40]


async def get_user_detail(org_id: str, user_id: str) -> Dict[str, Any]:
    creds, _ = get_org_credentials(org_id)
    safe_uid = encode_graph_ref(user_id, "用户 ID")
    select_fields = (
        "id,displayName,givenName,surname,userPrincipalName,mail,otherMails,"
        "accountEnabled,usageLocation,createdDateTime,lastPasswordChangeDateTime,userType,"
        "assignedLicenses,licenseAssignmentStates,"
        "passwordPolicies,department,jobTitle,officeLocation,mobilePhone,onPremisesSyncEnabled"
    )
    user_task = graph_client.request(creds, "GET", f"/users/{safe_uid}", params={"$select": select_fields})
    names_task = asyncio.create_task(_get_sku_id_to_product_name(creds))
    try:
        user = await user_task
    except BaseException:
        names_task.cancel()
        raise
    canonical_id = str(user.get("id") or user_id)
    safe_principal_lit = odata_quote(canonical_id, "用户 ID")

    roles_task = graph_client.get_all_pages(
        creds,
        "/roleManagement/directory/roleAssignments",
        params={"$filter": f"principalId eq {safe_principal_lit}", "$expand": "roleDefinition($select=id,displayName)"},
    )
    member_of_task = graph_client.get_all_pages(
        creds,
        f"/users/{safe_uid}/memberOf",
        params={"$select": "id,displayName,mail,groupTypes,mailEnabled,securityEnabled,membershipRule"},
    )
    roles_raw, names, member_of_raw = await asyncio.gather(
        roles_task, names_task, member_of_task, return_exceptions=True
    )
    roles_unknown = isinstance(roles_raw, BaseException)
    if roles_unknown:
        roles_raw = []
    if not isinstance(names, dict):
        names = {}
    parts_map = org_cache.get(f"{creds.org_id}:sku_parts")
    if not isinstance(parts_map, dict):
        parts_map = {}

    groups_unknown = isinstance(member_of_raw, BaseException) or not isinstance(member_of_raw, list)
    groups: List[Dict[str, Any]] = []
    group_name_by_id: Dict[str, str] = {}
    group_name_by_id_lower: Dict[str, str] = {}
    if not groups_unknown:
        for item in member_of_raw:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            odata_type = str(item.get("@odata.type") or "#microsoft.graph.group").lower()
            if not odata_type.endswith("group"):
                continue
            gid = str(item["id"])
            gname = item.get("displayName") or gid
            gtype, glabel, is_dyn = _classify_directory_group(item)
            groups.append(
                {
                    "id": gid,
                    "display_name": gname,
                    "mail": item.get("mail") or "",
                    "group_type": gtype,
                    "group_type_label": glabel,
                    "is_dynamic": is_dyn,
                }
            )
            group_name_by_id[gid] = gname
            group_name_by_id_lower[gid.lower()] = gname

    roles = []
    for a in roles_raw:
        rd = a.get("roleDefinition") or {}
        rid = rd.get("id") or a.get("roleDefinitionId")
        if rid:
            roles.append(
                {
                    "assignment_id": a.get("id"),
                    "id": rid,
                    "display_name": rd.get("displayName") or rid,
                }
            )

    licenses = []
    assigned = _read_licenses(user)
    raw_states = user.get("licenseAssignmentStates")
    for lic in assigned or []:
        sid = lic.get("skuId")
        if not sid:
            continue
        source = _license_source(user, sid)
        assigned_by_group_id: Optional[str] = None
        if isinstance(raw_states, list):
            for st in raw_states:
                if isinstance(st, dict) and st.get("skuId") == sid and st.get("assignedByGroup"):
                    assigned_by_group_id = str(st["assignedByGroup"])
                    break
        assigned_by_group_name: Optional[str] = None
        if assigned_by_group_id:
            assigned_by_group_name = (
                group_name_by_id.get(assigned_by_group_id)
                or group_name_by_id_lower.get(assigned_by_group_id.lower())
            )
        disabled_plans_list = sorted(
            {str(pid).strip().lower() for pid in (lic.get("disabledPlans") or []) if str(pid).strip()}
        )
        licenses.append(
            {
                "sku_id": sid,
                "sku_part_number": parts_map.get(sid) or sid,
                "product_name": names.get(sid, sid),
                "inherited": source == "group",
                "source_unknown": source == "unknown",
                "assigned_by_group_id": assigned_by_group_id,
                "assigned_by_group_name": assigned_by_group_name,
                "disabled_plans": disabled_plans_list,
                "disabled_plans_count": len(disabled_plans_list),
            }
        )

    raw_other_mails = user.get("otherMails")
    other_mails = (
        [str(m).strip() for m in raw_other_mails if isinstance(m, str) and str(m).strip()]
        if isinstance(raw_other_mails, list)
        else []
    )

    return {
        "roles_unknown": roles_unknown,
        "licenses_unknown": assigned is None,
        "groups_unknown": groups_unknown,
        "id": user.get("id"),
        "display_name": user.get("displayName") or "",
        "given_name": user.get("givenName") or "",
        "surname": user.get("surname") or "",
        "user_principal_name": user.get("userPrincipalName") or "",
        "mail": user.get("mail") or "",
        "other_mails": other_mails,
        "account_enabled": _account_state(user),
        "usage_location": user.get("usageLocation") or "",
        "user_type": user.get("userType") or "Member",
        "created_at": user.get("createdDateTime"),
        "last_password_change_at": user.get("lastPasswordChangeDateTime"),
        "password_never_expires": has_password_never_expires(user.get("passwordPolicies")),
        "password_policies": user.get("passwordPolicies") or "",
        "department": user.get("department") or "",
        "job_title": user.get("jobTitle") or "",
        "office_location": user.get("officeLocation") or "",
        "mobile_phone": user.get("mobilePhone") or "",
        "on_premises_sync_enabled": bool(user.get("onPremisesSyncEnabled")),
        "roles": roles,
        "licenses": licenses,
        "groups": groups,
    }


async def assign_roles_with_retry(
    creds: GraphCredentials,
    user_id: str,
    role_definition_ids: List[str],
    attempts: int = 4,
) -> List[str]:
    errors: List[str] = []
    clean_uid = validate_graph_ref(user_id, "用户 ID")
    for role_id in role_definition_ids:
        clean_rid = validate_graph_ref(role_id, "角色 ID")
        payload = {"principalId": clean_uid, "roleDefinitionId": clean_rid, "directoryScopeId": "/"}
        assigned = False
        last_err = ""
        for i in range(attempts):
            try:
                await graph_client.request(creds, "POST", "/roleManagement/directory/roleAssignments", json_body=payload)
                assigned = True
                break
            except GraphAPIError as exc:
                last_err = exc.message
                if exc.error_code == "WriteUncertain" or (exc.status_code or 0) >= 500:
                    raise GraphAPIError("角色分配结果待核实，请先刷新目录", error_code="WriteUncertain") from exc
                if exc.status_code == 400 and "already exists" in exc.message.lower():
                    assigned = True
                    break
                if exc.status_code not in (404, 409, 412, 423):
                    break
                if i < attempts - 1:
                    await asyncio.sleep(2.5)
        if not assigned:
            errors.append(f"角色 {clean_rid} 分配失败: {last_err}")
    return errors


async def create_user(
    org_id: str,
    display_name: str,
    local_part: str,
    domain: str,
    given_name: Optional[str] = None,
    surname: Optional[str] = None,
    password: Optional[str] = None,
    force_change_password: bool = True,
    usage_location: Optional[str] = None,
    account_enabled: bool = True,
    sku_ids: Optional[List[str]] = None,
    role_definition_ids: Optional[List[str]] = None,
    password_never_expires: bool = False,
    department: Optional[str] = None,
    job_title: Optional[str] = None,
    office_location: Optional[str] = None,
    mobile_phone: Optional[str] = None,
) -> Dict[str, Any]:
    creds, _ = get_org_credentials(org_id)
    local_part = local_part.strip()
    domain = domain.strip()
    display_name = display_name.strip()
    if not display_name or not local_part or not domain:
        raise ValueError("显示名称、用户名和域名为必填")
    if (
        "@" in local_part
        or len(local_part) > 64
        or not local_part.strip(".")
        or ".." in local_part
        or not re.fullmatch(r"[A-Za-z0-9_!#%^+~.'-]+", local_part)
    ):
        raise ValueError("用户名格式无效（请勿包含 @、连续圆点或非法特殊字符）")
    validate_graph_ref(local_part, "用户名")

    if domain.lower() not in {d["id"].lower() for d in (await get_org_domains(org_id))["domains"] if d["is_verified"]}:
        raise ValueError("域名未通过本组织验证，请重新选择")
    upn = f"{local_part}@{domain}"
    clean_pw = (password or "").strip()
    initial_password = clean_pw if clean_pw else generate_strong_password()
    loc = (usage_location or "").strip().upper() or await get_tenant_country_code(creds)

    payload: Dict[str, Any] = {
        "accountEnabled": bool(account_enabled),
        "userType": "Member",
        "displayName": display_name,
        "mailNickname": _safe_mail_nickname(local_part),
        "userPrincipalName": upn,
        "usageLocation": loc,
        "passwordProfile": {
            "forceChangePasswordNextSignIn": bool(force_change_password),
            "password": initial_password,
        },
    }
    if password_never_expires:
        payload["passwordPolicies"] = "DisablePasswordExpiration"
    if given_name and given_name.strip():
        payload["givenName"] = given_name.strip()
    if surname and surname.strip():
        payload["surname"] = surname.strip()
    if department and department.strip():
        payload["department"] = department.strip()
    if job_title and job_title.strip():
        payload["jobTitle"] = job_title.strip()
    if office_location and office_location.strip():
        payload["officeLocation"] = office_location.strip()
    if mobile_phone and mobile_phone.strip():
        payload["mobilePhone"] = mobile_phone.strip()

    created = await graph_client.request(creds, "POST", "/users", json_body=payload)
    new_user_id = created.get("id") if isinstance(created, dict) else None
    if not new_user_id:
        invalidate_org_user_cache(org_id)
        raise GraphAPIError("账号创建结果待核实，请先查询账号，勿重复创建", error_code="WriteUncertain")
    warnings: List[str] = []
    license_status = "skipped"
    role_status = "skipped"

    if new_user_id and sku_ids:
        clean_skus = [sid for sid in sku_ids if sid]
        if clean_skus:
            try:
                await assign_licenses_with_retry(
                    creds,
                    str(new_user_id),
                    add_sku_ids=clean_skus,
                    newly_created=True,
                )
            except GraphAPIError as exc:
                pending = exc.error_code == "WriteUncertain" or (exc.status_code or 0) >= 500
                license_status = "pending" if pending else "failed"
                warnings.append("许可分配结果待核实" if pending else f"许可未分配。{exc.message}")
            else:
                license_status = "success"

    if new_user_id and role_definition_ids:
        clean_roles = [r for r in role_definition_ids if r]
        if clean_roles:
            try:
                role_errs = await assign_roles_with_retry(creds, str(new_user_id), clean_roles, attempts=4)
                warnings.extend(role_errs)
                role_status = "failed" if role_errs else "success"
            except GraphAPIError as exc:
                role_status = "pending"
                warnings.append(exc.message)

    invalidate_org_user_cache(org_id, include_roles=bool(role_definition_ids))
    return {
        "id": new_user_id,
        "user_principal_name": upn,
        "display_name": display_name,
        "password": initial_password,
        "password_never_expires": bool(password_never_expires),
        "usage_location": loc,
        "warnings": warnings,
        "license_status": license_status,
        "role_status": role_status,
        "status": ("pending" if "pending" in (license_status, role_status)
                   else "partial" if warnings else "success"),
    }


async def _check_high_privilege_guard(
    creds: GraphCredentials,
    user_id: str,
    *,
    block_any_admin_role: bool = False,
) -> None:
    """Fail-closed guard preventing accidental lockout, password reset, or UPN takeover of Admins."""
    used_empty_fallback = False
    cached = org_cache.get(f"{creds.org_id}:role_assignments")
    if not isinstance(cached, tuple) or len(cached) != 2 or not isinstance(cached[0], dict):
        try:
            cached = await _get_role_assignment_map(creds)
        except GraphAPIError as exc:
            if exc.status_code is not None or exc.error_code is not None or exc.message != "未能取得完整目录，请重试":
                raise
            cached = ({}, {})
            used_empty_fallback = True

    roles = list(cached[0].get(user_id) or cached[0].get(user_id.lower()) or [])
    for r in roles:
        rid = str(r.get("id") or "").strip()
        rname = str(r.get("display_name") or "").strip()
        if is_tier0_privileged_role(rid, rname) or rname.lower() in _HIGH_PRIVILEGE_ROLE_NAMES:
            label = rname or _HIGH_PRIVILEGE_ROLE_TEMPLATE_IDS.get(rid.lower(), rid)
            raise ValueError(f"目标账号拥有「{label}」特权角色，请显式确认允许操作管理员后再提交")
    if block_any_admin_role and roles:
        first_label = str(roles[0].get("display_name") or roles[0].get("id") or "管理员").strip()
        raise ValueError(f"目标账号拥有「{first_label}」目录管理员角色，请显式确认允许操作管理员后再提交")

    if not roles and (not cached[0] or used_empty_fallback or "@" in user_id):
        safe_uid = encode_graph_ref(user_id, "用户 ID")
        try:
            member_items = await graph_client.get_all_pages(
                creds,
                f"/users/{safe_uid}/memberOf",
                params={"$select": "id,displayName,roleTemplateId"},
            )
        except GraphAPIError as exc:
            if exc.status_code is not None or exc.error_code is not None or exc.message != "未能取得完整目录，请重试":
                raise
            member_items = []
        for item in member_items:
            if not isinstance(item, dict):
                continue
            otype = str(item.get("@odata.type") or "").lower()
            if otype and "directoryrole" not in otype:
                continue
            rid = str(item.get("id") or "").strip()
            tid = str(item.get("roleTemplateId") or "").strip()
            dname = str(item.get("displayName") or "").strip()
            if is_tier0_privileged_role(rid, dname, tid):
                label = dname or _HIGH_PRIVILEGE_ROLE_TEMPLATE_IDS.get(tid.lower(), rid)
                raise ValueError(f"目标账号拥有「{label}」特权角色，请显式确认允许操作管理员后再提交")
            if block_any_admin_role and (rid or tid or dname):
                raise ValueError(f"目标账号拥有「{dname or rid or tid}」目录管理员角色，请显式确认允许操作管理员后再提交")


async def update_user(
    org_id: str,
    user_id: str,
    display_name: Optional[str] = None,
    given_name: Optional[str] = None,
    surname: Optional[str] = None,
    usage_location: Optional[str] = None,
    account_enabled: Optional[bool] = None,
    new_password: Optional[str] = None,
    force_change_password: bool = False,
    revoke_sessions: bool = False,
    allow_privileged: bool = False,
    original: Optional[Dict[str, Any]] = None,
    password_never_expires: Optional[bool] = None,
    department: Optional[str] = None,
    job_title: Optional[str] = None,
    office_location: Optional[str] = None,
    mobile_phone: Optional[str] = None,
    user_principal_name: Optional[str] = None,
    other_mails: Optional[List[str]] = None,
    on_before_upn_write: Optional[Callable[[str, str], Any]] = None,
) -> Dict[str, Any]:
    creds, _ = get_org_credentials(org_id)
    clean_uid = validate_graph_ref(user_id, "用户 ID")
    safe_uid = encode_graph_ref(clean_uid, "用户 ID")

    clean_new_upn: Optional[str] = None
    if user_principal_name is not None:
        clean_new_upn = await validate_new_upn(org_id, user_principal_name)

    if not allow_privileged and clean_new_upn is None and (
        account_enabled is False
        or (new_password and new_password.strip())
    ):
        await _check_high_privilege_guard(creds, clean_uid)

    patch: Dict[str, Any] = {}
    if display_name is not None:
        patch["displayName"] = display_name.strip()
    if given_name is not None:
        patch["givenName"] = given_name.strip() or None
    if surname is not None:
        patch["surname"] = surname.strip() or None
    if department is not None:
        patch["department"] = department.strip() or None
    if job_title is not None:
        patch["jobTitle"] = job_title.strip() or None
    if office_location is not None:
        patch["officeLocation"] = office_location.strip() or None
    if mobile_phone is not None:
        patch["mobilePhone"] = mobile_phone.strip() or None
    if usage_location is not None and usage_location.strip():
        patch["usageLocation"] = usage_location.strip().upper()
    if account_enabled is not None:
        patch["accountEnabled"] = bool(account_enabled)
    if password_never_expires is not None:
        patch["passwordPolicies"] = "DisablePasswordExpiration" if password_never_expires else "None"
    if clean_new_upn is not None:
        patch["userPrincipalName"] = clean_new_upn
    if other_mails is not None:
        patch["otherMails"] = normalize_other_mails(other_mails)
    if new_password and new_password.strip():
        patch["passwordProfile"] = {
            "forceChangePasswordNextSignIn": bool(force_change_password),
            "password": new_password.strip(),
        }

    if not patch and not revoke_sessions:
        return {"updated": False}

    observed_cur_upn = ""
    if original is not None and patch:
        fields = [k for k in patch if k != "passwordProfile"]
        if fields:
            select_cols = list(fields)
            if "userPrincipalName" in fields:
                for extra_col in ("id", "onPremisesSyncEnabled"):
                    if extra_col not in select_cols:
                        select_cols.append(extra_col)
            current = await graph_client.request(
                creds, "GET", f"/users/{safe_uid}", params={"$select": ",".join(select_cols)}
            )
            if isinstance(current, dict) and current.get("id"):
                clean_uid = validate_graph_object_id(str(current["id"]), "用户 ID")
                safe_uid = encode_graph_ref(clean_uid, "用户 ID")
            if "userPrincipalName" in fields:
                observed_cur_upn = str((current or {}).get("userPrincipalName") or "").strip() if isinstance(current, dict) else ""
                if isinstance(current, dict) and bool(current.get("onPremisesSyncEnabled")):
                    raise ValueError("该账号由本地 Active Directory 同步管理 (AD 同步)，无法在云端直接修改登录名 (UPN)，请在本地 AD 域控中修改")
            for key in fields:
                if key == "accountEnabled":
                    if _account_state(current) is None or _account_state(current) is not _account_state(original):
                        raise DirectoryConflict("账号状态已变化或未核实，请刷新后核对。")
                elif key == "passwordPolicies":
                    if "passwordPolicies" in original:
                        if has_password_never_expires(current.get("passwordPolicies")) != has_password_never_expires(
                            original.get("passwordPolicies")
                        ):
                            raise DirectoryConflict("密码过期策略已变化，请刷新后核对。")
                    elif "password_never_expires" in original:
                        if has_password_never_expires(current.get("passwordPolicies")) != bool(
                            original.get("password_never_expires")
                        ):
                            raise DirectoryConflict("密码过期策略已变化，请刷新后核对。")
                    else:
                        raise DirectoryConflict("密码过期策略已变化，请刷新后核对。")
                    patch["passwordPolicies"] = merge_password_policies(
                        current.get("passwordPolicies"), bool(password_never_expires)
                    )
                elif key == "userPrincipalName":
                    orig_upn = (
                        original.get("userPrincipalName")
                        if "userPrincipalName" in original
                        else original.get("user_principal_name")
                    )
                    cur_upn = current.get("userPrincipalName")
                    if (
                        not orig_upn
                        or not cur_upn
                        or str(cur_upn).strip().lower() != str(orig_upn).strip().lower()
                    ):
                        raise DirectoryConflict("用户登录名 (UPN) 已变化，请刷新后核对。")
                elif key == "otherMails":
                    if "otherMails" not in original and "other_mails" not in original:
                        raise DirectoryConflict("备用邮箱别名已变化，请刷新后核对。")
                    orig_raw_om = original["otherMails"] if "otherMails" in original else original["other_mails"]
                    if orig_raw_om is not None and not isinstance(orig_raw_om, list):
                        raise DirectoryConflict("备用邮箱别名快照格式无效，请刷新后核对。")
                    orig_om = {str(x).strip().lower() for x in (orig_raw_om or []) if str(x).strip()}
                    cur_om = {str(x).strip().lower() for x in (current.get("otherMails") or []) if str(x).strip()}
                    if orig_om != cur_om:
                        raise DirectoryConflict("备用邮箱别名已变化，请刷新后核对。")
                elif key not in original or key not in current or (current[key] or "") != (original[key] or ""):
                    raise DirectoryConflict("用户信息已变化，请刷新后核对。已保留其他管理员的更改。")
    else:
        if "userPrincipalName" in patch or password_never_expires is not None:
            extra_sel = []
            if "userPrincipalName" in patch:
                extra_sel.extend(["id", "userPrincipalName", "onPremisesSyncEnabled"])
            if password_never_expires is not None:
                extra_sel.append("passwordPolicies")
            cur_meta = await graph_client.request(
                creds, "GET", f"/users/{safe_uid}", params={"$select": ",".join(extra_sel)}
            )
            if isinstance(cur_meta, dict) and cur_meta.get("id"):
                clean_uid = validate_graph_object_id(str(cur_meta["id"]), "用户 ID")
                safe_uid = encode_graph_ref(clean_uid, "用户 ID")
            if "userPrincipalName" in patch and isinstance(cur_meta, dict):
                observed_cur_upn = str(cur_meta.get("userPrincipalName") or "").strip()
                if bool(cur_meta.get("onPremisesSyncEnabled")):
                    raise ValueError("该账号由本地 Active Directory 同步管理 (AD 同步)，无法在云端直接修改登录名 (UPN)，请在本地 AD 域控中修改")
            if password_never_expires is not None:
                patch["passwordPolicies"] = merge_password_policies(
                    (cur_meta or {}).get("passwordPolicies") if isinstance(cur_meta, dict) else None,
                    bool(password_never_expires),
                )

    tier0_upn_verified = False
    if "userPrincipalName" in patch:
        if observed_cur_upn and observed_cur_upn.lower() == str(patch["userPrincipalName"]).lower():
            patch.pop("userPrincipalName", None)
            if not patch and not revoke_sessions:
                return {"updated": False, "user_id": clean_uid}
        else:
            if on_before_upn_write is not None:
                tier0_upn_verified = bool(await on_before_upn_write(clean_uid, observed_cur_upn))
            if not tier0_upn_verified and not allow_privileged:
                await _check_high_privilege_guard(creds, clean_uid, block_any_admin_role=True)

    if clean_new_upn is not None and not tier0_upn_verified and not allow_privileged and (
        patch.get("accountEnabled") is False or "passwordProfile" in patch
    ):
        await _check_high_privilege_guard(creds, clean_uid)

    if patch:
        await graph_client.request(creds, "PATCH", f"/users/{safe_uid}", json_body=patch)

    sessions_revoked = False
    revoke_warning: Optional[str] = None
    if revoke_sessions:
        try:
            await graph_client.request(creds, "POST", f"/users/{safe_uid}/revokeSignInSessions")
            sessions_revoked = True
        except GraphAPIError as exc:
            if not patch:
                raise
            revoke_warning = exc.message

    invalidate_org_user_cache(org_id, include_roles=("userPrincipalName" in patch))
    result: Dict[str, Any] = {
        "updated": True,
        "user_id": clean_uid,
        "fields": list(patch.keys()),
        "sessions_revoked": sessions_revoked,
        "tier0_verified": tier0_upn_verified,
    }
    if "userPrincipalName" in patch:
        result["user_principal_name"] = patch["userPrincipalName"]
    if "otherMails" in patch:
        result["other_mails"] = patch["otherMails"]
    if revoke_warning:
        result["revoke_warning"] = revoke_warning
    return result


def inherited_only(user: Dict[str, Any]) -> Set[str]:
    states = user.get("licenseAssignmentStates") or []
    return {s["skuId"] for s in states if s.get("assignedByGroup") and s.get("skuId")} - {
        s["skuId"] for s in states if not s.get("assignedByGroup") and s.get("skuId")
    }


def _license_source(user, sku_id):
    states = user.get("licenseAssignmentStates")
    if not isinstance(states, list):
        return "unknown"
    target_low = str(sku_id or "").strip().lower()
    by_group = False
    for state in states:
        if not isinstance(state, dict) or str(state.get("skuId") or "").strip().lower() != target_low:
            continue
        if "assignedByGroup" in state and state["assignedByGroup"] is None:
            return "direct"
        if state.get("assignedByGroup"):
            by_group = True
    return "group" if by_group else "unknown"


def validate_removal(user, sku_ids):
    if not sku_ids:
        return
    if not isinstance(user, dict) or _read_licenses(user) is None:
        raise GraphAPIError("许可来源未核实，已停止回收")
    current_low = {str(lic["skuId"]).strip().lower() for lic in user["assignedLicenses"] if lic.get("skuId")}
    for sid in sku_ids:
        source = _license_source(user, sid)
        if source == "group":
            raise GraphAPIError("组继承的许可请在所属组内调整")
        if source != "direct" or str(sid).strip().lower() not in current_low:
            raise GraphAPIError("未核实到直接分配的许可，已停止回收")


async def removal_exclusions(creds, user_ids, sku_ids):
    """Read live assignment origins in small groups. Never reuse display snapshots."""
    fields = "id,assignedLicenses,licenseAssignmentStates"
    rows = await _read_by_id(creds, [uid for uid in user_ids if "@" not in uid], fields)
    errors = {}
    for idx, uid in enumerate(user_ids):
        try:
            row = rows.get(uid)
            if "@" in uid:
                row = await graph_client.request(
                    creds, "GET", f"/users/{encode_graph_ref(uid, '用户标识')}", params={"$select": fields}
                )
            validate_removal(row, sku_ids)
        except GraphAPIError as exc:
            errors[idx] = {"id": uid, "success": False, "message": exc.message}
    return errors


async def update_user_licenses(
    org_id: str,
    user_id: str,
    target_sku_ids: Optional[List[str]] = None,
    add_sku_ids: Optional[List[str]] = None,
    remove_sku_ids: Optional[List[str]] = None,
    ensure_usage_location: Optional[str] = None,
    original_sku_ids: Optional[List[str]] = None,
    disabled_plans_by_sku: Optional[Dict[str, List[str]]] = None,
    original_disabled_plans_by_sku: Optional[Dict[str, List[str]]] = None,
) -> Dict[str, Any]:
    creds, _ = get_org_credentials(org_id)
    safe_uid = encode_graph_ref(user_id, "用户 ID")
    user = None
    current_id_by_low: Dict[str, str] = {}
    current_ids: Set[str] = set()
    current_dp_by_sku: Dict[str, Set[str]] = {}

    dp_req_ci: Dict[str, List[str]] = {}
    for raw_sid, raw_plans in (disabled_plans_by_sku or {}).items():
        if not raw_sid:
            continue
        clean_sid = validate_graph_object_id(str(raw_sid).strip(), "许可证 SKU ID")
        norm_plans: List[str] = []
        seen_p: Set[str] = set()
        for pid in raw_plans or []:
            clean_pid = validate_graph_object_id(str(pid).strip(), "子服务 Plan ID")
            if clean_pid.lower() not in seen_p:
                seen_p.add(clean_pid.lower())
                norm_plans.append(clean_pid)
        dp_req_ci[clean_sid.lower()] = norm_plans

    if (
        target_sku_ids is not None
        or original_sku_ids is not None
        or remove_sku_ids
        or disabled_plans_by_sku is not None
        or original_disabled_plans_by_sku is not None
    ):
        user = await graph_client.request(
            creds,
            "GET",
            f"/users/{safe_uid}",
            params={"$select": "assignedLicenses,licenseAssignmentStates,usageLocation"},
        )
        current_lics = _read_licenses(user)
        if not isinstance(current_lics, list):
            raise ValueError("无法读取现有许可，已停止保存")
        for lic in current_lics:
            raw_cur_sid = str(lic.get("skuId") or "").strip()
            if raw_cur_sid:
                current_id_by_low[raw_cur_sid.lower()] = raw_cur_sid
                current_dp_by_sku[raw_cur_sid.lower()] = {
                    str(pid).strip().lower() for pid in (lic.get("disabledPlans") or []) if str(pid).strip()
                }
        current_ids = set(current_id_by_low.values())

    if target_sku_ids is not None:
        target_by_low: Dict[str, str] = {}
        for raw_s in target_sku_ids:
            if not raw_s:
                continue
            clean_s = validate_graph_object_id(str(raw_s).strip(), "许可证 SKU ID")
            s_low = clean_s.lower()
            target_by_low[s_low] = current_id_by_low.get(s_low, clean_s)
        to_add = sorted(target_by_low[k] for k in (set(target_by_low) - set(current_id_by_low)))
        to_remove = sorted(current_id_by_low[k] for k in (set(current_id_by_low) - set(target_by_low)))
        retained_ids = sorted(current_id_by_low[k] for k in (set(target_by_low) & set(current_id_by_low)))
    else:
        add_by_low: Dict[str, str] = {}
        for raw_s in add_sku_ids or []:
            if not raw_s:
                continue
            clean_s = validate_graph_object_id(str(raw_s).strip(), "许可证 SKU ID")
            add_by_low[clean_s.lower()] = current_id_by_low.get(clean_s.lower(), clean_s)
        rem_by_low: Dict[str, str] = {}
        for raw_s in remove_sku_ids or []:
            if not raw_s:
                continue
            clean_s = validate_graph_object_id(str(raw_s).strip(), "许可证 SKU ID")
            rem_by_low[clean_s.lower()] = current_id_by_low.get(clean_s.lower(), clean_s)
        if set(add_by_low) & set(rem_by_low):
            raise ValueError("同一许可不能同时分配和回收")
        to_add = [add_by_low[k] for k in add_by_low if k not in current_id_by_low]
        to_remove = list(rem_by_low.values())
        retained_lows = (set(current_id_by_low) - set(rem_by_low)) | (set(add_by_low) & set(current_id_by_low))
        retained_ids = sorted(current_id_by_low[k] for k in retained_lows)

    orig_dp_map: Optional[Dict[str, Set[str]]] = None
    if user is not None:
        norm_orig_skus = (
            [current_id_by_low.get(str(s).strip().lower(), str(s).strip()) for s in original_sku_ids if s]
            if original_sku_ids is not None
            else None
        )
        _check_baseline("许可", norm_orig_skus, current_ids, target_sku_ids is not None and to_remove)
        validate_removal(user, to_remove)
        if original_disabled_plans_by_sku is not None:
            orig_dp_map = {}
            for raw_sid, orig_plans in original_disabled_plans_by_sku.items():
                sid_low = str(raw_sid or "").strip().lower()
                if not sid_low:
                    continue
                expected_dp = {str(p).strip().lower() for p in (orig_plans or []) if str(p).strip()}
                orig_dp_map[sid_low] = expected_dp
                if sid_low in current_dp_by_sku and current_dp_by_sku[sid_low] != expected_dp:
                    raise DirectoryConflict("许可证子服务开关已被其他管理员修改，请刷新后重新核对。")

    if {s.lower() for s in to_add} & {s.lower() for s in to_remove}:
        raise ValueError("同一许可不能同时分配和回收")

    updated_plan_skus: List[str] = []
    if dp_req_ci and user is not None:
        to_remove_low = {s.lower() for s in to_remove}
        to_add_low = {s.lower() for s in to_add}
        # Reject attempts to edit disabled_plans on a group-inherited SKU or an unheld SKU
        for req_sid_low in dp_req_ci:
            if req_sid_low in current_id_by_low and req_sid_low not in to_remove_low:
                want_set = {p.lower() for p in dp_req_ci[req_sid_low]}
                cur_set = current_dp_by_sku.get(req_sid_low, set())
                if want_set != cur_set or target_sku_ids is None:
                    src = _license_source(user, current_id_by_low[req_sid_low])
                    if src == "group":
                        raise GraphAPIError("组继承的许可证子服务请在所属安全组或 M365 组内统一调整")
                    if src != "direct":
                        raise GraphAPIError("未核实到直接分配的许可证来源，已停止修改子服务")
            elif req_sid_low not in to_add_low and target_sku_ids is None:
                # Caller attempted to edit disabledPlans on a SKU not held by the user
                raise ValueError(f"用户当前未持有该许可证 ({req_sid_low})，无法单独调整其子服务")

        for sid in retained_ids:
            sid_low = sid.lower()
            if sid_low not in dp_req_ci:
                continue
            want_set = {p.lower() for p in dp_req_ci[sid_low]}
            cur_set = current_dp_by_sku.get(sid_low, set())
            if want_set != cur_set:
                if orig_dp_map is None or sid_low not in orig_dp_map:
                    raise DirectoryConflict("缺少该许可证的子服务基线快照，请刷新后重新核对。")
                updated_plan_skus.append(sid)

    skus_for_graph_add = list(to_add) + updated_plan_skus

    # Server-side validation of disabledPlans against tenant /subscribedSkus servicePlans (blocking Company-level or cross-SKU plan IDs)
    if dp_req_ci and skus_for_graph_add:
        subscribed_raw = await get_subscribed(creds)
        sku_plan_meta: Dict[str, Dict[str, Tuple[str, str]]] = {}
        for sku_obj in subscribed_raw if isinstance(subscribed_raw, list) else []:
            if not isinstance(sku_obj, dict) or not sku_obj.get("skuId"):
                continue
            s_low = str(sku_obj["skuId"]).strip().lower()
            pmap: Dict[str, Tuple[str, str]] = {}
            for sp in sku_obj.get("servicePlans") or []:
                if not isinstance(sp, dict) or not sp.get("servicePlanId"):
                    continue
                sp_low = str(sp["servicePlanId"]).strip().lower()
                sp_name = str(sp.get("servicePlanName") or sp_low).strip()
                applies = str(sp.get("appliesTo") or "User").strip().lower()
                pmap[sp_low] = (sp_name, applies)
            sku_plan_meta[s_low] = pmap

        for sid in skus_for_graph_add:
            s_low = sid.lower()
            if s_low not in dp_req_ci or s_low not in sku_plan_meta:
                continue
            known_plans = sku_plan_meta[s_low]
            if not known_plans:
                continue
            existing_disabled = current_dp_by_sku.get(s_low, set())
            for req_pid in dp_req_ci[s_low]:
                pid_low = req_pid.lower()
                if pid_low in existing_disabled:
                    continue
                if pid_low not in known_plans:
                    raise ValueError(f"子服务 ({req_pid}) 不属于当前许可证 ({sid})，请刷新订阅信息后重试")
                sp_name, applies_low = known_plans[pid_low]
                if applies_low != "user":
                    raise ValueError(f"租户级全局子服务「{sp_name}」不支持针对单个用户停用")

    if not skus_for_graph_add and not to_remove:
        return {"added": [], "removed": [], "updated_plans": []}

    loc_patched = False
    if skus_for_graph_add:
        user_info = (
            user
            if user is not None and isinstance(user, dict) and "usageLocation" in user
            else await graph_client.request(creds, "GET", f"/users/{safe_uid}", params={"$select": "usageLocation"})
        )
        if isinstance(user_info, dict) and not user_info.get("usageLocation"):
            loc = (ensure_usage_location or "").strip().upper() or await get_tenant_country_code(creds)
            await graph_client.request(creds, "PATCH", f"/users/{safe_uid}", json_body={"usageLocation": loc})
            loc_patched = True

    await assign_licenses_with_retry(
        creds,
        user_id,
        add_sku_ids=skus_for_graph_add,
        remove_sku_ids=to_remove,
        disabled_plans_by_sku=dp_req_ci if dp_req_ci else None,
        usage_location_just_set=loc_patched,
    )
    invalidate_org_user_cache(org_id)
    return {"added": to_add, "removed": to_remove, "updated_plans": updated_plan_skus}


async def _ensure_org_can_manage_roles(org_id: str, creds: GraphCredentials) -> bool:
    if can_org_manage_roles(org_id, creds):
        return True
    try:
        fresh_tok = await graph_client.get_access_token(creds, force_refresh=True)
        raw_roles = _decode_jwt_claims(fresh_tok).get("roles")
        if isinstance(raw_roles, list):
            role_set = {str(r).strip() for r in raw_roles if str(r).strip()}
            if "RoleManagement.ReadWrite.Directory" in role_set:
                return True
    except Exception:
        pass
    return False


async def update_user_roles(
    org_id: str,
    user_id: str,
    target_role_ids: List[str],
    original_role_ids: Optional[List[str]] = None,
    on_tier0_verification: Optional[Callable[[List[str]], None]] = None,
) -> Dict[str, Any]:
    creds, _ = get_org_credentials(org_id)
    if not await _ensure_org_can_manage_roles(org_id, creds):
        raise GraphAPIError(
            "当前组织处于最小权限安全模式（未授予 RoleManagement.ReadWrite.Directory），可在角色面板点击「在线设备码开启角色管理权限」或前往微软 Entra 管理中心调整",
            status_code=403,
        )
    clean_uid = validate_graph_ref(user_id, "用户 ID")
    if "@" in clean_uid:
        safe_lookup_uid = encode_graph_ref(clean_uid, "用户 ID")
        u_obj = await graph_client.request(creds, "GET", f"/users/{safe_lookup_uid}", params={"$select": "id"})
        resolved_uid = str((u_obj or {}).get("id") or "").strip() if isinstance(u_obj, dict) else ""
        if not resolved_uid:
            raise GraphAPIError("未能解析目标用户唯一对象 ID", status_code=404)
        clean_uid = validate_graph_object_id(resolved_uid, "用户 ID")
    else:
        clean_uid = validate_graph_object_id(clean_uid, "用户 ID")

    safe_uid_lit = odata_quote(clean_uid, "用户 ID")
    current = await graph_client.get_all_pages(
        creds,
        "/roleManagement/directory/roleAssignments",
        params={"$filter": f"principalId eq {safe_uid_lit}"},
    )
    current_map: Dict[str, str] = {}
    for a in current:
        rid = a.get("roleDefinitionId")
        aid = a.get("id")
        if not rid or not aid or rid in current_map or a.get("directoryScopeId", "/") != "/":
            raise DirectoryConflict("角色包含非全局范围或不完整的分配，请在目录中单独核实")
        current_map[rid] = aid

    target_set = {validate_graph_object_id(r, "角色 ID") for r in target_role_ids if r}
    current_set = set(current_map.keys())
    to_add = sorted(target_set - current_set)
    to_remove = sorted(current_set - target_set)
    _check_baseline("角色", original_role_ids, current_set, to_remove)

    # Prevent accidental tenant lockout by removing the sole active Global Administrator
    for rid in to_remove:
        matched_ga = await resolve_tier0_roles_in_list(org_id, [rid])
        if matched_ga and any(
            "global administrator" in lbl.lower() or "全局管理员" in lbl for lbl in matched_ga
        ):
            ga_assignments = await graph_client.get_all_pages(
                creds,
                "/roleManagement/directory/roleAssignments",
                params={"$filter": f"roleDefinitionId eq {odata_quote(rid, '角色 ID')}"},
            )
            norm_uid = clean_uid.strip().lower()
            saw_target = any(
                str(item.get("principalId") or "").strip().lower() == norm_uid
                for item in ga_assignments
                if isinstance(item, dict)
            )
            other_ga_principals = {
                str(item.get("principalId") or "").strip().lower()
                for item in ga_assignments
                if isinstance(item, dict)
                and str(item.get("directoryScopeId") or "/") == "/"
                and str(item.get("principalId") or "").strip().lower() not in ("", norm_uid)
            }
            if saw_target and not other_ga_principals:
                raise ValueError(
                    "安全保护：不能移除该租户唯一活跃的「全局管理员 (Global Administrator)」，请先为其他账号授予全局管理员后再移除当前账号角色"
                )

    tier0_changed = await resolve_tier0_roles_in_list(org_id, to_add + to_remove)
    if tier0_changed:
        if on_tier0_verification is None:
            raise PermissionError("分配或移除最高特权目录角色需要验证网站管理员密码与二次验证码 (2FA)")
        on_tier0_verification(tier0_changed)

    try:
        errs = await assign_roles_with_retry(creds, clean_uid, to_add, attempts=3)
        if errs:
            joined = "。".join(errs)
            if "authorization_requestdenied" in joined.lower() or "insufficient privileges" in joined.lower():
                raise GraphAPIError(
                    "旧角色已保留。当前组织处于最小权限安全模式（未授予 RoleManagement.ReadWrite.Directory），可在角色面板点击「在线设备码开启角色管理权限」或前往微软 Entra 管理中心调整",
                    status_code=403,
                )
            raise GraphAPIError("旧角色已保留。" + joined, status_code=400)
        for rid in to_remove:
            try:
                safe_aid = encode_graph_ref(str(current_map[rid]), "角色分配 ID")
                await graph_client.request(creds, "DELETE", f"/roleManagement/directory/roleAssignments/{safe_aid}")
            except GraphAPIError as exc:
                if exc.status_code == 403:
                    raise GraphAPIError(
                        "角色变更未全部完成，请刷新核实。当前组织处于最小权限安全模式（未授予 RoleManagement.ReadWrite.Directory），请在微软 Entra 管理中心调整管理员角色",
                        status_code=403,
                        error_code=exc.error_code,
                    ) from exc
                raise GraphAPIError(
                    "角色变更未全部完成，请刷新核实。" + exc.message,
                    status_code=exc.status_code,
                    error_code=exc.error_code,
                ) from exc
        return {
            "added": to_add,
            "removed": to_remove,
            "tier0_verified": bool(tier0_changed),
            "tier0_roles": tier0_changed,
        }
    finally:
        invalidate_org_user_cache(org_id, include_roles=True)


async def revoke_user_sessions(org_id: str, user_id: str) -> Dict[str, Any]:
    creds, _ = get_org_credentials(org_id)
    safe_uid = encode_graph_ref(user_id, "用户 ID")
    resp = await graph_client.request(creds, "POST", f"/users/{safe_uid}/revokeSignInSessions")
    return {"revoked": True, "result": resp}


async def delete_user(org_id: str, user_id: str, checked=None) -> Dict[str, Any]:
    creds, _ = get_org_credentials(org_id)
    clean_uid = validate_graph_ref(user_id, "用户 ID")
    safe_uid = encode_graph_ref(clean_uid, "用户 ID")
    protected, upns = checked or await list_protected_admin_principals(creds)
    if is_ref_in_protected(clean_uid, protected, upns):
        raise GraphAPIError("该账号拥有目录角色，已阻止删除。请先独立核对角色交接")
    await graph_client.request(creds, "DELETE", f"/users/{safe_uid}")
    invalidate_org_user_cache(org_id)
    return {"deleted": True}


async def list_protected_admin_principals(creds: GraphCredentials) -> Tuple[Set[str], Set[str]]:
    """Collect ALL user IDs and lowercase UPNs holding active, group-assigned, or PIM-eligible directory roles."""
    protected_ids: Set[str] = set()
    protected_upns: Set[str] = set()
    groups_to_expand: Set[str] = set()

    async def _scan_directory_roles() -> None:
        roles = await graph_client.get_all_pages(creds, "/directoryRoles", params={"$select": "id,displayName"})
        sem = asyncio.Semaphore(8)

        async def _scan_role(role: Dict[str, Any]) -> None:
            rid = role.get("id")
            if not rid:
                raise GraphAPIError("目录角色缺少标识，已停止删除")
            safe_rid = encode_graph_ref(str(rid), "角色 ID")
            async with sem:
                members = await graph_client.get_all_pages(
                    creds,
                    f"/directoryRoles/{safe_rid}/members",
                    params={"$select": "id,userPrincipalName"},
                )
                for m in members:
                    if not m.get("id"):
                        raise GraphAPIError("角色成员缺少标识，已停止删除")
                    protected_ids.add(str(m["id"]).lower())
                    if m.get("userPrincipalName"):
                        protected_upns.add(str(m["userPrincipalName"]).lower())

        await asyncio.gather(*[_scan_role(r) for r in roles])

    async def _scan_role_assignments() -> None:
        assignments = await graph_client.get_all_pages(
            creds,
            "/roleManagement/directory/roleAssignments",
            params={"$expand": "principal($select=id,userPrincipalName)"},
        )
        for assignment in assignments:
            pid = assignment.get("principalId")
            if not pid:
                raise GraphAPIError("角色成员信息不完整，已停止删除")
            protected_ids.add(str(pid).lower())
            principal = assignment.get("principal") or {}
            if principal.get("userPrincipalName"):
                protected_upns.add(str(principal["userPrincipalName"]).lower())
            kind = principal.get("@odata.type", "")
            if kind.endswith("group"):
                groups_to_expand.add(str(pid))
            elif kind not in ("#microsoft.graph.user", "#microsoft.graph.servicePrincipal"):
                raise GraphAPIError("无法核实角色主体类型，已停止删除。请核对目录读取权限")

    async def _scan_pim_eligible() -> None:
        """Best-effort scan of Entra ID PIM eligible role schedules (gracefully skipped on non-P2 or missing scope)."""
        try:
            schedules = await graph_client.get_all_pages(
                creds,
                "/roleManagement/directory/roleEligibilityScheduleInstances",
                params={"$select": "principalId", "$expand": "principal($select=id,userPrincipalName)"},
            )
        except Exception:
            return
        for sched in schedules:
            if not isinstance(sched, dict):
                continue
            pid = sched.get("principalId")
            if pid:
                protected_ids.add(str(pid).lower())
            principal = sched.get("principal")
            if isinstance(principal, dict):
                if principal.get("userPrincipalName"):
                    protected_upns.add(str(principal["userPrincipalName"]).lower())
                if str(principal.get("@odata.type") or "").endswith("group") and pid:
                    groups_to_expand.add(str(pid))

    await asyncio.gather(_scan_directory_roles(), _scan_role_assignments(), _scan_pim_eligible())

    if groups_to_expand:
        async def _scan_group(gid: str) -> None:
            safe_gid = encode_graph_ref(gid, "群组 ID")
            members = await graph_client.get_all_pages(
                creds,
                f"/groups/{safe_gid}/transitiveMembers",
                params={"$select": "id,userPrincipalName"},
            )
            for member in members:
                if not member.get("id"):
                    raise GraphAPIError("组成员信息不完整，已停止删除")
                protected_ids.add(str(member["id"]).lower())
                if member.get("userPrincipalName"):
                    protected_upns.add(str(member["userPrincipalName"]).lower())

        await asyncio.gather(*[_scan_group(gid) for gid in groups_to_expand])

    return protected_ids, protected_upns


async def list_normal_users_for_delete(
    org_id: str, exclude_upns: Optional[List[str]] = None
) -> List[Dict[str, str]]:
    creds, _ = get_org_credentials(org_id)
    protected_ids, protected_upns = await list_protected_admin_principals(creds)
    whitelist = {u.strip().lower() for u in (exclude_upns or []) if u and u.strip()}

    users = await graph_client.get_all_pages(
        creds, "/users", params={"$select": "id,displayName,userPrincipalName"}
    )
    deletable: List[Dict[str, str]] = []
    for u in users:
        uid = str(u.get("id") or "").strip().lower()
        if not uid:
            raise GraphAPIError("账号身份不完整，已停止删除")
        upn = str(u.get("userPrincipalName") or "").strip()
        if not upn:
            # Skip non-UPN system/orphan contact objects safely rather than aborting the entire tenant preview
            continue
        upn_lower = upn.lower()
        if uid in protected_ids or upn_lower in protected_upns or upn_lower in whitelist:
            continue
        deletable.append(
            {
                "id": str(u.get("id") or "").strip(),
                "display_name": u.get("displayName") or "",
                "user_principal_name": upn,
            }
        )
    return deletable


# ---------------------------------------------------------------------------
# Recycle Bin (Deleted Users)
# ---------------------------------------------------------------------------

async def list_deleted_users(org_id: str, force_refresh: bool = False) -> List[Dict[str, Any]]:
    cache_key = f"{org_id}:deleted_users"

    async def _load() -> List[Dict[str, Any]]:
        creds, _ = get_org_credentials(org_id)
        raw = await graph_client.get_all_pages(
            creds,
            "/directory/deletedItems/microsoft.graph.user",
            params={"$select": "id,displayName,userPrincipalName,mail,mailNickname,deletedDateTime"},
        )
        now = datetime.now(timezone.utc)
        items: List[Dict[str, Any]] = []
        for u in raw:
            deleted_str = u.get("deletedDateTime")
            days_remaining: Optional[int] = None
            if deleted_str:
                try:
                    dt = datetime.fromisoformat(deleted_str.replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    purge_at = dt + timedelta(days=30)
                    days_remaining = max(0, (purge_at - now).days)
                except Exception:
                    pass
            items.append(
                {
                    "id": u.get("id"),
                    "display_name": u.get("displayName") or "",
                    "user_principal_name": u.get("userPrincipalName") or "",
                    "mail": u.get("mail") or "",
                    "mail_nickname": u.get("mailNickname") or "",
                    "deleted_at": deleted_str,
                    "days_remaining": days_remaining,
                }
            )
        items.sort(key=lambda x: x.get("deleted_at") or "", reverse=True)
        return items

    return await get_or_load_async(org_cache, cache_key, 45.0, _load, force_refresh=force_refresh)


async def restore_deleted_user(org_id: str, user_id: str) -> Dict[str, Any]:
    creds, _ = get_org_credentials(org_id)
    safe_uid = encode_graph_ref(user_id, "已删除用户 ID")
    resp = await graph_client.request(creds, "POST", f"/directory/deletedItems/{safe_uid}/restore")
    invalidate_org_user_cache(org_id)
    return {"restored": True, "user": resp}


async def permanent_delete_user(org_id: str, user_id: str) -> Dict[str, Any]:
    creds, _ = get_org_credentials(org_id)
    safe_uid = encode_graph_ref(user_id, "已删除用户 ID")
    await graph_client.request(creds, "DELETE", f"/directory/deletedItems/{safe_uid}")
    invalidate_org_user_cache(org_id)
    return {"deleted": True}


async def batch_deleted_users_action(
    org_id: str, user_ids: List[str], action: str
) -> Dict[str, Any]:
    if action not in ("restore", "permanent_delete"):
        raise ValueError("action 仅支持 restore 或 permanent_delete")
    clean_ids = [validate_graph_ref(uid, "已删除用户 ID") for uid in user_ids if uid]
    if not clean_ids:
        return {"total": 0, "success": 0, "fail": 0, "results": []}

    if len(set(uid.lower().strip() for uid in clean_ids)) != len(clean_ids):
        raise ValueError("请勿重复选择同一账号")
    encoded_ids = [encode_graph_ref(uid, "已删除用户 ID") for uid in clean_ids]
    creds, _ = get_org_credentials(org_id)
    specs = [
        {
            "id": str(idx),
            "method": "POST" if action == "restore" else "DELETE",
            "url": f"/directory/deletedItems/{enc_uid}/restore" if action == "restore" else f"/directory/deletedItems/{enc_uid}",
        }
        for idx, enc_uid in enumerate(encoded_ids)
    ]
    batch_res = await graph_client.batch_request(
        creds, specs, chunk_size=20, max_concurrency=3, retry_404_attempts=2
    )
    results: List[Dict[str, Any]] = []
    for idx, uid in enumerate(clean_ids):
        status_code, body = batch_res.get(str(idx), (500, None))
        if 200 <= status_code < 300:
            results.append({"id": uid, "success": True, "message": "操作成功"})
        else:
            results.append({"id": uid, "success": False, "pending": status_code >= 500,
                            "message": extract_batch_error_message(status_code, body)})

    ok = sum(1 for r in results if r["success"])
    fail = len(results) - ok
    invalidate_org_user_cache(org_id)
    return {"total": len(results), "success": ok, "fail": fail,
            "pending": sum(1 for r in results if r.get("pending")), "results": results}
