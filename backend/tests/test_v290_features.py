"""Comprehensive unit and integration test suite for Office365 Manager v2.9.0."""
import csv
import io
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import _normalize_fernet_keys, settings
from app.core.security import (
    LoginRateLimiter,
    SecretCipher,
    _compute_totp,
    cipher,
    sanitize_spreadsheet_cell,
)
from app.db.database import db_session
from app.db.init_db import init_db
from app.db.models import AuditLog
from app.main import app
from app.services.cache import org_cache
from app.services.graph_client import GraphAPIError, graph_client
from app.services.task_engine import preview_create_csv


def _wait_task_done(client: TestClient, task_id: int, timeout: float = 10.0) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        resp = client.get(f"/api/tasks/{task_id}")
        assert resp.status_code == 200, resp.text
        data = resp.json()
        if data["status"] in ("completed", "failed", "cancelled"):
            return data
        time.sleep(0.03)
    raise AssertionError(f"BatchTask #{task_id} did not converge within {timeout}s")


def _extract_domain_records(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, dict):
        if isinstance(payload.get("records"), list):
            return payload["records"]
        if isinstance(payload.get("domains"), list) and payload["domains"]:
            return payload["domains"][0].get("records", [])
        if isinstance(payload.get("items"), list) and payload["items"]:
            first = payload["items"][0]
            return first["records"] if isinstance(first, dict) and "records" in first else payload["items"]
    if isinstance(payload, list) and payload:
        first = payload[0]
        return first["records"] if isinstance(first, dict) and "records" in first else payload
    raise AssertionError(f"Unexpected domain diagnostics payload structure: {payload!r}")


# ---------------------------------------------------------------------------
# 1. Health, Security Headers (v2.9.0) & Session Logout
# ---------------------------------------------------------------------------


def test_v290_health_security_headers_and_logout_clears_cookie(auth_client: TestClient):
    r = auth_client.get("/api/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "version": "2.10.0"}
    assert r.headers.get("cross-origin-opener-policy") == "same-origin"
    assert "default-src 'self'" in r.headers.get("content-security-policy", "")
    assert r.headers.get("x-frame-options") == "SAMEORIGIN"

    assert auth_client.get("/api/auth/me").status_code == 200
    out = auth_client.post("/api/auth/logout")
    assert out.status_code == 200
    assert out.json().get("ok") is True
    set_cookie = out.headers.get("set-cookie", "")
    assert settings.cookie_name in set_cookie
    assert '=""' in set_cookie or "Max-Age=0" in set_cookie or "max-age=0" in set_cookie.lower()
    assert auth_client.get("/api/auth/me").status_code == 401


# ---------------------------------------------------------------------------
# 2. Bounded LRU LoginRateLimiter Anti-DoS
# ---------------------------------------------------------------------------


def test_bounded_lru_login_rate_limiter_anti_dos():
    limiter = LoginRateLimiter(max_attempts=3, window_seconds=300, max_keys=50)

    for i in range(500):
        limiter.record_failure(f"ip-{i}")
    assert len(limiter._failures) <= 50

    hot_key = "hot-attacker-ip"
    limiter.record_failure(hot_key)
    limiter.check(hot_key)
    limiter.record_failure(hot_key)
    limiter.check(hot_key)
    limiter.record_failure(hot_key)
    assert len(limiter._failures) <= 50

    with pytest.raises(HTTPException) as exc_info:
        limiter.check(hot_key)
    assert exc_info.value.status_code == 429

    limiter.reset(hot_key)
    limiter.check(hot_key)


# ---------------------------------------------------------------------------
# 3. User password_never_expires, Extended Profile & Optimistic Concurrency
# ---------------------------------------------------------------------------


def test_user_password_never_expires_and_extended_profile_crud_and_conflict(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org()
    recorded_posts: List[Dict[str, Any]] = []
    recorded_patches: List[Dict[str, Any]] = []
    remote_user_state: Dict[str, Any] = {
        "id": "u1",
        "displayName": "张架构",
        "givenName": "架构",
        "surname": "张",
        "userPrincipalName": "zhang@contoso.com",
        "mail": "zhang@contoso.com",
        "accountEnabled": True,
        "usageLocation": "HK",
        "department": "研发部",
        "jobTitle": "架构师",
        "officeLocation": "HK",
        "mobilePhone": "+85212345678",
        "passwordPolicies": "DisableStrongPassword, DisablePasswordExpiration",
        "assignedLicenses": [],
        "licenseAssignmentStates": [],
    }

    async def fake_request(creds, method, endpoint, params=None, json_body=None, extra_headers=None, allow_404=False):
        if method == "GET" and endpoint == "/organization":
            return {"value": [{"countryLetterCode": "HK"}]}
        if method == "GET" and endpoint == "/users":
            return {
                "value": [
                    {
                        "id": "u-pne-true",
                        "displayName": "Never Expires",
                        "userPrincipalName": "pne1@contoso.com",
                        "accountEnabled": True,
                        "department": "研发部",
                        "jobTitle": "架构师",
                        "passwordPolicies": "DisablePasswordExpiration",
                        "assignedLicenses": [],
                    },
                    {
                        "id": "u-pne-none-str",
                        "displayName": "Expires None Str",
                        "userPrincipalName": "pne2@contoso.com",
                        "accountEnabled": True,
                        "department": "财务部",
                        "jobTitle": "会计",
                        "passwordPolicies": "None",
                        "assignedLicenses": [],
                    },
                    {
                        "id": "u-pne-null",
                        "displayName": "Expires Null",
                        "userPrincipalName": "pne3@contoso.com",
                        "accountEnabled": True,
                        "department": None,
                        "jobTitle": None,
                        "passwordPolicies": None,
                        "assignedLicenses": [],
                    },
                ],
                "@odata.count": 3,
            }
        if method == "POST" and endpoint == "/users":
            recorded_posts.append(dict(json_body or {}))
            return {"id": "u-created", "userPrincipalName": json_body["userPrincipalName"]}
        if method == "GET" and endpoint == "/users/u1":
            return dict(remote_user_state)
        if method == "PATCH" and endpoint == "/users/u1":
            recorded_patches.append(dict(json_body or {}))
            remote_user_state.update(json_body or {})
            return {}
        return {}

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        if endpoint == "/domains":
            return [{"id": "contoso.com", "isVerified": True, "isDefault": True}]
        return []

    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    # 1. GET /users parses passwordPolicies & extended profile fields
    lst = auth_client.get(f"/api/orgs/{org['id']}/users")
    assert lst.status_code == 200, lst.text
    by_id = {u["id"]: u for u in lst.json()["items"]}
    assert by_id["u-pne-true"]["password_never_expires"] is True
    assert by_id["u-pne-true"]["department"] == "研发部"
    assert by_id["u-pne-true"]["job_title"] == "架构师"
    assert by_id["u-pne-none-str"]["password_never_expires"] is False
    assert by_id["u-pne-null"]["password_never_expires"] is False

    # 2. POST /users forwards passwordPolicies and extended profile attributes
    crt = auth_client.post(
        f"/api/orgs/{org['id']}/users",
        json={
            "display_name": "张架构",
            "local_part": "zhang.arch",
            "domain": "contoso.com",
            "password_never_expires": True,
            "department": "研发部",
            "job_title": "架构师",
            "office_location": "HK",
            "mobile_phone": "+85212345678",
        },
    )
    assert crt.status_code == 200, crt.text
    assert len(recorded_posts) == 1
    sent = recorded_posts[0]
    assert sent["passwordPolicies"] == "DisablePasswordExpiration"
    assert sent["department"] == "研发部"
    assert sent["jobTitle"] == "架构师"
    assert sent["officeLocation"] == "HK"
    assert sent["mobilePhone"] == "+85212345678"

    # 3. GET /users/{uid} returns extended profile & password_never_expires
    det = auth_client.get(f"/api/orgs/{org['id']}/users/u1")
    assert det.status_code == 200, det.text
    det_json = det.json()
    assert det_json["password_never_expires"] is True
    assert det_json["department"] == "研发部"
    assert det_json["job_title"] == "架构师"
    assert det_json["office_location"] == "HK"
    assert det_json["mobile_phone"] == "+85212345678"

    # 4. PATCH /users/{uid} toggles password_never_expires=False while preserving DisableStrongPassword
    p1 = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u1",
        json={
            "password_never_expires": False,
            "original": {
                "passwordPolicies": "DisableStrongPassword, DisablePasswordExpiration",
                "password_never_expires": True,
            },
        },
    )
    assert p1.status_code == 200, p1.text
    assert recorded_patches[-1]["passwordPolicies"] == "DisableStrongPassword"

    # Toggle back to True -> preserves DisableStrongPassword alongside DisablePasswordExpiration (or enables expiration policy)
    p2 = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u1",
        json={
            "password_never_expires": True,
            "original": {
                "passwordPolicies": "DisableStrongPassword",
                "password_never_expires": False,
            },
        },
    )
    assert p2.status_code == 200, p2.text
    tokens_after = {t.strip() for t in recorded_patches[-1]["passwordPolicies"].split(",") if t.strip()}
    assert "DisablePasswordExpiration" in tokens_after
    assert "DisableStrongPassword" in tokens_after

    # 5. HTTP 409 DirectoryConflict when remote passwordPolicies or department diverged from original
    remote_user_state["passwordPolicies"] = "None"
    conflict_pw = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u1",
        json={
            "password_never_expires": False,
            "original": {
                "passwordPolicies": "DisablePasswordExpiration",
                "password_never_expires": True,
            },
        },
    )
    assert conflict_pw.status_code == 409

    remote_user_state["department"] = "平台工程部"
    conflict_dept = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u1",
        json={
            "department": "安全工程部",
            "original": {"department": "研发部"},
        },
    )
    assert conflict_dept.status_code == 409


# ---------------------------------------------------------------------------
# 3b. SKU / Unlicensed User Filter & on_premises_sync_enabled Mapping
# ---------------------------------------------------------------------------


def test_user_sku_filter_unlicensed_and_on_premises_sync_enabled(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org()
    sku_guid = "6fd2c87f-b296-42f0-b197-1e91e994b900"
    u_licensed = {
        "id": "u-lic",
        "displayName": "AD Synced User",
        "userPrincipalName": "synced@contoso.com",
        "accountEnabled": True,
        "onPremisesSyncEnabled": True,
        "assignedLicenses": [{"skuId": sku_guid}],
        "licenseAssignmentStates": [{"skuId": sku_guid, "assignedByGroup": None}],
    }
    u_unlicensed = {
        "id": "u-unlic",
        "displayName": "Cloud Unlicensed User",
        "userPrincipalName": "cloud@contoso.com",
        "accountEnabled": True,
        "onPremisesSyncEnabled": False,
        "assignedLicenses": [],
        "licenseAssignmentStates": [],
    }
    seen_filters: List[str] = []

    async def fake_request(creds, method, endpoint, params=None, **kwargs):
        if method == "GET" and endpoint == "/users":
            flt = str((params or {}).get("$filter") or "")
            seen_filters.append(flt)
            if "assignedLicenses/$count eq 0" in flt:
                return {"value": [u_unlicensed], "@odata.count": 1}
            if sku_guid in flt:
                return {"value": [u_licensed], "@odata.count": 1}
            return {"value": [u_licensed, u_unlicensed], "@odata.count": 2}
        if method == "GET" and endpoint == "/users/u-lic":
            return dict(u_licensed)
        return {}

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        if endpoint == "/subscribedSkus":
            return [{"skuId": sku_guid, "skuPartNumber": "ENTERPRISEPACK"}]
        return []

    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    res_unlic = auth_client.get(f"/api/orgs/{org['id']}/users?sku_id=unlicensed")
    assert res_unlic.status_code == 200, res_unlic.text
    items_unlic = res_unlic.json()["items"]
    assert [u["id"] for u in items_unlic] == ["u-unlic"]
    assert items_unlic[0]["on_premises_sync_enabled"] is False

    res_sku = auth_client.get(f"/api/orgs/{org['id']}/users?sku_id={sku_guid}")
    assert res_sku.status_code == 200, res_sku.text
    items_sku = res_sku.json()["items"]
    assert [u["id"] for u in items_sku] == ["u-lic"]
    assert items_sku[0]["on_premises_sync_enabled"] is True

    det = auth_client.get(f"/api/orgs/{org['id']}/users/u-lic")
    assert det.status_code == 200, det.text
    assert det.json()["on_premises_sync_enabled"] is True


# ---------------------------------------------------------------------------
# 4. User memberOf Groups, Group-Inherited License Lineage & 403 Degradation
# ---------------------------------------------------------------------------


def test_user_member_of_groups_license_lineage_and_403_degradation(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org()
    sku_guid = "06ebc4ee-1bb5-47dd-8120-11324bc54e06"
    member_of_state = {"forbid": False}

    member_of_entries = [
        {
            "@odata.type": "#microsoft.graph.group",
            "id": "grp-m365-dyn",
            "displayName": "研发全员 M365 组",
            "description": "动态分配 E5 许可",
            "mail": "rd-all@contoso.com",
            "groupTypes": ["Unified", "DynamicMembership"],
            "mailEnabled": True,
            "securityEnabled": False,
            "membershipRule": '(user.department -eq "研发部")',
        },
        {
            "@odata.type": "#microsoft.graph.group",
            "id": "grp-sec-static",
            "displayName": "核心内网安全组",
            "description": "VPN 访问控制",
            "mail": None,
            "groupTypes": [],
            "mailEnabled": False,
            "securityEnabled": True,
        },
        {
            "@odata.type": "#microsoft.graph.directoryRole",
            "id": "role-entry-ignored",
            "displayName": "Helpdesk Administrator",
        },
    ]

    async def fake_request(creds, method, endpoint, params=None, **kwargs):
        if method == "GET" and endpoint == "/users/u-grp":
            return {
                "id": "u-grp",
                "displayName": "Group Licensed User",
                "userPrincipalName": "grpuser@contoso.com",
                "accountEnabled": True,
                "usageLocation": "HK",
                "assignedLicenses": [{"skuId": sku_guid}],
                "licenseAssignmentStates": [
                    {
                        "skuId": sku_guid,
                        "assignedByGroup": "grp-m365-dyn",
                        "state": "Active",
                        "error": "None",
                    }
                ],
            }
        if method == "GET" and endpoint.startswith("/users/u-grp/memberOf"):
            if member_of_state["forbid"]:
                raise GraphAPIError("forbidden", status_code=403, error_code="Authorization_RequestDenied")
            return {"value": member_of_entries}
        if method == "GET" and endpoint.startswith("/groups/"):
            if member_of_state["forbid"]:
                raise GraphAPIError("forbidden", status_code=403, error_code="Authorization_RequestDenied")
            return {"id": "grp-m365-dyn", "displayName": "研发全员 M365 组"}
        return {}

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        if endpoint.startswith("/users/u-grp/memberOf"):
            if member_of_state["forbid"]:
                raise GraphAPIError("forbidden", status_code=403, error_code="Authorization_RequestDenied")
            return list(member_of_entries)
        if endpoint == "/subscribedSkus":
            return [{"skuId": sku_guid, "skuPartNumber": "SPE_E5"}]
        return []

    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    r1 = auth_client.get(f"/api/orgs/{org['id']}/users/u-grp")
    assert r1.status_code == 200, r1.text
    d1 = r1.json()
    assert d1["groups_unknown"] is False
    assert len(d1["groups"]) == 2
    groups_by_id = {g["id"]: g for g in d1["groups"]}
    assert set(groups_by_id.keys()) == {"grp-m365-dyn", "grp-sec-static"}

    g_m365 = groups_by_id["grp-m365-dyn"]
    assert (g_m365.get("group_type") or g_m365.get("type")) == "m365"
    assert g_m365["is_dynamic"] is True

    g_sec = groups_by_id["grp-sec-static"]
    assert (g_sec.get("group_type") or g_sec.get("type")) == "security"
    assert g_sec["is_dynamic"] is False

    lic = d1["licenses"][0]
    assert lic["inherited"] is True
    assert lic["assigned_by_group_id"] == "grp-m365-dyn"
    assert lic["assigned_by_group_name"] == "研发全员 M365 组"

    # Graceful degradation on HTTP 403 from /memberOf
    member_of_state["forbid"] = True
    r2 = auth_client.get(f"/api/orgs/{org['id']}/users/u-grp")
    assert r2.status_code == 200, r2.text
    d2 = r2.json()
    assert d2["groups_unknown"] is True
    assert d2["groups"] == []


# ---------------------------------------------------------------------------
# 5. Quick-Batch Password Expiration & Formula-Safe User Export (incl. "|")
# ---------------------------------------------------------------------------


def test_quick_batch_password_expiration_and_formula_safe_export(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    assert sanitize_spreadsheet_cell("|calc.exe") == "'|calc.exe"
    assert sanitize_spreadsheet_cell("  |calc.exe") == "'  |calc.exe"
    assert sanitize_spreadsheet_cell("=CMD()") == "'=CMD()"

    org = create_sample_org()
    batch_specs_log: List[List[Dict[str, Any]]] = []

    async def fake_batch(creds, specs, chunk_size=20, max_concurrency=3, retry_404_attempts=0):
        batch_specs_log.append(list(specs))
        return {str(s["id"]): (204, {}) for s in specs}

    async def fake_request(creds, method, endpoint, params=None, **kwargs):
        if method == "GET" and endpoint == "/users":
            return {
                "value": [
                    {
                        "id": "u-csv-1",
                        "displayName": "Formula User",
                        "givenName": "F",
                        "surname": "U",
                        "userPrincipalName": "formula@contoso.com",
                        "mail": "formula@contoso.com",
                        "accountEnabled": True,
                        "usageLocation": "HK",
                        "department": "=CMD()",
                        "jobTitle": "|calc.exe",
                        "passwordPolicies": "DisablePasswordExpiration",
                        "assignedLicenses": [],
                    }
                ],
                "@odata.count": 1,
            }
        return {}

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        return []

    monkeypatch.setattr(graph_client, "batch_request", fake_batch)
    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    r_dis = auth_client.post(
        f"/api/orgs/{org['id']}/users/quick-batch",
        json={"user_ids": ["u1", "u2"], "action": "disable_password_expiration"},
    )
    assert r_dis.status_code == 200, r_dis.text
    assert r_dis.json()["success"] == 2
    assert [(s["method"], s["url"], s["body"]) for s in batch_specs_log[-1]] == [
        ("PATCH", "/users/u1", {"passwordPolicies": "DisablePasswordExpiration"}),
        ("PATCH", "/users/u2", {"passwordPolicies": "DisablePasswordExpiration"}),
    ]

    r_en = auth_client.post(
        f"/api/orgs/{org['id']}/users/quick-batch",
        json={"user_ids": ["u1", "u2"], "action": "enable_password_expiration"},
    )
    assert r_en.status_code == 200, r_en.text
    assert r_en.json()["success"] == 2
    assert [(s["method"], s["url"], s["body"]) for s in batch_specs_log[-1]] == [
        ("PATCH", "/users/u1", {"passwordPolicies": "None"}),
        ("PATCH", "/users/u2", {"passwordPolicies": "None"}),
    ]

    exp = auth_client.get(f"/api/orgs/{org['id']}/users/export?fmt=csv")
    assert exp.status_code == 200, exp.text
    csv_text = exp.content.decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(csv_text)))
    assert len(rows) == 2
    headers, data_row = rows[0], rows[1]
    assert "密码策略" in headers
    assert "部门" in headers
    assert "职位" in headers

    row_map = dict(zip(headers, data_row))
    assert row_map["部门"] == "'=CMD()"
    assert row_map["职位"] == "'|calc.exe"
    assert row_map["密码策略"] != ""


# ---------------------------------------------------------------------------
# 6. DB Migration, Self-Registration & Batch Tasks password_never_expires
# ---------------------------------------------------------------------------


def test_init_db_migrates_registration_campaigns_password_never_expires(tmp_path: Path, monkeypatch):
    legacy_dir = tmp_path / "legacy_upgrade_db"
    legacy_dir.mkdir(parents=True, exist_ok=True)
    db_file = legacy_dir / "app.db"

    conn = sqlite3.connect(str(db_file))
    try:
        conn.execute(
            "CREATE TABLE registration_campaigns ("
            "id VARCHAR(64) PRIMARY KEY, "
            "slug VARCHAR(64) NOT NULL, "
            "name VARCHAR(128) NOT NULL"
            ")"
        )
        conn.commit()
    finally:
        conn.close()

    monkeypatch.setattr(settings, "data_dir", legacy_dir)
    monkeypatch.setattr(settings, "_encryption_key", None)
    monkeypatch.setattr(settings, "_encryption_keys", None)
    monkeypatch.setattr(settings, "_secret_key", None)
    init_db()

    conn2 = sqlite3.connect(str(db_file))
    try:
        cols = {str(r[1]) for r in conn2.execute("PRAGMA table_info(registration_campaigns)").fetchall()}
    finally:
        conn2.close()
    assert "password_never_expires" in cols


def test_self_register_and_batch_tasks_provision_password_never_expires(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org()
    provisioned_users: List[Dict[str, Any]] = []

    async def fake_request(creds, method, endpoint, params=None, json_body=None, **kwargs):
        if method == "GET" and endpoint == "/organization":
            return {"value": [{"countryLetterCode": "HK"}]}
        if method == "GET" and endpoint in (
            "/users",
            "/groups",
            "/directory/deletedItems/microsoft.graph.user",
            "/directory/deletedItems/microsoft.graph.group",
        ):
            return {"value": []}
        if method == "POST" and endpoint == "/users":
            body = dict(json_body or {})
            provisioned_users.append(body)
            return {"id": f"uid-{len(provisioned_users)}", "userPrincipalName": body["userPrincipalName"]}
        if method == "POST" and endpoint.endswith("/assignLicense"):
            return {}
        return {}

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        if endpoint == "/domains":
            return [{"id": "contoso.com", "isVerified": True, "isDefault": True}]
        if endpoint == "/subscribedSkus":
            return [
                {
                    "skuId": "sku-e3",
                    "skuPartNumber": "ENTERPRISEPACK",
                    "capabilityStatus": "Enabled",
                    "consumedUnits": 2,
                    "prepaidUnits": {"enabled": 25, "warning": 0, "suspended": 0},
                }
            ]
        return []

    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    # 1. Self-Registration Campaign with password_never_expires=True
    camp_res = auth_client.post(
        "/api/self-register/campaigns",
        json={
            "name": "永不过期自助注册",
            "slug": "pne-self-reg",
            "org_id": org["id"],
            "enabled": True,
            "allowed_domains": ["contoso.com"],
            "default_domain": "contoso.com",
            "sku_ids": ["sku-e3"],
            "check_license_quota": True,
            "password_mode": "auto_generate",
            "force_change_password": False,
            "password_never_expires": True,
        },
    )
    assert camp_res.status_code == 200, camp_res.text
    camp = camp_res.json()
    assert camp["password_never_expires"] is True

    code_res = auth_client.post(
        f"/api/self-register/campaigns/{camp['id']}/codes/shared",
        json={"code": "PNE2026", "max_uses": 5},
    )
    assert code_res.status_code == 200

    sub_res = auth_client.post(
        "/api/public/register/pne-self-reg/submit",
        json={"code": "PNE2026", "prefix": "reguser", "domain": "contoso.com"},
    )
    assert sub_res.status_code == 200, sub_res.text
    assert provisioned_users[-1]["userPrincipalName"] == "reguser@contoso.com"
    assert provisioned_users[-1]["passwordPolicies"] == "DisablePasswordExpiration"

    # 2. preview_create_csv + batch_create_csv parses password_never_expires column
    csv_raw = (
        "display_name,username,domain,password,password_never_expires\n"
        "CSV Never,csv.never,contoso.com,,true\n"
        "CSV Expire,csv.expire,contoso.com,,false\n"
    ).encode("utf-8")
    parsed = preview_create_csv(csv_raw, default_domain="contoso.com")
    assert parsed["valid_count"] == 2
    assert parsed["rows"][0]["password_never_expires"] is True
    assert parsed["rows"][1]["password_never_expires"] is False

    provisioned_users.clear()
    csv_task = auth_client.post(
        "/api/tasks",
        json={
            "name": "CSV PNE Task",
            "org_id": org["id"],
            "task_type": "batch_create_csv",
            "csv_rows": parsed["rows"],
            "auto_start": True,
        },
    )
    assert csv_task.status_code == 200, csv_task.text
    done_csv = _wait_task_done(auth_client, csv_task.json()["id"])
    assert done_csv["status"] == "completed" and done_csv["success_count"] == 2
    by_upn = {u["userPrincipalName"]: u for u in provisioned_users}
    assert by_upn["csv.never@contoso.com"].get("passwordPolicies") == "DisablePasswordExpiration"
    assert "DisablePasswordExpiration" not in str(by_upn["csv.expire@contoso.com"].get("passwordPolicies") or "")

    # 3. batch_create_rule with config.password_never_expires=True
    provisioned_users.clear()
    rule_task = auth_client.post(
        "/api/tasks",
        json={
            "name": "Rule PNE Task",
            "org_id": org["id"],
            "task_type": "batch_create_rule",
            "concurrency": 2,
            "auto_start": True,
            "config": {
                "total_count": 2,
                "domain": "contoso.com",
                "prefix_type": "custom",
                "prefix_value": "rulepne_",
                "suffix_type": "sequential",
                "password_rule": "random",
                "force_change_password": False,
                "password_never_expires": True,
                "request_interval_ms": 0,
            },
        },
    )
    assert rule_task.status_code == 200, rule_task.text
    done_rule = _wait_task_done(auth_client, rule_task.json()["id"])
    assert done_rule["status"] == "completed" and done_rule["success_count"] == 2
    assert len(provisioned_users) == 2
    assert all(u.get("passwordPolicies") == "DisablePasswordExpiration" for u in provisioned_users)


# ---------------------------------------------------------------------------
# 7. Tenant Summary directory_quota, security_posture & SKU service_plans
# ---------------------------------------------------------------------------


def test_tenant_summary_directory_quota_security_posture_and_service_plans(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org()
    ga_state = {
        "members": [
            {
                "@odata.type": "#microsoft.graph.user",
                "id": "ga-breakglass",
                "displayName": "BreakGlass Cloud Admin",
                "userPrincipalName": "breakglass@contoso.onmicrosoft.com",
                "accountEnabled": True,
                "onPremisesSyncEnabled": None,
            },
            {
                "@odata.type": "#microsoft.graph.user",
                "id": "ga-daily",
                "displayName": "Primary Admin",
                "userPrincipalName": "admin@contoso.com",
                "accountEnabled": True,
                "onPremisesSyncEnabled": None,
            },
        ]
    }

    async def fake_request(creds, method, endpoint, params=None, **kwargs):
        if endpoint == "/organization":
            return {
                "value": [
                    {
                        "id": "11111111-1111-1111-1111-111111111111",
                        "displayName": "Contoso Cloud",
                        "countryLetterCode": "HK",
                        "directorySizeQuota": {"used": 1250, "total": 50000},
                    }
                ]
            }
        if endpoint == "/users/$count":
            return "45"
        return {}

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        if endpoint == "/subscribedSkus":
            return [
                {
                    "skuId": "sku-e5",
                    "skuPartNumber": "SPE_E5",
                    "capabilityStatus": "Enabled",
                    "consumedUnits": 10,
                    "prepaidUnits": {"enabled": 25, "warning": 0, "suspended": 0},
                    "servicePlans": [
                        {
                            "servicePlanId": "sp-1",
                            "servicePlanName": "EXCHANGE_S_ENTERPRISE",
                            "provisioningStatus": "Success",
                            "appliesTo": "User",
                        },
                        {
                            "servicePlanId": "sp-2",
                            "servicePlanName": "SHAREPOINTENTERPRISE",
                            "provisioningStatus": "Success",
                            "appliesTo": "User",
                        },
                    ],
                }
            ]
        if endpoint == "/directory/subscriptions":
            return []
        if endpoint == "/domains":
            return [
                {"id": "contoso.com", "isVerified": True, "isDefault": True, "isInitial": False},
                {"id": "contoso.onmicrosoft.com", "isVerified": True, "isDefault": False, "isInitial": True},
            ]
        if endpoint == "/directoryRoles":
            return [{"id": "r-ga", "roleTemplateId": "62e90394-69f5-4237-9190-012177145e10", "displayName": "Global Administrator"}]
        if endpoint == "/directoryRoles/r-ga/members":
            return list(ga_state["members"])
        return []

    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    res = auth_client.get(f"/api/orgs/{org['id']}/summary")
    assert res.status_code == 200, res.text
    data = res.json()

    quota = data["directory_quota"]
    assert quota["used"] == 1250
    assert quota["total"] == 50000
    assert quota["usage_percent"] == pytest.approx(2.5, abs=0.1)

    plans = data["licenses"][0]["service_plans"]
    assert isinstance(plans, list) and len(plans) == 2
    plan_text = str(plans)
    assert "EXCHANGE_S_ENTERPRISE" in plan_text
    assert "SHAREPOINTENTERPRISE" in plan_text

    posture = data["security_posture"]
    assert 0 <= posture["score"] <= 100
    assert isinstance(posture["grade"], str) and len(posture["grade"]) >= 1
    assert isinstance(posture["checks"], list) and len(posture["checks"]) == 5
    checks_blob = str(posture["checks"])
    assert "onmicrosoft.com" in checks_blob or "应急" in checks_blob or "云原生" in checks_blob

    # Compare against risky single non-onmicrosoft.com Global Admin posture
    ga_state["members"] = [
        {
            "@odata.type": "#microsoft.graph.user",
            "id": "ga-only-custom",
            "displayName": "Single Federated Admin",
            "userPrincipalName": "sole.admin@contoso.com",
            "accountEnabled": True,
        }
    ]
    res_risky = auth_client.get(f"/api/orgs/{org['id']}/summary?refresh=true")
    assert res_risky.status_code == 200
    assert res_risky.json()["security_posture"]["score"] < posture["score"]


# ---------------------------------------------------------------------------
# 8. Domain DNS Diagnostics (Graph serviceConfigurationRecords + DoH + Fallback)
# ---------------------------------------------------------------------------


def test_domain_dns_diagnostics_doh_match_mismatch_and_connect_error_fallback(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org()
    service_records = [
        {
            "@odata.type": "#microsoft.graph.domainDnsMxRecord",
            "id": "rec-mx",
            "isOptional": False,
            "label": "contoso.com",
            "recordType": "Mx",
            "supportedService": "Email",
            "ttl": 3600,
            "mailExchange": "contoso-com.mail.protection.outlook.com",
            "preference": 0,
        },
        {
            "@odata.type": "#microsoft.graph.domainDnsTxtRecord",
            "id": "rec-spf",
            "isOptional": False,
            "label": "contoso.com",
            "recordType": "Txt",
            "supportedService": "Email",
            "ttl": 3600,
            "text": "v=spf1 include:spf.protection.outlook.com -all",
        },
        {
            "@odata.type": "#microsoft.graph.domainDnsCnameRecord",
            "id": "rec-autodiscover",
            "isOptional": False,
            "label": "autodiscover.contoso.com",
            "recordType": "CName",
            "supportedService": "Email",
            "ttl": 3600,
            "canonicalName": "autodiscover.outlook.com",
        },
    ]

    async def fake_request(creds, method, endpoint, params=None, **kwargs):
        if endpoint == "/domains/contoso.com/serviceConfigurationRecords":
            return {"value": service_records}
        return {}

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        if endpoint == "/domains":
            return [{"id": "contoso.com", "isVerified": True, "isDefault": True, "isInitial": False}]
        if endpoint == "/domains/contoso.com/serviceConfigurationRecords":
            return list(service_records)
        return []

    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    doh_mode = {"offline": False}
    real_async_client = httpx.AsyncClient

    def doh_handler(req: httpx.Request) -> httpx.Response:
        if doh_mode["offline"]:
            raise httpx.ConnectError("DoH network unreachable", request=req)
        qtype = str(req.url.params.get("type") or "").upper()
        if qtype in ("MX", "15"):
            return httpx.Response(
                200,
                json={
                    "Status": 0,
                    "Answer": [
                        {
                            "name": "contoso.com.",
                            "type": 15,
                            "TTL": 300,
                            "data": "0 contoso-com.mail.protection.outlook.com.",
                        }
                    ],
                },
            )
        if qtype in ("TXT", "16"):
            return httpx.Response(
                200,
                json={
                    "Status": 0,
                    "Answer": [
                        {
                            "name": "contoso.com.",
                            "type": 16,
                            "TTL": 300,
                            "data": '"v=spf1 include:_spf.legacy.example -all"',
                        }
                    ],
                },
            )
        if qtype in ("CNAME", "5"):
            return httpx.Response(
                200,
                json={
                    "Status": 0,
                    "Answer": [
                        {
                            "name": "autodiscover.contoso.com.",
                            "type": 5,
                            "TTL": 300,
                            "data": "autodiscover.outlook.com.",
                        }
                    ],
                },
            )
        return httpx.Response(200, json={"Status": 0, "Answer": []})

    def fake_async_client(*args, **kwargs):
        kwargs.setdefault("transport", httpx.MockTransport(doh_handler))
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", fake_async_client)

    r1 = auth_client.get(f"/api/orgs/{org['id']}/domains/diagnostics")
    assert r1.status_code == 200, r1.text
    recs1 = _extract_domain_records(r1.json())
    by_type1 = {str(r.get("record_type") or r.get("type") or "").upper(): r for r in recs1}
    assert set(by_type1.keys()) >= {"MX", "TXT", "CNAME"}
    assert by_type1["MX"]["dns_status"] == "matched"
    assert by_type1["CNAME"]["dns_status"] == "matched"
    assert by_type1["TXT"]["dns_status"] == "mismatch"

    # Offline / ConnectError fallback -> dns_status == "skipped"
    doh_mode["offline"] = True
    org_cache.clear()
    r2 = auth_client.get(f"/api/orgs/{org['id']}/domains/diagnostics?refresh=true")
    assert r2.status_code == 200, r2.text
    recs2 = _extract_domain_records(r2.json())
    assert len(recs2) == 3
    assert all(r["dns_status"] == "skipped" for r in recs2)


# ---------------------------------------------------------------------------
# 9. Directory Groups Explorer (GET /api/orgs/{org_id}/groups)
# ---------------------------------------------------------------------------


def test_directory_groups_explorer_classification_sorting_sku_names_and_search(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org()
    raw_groups = [
        {
            "id": "grp-sec-1",
            "displayName": "基础内网安全组",
            "description": "静态安全访问组",
            "mail": None,
            "mailNickname": "sec-intranet",
            "groupTypes": [],
            "mailEnabled": False,
            "securityEnabled": True,
            "membershipRule": None,
            "assignedLicenses": [],
            "createdDateTime": "2026-01-10T00:00:00Z",
        },
        {
            "id": "grp-m365-lic",
            "displayName": "核心研发协同组",
            "description": "动态 M365 许可组",
            "mail": "rd-collab@contoso.com",
            "mailNickname": "rd-collab",
            "groupTypes": ["Unified", "DynamicMembership"],
            "mailEnabled": True,
            "securityEnabled": False,
            "membershipRule": '(user.department -eq "研发部")',
            "membershipRuleProcessingState": "On",
            "assignedLicenses": [{"skuId": "sku-e5"}],
            "createdDateTime": "2026-02-01T00:00:00Z",
        },
    ]

    def _filter_groups(params: Any) -> List[Dict[str, Any]]:
        if not isinstance(params, dict):
            return list(raw_groups)
        flt = str(params.get("$filter") or params.get("$search") or "").lower()
        if "基础内网" in flt:
            return [raw_groups[0]]
        if "核心研发" in flt:
            return [raw_groups[1]]
        return list(raw_groups)

    async def fake_request(creds, method, endpoint, params=None, **kwargs):
        if method == "GET" and endpoint == "/groups":
            matched = _filter_groups(params)
            return {"value": matched, "@odata.count": len(matched)}
        return {}

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        if endpoint == "/groups":
            return _filter_groups(params)
        if endpoint == "/subscribedSkus":
            return [
                {
                    "skuId": "sku-e5",
                    "skuPartNumber": "SPE_E5",
                    "capabilityStatus": "Enabled",
                    "consumedUnits": 5,
                    "prepaidUnits": {"enabled": 25, "warning": 0, "suspended": 0},
                }
            ]
        return []

    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    res = auth_client.get(f"/api/orgs/{org['id']}/groups")
    assert res.status_code == 200, res.text
    payload = res.json()
    items = payload["items"] if isinstance(payload, dict) and "items" in payload else (
        payload["groups"] if isinstance(payload, dict) and "groups" in payload else payload
    )
    assert len(items) == 2

    # License-bearing group must be sorted before unlicensed group
    first, second = items[0], items[1]
    assert first["id"] == "grp-m365-lic"
    assert first["is_dynamic"] is True
    assert "Microsoft 365 群组" in str(first)
    assert len(first["licenses"]) == 1
    assert "E5" in first["licenses"][0]["product_name"]
    assert first["licenses"][0]["product_name"] != "sku-e5"

    assert second["id"] == "grp-sec-1"
    assert second["is_dynamic"] is False
    assert "安全组" in str(second)

    # Search filtering
    res_search = auth_client.get(f"/api/orgs/{org['id']}/groups?search=基础内网")
    assert res_search.status_code == 200, res_search.text
    s_payload = res_search.json()
    s_items = s_payload["items"] if isinstance(s_payload, dict) and "items" in s_payload else (
        s_payload["groups"] if isinstance(s_payload, dict) and "groups" in s_payload else s_payload
    )
    assert [g["id"] for g in s_items] == ["grp-sec-1"]


# ---------------------------------------------------------------------------
# 10. MultiFernet Comma-Separated Key Rotation
# ---------------------------------------------------------------------------


def test_multifernet_comma_separated_key_rotation(temp_env, monkeypatch):
    # A. Two raw base64 Fernet keys: "<k_new>,<k_old>"
    k_old = Fernet.generate_key()
    k_new = Fernet.generate_key()
    ct_old = SecretCipher(key=k_old).encrypt("tenant-secret-before-rotation")

    parsed_keys = _normalize_fernet_keys(f"{k_new.decode('ascii')},{k_old.decode('ascii')}")
    assert parsed_keys[0] == k_new
    assert k_old in parsed_keys

    monkeypatch.setenv("ENCRYPTION_KEY", f"{k_new.decode('ascii')},{k_old.decode('ascii')}")
    monkeypatch.setattr(settings, "_encryption_key", None)
    monkeypatch.setattr(settings, "_encryption_keys", None)

    assert cipher.decrypt(ct_old) == "tenant-secret-before-rotation"
    ct_new = cipher.encrypt("tenant-secret-after-rotation")
    assert SecretCipher(key=k_new).decrypt(ct_new) == "tenant-secret-after-rotation"
    with pytest.raises(ValueError):
        SecretCipher(key=k_old).decrypt(ct_new)

    # B. Human passphrases: "old-passphrase" -> "new-passphrase,old-passphrase"
    monkeypatch.setenv("ENCRYPTION_KEY", "old-passphrase-2025")
    monkeypatch.setattr(settings, "_encryption_key", None)
    monkeypatch.setattr(settings, "_encryption_keys", None)
    ct_pass_old = cipher.encrypt("passphrase-secret-v1")

    monkeypatch.setenv("ENCRYPTION_KEY", "new-passphrase-2026,old-passphrase-2025")
    monkeypatch.setattr(settings, "_encryption_key", None)
    monkeypatch.setattr(settings, "_encryption_keys", None)
    assert cipher.decrypt(ct_pass_old) == "passphrase-secret-v1"
    ct_pass_new = cipher.encrypt("passphrase-secret-v2")

    # Dropping old-passphrase-2025 still decrypts newly rotated ciphertexts with new-passphrase-2026 alone
    monkeypatch.setenv("ENCRYPTION_KEY", "new-passphrase-2026")
    monkeypatch.setattr(settings, "_encryption_key", None)
    monkeypatch.setattr(settings, "_encryption_keys", None)
    assert cipher.decrypt(ct_pass_new) == "passphrase-secret-v2"
    with pytest.raises(ValueError):
        cipher.decrypt(ct_pass_old)


# ---------------------------------------------------------------------------
# 11. TOTP 90-Second Replay Rejection (RFC 6238 §5.2) & MFA Failure Audit Trail
# ---------------------------------------------------------------------------


def test_totp_90s_replay_rejection_and_mfa_failure_audit_trail(temp_env, monkeypatch):
    real_now = int(time.time())
    clock = {"now": (real_now // 30) * 30 + 10}
    monkeypatch.setattr(time, "time", lambda: float(clock["now"]))

    hdrs = {"X-Requested-With": "XMLHttpRequest"}
    pw = "Admin-ReplayTest#2026"

    with TestClient(app, headers=hdrs) as c_admin, TestClient(app, headers=hdrs) as c_login:
        assert c_admin.post("/api/auth/login", json={"username": "admin", "password": "admin"}).status_code == 200
        assert (
            c_admin.post(
                "/api/auth/change-password",
                json={"current_password": "admin", "new_password": pw, "confirm_password": pw, "keep_session": True},
            ).status_code
            == 200
        )

        setup = c_admin.post("/api/auth/totp/setup", json={"password": pw})
        assert setup.status_code == 200
        secret = setup.json()["secret"]

        # Failed totp/enable writes a "failed" entry to AuditLog
        bad_enable = c_admin.post("/api/auth/totp/enable", json={"password": pw, "secret": secret, "code": "000000"})
        assert bad_enable.status_code == 400
        with db_session() as db:
            failed_logs = list(
                db.scalars(select(AuditLog).where(AuditLog.category == "auth", AuditLog.status == "failed")).all()
            )
            assert any("两步验证" in (row.action or "") or "TOTP" in (row.action or "") for row in failed_logs)

        # Enable TOTP at step S
        step_s = clock["now"] // 30
        code_s = _compute_totp(secret, step_s)
        en = c_admin.post("/api/auth/totp/enable", json={"password": pw, "secret": secret, "code": code_s})
        assert en.status_code == 200

        c_admin.post(
            "/api/orgs",
            json={
                "name": "Replay Guard Org",
                "cloud_env": "global",
                "tenant_id": "11111111-1111-1111-1111-111111111111",
                "client_id": "22222222-2222-2222-2222-222222222222",
                "client_secret": "replay-protected-secret",
            },
        )

        # Immediate replay of the totp/enable enrollment code (code_s at step_s BEFORE clock advances) MUST be rejected!
        enroll_login_replay = c_login.post(
            "/api/auth/login", json={"username": "admin", "password": pw, "totp_code": code_s}
        )
        assert enroll_login_replay.status_code == 401
        enroll_export_replay = c_admin.post(
            "/api/orgs/export",
            json={"fmt": "json", "include_secrets": True, "password": pw, "totp_code": code_s},
        )
        assert enroll_export_replay.status_code == 400

        # Advance 30s to step S + 1 and log in once
        clock["now"] += 30
        step_s1 = clock["now"] // 30
        code_s1 = _compute_totp(secret, step_s1)

        login_ok = c_login.post("/api/auth/login", json={"username": "admin", "password": pw, "totp_code": code_s1})
        assert login_ok.status_code == 200, login_ok.text

        # Immediate second /api/auth/login with the EXACT SAME 6-digit code in the same 30s step MUST fail (401)
        login_replay = c_login.post(
            "/api/auth/login", json={"username": "admin", "password": pw, "totp_code": code_s1}
        )
        assert login_replay.status_code == 401

        # Replaying the exact same 6-digit code on /api/orgs/export (include_secrets=True) MUST fail (400)
        export_replay = c_admin.post(
            "/api/orgs/export",
            json={"fmt": "json", "include_secrets": True, "password": pw, "totp_code": code_s1},
        )
        assert export_replay.status_code == 400

        # Replaying the older step S code (within ±1 90-second window) MUST also fail (401)
        older_window_replay = c_login.post(
            "/api/auth/login", json={"username": "admin", "password": pw, "totp_code": code_s}
        )
        assert older_window_replay.status_code == 401

        # Failed totp/disable writes a new "failed" entry to AuditLog
        with db_session() as db:
            before_fail_count = len(
                list(db.scalars(select(AuditLog).where(AuditLog.category == "auth", AuditLog.status == "failed")).all())
            )
        bad_disable = c_admin.post("/api/auth/totp/disable", json={"password": pw, "code": "000000"})
        assert bad_disable.status_code == 400
        with db_session() as db:
            after_fail_count = len(
                list(db.scalars(select(AuditLog).where(AuditLog.category == "auth", AuditLog.status == "failed")).all())
            )
        assert after_fail_count > before_fail_count


# ---------------------------------------------------------------------------
# 12. Round 2 Adversarial Regressions: Diagnostics 403 Schema & passwordPolicies Preservation
# ---------------------------------------------------------------------------


def test_domain_dns_diagnostics_403_records_error_and_top_level_schema_parity(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org()

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        if endpoint == "/domains":
            return [
                {"id": "contoso.com", "isVerified": True, "isDefault": True, "isInitial": False},
                {"id": "contoso.onmicrosoft.com", "isVerified": True, "isDefault": False, "isInitial": True},
            ]
        if endpoint == "/domains/contoso.com/serviceConfigurationRecords":
            raise GraphAPIError("Insufficient privileges", status_code=403)
        return []

    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    res = auth_client.get(f"/api/orgs/{org['id']}/domains/diagnostics?domain=contoso.com&live_dns=true")
    assert res.status_code == 200, res.text
    payload = res.json()
    assert payload["default_domain"] == "contoso.com"
    assert payload["live_dns_checked"] is True
    assert payload["live_dns"] is True
    assert len(payload["domains"]) == 1

    dom = payload["domains"][0]
    assert dom["id"] == "contoso.com"
    assert isinstance(dom["records_error"], str) and len(dom["records_error"]) > 0
    assert "Insufficient privileges" in dom["records_error"]
    assert dom["error"] == dom["records_error"]
    assert dom["health_status"] == "unknown"

    res_no_live = auth_client.get(f"/api/orgs/{org['id']}/domains/diagnostics?domain=contoso.com&live_dns=false")
    assert res_no_live.status_code == 200
    assert res_no_live.json()["live_dns_checked"] is False


def test_password_policies_secondary_token_preservation_without_original_and_quick_batch(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org()
    recorded_patches: List[Dict[str, Any]] = []
    batch_calls: List[List[Dict[str, Any]]] = []
    remote_users: Dict[str, Dict[str, Any]] = {
        "u1": {
            "id": "u1",
            "userPrincipalName": "u1@contoso.com",
            "passwordPolicies": "DisableStrongPassword, DisablePasswordExpiration",
        },
        "u2": {
            "id": "u2",
            "userPrincipalName": "u2@contoso.com",
            "passwordPolicies": "DisablePasswordExpiration",
        },
    }

    async def fake_request(creds, method, endpoint, params=None, json_body=None, **kwargs):
        if method == "GET" and endpoint == "/users/u1":
            return dict(remote_users["u1"])
        if method == "PATCH" and endpoint == "/users/u1":
            body = dict(json_body or {})
            recorded_patches.append(body)
            remote_users["u1"].update(body)
            return {}
        if method == "GET" and endpoint == "/users":
            return {"value": [dict(remote_users["u1"]), dict(remote_users["u2"])]}
        return {}

    async def fake_batch(creds, specs, chunk_size=20, max_concurrency=3, retry_404_attempts=0):
        batch_calls.append(list(specs))
        for s in specs:
            uid = str(s["url"]).rsplit("/", 1)[-1]
            if uid in remote_users and isinstance(s.get("body"), dict):
                remote_users[uid].update(s["body"])
        return {str(s["id"]): (204, {}) for s in specs}

    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "batch_request", fake_batch)

    # 1. PATCH /users/{uid} WITHOUT original field preserves DisableStrongPassword
    r_patch_off = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u1",
        json={"password_never_expires": False},
    )
    assert r_patch_off.status_code == 200, r_patch_off.text
    assert recorded_patches[-1]["passwordPolicies"] == "DisableStrongPassword"

    r_patch_on = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u1",
        json={"password_never_expires": True},
    )
    assert r_patch_on.status_code == 200, r_patch_on.text
    assert recorded_patches[-1]["passwordPolicies"] == "DisableStrongPassword, DisablePasswordExpiration"

    # 2. POST /users/quick-batch action="enable_password_expiration" preserves DisableStrongPassword via _read_by_id
    batch_calls.clear()
    r_qb_enable = auth_client.post(
        f"/api/orgs/{org['id']}/users/quick-batch",
        json={"user_ids": ["u1", "u2"], "action": "enable_password_expiration"},
    )
    assert r_qb_enable.status_code == 200, r_qb_enable.text
    assert r_qb_enable.json()["success"] == 2
    assert len(batch_calls) == 1
    assert [(s["method"], s["url"], s["body"]) for s in batch_calls[0]] == [
        ("PATCH", "/users/u1", {"passwordPolicies": "DisableStrongPassword"}),
        ("PATCH", "/users/u2", {"passwordPolicies": "None"}),
    ]

    # 3. POST /users/quick-batch action="disable_password_expiration" preserves DisableStrongPassword
    batch_calls.clear()
    r_qb_disable = auth_client.post(
        f"/api/orgs/{org['id']}/users/quick-batch",
        json={"user_ids": ["u1", "u2"], "action": "disable_password_expiration"},
    )
    assert r_qb_disable.status_code == 200, r_qb_disable.text
    assert len(batch_calls) == 1
    assert [(s["method"], s["url"], s["body"]) for s in batch_calls[0]] == [
        ("PATCH", "/users/u1", {"passwordPolicies": "DisableStrongPassword, DisablePasswordExpiration"}),
        ("PATCH", "/users/u2", {"passwordPolicies": "DisablePasswordExpiration"}),
    ]
