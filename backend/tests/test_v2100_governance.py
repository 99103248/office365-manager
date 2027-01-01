"""Comprehensive unit and security regression tests for Office365 Manager v2.10.0 governance features."""
import re
import time
from typing import Any, Dict, List

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.security import _compute_totp
from app.db.database import db_session
from app.db.models import AuditLog
from app.main import app
from app.services import org_service
from app.services.graph_client import GraphAPIError, graph_client


# ---------------------------------------------------------------------------
# 1. UPN Switching, Alternate Emails (otherMails) & Batch UPN Domain Switch
# ---------------------------------------------------------------------------


def test_upn_change_othermails_guards_and_batch_switch_domain(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org()
    recorded_patches: List[Dict[str, Any]] = []
    batch_calls: List[List[Dict[str, Any]]] = []

    remote_users: Dict[str, Dict[str, Any]] = {
        "u-cloud": {
            "id": "u-cloud",
            "displayName": "Cloud User",
            "givenName": "Cloud",
            "surname": "User",
            "userPrincipalName": "alice@contoso.onmicrosoft.com",
            "mail": "alice@contoso.com",
            "otherMails": ["old.alias@example.com"],
            "accountEnabled": True,
            "onPremisesSyncEnabled": False,
            "usageLocation": "HK",
            "passwordPolicies": "None",
            "assignedLicenses": [],
            "licenseAssignmentStates": [],
        },
        "u-dup": {
            "id": "u-dup",
            "displayName": "Dup Local User",
            "userPrincipalName": "alice.new@contoso.com",
            "otherMails": [],
            "accountEnabled": True,
            "onPremisesSyncEnabled": False,
            "assignedLicenses": [],
            "licenseAssignmentStates": [],
        },
        "u-adsync": {
            "id": "u-adsync",
            "displayName": "AD Synced User",
            "userPrincipalName": "bob@contoso.onmicrosoft.com",
            "otherMails": [],
            "accountEnabled": True,
            "onPremisesSyncEnabled": True,
            "assignedLicenses": [],
            "licenseAssignmentStates": [],
        },
        "u-helpdesk": {
            "id": "u-helpdesk",
            "displayName": "Helpdesk Admin User",
            "userPrincipalName": "hd@contoso.onmicrosoft.com",
            "otherMails": [],
            "accountEnabled": True,
            "onPremisesSyncEnabled": False,
            "assignedLicenses": [],
            "licenseAssignmentStates": [],
        },
        "u-admin": {
            "id": "u-admin",
            "displayName": "Global Admin User",
            "userPrincipalName": "root@contoso.onmicrosoft.com",
            "otherMails": [],
            "accountEnabled": True,
            "onPremisesSyncEnabled": False,
            "assignedLicenses": [],
            "licenseAssignmentStates": [],
        },
    }

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        if endpoint == "/domains":
            return [
                {"id": "contoso.com", "isVerified": True, "isDefault": True, "isInitial": False},
                {"id": "contoso.onmicrosoft.com", "isVerified": True, "isDefault": False, "isInitial": True},
                {"id": "unverified.org", "isVerified": False, "isDefault": False, "isInitial": False},
            ]
        if endpoint == "/directoryRoles":
            return [
                {
                    "id": "role-ga",
                    "roleTemplateId": "62e90394-69f5-4237-9190-012177145e10",
                    "displayName": "Global Administrator",
                    "members": [{"@odata.type": "#microsoft.graph.user", "id": "u-admin"}],
                },
                {
                    "id": "role-hd",
                    "roleTemplateId": "729827e3-9c14-49f7-bb1b-9608f156bbb8",
                    "displayName": "Helpdesk Administrator",
                    "members": [{"@odata.type": "#microsoft.graph.user", "id": "u-helpdesk"}],
                },
            ]
        if endpoint == "/roleManagement/directory/roleAssignments":
            f_str = (params or {}).get("$filter", "")
            if "u-admin" in f_str:
                return [{"roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10", "principalId": "u-admin"}]
            if "u-helpdesk" in f_str:
                return [{"roleDefinitionId": "729827e3-9c14-49f7-bb1b-9608f156bbb8", "principalId": "u-helpdesk"}]
            return []
        if endpoint.endswith("/transitiveMemberOf"):
            uid = endpoint.split("/")[2]
            if uid == "u-admin":
                return [
                    {
                        "@odata.type": "#microsoft.graph.directoryRole",
                        "id": "role-ga",
                        "roleTemplateId": "62e90394-69f5-4237-9190-012177145e10",
                        "displayName": "Global Administrator",
                    }
                ]
            return []
        if endpoint.endswith("/memberOf"):
            uid = endpoint.split("/")[2]
            if uid == "u-admin":
                return [
                    {
                        "@odata.type": "#microsoft.graph.directoryRole",
                        "id": "role-ga",
                        "roleTemplateId": "62e90394-69f5-4237-9190-012177145e10",
                        "displayName": "Global Administrator",
                    }
                ]
            if uid == "u-helpdesk":
                return [
                    {
                        "@odata.type": "#microsoft.graph.directoryRole",
                        "id": "role-hd",
                        "roleTemplateId": "729827e3-9c14-49f7-bb1b-9608f156bbb8",
                        "displayName": "Helpdesk Administrator",
                    }
                ]
            return []
        return []

    async def fake_request(creds, method, endpoint, params=None, json_body=None, **kwargs):
        if method == "GET" and endpoint.startswith("/users/") and endpoint.count("/") == 2:
            uid = endpoint.rsplit("/", 1)[-1]
            if uid in remote_users:
                return dict(remote_users[uid])
            raise GraphAPIError("User not found", status_code=404)
        if method == "GET" and endpoint == "/users":
            flt = (params or {}).get("$filter", "")
            wanted_ids = set(re.findall(r"'([^']+)'", flt))
            items = [
                dict(v)
                for k, v in remote_users.items()
                if not wanted_ids or k in wanted_ids
            ]
            return {"value": items}
        if method == "PATCH" and endpoint.startswith("/users/"):
            uid = endpoint.rsplit("/", 1)[-1]
            body = dict(json_body or {})
            recorded_patches.append({"uid": uid, "body": body})
            if "userPrincipalName" in body:
                remote_users[uid]["userPrincipalName"] = body["userPrincipalName"]
            if "otherMails" in body:
                remote_users[uid]["otherMails"] = list(body["otherMails"])
            return {}
        return {}

    async def fake_batch(creds, specs, chunk_size=20, max_concurrency=3, retry_404_attempts=0):
        batch_calls.append(list(specs))
        out: Dict[str, Any] = {}
        for s in specs:
            uid = str(s["url"]).rsplit("/", 1)[-1]
            if uid in remote_users and isinstance(s.get("body"), dict):
                if "userPrincipalName" in s["body"]:
                    remote_users[uid]["userPrincipalName"] = s["body"]["userPrincipalName"]
            out[str(s["id"])] = (204, {})
        return out

    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)
    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "batch_request", fake_batch)

    # 1. GET user detail exposes other_mails
    det = auth_client.get(f"/api/orgs/{org['id']}/users/u-cloud")
    assert det.status_code == 200, det.text
    assert det.json()["other_mails"] == ["old.alias@example.com"]

    # 2. Unverified domain & malformed local-part UPN changes are rejected with 400
    bad_dom = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u-cloud",
        json={"user_principal_name": "alice@unverified.org"},
    )
    assert bad_dom.status_code == 400
    assert "组织验证" in bad_dom.json()["detail"]

    bad_local = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u-cloud",
        json={"user_principal_name": ".alice@contoso.com"},
    )
    assert bad_local.status_code == 400

    # 3. Malformed or >25 other_mails rejected with 400
    bad_alias = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u-cloud",
        json={"other_mails": ["bad..dot@example.com"]},
    )
    assert bad_alias.status_code == 400

    too_many_aliases = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u-cloud",
        json={"other_mails": [f"a{i}@example.com" for i in range(26)]},
    )
    assert too_many_aliases.status_code == 400

    # 4. AD-synced user UPN change is rejected with 400
    ad_res = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u-adsync",
        json={"user_principal_name": "bob@contoso.com"},
    )
    assert ad_res.status_code == 400
    assert "AD 同步" in ad_res.json()["detail"]

    # 5. Optimistic concurrency conflict (409) on stale UPN or malformed original.otherMails
    stale_upn = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u-cloud",
        json={
            "user_principal_name": "alice@contoso.com",
            "original": {"user_principal_name": "someone_else@contoso.onmicrosoft.com"},
        },
    )
    assert stale_upn.status_code == 409

    malformed_orig_mails = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u-cloud",
        json={
            "other_mails": ["new@example.com"],
            "original": {"otherMails": "not-a-list"},
        },
    )
    assert malformed_orig_mails.status_code == 409

    # 6. Valid UPN switch + deduplicated case-insensitive other_mails + clearing other_mails=[]
    ok_patch = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u-cloud",
        json={
            "user_principal_name": "alice.new@CONTOSO.ONMICROSOFT.COM",
            "other_mails": ["Backup@Example.com", "backup@example.com", "second@gmail.com"],
            "original": {
                "user_principal_name": "alice@contoso.onmicrosoft.com",
                "other_mails": ["old.alias@example.com"],
            },
        },
    )
    assert ok_patch.status_code == 200, ok_patch.text
    assert recorded_patches[-1]["body"]["userPrincipalName"] == "alice.new@contoso.onmicrosoft.com"
    assert recorded_patches[-1]["body"]["otherMails"] == ["Backup@Example.com", "second@gmail.com"]

    clear_mails = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u-cloud",
        json={
            "other_mails": [],
            "original": {"otherMails": ["Backup@Example.com", "second@gmail.com"]},
        },
    )
    assert clear_mails.status_code == 200, clear_mails.text
    assert recorded_patches[-1]["body"]["otherMails"] == []

    # 7. Non-Tier-0 admin (Helpdesk) requires allow_privileged=True; Tier-0 Global Admin requires 2FA even with allow_privileged=True!
    hd_blocked = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u-helpdesk",
        json={"user_principal_name": "hd@contoso.com"},
    )
    assert hd_blocked.status_code == 400

    hd_allowed = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u-helpdesk",
        json={"user_principal_name": "hd@contoso.com", "allow_privileged": True},
    )
    assert hd_allowed.status_code == 200, hd_allowed.text

    tier0_no_2fa = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u-admin",
        json={"user_principal_name": "root@contoso.com", "allow_privileged": True},
    )
    assert tier0_no_2fa.status_code in (400, 403)
    assert "2FA" in tier0_no_2fa.json()["detail"] or "二次验证" in tier0_no_2fa.json()["detail"]

    # 8. Quick-batch switch_upn_domain detects intra-batch UPN collision (u-cloud + u-dup -> alice.new@contoso.onmicrosoft.com)
    qb_collision = auth_client.post(
        f"/api/orgs/{org['id']}/users/quick-batch",
        json={
            "user_ids": ["u-cloud", "u-dup"],
            "action": "switch_upn_domain",
            "target_domain": "contoso.onmicrosoft.com",
        },
    )
    assert qb_collision.status_code == 200
    assert qb_collision.json()["fail"] >= 1

    # 9. Quick-batch switch_upn_domain skips AD-synced user cleanly and switches cloud user to contoso.com
    remote_users["u-cloud"]["userPrincipalName"] = "alice.unique@contoso.onmicrosoft.com"
    qb = auth_client.post(
        f"/api/orgs/{org['id']}/users/quick-batch",
        json={
            "user_ids": ["u-cloud", "u-adsync"],
            "action": "switch_upn_domain",
            "target_domain": "contoso.com",
        },
    )
    assert qb.status_code == 200, qb.text
    qb_data = qb.json()
    assert qb_data["success"] == 1
    assert qb_data["fail"] == 1
    assert qb_data["switched_upns"] == {"u-cloud": "alice.unique@contoso.com"}


# ---------------------------------------------------------------------------
# 2. License Service Plans (disabledPlans) Fine-Grained Per-SKU Toggles
# ---------------------------------------------------------------------------


def test_license_service_plans_fine_grained_toggle_and_group_sku_protection(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org()
    sku_e5 = "c7df2760-2c81-4ef7-b578-5b5392b571df"
    sku_f3 = "66b55226-6b4f-492c-910c-a3b7a3c9d993"
    sku_old = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    sku_grp = "11111111-2222-3333-4444-555555555555"
    sp_exo = "efb87545-963c-4e0d-99df-69c6916d9eb0"
    sp_teams = "57ff2da0-773e-42df-b2af-ffb7a2317929"
    sp_company = "99999999-8888-7777-6666-555555555555"
    sp_foreign = "deadbeef-dead-beef-dead-beefdeadbeef"

    assign_calls: List[Dict[str, Any]] = []
    user_state: Dict[str, Any] = {
        "id": "u-lic",
        "displayName": "Lic User",
        "userPrincipalName": "lic@contoso.com",
        "usageLocation": "HK",
        "assignedLicenses": [
            {"skuId": sku_e5, "disabledPlans": [sp_exo.upper()]},
            {"skuId": sku_old, "disabledPlans": []},
            {"skuId": sku_grp, "disabledPlans": []},
        ],
        "licenseAssignmentStates": [
            {"skuId": sku_e5, "assignedByGroup": None, "state": "Active"},
            {"skuId": sku_old, "assignedByGroup": None, "state": "Active"},
            {"skuId": sku_grp, "assignedByGroup": "grp-1", "state": "Active"},
        ],
    }

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        if endpoint == "/subscribedSkus":
            return [
                {
                    "skuId": sku_e5,
                    "skuPartNumber": "SPE_E5",
                    "capabilityStatus": "Enabled",
                    "consumedUnits": 5,
                    "prepaidUnits": {"enabled": 25},
                    "servicePlans": [
                        {"servicePlanId": sp_exo, "servicePlanName": "EXCHANGE_S_ENTERPRISE", "appliesTo": "User"},
                        {"servicePlanId": sp_teams, "servicePlanName": "TEAMS1", "appliesTo": "User"},
                        {"servicePlanId": sp_company, "servicePlanName": "AAD_PREMIUM_P2", "appliesTo": "Company"},
                    ],
                },
                {
                    "skuId": sku_f3,
                    "skuPartNumber": "SPE_F1",
                    "capabilityStatus": "Enabled",
                    "consumedUnits": 1,
                    "prepaidUnits": {"enabled": 10},
                    "servicePlans": [
                        {"servicePlanId": sp_teams, "servicePlanName": "TEAMS1", "appliesTo": "User"},
                    ],
                },
                {
                    "skuId": sku_old,
                    "skuPartNumber": "FLOW_FREE",
                    "capabilityStatus": "Enabled",
                    "consumedUnits": 1,
                    "prepaidUnits": {"enabled": 100},
                    "servicePlans": [],
                },
                {
                    "skuId": sku_grp,
                    "skuPartNumber": "EMS_E5",
                    "capabilityStatus": "Enabled",
                    "consumedUnits": 2,
                    "prepaidUnits": {"enabled": 10},
                    "servicePlans": [
                        {"servicePlanId": sp_teams, "servicePlanName": "TEAMS1", "appliesTo": "User"},
                    ],
                },
            ]
        return []

    async def fake_request(creds, method, endpoint, params=None, json_body=None, **kwargs):
        if method == "GET" and endpoint == "/users/u-lic":
            return dict(user_state)
        if method == "POST" and endpoint == "/users/u-lic/assignLicense":
            body = dict(json_body or {})
            assign_calls.append(body)
            cur_map = {
                x["skuId"]: list(x.get("disabledPlans") or [])
                for x in user_state["assignedLicenses"]
            }
            for rem in body.get("removeLicenses") or []:
                cur_map.pop(rem, None)
            for add in body.get("addLicenses") or []:
                cur_map[add["skuId"]] = list(add.get("disabledPlans") or [])
            user_state["assignedLicenses"] = [
                {"skuId": k, "disabledPlans": v} for k, v in cur_map.items()
            ]
            return dict(user_state)
        return {}

    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)
    monkeypatch.setattr(graph_client, "request", fake_request)

    # 1. SKUs endpoint exposes service plan IDs and can_toggle (False for Company-level plans)
    skus_resp = auth_client.get(f"/api/orgs/{org['id']}/skus")
    assert skus_resp.status_code == 200, skus_resp.text
    e5_meta = next(s for s in skus_resp.json() if s["sku_id"] == sku_e5)
    plans_by_id = {p["id"]: p for p in e5_meta["service_plans"]}
    assert plans_by_id[sp_exo]["can_toggle"] is True
    assert plans_by_id[sp_company]["can_toggle"] is False

    # 2. User detail exposes normalized lowercase disabled_plans per SKU
    det = auth_client.get(f"/api/orgs/{org['id']}/users/u-lic")
    assert det.status_code == 200
    e5_lic = next(l for l in det.json()["licenses"] if l["sku_id"] == sku_e5)
    assert e5_lic["disabled_plans"] == [sp_exo]

    # 3. Optimistic concurrency check on original_disabled_plans_by_sku (both mismatched list and omitted {} dict)
    conflict_res = auth_client.put(
        f"/api/orgs/{org['id']}/users/u-lic/licenses",
        json={
            "target_sku_ids": [sku_e5, sku_old, sku_grp],
            "original_sku_ids": [sku_e5, sku_old, sku_grp],
            "disabled_plans_by_sku": {sku_e5: [sp_teams]},
            "original_disabled_plans_by_sku": {sku_e5: []},
        },
    )
    assert conflict_res.status_code == 409

    empty_baseline_conflict = auth_client.put(
        f"/api/orgs/{org['id']}/users/u-lic/licenses",
        json={
            "target_sku_ids": [sku_e5, sku_old, sku_grp],
            "original_sku_ids": [sku_e5, sku_old, sku_grp],
            "disabled_plans_by_sku": {sku_e5: [sp_teams]},
            "original_disabled_plans_by_sku": {},
        },
    )
    assert empty_baseline_conflict.status_code == 409

    # 4. Reject modifying disabled_plans on a group-inherited SKU (400)
    grp_reject = auth_client.put(
        f"/api/orgs/{org['id']}/users/u-lic/licenses",
        json={
            "target_sku_ids": [sku_e5, sku_old, sku_grp],
            "original_sku_ids": [sku_e5, sku_old, sku_grp],
            "disabled_plans_by_sku": {sku_grp: [sp_teams]},
        },
    )
    assert grp_reject.status_code == 400
    assert "组继承" in grp_reject.json()["detail"]

    # 5. Reject Company-level or foreign servicePlanId in disabled_plans_by_sku (400)
    company_plan_reject = auth_client.put(
        f"/api/orgs/{org['id']}/users/u-lic/licenses",
        json={
            "target_sku_ids": [sku_e5, sku_old, sku_grp],
            "original_sku_ids": [sku_e5, sku_old, sku_grp],
            "disabled_plans_by_sku": {sku_e5: [sp_company]},
            "original_disabled_plans_by_sku": {sku_e5: [sp_exo]},
        },
    )
    assert company_plan_reject.status_code == 400

    foreign_plan_reject = auth_client.put(
        f"/api/orgs/{org['id']}/users/u-lic/licenses",
        json={
            "target_sku_ids": [sku_e5, sku_old, sku_grp],
            "original_sku_ids": [sku_e5, sku_old, sku_grp],
            "disabled_plans_by_sku": {sku_e5: [sp_foreign]},
            "original_disabled_plans_by_sku": {sku_e5: [sp_exo]},
        },
    )
    assert foreign_plan_reject.status_code == 400

    # 5b. Reject modifying disabled_plans on a retained direct SKU when original_disabled_plans_by_sku is omitted altogether (409)
    missing_baseline_conflict = auth_client.put(
        f"/api/orgs/{org['id']}/users/u-lic/licenses",
        json={
            "target_sku_ids": [sku_e5, sku_old, sku_grp],
            "original_sku_ids": [sku_e5, sku_old, sku_grp],
            "disabled_plans_by_sku": {sku_e5: [sp_teams]},
        },
    )
    assert missing_baseline_conflict.status_code == 409

    # 6. Simultaneously remove sku_old, retain sku_grp (with unchanged sku_grp: [] in disabled_plans_by_sku just like UserDrawer.tsx!),
    #    update disabledPlans on retained sku_e5, and add sku_f3!
    upd = auth_client.put(
        f"/api/orgs/{org['id']}/users/u-lic/licenses",
        json={
            "target_sku_ids": [sku_e5, sku_f3, sku_grp],
            "original_sku_ids": [sku_e5, sku_old, sku_grp],
            "disabled_plans_by_sku": {
                sku_e5: [sp_teams],
                sku_f3: [sp_teams],
                sku_grp: [],
            },
            "original_disabled_plans_by_sku": {sku_e5: [sp_exo], sku_old: [], sku_grp: []},
        },
    )
    assert upd.status_code == 200, upd.text
    assert len(assign_calls) == 1
    sent_adds = {item["skuId"]: item["disabledPlans"] for item in assign_calls[0]["addLicenses"]}
    assert sent_adds == {
        sku_e5: [sp_teams],
        sku_f3: [sp_teams],
    }
    assert assign_calls[0]["removeLicenses"] == [sku_old]


# ---------------------------------------------------------------------------
# 3. MFA View/Delete/Reset + TAP Issuance + Cold-Cache RAG Tier-0 2FA & Audit
# ---------------------------------------------------------------------------


def test_mfa_crud_tap_redaction_and_tier0_step_up_anti_replay(temp_env, monkeypatch):
    real_now = int(time.time())
    clock = {"now": (real_now // 30) * 30 + 10}
    monkeypatch.setattr(time, "time", lambda: float(clock["now"]))

    hdrs = {"X-Requested-With": "XMLHttpRequest"}
    pw = "Admin-Tier0TapGuard#2027"
    tap_secret_value = "TAP-9988-SUPER-SECRET"

    with TestClient(app, headers=hdrs) as client:
        assert client.post("/api/auth/login", json={"username": "admin", "password": "admin"}).status_code == 200
        assert (
            client.post(
                "/api/auth/change-password",
                json={"current_password": "admin", "new_password": pw, "confirm_password": pw, "keep_session": True},
            ).status_code
            == 200
        )
        setup = client.post("/api/auth/totp/setup", json={"password": pw})
        totp_secret = setup.json()["secret"]
        code_init = _compute_totp(totp_secret, clock["now"] // 30)
        assert (
            client.post("/api/auth/totp/enable", json={"password": pw, "secret": totp_secret, "code": code_init}).status_code
            == 200
        )

        org_res = client.post(
            "/api/orgs",
            json={
                "name": "MFA Governance Org",
                "cloud_env": "global",
                "tenant_id": "11111111-1111-1111-1111-111111111111",
                "client_id": "22222222-2222-2222-2222-222222222222",
                "client_secret": "gov-secret-123",
            },
        )
        assert org_res.status_code == 200
        org_id = org_res.json()["id"]

        auth_methods_store: List[Dict[str, Any]] = [
            {
                "@odata.type": "#microsoft.graph.passwordAuthenticationMethod",
                "id": "pw-1",
                "createdDateTime": "2026-01-01T00:00:00Z",
            },
            {
                "@odata.type": "#microsoft.graph.emailAuthenticationMethod",
                "id": "em-sspr-1",
                "emailAddress": "recovery@example.com",
            },
            {
                "@odata.type": "#microsoft.graph.phoneAuthenticationMethod",
                "id": "ph-default",
                "phoneNumber": "+852 91234567",
                "phoneType": "mobile",
                "smsSignInState": "ready",
            },
            {
                "@odata.type": "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod",
                "id": "auth-app-1",
                "displayName": "iPhone 16 Pro",
                "deviceTag": "SoftwareTokenActivated",
            },
            {
                "@odata.type": "#microsoft.graph.passwordlessMicrosoftAuthenticatorAuthenticationMethod",
                "id": "pwless-app-1",
                "displayName": "iPhone 16 Pro Passwordless",
            },
        ]
        deleted_log: List[str] = []
        default_method_blocked_once = {"blocked": False}
        revoked_calls: List[str] = []

        async def fake_pages(creds, endpoint, params=None, **kwargs):
            if endpoint == "/domains":
                return [{"id": "contoso.com", "isVerified": True, "isDefault": True, "isInitial": True}]
            if endpoint == "/roleManagement/directory/roleAssignments":
                f_str = (params or {}).get("$filter", "")
                # Simulate Role-Assignable Group grp-tier0 holding Global Administrator (NOT direct on u-rag-ga!)
                if "grp-tier0" in f_str:
                    return [{"roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10", "principalId": "grp-tier0"}]
                return []
            if endpoint.endswith("/transitiveMemberOf"):
                uid = endpoint.split("/")[2]
                if uid == "u-rag-ga":
                    return [{"@odata.type": "#microsoft.graph.group", "id": "grp-tier0", "displayName": "Tier0 Admins"}]
                return []
            if endpoint.endswith("/memberOf"):
                uid = endpoint.split("/")[2]
                if uid == "u-rag-ga":
                    return [{"@odata.type": "#microsoft.graph.group", "id": "grp-tier0", "displayName": "Tier0 Admins"}]
                return []
            if endpoint == "/roleManagement/directory/roleEligibilityScheduleInstances":
                return []
            if endpoint.endswith("/authentication/methods"):
                return list(auth_methods_store)
            return []

        async def fake_request(creds, method, endpoint, params=None, json_body=None, **kwargs):
            if method == "GET" and endpoint.startswith("/users/") and endpoint.count("/") == 2:
                uid = endpoint.split("/")[2]
                return {
                    "id": uid,
                    "displayName": uid,
                    "userPrincipalName": f"{uid}@contoso.com",
                    "onPremisesSyncEnabled": False,
                }
            if method == "PATCH" and endpoint.startswith("/users/"):
                return {}
            if method == "DELETE" and "/authentication/" in endpoint:
                parts = endpoint.strip("/").split("/")
                seg, mid = parts[3], parts[4]
                # Entra blocks standard Authenticator deletion while Passwordless Authenticator exists on same device
                if mid == "auth-app-1" and any(m["id"] == "pwless-app-1" for m in auth_methods_store):
                    raise GraphAPIError("Remove passwordless phone sign-in first", status_code=400)
                # Entra blocks default phone method deletion while Authenticator still exists
                if mid == "ph-default" and any(m["id"] == "auth-app-1" for m in auth_methods_store):
                    default_method_blocked_once["blocked"] = True
                    raise GraphAPIError("Cannot delete default authentication method", status_code=400)
                auth_methods_store[:] = [m for m in auth_methods_store if m["id"] != mid]
                deleted_log.append(f"{seg}/{mid}")
                return {}
            if method == "POST" and endpoint.endswith("/revokeSignInSessions"):
                revoked_calls.append(endpoint)
                return {"value": True}
            if method == "POST" and endpoint.endswith("/authentication/temporaryAccessPassMethods"):
                body = dict(json_body or {})
                return {
                    "id": "tap-new-1",
                    "temporaryAccessPass": tap_secret_value,
                    "lifetimeInMinutes": body.get("lifetimeInMinutes", 60),
                    "isUsableOnce": body.get("isUsableOnce", True),
                    "isUsable": True,
                    "startDateTime": "2027-01-01T12:00:00Z",
                }
            return {}

        monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)
        monkeypatch.setattr(graph_client, "request", fake_request)

        # 1. GET /authentication classifies password (deletable=False), excludes SSPR email from mfa_registered_count,
        #    and includes passwordlessMicrosoftAuthenticatorMethods!
        list_res = client.get(f"/api/orgs/{org_id}/users/u-normal/authentication")
        assert list_res.status_code == 200, list_res.text
        assert "no-store" in list_res.headers.get("cache-control", "")
        ldata = list_res.json()
        assert ldata["permission_missing"] is False
        assert ldata["mfa_registered_count"] == 3  # phone + authenticator + authenticator_passwordless (email excluded!)
        assert ldata["sspr_email_count"] == 1
        pw_item = next(m for m in ldata["methods"] if m["id"] == "pw-1")
        assert pw_item["deletable"] is False

        # 2. Deleting passwordMethods or single-dot '.' path-collapse method_id is strictly rejected (400)
        bad_del = client.delete(f"/api/orgs/{org_id}/users/u-normal/authentication/passwordMethods/pw-1")
        assert bad_del.status_code == 400

        dot_del = client.request("DELETE", f"/api/orgs/{org_id}/users/u-normal/authentication/phoneMethods/%2e")
        assert dot_del.status_code in (400, 404)

        # 3. Reset MFA deletes passwordless BEFORE authenticator BEFORE default phone + records true user_id in AuditLog
        reset_res = client.post(
            f"/api/orgs/{org_id}/users/u-normal/authentication/reset-mfa",
            json={"revoke_sessions": True, "target_upn": "spoofed_victim@contoso.com"},
        )
        assert reset_res.status_code == 200, reset_res.text
        rdata = reset_res.json()
        assert rdata["deleted_count"] == 4
        assert rdata["failed_count"] == 0
        assert rdata["sessions_revoked"] is True
        assert deleted_log.index("passwordlessMicrosoftAuthenticatorMethods/pwless-app-1") < deleted_log.index(
            "microsoftAuthenticatorMethods/auth-app-1"
        )
        assert len(revoked_calls) == 1

        # 4. Issue TAP for normal user succeeds without Tier-0 prompt, NEVER logs TAP code, and logs real user_id
        tap_normal = client.post(
            f"/api/orgs/{org_id}/users/u-normal/authentication/tap",
            json={"lifetime_in_minutes": 120, "is_usable_once": True},
        )
        assert tap_normal.status_code == 200, tap_normal.text
        assert tap_normal.json()["temporary_access_pass"] == tap_secret_value
        assert "no-store" in tap_normal.headers.get("cache-control", "")

        with db_session() as db:
            logs = list(db.scalars(select(AuditLog)).all())
            reset_logs = [r for r in logs if "重置" in (r.action or "") and "MFA" in (r.action or "")]
            assert reset_logs and "user_id=u-normal" in (reset_logs[-1].detail or "")
            assert any("TAP" in (row.action or "") for row in logs)
            for row in logs:
                assert tap_secret_value not in (row.detail or "")
                assert tap_secret_value not in (row.target or "")

        # 5. Cold-cache Role-Assignable Group Global Admin (u-rag-ga) MUST require password + 2FA for TAP AND UPN change!
        tap_ga_no_auth = client.post(
            f"/api/orgs/{org_id}/users/u-rag-ga/authentication/tap",
            json={"lifetime_in_minutes": 60, "is_usable_once": True},
        )
        assert tap_ga_no_auth.status_code == 400
        assert "2FA" in tap_ga_no_auth.json()["detail"]

        upn_ga_no_auth = client.patch(
            f"/api/orgs/{org_id}/users/u-rag-ga",
            json={"user_principal_name": "hijacked@contoso.com", "allow_privileged": True},
        )
        assert upn_ga_no_auth.status_code == 400
        assert "2FA" in upn_ga_no_auth.json()["detail"]

        # 6. Supplying valid admin_password + fresh TOTP code at step S+1 succeeds for RAG Global Administrator
        clock["now"] += 30
        code_s1 = _compute_totp(totp_secret, clock["now"] // 30)
        tap_ga_ok = client.post(
            f"/api/orgs/{org_id}/users/u-rag-ga/authentication/tap",
            json={
                "lifetime_in_minutes": 60,
                "is_usable_once": True,
                "admin_password": pw,
                "totp_code": code_s1,
            },
        )
        assert tap_ga_ok.status_code == 200, tap_ga_ok.text
        assert tap_ga_ok.json()["temporary_access_pass"] == tap_secret_value

        # 7. Replaying the exact same TOTP code_s1 MUST be rejected!
        tap_ga_replay = client.post(
            f"/api/orgs/{org_id}/users/u-rag-ga/authentication/tap",
            json={
                "lifetime_in_minutes": 60,
                "is_usable_once": True,
                "admin_password": pw,
                "totp_code": code_s1,
            },
        )
        assert tap_ga_replay.status_code in (400, 401, 403)

        # 8. Fresh TOTP code at step S+2 allows Tier-0 UPN change on u-rag-ga
        clock["now"] += 30
        code_s2 = _compute_totp(totp_secret, clock["now"] // 30)
        upn_ga_ok = client.patch(
            f"/api/orgs/{org_id}/users/u-rag-ga",
            json={
                "user_principal_name": "rag.admin@contoso.com",
                "allow_privileged": True,
                "admin_password": pw,
                "totp_code": code_s2,
            },
        )
        assert upn_ga_ok.status_code == 200, upn_ga_ok.text


# ---------------------------------------------------------------------------
# 4. OneDrive Quota/URL Sanitization, B2B #EXT# UPN & Sign-In Logs Audit
# ---------------------------------------------------------------------------


def test_onedrive_url_xss_sanitization_and_sign_in_activity_audit(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org()
    mode = {"drive": "ok", "signins": "ok", "xss_url": "javascript:alert(document.cookie)"}

    async def fake_request(creds, method, endpoint, params=None, **kwargs):
        if endpoint == "/users/u-missing-404":
            raise GraphAPIError("User not found", status_code=404)
        # Canonical user resolution requests: GET /users/{ref}?$select=id,userPrincipalName,displayName
        sel = (params or {}).get("$select", "")
        if method == "GET" and endpoint.startswith("/users/") and not endpoint.endswith("/drive") and "signInActivity" not in sel:
            raw_ref = endpoint.split("/")[2]
            if "%23EXT%23" in raw_ref or "#EXT#" in raw_ref:
                return {
                    "id": "u-guest-guid",
                    "userPrincipalName": "guest_gmail.com#EXT#@contoso.onmicrosoft.com",
                    "displayName": "Guest User",
                }
            return {"id": raw_ref, "userPrincipalName": f"{raw_ref}@contoso.com", "displayName": raw_ref}

        if endpoint == "/users/u-xss/drive":
            return {
                "id": "drv-1",
                "name": "OneDrive",
                "driveType": "business",
                "webUrl": mode["xss_url"],
                "quota": {
                    "total": 1099511627776,
                    "used": 274877906944,
                    "remaining": 824633720832,
                    "deleted": 1048576,
                    "state": "normal",
                },
            }
        if endpoint in ("/users/u-ok/drive", "/users/u-guest-guid/drive"):
            if mode["drive"] == "not_found":
                return {}
            if mode["drive"] == "no_spo_license":
                raise GraphAPIError("Tenant does not have a SPO license.", status_code=400, error_code="invalidRequest")
            if mode["drive"] == "403":
                raise GraphAPIError("Access denied", status_code=403, error_code="AccessDenied")
            return {
                "id": "drv-2",
                "name": "OneDrive",
                "driveType": "business",
                "webUrl": "https://contoso-my.sharepoint.com/personal/alice_contoso_com",
                "owner": {"user": {"displayName": "Alice", "email": "alice@contoso.com"}},
                "quota": {
                    "total": 1000,
                    "used": 250,
                    "remaining": 750,
                    "deleted": 10,
                    "state": "normal",
                },
            }
        if endpoint in ("/users/u-ok", "/users/u-guest-guid") and "signInActivity" in sel:
            if mode["signins"] == "non_premium":
                raise GraphAPIError(
                    "Tenant is not a B2C tenant and doesn't have premium license",
                    status_code=403,
                    error_code="Authentication_RequestFromNonPremiumTenantOrB2CTenant",
                )
            if mode["signins"] == "403":
                raise GraphAPIError("Insufficient privileges", status_code=403, error_code="Authorization_RequestDenied")
            return {
                "id": endpoint.split("/")[2],
                "userPrincipalName": "alice@contoso.com",
                "signInActivity": {
                    "lastSignInDateTime": "2027-01-01T10:00:00Z",
                    "lastSuccessfulSignInDateTime": "2027-01-01T10:00:00Z",
                    "lastNonInteractiveSignInDateTime": "2027-01-01T10:05:00Z",
                },
            }
        if endpoint == "/auditLogs/signIns":
            if mode["signins"] == "non_premium":
                raise GraphAPIError(
                    "Neither tenant is B2C or tenant doesn't have premium license",
                    status_code=403,
                    error_code="Authentication_RequestFromNonPremiumTenantOrB2CTenant",
                )
            if mode["signins"] == "403":
                raise GraphAPIError("Insufficient privileges", status_code=403, error_code="Authorization_RequestDenied")
            return {
                "value": [
                    {
                        "id": "si-1",
                        "createdDateTime": "2027-01-01T09:55:00Z",
                        "appDisplayName": "Microsoft Office",
                        "clientAppUsed": "Browser",
                        "ipAddress": "203.0.113.42",
                        "location": {"countryOrRegion": "HK", "state": "Hong Kong", "city": "Central"},
                        "deviceDetail": {"operatingSystem": "Windows 11", "browser": "Edge"},
                        "status": {"errorCode": 50126, "failureReason": "Invalid username or password."},
                        "riskLevelDuringSignIn": "high",
                        "riskState": "atRisk",
                        "conditionalAccessStatus": "failure",
                        "isInteractive": True,
                    }
                ]
            }
        return {}

    monkeypatch.setattr(graph_client, "request", fake_request)

    # 1. Malicious javascript:, untrusted external domain, and userinfo@ Phishing webUrls are sanitized to None
    for bad_url in (
        "javascript:alert(document.cookie)",
        "https://evil.attacker.example/onedrive",
        "https://contoso-my.sharepoint.com@evil.com/personal",
    ):
        mode["xss_url"] = bad_url
        r_xss = auth_client.get(f"/api/orgs/{org['id']}/users/u-xss/onedrive")
        assert r_xss.status_code == 200
        assert r_xss.json()["web_url"] is None
        assert r_xss.json()["quota"]["usage_percent"] == 25.0

    # 2. Valid https:// SharePoint OneDrive URL & quota math + B2B #EXT# UPN resolution
    r_ok = auth_client.get(f"/api/orgs/{org['id']}/users/u-ok/onedrive")
    assert r_ok.status_code == 200
    assert r_ok.json()["permission_missing"] is False
    assert r_ok.json()["provisioned"] is True
    assert r_ok.json()["web_url"] == "https://contoso-my.sharepoint.com/personal/alice_contoso_com"
    assert r_ok.json()["quota"]["usage_percent"] == 25.0

    r_guest = auth_client.get(
        f"/api/orgs/{org['id']}/users/guest_gmail.com%23EXT%23%40contoso.onmicrosoft.com/onedrive"
    )
    assert r_guest.status_code == 200
    assert r_guest.json()["provisioned"] is True

    # 3. Unprovisioned OneDrive (404 -> {}) AND No-SPO-License (400) both return provisioned=False cleanly
    for unprov_mode in ("not_found", "no_spo_license"):
        mode["drive"] = unprov_mode
        r_unprov = auth_client.get(f"/api/orgs/{org['id']}/users/u-ok/onedrive")
        assert r_unprov.status_code == 200
        assert r_unprov.json()["provisioned"] is False
        assert r_unprov.json()["permission_missing"] is False

    # 4. Missing Files.Read.All (403) returns permission_missing=True
    mode["drive"] = "403"
    r_403 = auth_client.get(f"/api/orgs/{org['id']}/users/u-ok/onedrive")
    assert r_403.status_code == 200
    assert r_403.json()["permission_missing"] is True
    assert r_403.json()["required_permission"] == "Files.Read.All"

    # 5. Sign-in audit parses IP, location, AADSTS50126 Chinese hint, high risk & CA failure
    r_si = auth_client.get(f"/api/orgs/{org['id']}/users/u-ok/sign-ins")
    assert r_si.status_code == 200, r_si.text
    si_data = r_si.json()
    assert si_data["permission_missing"] is False
    assert si_data["license_unsupported"] is False
    assert si_data["summary"]["last_sign_in_at"] == "2027-01-01T10:00:00Z"
    item = si_data["items"][0]
    assert item["ip_address"] == "203.0.113.42"
    assert item["status_ok"] is False
    assert item["error_code"] == 50126
    assert "密码" in item["failure_reason"]
    assert item["risk_level_label"] == "高风险"
    assert item["conditional_access_label"] == "条件访问拦截"

    # 6. Non-P1/P2 tenant degrades gracefully with license_unsupported=True
    mode["signins"] = "non_premium"
    r_nonp1 = auth_client.get(f"/api/orgs/{org['id']}/users/u-ok/sign-ins")
    assert r_nonp1.status_code == 200
    assert r_nonp1.json()["license_unsupported"] is True

    # 7. Missing AuditLog.Read.All returns permission_missing=True
    mode["signins"] = "403"
    r_si_403 = auth_client.get(f"/api/orgs/{org['id']}/users/u-ok/sign-ins")
    assert r_si_403.status_code == 200
    assert r_si_403.json()["permission_missing"] is True
    assert r_si_403.json()["required_permission"] == "AuditLog.Read.All"

    # 8. Nonexistent user returns HTTP 404
    r_404 = auth_client.get(f"/api/orgs/{org['id']}/users/u-missing-404/sign-ins")
    assert r_404.status_code == 404


# ---------------------------------------------------------------------------
# 5. Device-Code Auth Optional Governance Permissions & URI Sanitization
# ---------------------------------------------------------------------------


def test_device_code_start_forwards_optional_governance_permission_flags(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org()
    perm_names = {p["name"]: p for p in org_service.REQUIRED_GRAPH_APP_PERMISSIONS}
    assert perm_names["UserAuthenticationMethod.ReadWrite.All"]["required"] is False
    assert perm_names["Files.Read.All"]["required"] is False
    assert perm_names["AuditLog.Read.All"]["required"] is False

    # Verify _sanitize_verification_uri blocks userinfo@ phishing and untrusted domains
    assert (
        org_service._sanitize_verification_uri("https://microsoft.com@evil.example/devicelogin", "global")
        == "https://microsoft.com/devicelogin"
    )
    assert (
        org_service._sanitize_verification_uri("https://evil.example/devicelogin", "global")
        == "https://microsoft.com/devicelogin"
    )
    assert (
        org_service._sanitize_verification_uri("https://microsoft.com/devicelogin", "global")
        == "https://microsoft.com/devicelogin"
    )

    captured_kwargs: Dict[str, Any] = {}

    async def fake_start_device(
        org_id: str,
        *,
        admin: str = "admin",
        include_role_write: bool = False,
        include_auth_methods: bool = False,
        include_onedrive_read: bool = False,
        include_audit_read: bool = False,
    ):
        captured_kwargs.update(
            {
                "org_id": org_id,
                "admin": admin,
                "include_role_write": include_role_write,
                "include_auth_methods": include_auth_methods,
                "include_onedrive_read": include_onedrive_read,
                "include_audit_read": include_audit_read,
            }
        )
        return {
            "session_id": "sess-123",
            "user_code": "ABCD-EFGH",
            "verification_uri": "https://microsoft.com/devicelogin",
            "expires_in": 900,
            "interval": 5,
            "message": "ok",
            "org_id": org_id,
            "org_name": org["name"],
            "tenant_id": org["tenant_id"],
            "target_client_id": org["client_id"],
            "include_role_write": include_role_write,
            "include_auth_methods": include_auth_methods,
            "include_onedrive_read": include_onedrive_read,
            "include_audit_read": include_audit_read,
        }

    monkeypatch.setattr("app.api.orgs.start_org_device_code_auth", fake_start_device)

    resp = auth_client.post(
        f"/api/orgs/{org['id']}/app-credentials/device-auth/start",
        json={
            "include_role_write": True,
            "include_auth_methods": True,
            "include_onedrive_read": True,
            "include_audit_read": True,
        },
    )
    assert resp.status_code == 200, resp.text
    assert captured_kwargs == {
        "org_id": org["id"],
        "admin": "admin",
        "include_role_write": True,
        "include_auth_methods": True,
        "include_onedrive_read": True,
        "include_audit_read": True,
    }


def test_round3_totp_preservation_token_retry_and_group_pim(temp_env, monkeypatch):
    import asyncio
    import base64
    import json

    from app.services import user_governance_service
    from app.services.graph_client import GraphAPIError

    real_now = int(time.time())
    clock = {"now": (real_now // 30) * 30 + 10}
    monkeypatch.setattr(time, "time", lambda: float(clock["now"]))

    hdrs = {"X-Requested-With": "XMLHttpRequest"}
    pw = "Admin-Round3Guard#2027"

    with TestClient(app, headers=hdrs) as client:
        assert client.post("/api/auth/login", json={"username": "admin", "password": "admin"}).status_code == 200
        assert (
            client.post(
                "/api/auth/change-password",
                json={"current_password": "admin", "new_password": pw, "confirm_password": pw, "keep_session": True},
            ).status_code
            == 200
        )
        s2fa = client.post("/api/auth/totp/setup", json={"password": pw})
        assert s2fa.status_code == 200
        totp_secret = s2fa.json()["secret"]
        code_init = _compute_totp(totp_secret, clock["now"] // 30)
        assert (
            client.post(
                "/api/auth/totp/enable",
                json={"password": pw, "secret": totp_secret, "code": code_init},
            ).status_code
            == 200
        )

        clock["now"] += 35
        org_res = client.post(
            "/api/orgs",
            json={
                "name": "Round3 Audit Tenant",
                "cloud_env": "global",
                "tenant_id": "44444444-4444-4444-4444-444444444444",
                "client_id": "55555555-5555-5555-5555-555555555555",
                "client_secret": "secret",
            },
        )
        assert org_res.status_code == 200
        org = org_res.json()

        canonical_guid = "99999999-aaaa-bbbb-cccc-111111111111"
        patched_endpoints: List[str] = []
        state = {"on_prem": True, "upn": "ga@contoso.com"}

        async def fake_pages(creds, endpoint, params=None, **kwargs):
            if endpoint == "/domains":
                return [
                    {"id": "contoso.com", "isVerified": True, "isDefault": True},
                    {"id": "fabrikam.com", "isVerified": True, "isDefault": False},
                ]
            if endpoint == "/directoryRoles":
                return []
            if endpoint.endswith("/transitiveMemberOf"):
                return [
                    {
                        "@odata.type": "#microsoft.graph.group",
                        "id": "grp-pim-ga",
                        "isAssignableToRole": True,
                    },
                    {
                        "@odata.type": "#microsoft.graph.group",
                        "id": "grp-regular",
                        "isAssignableToRole": False,
                    },
                ]
            if endpoint == "/roleManagement/directory/roleAssignments":
                # Simulate sovereign-cloud 400 on `principalId in (...)` + `$expand` to verify per-group fallback
                flt = str((params or {}).get("$filter") or "")
                if " in (" in flt:
                    raise GraphAPIError("Filter operator 'in' with $expand not supported", status_code=400)
                return []
            if endpoint == "/roleManagement/directory/roleEligibilityScheduleInstances":
                flt = str((params or {}).get("$filter") or "")
                if "grp-pim-ga" in flt:
                    return [{"roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10"}]
                return []
            return []

        async def fake_req(creds, method, endpoint, params=None, json_body=None, **kwargs):
            if method == "GET" and endpoint.startswith("/users/"):
                return {
                    "id": canonical_guid,
                    "userPrincipalName": state["upn"],
                    "onPremisesSyncEnabled": state["on_prem"],
                }
            if method == "PATCH" and endpoint.startswith("/users/"):
                patched_endpoints.append(endpoint)
                state["upn"] = json_body["userPrincipalName"]
                return {}
            return {}

        monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)
        monkeypatch.setattr(graph_client, "request", fake_req)

        same_step_code = _compute_totp(totp_secret, clock["now"] // 30)

        # (a1) AD-synced user returns 400 BEFORE consuming TOTP!
        r_adsync = client.patch(
            f"/api/orgs/{org['id']}/users/ga%40contoso.com",
            json={
                "user_principal_name": "ga@fabrikam.com",
                "admin_password": pw,
                "totp_code": same_step_code,
                "original": {"user_principal_name": "ga@contoso.com"},
            },
        )
        assert r_adsync.status_code == 400
        assert "AD" in r_adsync.json()["detail"]

        # (a2) Stale UPN snapshot returns 409 DirectoryConflict BEFORE consuming TOTP!
        state["on_prem"] = False
        r_conflict = client.patch(
            f"/api/orgs/{org['id']}/users/ga%40contoso.com",
            json={
                "user_principal_name": "ga@fabrikam.com",
                "admin_password": pw,
                "totp_code": same_step_code,
                "original": {"user_principal_name": "stale-ga@contoso.com"},
            },
        )
        assert r_conflict.status_code == 409

        # (a3) Immediate retry within the SAME 30-second window using `same_step_code` SUCCEEDS
        #      (also proves group-scoped PIM Global Admin eligibility was detected via 400 fallback!),
        #      and PATCH binds to the immutable canonical GUID rather than the mutable UPN!
        r_ok = client.patch(
            f"/api/orgs/{org['id']}/users/ga%40contoso.com",
            json={
                "user_principal_name": "ga@fabrikam.com",
                "admin_password": pw,
                "totp_code": same_step_code,
                "original": {"user_principal_name": "ga@contoso.com"},
            },
        )
        assert r_ok.status_code == 200, r_ok.text
        assert patched_endpoints == [f"/users/{canonical_guid}"]

        # (a4) Replaying `same_step_code` even with allow_privileged=True is rejected (400), proving
        #      group-scoped PIM Global Admin eligibility was detected (including PIM 400 fallback) and consumed TOTP!
        r_replay = client.patch(
            f"/api/orgs/{org['id']}/users/{canonical_guid}",
            json={
                "user_principal_name": "ga@contoso.com",
                "allow_privileged": True,
                "admin_password": pw,
                "totp_code": same_step_code,
                "original": {"user_principal_name": "ga@fabrikam.com"},
            },
        )
        assert r_replay.status_code == 400

        # Long 300-char Base64 FIDO2 credential ID passes both validate_graph_object_id and encode_graph_ref
        from app.core.security import encode_graph_ref, validate_graph_object_id

        long_fido_id = "A" * 298 + "=="
        assert encode_graph_ref(validate_graph_object_id(long_fido_id, "认证方式 ID"), "认证方式 ID").endswith("%3D%3D")

        # (b) Verify _run_with_fresh_token_retry_on_403 refreshes stale cached JWT and retries once
        def _fake_jwt(roles: List[str]) -> str:
            payload_b64 = base64.urlsafe_b64encode(json.dumps({"roles": roles}).encode()).decode().rstrip("=")
            return f"eyJhbGciOiJub25lIn0.{payload_b64}.sig"

        creds, _ = org_service.get_org_credentials(org["id"])
        token_state = {"tok": _fake_jwt(["User.ReadWrite.All"]), "refreshes": 0, "calls": 0}
        monkeypatch.setattr(graph_client, "peek_cached_token", lambda _c: token_state["tok"])

        async def fake_get_access_token(_c, force_refresh=False):
            if force_refresh:
                token_state["refreshes"] += 1
                token_state["tok"] = _fake_jwt(["User.ReadWrite.All", "UserAuthenticationMethod.ReadWrite.All"])
            return token_state["tok"]

        monkeypatch.setattr(graph_client, "get_access_token", fake_get_access_token)

        async def flaky_op():
            token_state["calls"] += 1
            if token_state["calls"] == 1:
                raise GraphAPIError(
                    "Insufficient privileges to complete the operation.",
                    status_code=403,
                    error_code="Authorization_RequestDenied",
                )
            return "recovered-after-token-refresh"

        out = asyncio.run(
            user_governance_service._run_with_fresh_token_retry_on_403(
                creds,
                {"UserAuthenticationMethod.ReadWrite.All"},
                flaky_op,
            )
        )
        assert out == "recovered-after-token-refresh"
        assert token_state["refreshes"] == 1
        assert token_state["calls"] == 2

