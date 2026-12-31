import asyncio
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import stat
import time

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from fastapi.testclient import TestClient
import pytest

from app.config import settings
from app.core.security import (
    _compute_totp,
    cipher,
    encode_graph_ref,
    odata_quote,
    sanitize_spreadsheet_cell,
    validate_tenant_or_client_id,
)
from app.db.database import db_session
from app.db.init_db import purge_expired_task_credentials
from app.db.models import BatchTask, BatchTaskItem
from app.main import app
from app.services.cache import TTLCache, get_or_load_async, org_cache
from app.services.graph_client import graph_client
from app.services.task_engine import parse_upn_list, valid_upn


def _wait_task_done(client: TestClient, task_id: int) -> dict:
    for _ in range(160):
        data = client.get(f"/api/tasks/{task_id}").json()
        if data["status"] in ("completed", "cancelled", "failed"):
            return data
        time.sleep(0.03)
    pytest.fail(f"Task #{task_id} did not converge in time")


def test_csrf_sec_fetch_site_origin_referer_and_security_headers(auth_client: TestClient):
    # Cross-site and same-site (sibling subdomain) Sec-Fetch-Site must be blocked on write methods
    for bad_site in ("cross-site", "same-site"):
        res = auth_client.post(
            "/api/auth/logout",
            headers={"Sec-Fetch-Site": bad_site},
        )
        assert res.status_code == 403

    # Mismatched Origin and Referer must be blocked
    res_origin = auth_client.post(
        "/api/auth/logout",
        headers={"Origin": "https://attacker.example"},
    )
    assert res_origin.status_code == 403

    res_referer = auth_client.post(
        "/api/auth/logout",
        headers={"Referer": "https://attacker.example/csrf.html"},
    )
    assert res_referer.status_code == 403

    # Security headers & CSP without unsafe-inline in script-src
    me = auth_client.get("/api/auth/me", headers={"X-Forwarded-Proto": "https"})
    assert me.status_code == 200
    csp = me.headers.get("content-security-policy", "")
    assert "script-src 'self'" in csp
    assert "script-src 'self' 'unsafe-inline'" not in csp
    assert "permissions-policy" in {k.lower() for k in me.headers.keys()}
    assert "strict-transport-security" in {k.lower() for k in me.headers.keys()}

    # OpenAPI / Swagger docs disabled by default in production
    assert auth_client.get("/docs").status_code == 404
    assert auth_client.get("/redoc").status_code == 404
    assert auth_client.get("/openapi.json").status_code == 404


def test_multifernet_legacy_sha256_upgrade_to_scrypt_and_master_key_permissions(temp_env, monkeypatch):
    # Auto-generated .master.key must have 0600 permissions
    key_file = temp_env / ".master.key"
    assert key_file.exists()
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600

    # Custom passphrase derives Scrypt primary key while keeping legacy SHA-256 decryption fallback
    passphrase = "my-production-passphrase-2026"
    monkeypatch.setenv("ENCRYPTION_KEY", passphrase)
    monkeypatch.setattr(settings, "_encryption_key", None)
    monkeypatch.setattr(settings, "_encryption_keys", None)

    legacy_key = base64.urlsafe_b64encode(hashlib.sha256(passphrase.encode("utf-8")).digest())
    legacy_fernet = Fernet(legacy_key)
    legacy_token = legacy_fernet.encrypt(b"legacy-tenant-secret").decode("utf-8")

    # Legacy ciphertext decrypts seamlessly
    assert cipher.decrypt(legacy_token) == "legacy-tenant-secret"

    # New encryptions use Scrypt primary key (legacy SHA-256 key alone cannot decrypt new ciphertexts)
    fresh_token = cipher.encrypt("upgraded-scrypt-secret")
    assert cipher.decrypt(fresh_token) == "upgraded-scrypt-secret"
    with pytest.raises(InvalidToken):
        legacy_fernet.decrypt(fresh_token.encode("utf-8"))

    kdf = Scrypt(salt=b"office365-manager-master-kdf-v2", length=32, n=16384, r=8, p=1)
    scrypt_key = base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))
    assert Fernet(scrypt_key).decrypt(fresh_token.encode("utf-8")).decode("utf-8") == "upgraded-scrypt-secret"


def test_totp_2fa_lifecycle_keep_session_rotation_and_revoke_other_sessions(temp_env, monkeypatch):
    clock = {"now": (int(time.time()) // 30) * 30 + 5}
    monkeypatch.setattr(time, "time", lambda: float(clock["now"]))
    hdrs = {"X-Requested-With": "XMLHttpRequest"}
    with TestClient(app, headers=hdrs) as c1, TestClient(app, headers=hdrs) as c2:
        assert c1.post("/api/auth/login", json={"username": "admin", "password": "admin"}).status_code == 200
        assert c2.post("/api/auth/login", json={"username": "admin", "password": "admin"}).status_code == 200
        assert c1.get("/api/auth/me").json()["active_sessions"] == 2

        # Seamless password rotation (keep_session=True) keeps c1 logged in and revokes c2
        pw1 = "Strong-Pass#2026"
        rot = c1.post(
            "/api/auth/change-password",
            json={
                "current_password": "admin",
                "new_password": pw1,
                "confirm_password": pw1,
                "keep_session": True,
            },
        )
        assert rot.status_code == 200
        assert rot.json()["session_rotated"] is True
        assert c1.get("/api/auth/me").status_code == 200
        assert c2.get("/api/auth/me").status_code == 401

        # Re-login c2 and test /api/auth/revoke-other-sessions
        assert c2.post("/api/auth/login", json={"username": "admin", "password": pw1}).status_code == 200
        assert c1.get("/api/auth/me").json()["active_sessions"] == 2
        rev = c1.post("/api/auth/revoke-other-sessions")
        assert rev.status_code == 200
        assert rev.json()["revoked"] == 1
        assert c1.get("/api/auth/me").json()["active_sessions"] == 1
        assert c2.get("/api/auth/me").status_code == 401

        # TOTP 2FA setup & enable
        setup = c1.post("/api/auth/totp/setup", json={"password": pw1})
        assert setup.status_code == 200
        secret = setup.json()["secret"]
        assert "otpauth://totp/" in setup.json()["otpauth_uri"]

        assert (
            c1.post("/api/auth/totp/enable", json={"password": pw1, "secret": secret, "code": "000000"}).status_code
            == 400
        )
        valid_code = _compute_totp(secret, clock["now"] // 30)
        en = c1.post("/api/auth/totp/enable", json={"password": pw1, "secret": secret, "code": valid_code})
        assert en.status_code == 200
        assert c1.get("/api/auth/me").json()["totp_enabled"] is True

        # Login on c2 now challenges for TOTP
        chal = c2.post("/api/auth/login", json={"username": "admin", "password": pw1})
        assert chal.status_code == 401
        assert chal.json()["totp_required"] is True

        bad_totp = c2.post("/api/auth/login", json={"username": "admin", "password": pw1, "totp_code": "000000"})
        assert bad_totp.status_code == 401

        clock["now"] += 30
        ok_totp = c2.post(
            "/api/auth/login",
            json={"username": "admin", "password": pw1, "totp_code": _compute_totp(secret, clock["now"] // 30)},
        )
        assert ok_totp.status_code == 200
        assert ok_totp.json()["totp_enabled"] is True

        # Exporting org secrets also enforces TOTP when enabled (each step is single-use per RFC 6238 §5.2)
        c1.post(
            "/api/orgs",
            json={
                "name": "2FA Org",
                "cloud_env": "global",
                "tenant_id": "11111111-1111-1111-1111-111111111111",
                "client_id": "22222222-2222-2222-2222-222222222222",
                "client_secret": "top-secret-2fa",
            },
        )
        no_totp_exp = c1.post("/api/orgs/export", json={"fmt": "json", "include_secrets": True, "password": pw1})
        assert no_totp_exp.status_code == 400
        clock["now"] += 30
        ok_totp_exp = c1.post(
            "/api/orgs/export",
            json={
                "fmt": "json",
                "include_secrets": True,
                "password": pw1,
                "totp_code": _compute_totp(secret, clock["now"] // 30),
            },
        )
        assert ok_totp_exp.status_code == 200
        assert ok_totp_exp.json()[0]["client_secret"] == "top-secret-2fa"

        # Disable TOTP
        clock["now"] += 30
        dis = c1.post(
            "/api/auth/totp/disable",
            json={"password": pw1, "code": _compute_totp(secret, clock["now"] // 30)},
        )
        assert dis.status_code == 200
        assert c1.get("/api/auth/me").json()["totp_enabled"] is False


def test_graph_injection_validation_and_pim_group_admin_protection(auth_client: TestClient, create_sample_org, monkeypatch):
    # Validate tenant_id / client_id against SSRF / path traversal
    assert validate_tenant_or_client_id("contoso.onmicrosoft.com") == "contoso.onmicrosoft.com"
    with pytest.raises(ValueError):
        validate_tenant_or_client_id("contoso.com/../../attacker")
    with pytest.raises(ValueError):
        encode_graph_ref("../organization")

    # OData single-quote doubling
    assert odata_quote("O'Brien") == "'O''Brien'"

    bad_org = auth_client.post(
        "/api/orgs",
        json={
            "name": "Bad Tenant",
            "cloud_env": "global",
            "tenant_id": "../../evil",
            "client_id": "22222222-2222-2222-2222-222222222222",
            "client_secret": "sec",
        },
    )
    assert bad_org.status_code == 400

    # Group-assigned UPN + PIM eligible admin protection + high-privilege password reset guard
    org = create_sample_org(name="Protected Tenant")

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        if endpoint == "/roleManagement/directory/roleAssignments":
            return [
                {
                    "principalId": "grp-admins",
                    "roleDefinition": {"id": "role-ga", "displayName": "Global Administrator"},
                    "principal": {"@odata.type": "#microsoft.graph.group"},
                }
            ]
        if endpoint == "/groups/grp-admins/transitiveMembers":
            return [{"id": "grp-admin-uid", "userPrincipalName": "group.admin@contoso.com"}]
        if endpoint == "/roleManagement/directory/roleEligibilityScheduleInstances":
            return [{"principalId": "pim-eligible-uid"}]
        if endpoint == "/subscribedSkus":
            return []
        if endpoint == "/users":
            return [
                {"id": "grp-admin-uid", "userPrincipalName": "group.admin@contoso.com", "displayName": "Group GA"},
                {"id": "pim-eligible-uid", "userPrincipalName": "pim.admin@contoso.com", "displayName": "PIM GA"},
                {"id": "normal-uid", "userPrincipalName": "staff@contoso.com", "displayName": "Staff"},
            ]
        return []

    patched = []

    async def fake_req(creds, method, endpoint, params=None, json_body=None, **kwargs):
        if method in ("PATCH", "POST", "DELETE"):
            patched.append((method, endpoint))
        if endpoint == "/users":
            return {"value": [{"id": "grp-admin-uid", "userPrincipalName": "group.admin@contoso.com", "displayName": "Group GA"}]}
        return {}

    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)
    monkeypatch.setattr(graph_client, "request", fake_req)

    # Populate role cache via listUsers
    assert auth_client.get(f"/api/orgs/{org['id']}/users").status_code == 200

    # Group admin cannot be deleted by ID, URL-encoded ID (%67rp-admin-uid), or UPN
    assert auth_client.delete(f"/api/orgs/{org['id']}/users/grp-admin-uid").status_code == 400
    assert auth_client.delete(f"/api/orgs/{org['id']}/users/%67rp-admin-uid").status_code == 400
    assert auth_client.delete(f"/api/orgs/{org['id']}/users/group.admin@contoso.com").status_code == 400

    # PIM-eligible admin is excluded from batch deletion preview and blocked from single delete
    assert auth_client.delete(f"/api/orgs/{org['id']}/users/pim-eligible-uid").status_code == 400
    preview = auth_client.post("/api/tasks/preview-delete", json={"org_id": org["id"]})
    assert preview.status_code == 200
    assert [u["id"] for u in preview.json()["sample"]] == ["normal-uid"]

    # High-privilege admin password reset requires allow_privileged=True
    blocked_pw = auth_client.patch(
        f"/api/orgs/{org['id']}/users/grp-admin-uid",
        json={"new_password": "NewStrong!Password99", "revoke_sessions": True},
    )
    assert blocked_pw.status_code == 400

    allowed_pw = auth_client.patch(
        f"/api/orgs/{org['id']}/users/grp-admin-uid",
        json={"new_password": "NewStrong!Password99", "revoke_sessions": True, "allow_privileged": True},
    )
    assert allowed_pw.status_code == 200
    assert ("POST", "/users/grp-admin-uid/revokeSignInSessions") in patched


def test_spreadsheet_formula_sanitization_across_exports(auth_client: TestClient, create_sample_org):
    for dangerous in ("=CMD|' /C calc'!A0", "+SUM(1,2)", "-2+3", "@IMPORTXML(A1)", "\t=1+1", "\r+cmd"):
        safe = sanitize_spreadsheet_cell(dangerous)
        assert safe.startswith("'")

    # Org notes with formula payload are neutralized in CSV export
    org = auth_client.post(
        "/api/orgs",
        json={
            "name": "=HYPERLINK(\"http://evil\")",
            "cloud_env": "global",
            "tenant_id": "11111111-1111-1111-1111-111111111111",
            "client_id": "22222222-2222-2222-2222-222222222222",
            "client_secret": "sec-123",
            "notes": "@SUM(1+1)",
        },
    )
    assert org.status_code == 200

    csv_exp = auth_client.post("/api/orgs/export", json={"fmt": "csv", "include_secrets": False})
    assert csv_exp.status_code == 200
    assert "'=HYPERLINK" in csv_exp.text
    assert "'@SUM(1+1)" in csv_exp.text

    audit_csv = auth_client.get("/api/audit-logs/export")
    assert audit_csv.status_code == 200
    assert "X-Total-Count" in audit_csv.headers
    assert "X-Exported-Count" in audit_csv.headers
    assert "'=HYPERLINK" in audit_csv.text


def test_ttl_cache_singleflight_survives_caller_cancellation():
    async def _run():
        cache = TTLCache()
        started = asyncio.Event()
        release = asyncio.Event()
        calls = 0

        async def slow_loader():
            nonlocal calls
            calls += 1
            started.set()
            await release.wait()
            return {"users": 128}

        t1 = asyncio.create_task(get_or_load_async(cache, "tenant:users", 30.0, slow_loader))
        await started.wait()
        t2 = asyncio.create_task(get_or_load_async(cache, "tenant:users", 30.0, slow_loader))
        await asyncio.sleep(0.01)

        # Cancel the first caller that initiated the flight
        t1.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t1

        # Release the background loader and verify second waiter still succeeds!
        release.set()
        res2 = await t2
        assert res2 == {"users": 128}
        assert calls == 1
        assert cache.get("tenant:users") == {"users": 128}

    asyncio.run(_run())


def test_free_sku_alert_suppression_decoupled_perm_status_and_dashboard_kpis(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    import base64

    org = create_sample_org(name="Viral SKU Org")
    exp_future = (datetime.now(timezone.utc) + timedelta(days=12)).isoformat()

    async def fake_req(creds, method, endpoint, params=None, **kwargs):
        if endpoint == "/organization":
            return {"value": [{"displayName": "Viral Org", "countryLetterCode": "US"}]}
        if endpoint == "/users/$count":
            return "350"
        if endpoint == "/applications":
            return {"value": [{"passwordCredentials": [{"endDateTime": exp_future}]}]}
        return {"value": []}

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        if endpoint == "/subscribedSkus":
            return [
                {
                    "skuId": "sku-flow",
                    "skuPartNumber": "FLOW_FREE",
                    "capabilityStatus": "Enabled",
                    "consumedUnits": 10000,
                    "prepaidUnits": {"enabled": 10000, "warning": 0, "suspended": 0},
                }
            ]
        if endpoint in ("/directory/subscriptions", "/domains", "/directoryRoles"):
            return []
        return []

    def make_partial_jwt():
        hdr = base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=")
        pay = base64.urlsafe_b64encode(json.dumps({"roles": ["User.ReadWrite.All"], "oid": "sp-1"}).encode()).decode().rstrip("=")
        return f"{hdr}.{pay}.sig"

    async def fake_tok(creds, force_refresh=False):
        return make_partial_jwt()

    monkeypatch.setattr(graph_client, "request", fake_req)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)
    monkeypatch.setattr(graph_client, "get_access_token", fake_tok)

    # 1. FLOW_FREE at 10000/10000 must NOT trigger false low-stock alerts
    summary = auth_client.get(f"/api/orgs/{org['id']}/summary").json()
    assert summary["total_users"] == 350
    assert summary["alerts_count"] == 0
    assert summary["licenses"][0]["is_low_stock"] is False

    # 2. Partial permissions keep api_status == "ok" while persisting perm_status == "partial" and auto-probed secret expiry
    perm = auth_client.post(f"/api/orgs/{org['id']}/check-permissions").json()
    assert perm["ok"] is True
    assert perm["status"] == "partial"
    org_after = auth_client.get("/api/orgs").json()[0]
    assert org_after["api_status"] == "ok"
    assert org_after["perm_status"] == "partial"
    assert org_after["secret_expiring_soon"] is True
    assert org_after["cached_total_users"] == 350

    # 3. Dashboard aggregates cached_total_users & secret_expiring_orgs
    dash = auth_client.get("/api/dashboard").json()
    assert dash["org_stats"]["known_users_total"] == 350
    assert dash["org_stats"]["secret_expiring_count"] == 1


def test_task_burn_after_reading_manual_shred_ttl_purge_paused_edit_and_plus_upn(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    # '+' and '%' in UPN local-part are supported
    assert valid_upn("alice+tag@contoso.com")
    assert parse_upn_list("alice+tag@contoso.com\nbob_ext%23@contoso.com") == [
        "alice+tag@contoso.com",
        "bob_ext%23@contoso.com",
    ]

    org = create_sample_org(name="Task Lifecycle Org")

    async def fake_req(creds, method, endpoint, **kwargs):
        return {}

    monkeypatch.setattr(graph_client, "request", fake_req)

    # Create pending password-reset task with '+' UPN
    created = auth_client.post(
        "/api/tasks",
        json={
            "name": "Reset With Burn",
            "org_id": org["id"],
            "task_type": "batch_reset_password",
            "concurrency": 4,
            "auto_start": False,
            "upn_text": "alice+1@contoso.com\nalice+2@contoso.com",
            "config": {
                "password_rule": "random",
                "force_change_password": True,
                "revoke_sessions": True,
                "burn_after_reading": True,
            },
        },
    )
    assert created.status_code == 200
    tid = created.json()["id"]

    # Simulate paused state and verify name & concurrency can be tuned while config tampering is rejected
    with db_session() as db:
        t = db.get(BatchTask, tid)
        t.status = "paused"
        db.commit()

    assert auth_client.put(f"/api/tasks/{tid}", json={"config": {"password_rule": "same"}}).status_code == 400
    edited = auth_client.put(f"/api/tasks/{tid}", json={"name": "Reset Tuned", "concurrency": 12})
    assert edited.status_code == 200
    assert edited.json()["name"] == "Reset Tuned"
    assert edited.json()["concurrency"] == 12

    # Resume to completion
    assert auth_client.post(f"/api/tasks/{tid}/resume").status_code == 200
    done = _wait_task_done(auth_client, tid)
    assert done["status"] == "completed"
    assert done["has_stored_passwords"] is True

    # Test item_search & pagination fields
    searched = auth_client.get(f"/api/tasks/{tid}?item_search=alice%2B2&item_limit=10&item_page=1").json()
    assert searched["items_total"] == 1
    assert searched["recent_items"][0]["target_upn"] == "alice+2@contoso.com"

    # Claiming credentials triggers burn_after_reading shred
    claim = auth_client.post(
        f"/api/tasks/{tid}/credentials",
        json={"password": "Test-Workspace#18", "fmt": "txt"},
    )
    assert claim.status_code == 200
    assert "alice+1@contoso.com" in claim.text

    after_burn = auth_client.get(f"/api/tasks/{tid}").json()
    assert after_burn["has_stored_passwords"] is False
    # Second claim fails cleanly because passwords were shredded
    assert (
        auth_client.post(f"/api/tasks/{tid}/credentials", json={"password": "Test-Workspace#18", "fmt": "txt"}).status_code
        == 400
    )

    # Create a second completed task to verify manual DELETE /credentials and TTL purge_expired_task_credentials
    t2 = auth_client.post(
        "/api/tasks",
        json={
            "name": "Manual & TTL Shred",
            "org_id": org["id"],
            "task_type": "batch_reset_password",
            "auto_start": True,
            "upn_text": "user1@contoso.com\nuser2@contoso.com",
            "config": {"password_rule": "random"},
        },
    ).json()["id"]
    _wait_task_done(auth_client, t2)
    assert auth_client.get(f"/api/tasks/{t2}").json()["has_stored_passwords"] is True

    shred_res = auth_client.delete(f"/api/tasks/{t2}/credentials")
    assert shred_res.status_code == 200
    assert shred_res.json()["shredded"] == 2
    assert auth_client.get(f"/api/tasks/{t2}").json()["has_stored_passwords"] is False

    # Re-populate an old encrypted password and verify TTL auto-purge
    with db_session() as db:
        task_row = db.get(BatchTask, t2)
        task_row.completed_at = datetime.now(timezone.utc) - timedelta(hours=100)
        item_row = db.query(BatchTaskItem).filter_by(task_id=t2).first()
        item_row.password_enc = cipher.encrypt("ExpiredPw!123")
        db.commit()
        purged = purge_expired_task_credentials(db)
        assert purged == 1
