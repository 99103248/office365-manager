import asyncio
import io
import json
from typing import Any, Dict, List

import pytest
from fastapi.testclient import TestClient
from openpyxl import load_workbook
from sqlalchemy import select

from app.core.security import cipher, generate_strong_password, sanitize_spreadsheet_cell
from app.db.database import db_session
from app.db.init_db import init_db
from app.db.models import BatchTask, BatchTaskItem, RegistrationCode, SkuMapping
from app.main import app
from app.services import self_register_service
from app.services.cache import org_cache
from app.services.graph_client import GraphAPIError, GraphCredentials, graph_client
from app.services.task_engine import create_batch_task, export_task_results, task_engine
from app.services.user_service import assign_licenses_with_retry


def test_h1_self_register_cleanup_404_replication_lag_never_falsely_refunds_code(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org("Audit H1 Org")
    monkeypatch.setattr(self_register_service, "_CLEANUP_DELETE_DELAYS", (0.0, 0.0, 0.0))
    monkeypatch.setattr(self_register_service, "_PURGE_RETRY_DELAYS", (0.0, 0.0))

    async def fake_get_all_pages(creds, path, params=None):
        if path == "/domains":
            return [{"id": "contoso.com", "isVerified": True, "isDefault": True, "isInitial": False}]
        if path == "/subscribedSkus":
            return [
                {
                    "skuId": "sku-a1",
                    "skuPartNumber": "STANDARDWOFFPACK_STUDENT",
                    "capabilityStatus": "Enabled",
                    "consumedUnits": 1,
                    "prepaidUnits": {"enabled": 100, "warning": 0, "suspended": 0},
                }
            ]
        return []

    monkeypatch.setattr(graph_client, "get_all_pages", fake_get_all_pages)

    camp_res = auth_client.post(
        "/api/self-register/campaigns",
        json={
            "name": "H1 Rollback Campaign",
            "slug": "h1-rollback",
            "org_id": org["id"],
            "enabled": True,
            "allowed_domains": ["contoso.com"],
            "default_domain": "contoso.com",
            "sku_ids": ["sku-a1"],
            "password_mode": "auto_generate",
        },
    )
    assert camp_res.status_code == 200, camp_res.text
    cid = camp_res.json()["id"]

    batch_res = auth_client.post(
        f"/api/self-register/campaigns/{cid}/codes/batch",
        json={"count": 2, "prefix": "H1", "code_length": 8, "max_uses": 1},
    )
    assert batch_res.status_code == 200
    code_transient_lag, code_unconfirmed = batch_res.json()["codes"]

    # Case A: First DELETE /users/{id} hits 404 due to replication lag (not in recycle bin),
    # second DELETE /users/{id} succeeds -> soft_deleted=True, code IS safely refunded.
    delete_attempts_a = {"count": 0}

    async def fake_request_transient_lag(creds, method, path, params=None, json_body=None, extra_headers=None, allow_404=False):
        if method == "GET" and path == "/organization":
            return {"value": [{"countryLetterCode": "US"}]}
        if method == "GET" and path in ("/users", "/groups"):
            return {"value": []}
        if method == "POST" and path == "/users":
            return {"id": "uid-lag-ok"}
        if method == "POST" and path.endswith("/assignLicense"):
            raise GraphAPIError("License assignment failed permanently", status_code=400)
        if method == "DELETE" and path == "/users/uid-lag-ok":
            delete_attempts_a["count"] += 1
            if delete_attempts_a["count"] == 1:
                raise GraphAPIError("Resource not found due to replication lag", status_code=404)
            return None
        if method == "GET" and path == "/directory/deletedItems/uid-lag-ok":
            return None
        if method == "DELETE" and path == "/directory/deletedItems/uid-lag-ok":
            return None
        return {"value": []}

    monkeypatch.setattr(graph_client, "request", fake_request_transient_lag)
    res_a = auth_client.post(
        "/api/public/register/h1-rollback/submit",
        json={"code": code_transient_lag, "prefix": "alice.lag", "domain": "contoso.com"},
    )
    assert res_a.status_code == 503
    assert delete_attempts_a["count"] == 2
    with db_session() as db:
        c_row_a = db.scalar(select(RegistrationCode).where(RegistrationCode.code == code_transient_lag))
        assert c_row_a is not None and c_row_a.used_count == 0

    # Case B: DELETE /users/{id} returns 404 on every retry AND /directory/deletedItems/{id} is 404
    # -> deletion is NEVER confirmed, so soft_deleted=False and single-use code MUST NOT be refunded!
    async def fake_request_persistent_lag(creds, method, path, params=None, json_body=None, extra_headers=None, allow_404=False):
        if method == "GET" and path == "/organization":
            return {"value": [{"countryLetterCode": "US"}]}
        if method == "GET" and path in ("/users", "/groups"):
            return {"value": []}
        if method == "POST" and path == "/users":
            return {"id": "uid-lag-orphan"}
        if method == "POST" and path.endswith("/assignLicense"):
            raise GraphAPIError("License assignment failed permanently", status_code=400)
        if method == "DELETE" and path == "/users/uid-lag-orphan":
            raise GraphAPIError("Resource not found on replica", status_code=404)
        if method == "GET" and path == "/directory/deletedItems/uid-lag-orphan":
            return None
        return {"value": []}

    monkeypatch.setattr(graph_client, "request", fake_request_persistent_lag)
    res_b = auth_client.post(
        "/api/public/register/h1-rollback/submit",
        json={"code": code_unconfirmed, "prefix": "bob.orphan", "domain": "contoso.com"},
    )
    assert res_b.status_code == 503
    assert "未能自动撤销" in res_b.json()["detail"]
    with db_session() as db:
        c_row_b = db.scalar(select(RegistrationCode).where(RegistrationCode.code == code_unconfirmed))
        assert c_row_b is not None and c_row_b.used_count == 1


def test_m1_xlsx_password_stored_as_literal_string_and_formula_sanitization(
    auth_client: TestClient, create_sample_org
):
    org = create_sample_org("Audit M1 Org")

    # Generated passwords never start with Excel formula triggers
    for _ in range(150):
        pw = generate_strong_password(14)
        assert pw[0] not in ("=", "+", "-", "@")

    # Newline / whitespace prefixed formula strings are neutralized
    assert sanitize_spreadsheet_cell("\n=CMD()") == "'\n=CMD()"
    assert sanitize_spreadsheet_cell(" \t\n+SUM(A1:A2)") == "' \t\n+SUM(A1:A2)"

    # Custom password starting with '=' exported to XLSX must be string type 's', never formula 'f'
    with db_session() as db:
        task = BatchTask(
            name="XLSX Formula Password Task",
            org_id=org["id"],
            org_name_snapshot=org["name"],
            task_type="batch_reset_password",
            status="completed",
            config_json="{}",
            total_count=1,
            processed_count=1,
            success_count=1,
            fail_count=0,
            concurrency=2,
        )
        db.add(task)
        db.flush()
        db.add(
            BatchTaskItem(
                task_id=task.id,
                seq=1,
                target_upn="user1@contoso.com",
                display_name="=EVIL_NAME()",
                password_enc=cipher.encrypt("=Strong!Pass123"),
                extra_json="{}",
                status="success",
                message="密码重置成功",
            )
        )
        db.commit()
        tid = task.id

    with db_session() as db:
        xlsx_bytes, media_type, _ = export_task_results(db, tid, fmt="xlsx", sensitive=True)
    assert "spreadsheetml" in media_type

    wb = load_workbook(io.BytesIO(xlsx_bytes), data_only=False)
    ws = wb.active
    assert ws["C2"].value == "'=EVIL_NAME()"
    assert ws["F2"].data_type == "s"
    assert ws["F2"].value == "=Strong!Pass123"


def test_m2_create_user_local_part_validation_and_raw_license_ref_encoding(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org("Audit M2 Org")

    async def fake_get_all_pages(creds, path, params=None):
        if path == "/domains":
            return [{"id": "contoso.com", "isVerified": True, "isDefault": True, "isInitial": False}]
        return []

    monkeypatch.setattr(graph_client, "get_all_pages", fake_get_all_pages)

    for bad_local in ("alice@evil.com", "../admin", ".", "...", "two..dots", "bad/slash"):
        resp = auth_client.post(
            f"/api/orgs/{org['id']}/users",
            json={
                "display_name": "Bad Local",
                "local_part": bad_local,
                "domain": "contoso.com",
            },
        )
        assert resp.status_code == 400, f"Expected 400 for local_part={bad_local!r}, got {resp.status_code}"

    # Verify assign_licenses_with_retry properly encodes raw UPNs containing %ab or #EXT#
    captured_paths: List[str] = []

    async def fake_request(creds, method, path, params=None, json_body=None, extra_headers=None, allow_404=False):
        captured_paths.append(path)
        return {}

    monkeypatch.setattr(graph_client, "request", fake_request)
    dummy_creds = GraphCredentials(
        org_id=org["id"],
        tenant_id="11111111-1111-1111-1111-111111111111",
        client_id="22222222-2222-2222-2222-222222222222",
        cloud_env="global",
        client_secret="sec",
    )
    asyncio.run(
        assign_licenses_with_retry(
            dummy_creds,
            "user%ab_guest#EXT#@contoso.onmicrosoft.com",
            add_sku_ids=["sku-1"],
            retry_delays=(),
        )
    )
    assert captured_paths == ["/users/user%25ab_guest%23EXT%23@contoso.onmicrosoft.com/assignLicense"]


def test_m3_shred_guards_running_worker_and_preserves_retryable_failed_passwords(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org("Audit M3 Org")

    with db_session() as db:
        t1 = BatchTask(
            name="Partial Failure CSV Task",
            org_id=org["id"],
            org_name_snapshot=org["name"],
            task_type="batch_create_csv",
            status="completed",
            config_json="{}",
            total_count=2,
            processed_count=2,
            success_count=1,
            fail_count=1,
            concurrency=1,
        )
        db.add(t1)
        db.flush()
        db.add_all(
            [
                BatchTaskItem(
                    task_id=t1.id,
                    seq=1,
                    target_upn="ok.user@contoso.com",
                    display_name="OK User",
                    password_enc=cipher.encrypt("CsvOk#Pass123"),
                    extra_json='{"created_id": "uid-1"}',
                    status="success",
                    message="创建成功",
                ),
                BatchTaskItem(
                    task_id=t1.id,
                    seq=2,
                    target_upn="retry.user@contoso.com",
                    display_name="Retry User",
                    password_enc=cipher.encrypt("CsvRetry#Pass456"),
                    extra_json="{}",
                    status="failed",
                    message="429 Too Many Requests",
                ),
            ]
        )
        db.commit()
        tid = t1.id

    # If worker is still finishing up in background, manual shred must reject with 400
    monkeypatch.setattr(task_engine, "is_running", lambda check_id: check_id == tid)
    busy_res = auth_client.delete(f"/api/tasks/{tid}/credentials")
    assert busy_res.status_code == 400

    # Once worker finishes, claiming with burn_after_reading=True shreds exported ok.user
    # while preserving retry.user's unexported CSV password for retry!
    monkeypatch.setattr(task_engine, "is_running", lambda check_id: False)
    claim_res = auth_client.post(
        f"/api/tasks/{tid}/credentials",
        json={
            "password": "Test-Workspace#18",
            "fmt": "txt",
            "separator": " ---- ",
            "burn_after_reading": True,
        },
    )
    assert claim_res.status_code == 200
    assert "ok.user@contoso.com ---- CsvOk#Pass123" in claim_res.text
    assert "retry.user@contoso.com" not in claim_res.text

    with db_session() as db:
        items = list(
            db.scalars(select(BatchTaskItem).where(BatchTaskItem.task_id == tid).order_by(BatchTaskItem.seq)).all()
        )
        assert items[0].password_enc is None
        assert items[1].password_enc is not None
        assert cipher.decrypt(items[1].password_enc) == "CsvRetry#Pass456"

    # Manual shred wipes ALL passwords; retrying a unified-password task after manual shred must error clearly
    with db_session() as db:
        t2 = create_batch_task(
            db,
            org_id=org["id"],
            name="Unified Reset Task",
            task_type="batch_reset_password",
            config={"password_rule": "same", "custom_password": "Unified#Password99"},
            prebuilt_items=[{"target_upn": "u1@contoso.com"}],
        )
        t2.status = "failed"
        t2.fail_count = 1
        t2.processed_count = 1
        item = db.scalar(select(BatchTaskItem).where(BatchTaskItem.task_id == t2.id))
        assert item is not None
        item.status = "failed"
        db.commit()
        tid2 = t2.id

    assert auth_client.delete(f"/api/tasks/{tid2}/credentials").status_code == 200
    retry_res = auth_client.post(f"/api/tasks/{tid2}/retry-failed")
    assert retry_res.status_code == 400
    assert "统一密码已被擦除" in retry_res.json()["detail"]


def test_m4_quick_batch_disable_guards_high_privilege_admins(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org("Audit M4 Org")
    org_cache.set(
        f"{org['id']}:role_assignments",
        (
            {
                "ga-uid-1": [{"id": "role-ga", "display_name": "Global Administrator"}],
            },
            {},
        ),
        ttl_seconds=600.0,
    )

    async def fake_batch_request(creds, requests_spec, chunk_size=20, max_concurrency=3):
        return {spec["id"]: (204, None) for spec in requests_spec}

    monkeypatch.setattr(graph_client, "batch_request", fake_batch_request)

    blocked = auth_client.post(
        f"/api/orgs/{org['id']}/users/quick-batch",
        json={"user_ids": ["ga-uid-1"], "action": "disable", "allow_privileged": False},
    )
    assert blocked.status_code == 400
    assert "特权角色" in blocked.json()["detail"]

    allowed = auth_client.post(
        f"/api/orgs/{org['id']}/users/quick-batch",
        json={"user_ids": ["ga-uid-1"], "action": "disable", "allow_privileged": True},
    )
    assert allowed.status_code == 200
    assert allowed.json()["success"] == 1


def test_m5_csrf_requires_x_requested_with_and_blocks_forged_forwarded_host(temp_env):
    # Raw TestClient without default X-Requested-With header
    with TestClient(app) as raw_client:
        login = raw_client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "admin"},
            headers={"X-Requested-With": "XMLHttpRequest"},
        )
        assert login.status_code == 200

        # Cookie-authenticated state-changing request without X-Requested-With must be rejected (403)
        no_xrw = raw_client.post("/api/auth/logout")
        assert no_xrw.status_code == 403
        assert "缺少安全请求头" in no_xrw.json()["detail"]

        # Direct external Host + forged X-Forwarded-Host must NOT allow cross-origin write
        forged_fwd = raw_client.post(
            "/api/auth/logout",
            headers={
                "Host": "m365.mycorp.com:5000",
                "X-Forwarded-Host": "evil.attacker.com",
                "Origin": "https://evil.attacker.com",
                "X-Requested-With": "XMLHttpRequest",
            },
        )
        assert forged_fwd.status_code == 403

        # Local reverse proxy upstream Host (127.0.0.1:5000) + X-Forwarded-Host matching Origin succeeds
        valid_proxy = raw_client.post(
            "/api/auth/logout",
            headers={
                "Host": "127.0.0.1:5000",
                "X-Forwarded-Host": "m365.mycorp.com",
                "Origin": "https://m365.mycorp.com",
                "X-Requested-With": "XMLHttpRequest",
            },
        )
        assert valid_proxy.status_code == 200


def test_l1_l2_init_db_new_builtin_skus_codes_export_fmt_and_rule_validation(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    # L1: Removing a built-in SKU from an existing DB and re-running init_db() re-inserts it
    # while leaving custom overrides untouched.
    with db_session() as db:
        first_builtin = db.scalar(select(SkuMapping).where(SkuMapping.is_custom.is_(False)).limit(1))
        assert first_builtin is not None
        deleted_part = first_builtin.sku_part_number
        db.delete(first_builtin)

        custom_sku = db.scalar(
            select(SkuMapping).where(
                SkuMapping.is_custom.is_(False), SkuMapping.sku_part_number != deleted_part
            ).limit(1)
        )
        assert custom_sku is not None
        custom_part = custom_sku.sku_part_number
        custom_sku.product_name = "My Custom Enterprise Override"
        custom_sku.is_custom = True
        db.commit()

    init_db()

    with db_session() as db:
        restored = db.get(SkuMapping, deleted_part)
        assert restored is not None and restored.is_custom is False
        preserved = db.get(SkuMapping, custom_part)
        assert preserved is not None and preserved.is_custom is True
        assert preserved.product_name == "My Custom Enterprise Override"

    # L2a: Self-register codes export accepts both ?fmt=txt and ?format=txt
    org = create_sample_org("Audit L2 Org")

    async def fake_get_all_pages(creds, path, params=None):
        if path == "/domains":
            return [{"id": "contoso.com", "isVerified": True, "isDefault": True, "isInitial": False}]
        return []

    monkeypatch.setattr(graph_client, "get_all_pages", fake_get_all_pages)
    camp = auth_client.post(
        "/api/self-register/campaigns",
        json={
            "name": "L2 Export",
            "slug": "l2-export",
            "org_id": org["id"],
            "allowed_domains": ["contoso.com"],
            "default_domain": "contoso.com",
        },
    ).json()
    auth_client.post(
        f"/api/self-register/campaigns/{camp['id']}/codes/shared",
        json={"code": "VIP-2026"},
    )
    txt_via_fmt = auth_client.get(f"/api/self-register/campaigns/{camp['id']}/codes/export?fmt=txt")
    assert txt_via_fmt.status_code == 200
    assert txt_via_fmt.headers["content-type"].startswith("text/plain")
    assert txt_via_fmt.text.strip() == "VIP-2026"

    # L2b: batch_create_rule validates prefix_type/suffix_type/prefix_value and normalizes 'digits'
    bad_prefix = auth_client.post(
        "/api/tasks",
        json={
            "name": "Bad Custom Prefix",
            "org_id": org["id"],
            "task_type": "batch_create_rule",
            "config": {
                "domain": "contoso.com",
                "total_count": 2,
                "prefix_type": "custom",
                "prefix_value": "...",
                "suffix_type": "sequential",
            },
        },
    )
    assert bad_prefix.status_code == 400

    digits_alias = auth_client.post(
        "/api/tasks",
        json={
            "name": "Digits Alias Rule",
            "org_id": org["id"],
            "task_type": "batch_create_rule",
            "config": {
                "domain": "contoso.com",
                "total_count": 2,
                "prefix_type": "custom",
                "prefix_value": "stu",
                "suffix_type": "digits",
            },
        },
    )
    assert digits_alias.status_code == 200
    assert digits_alias.json()["config"]["suffix_type"] == "random_digits"


def test_r2_deferred_burn_exported_only_and_update_user_revoke_graceful_degradation(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org("Audit R2 Org")

    # R2-L1: DELETE /credentials?exported_only=true preserves retryable failed item passwords,
    # and POST /credentials with burn_after_reading=True rejects while worker is winding down.
    with db_session() as db:
        t = BatchTask(
            name="R2 Partial CSV Task",
            org_id=org["id"],
            org_name_snapshot=org["name"],
            task_type="batch_create_csv",
            status="cancelled",
            config_json="{}",
            total_count=2,
            processed_count=2,
            success_count=1,
            fail_count=1,
            concurrency=1,
        )
        db.add(t)
        db.flush()
        db.add_all(
            [
                BatchTaskItem(
                    task_id=t.id,
                    seq=1,
                    target_upn="done@contoso.com",
                    display_name="Done",
                    password_enc=cipher.encrypt("Done#Pass111"),
                    extra_json='{"created_id": "uid-done"}',
                    status="success",
                    message="ok",
                ),
                BatchTaskItem(
                    task_id=t.id,
                    seq=2,
                    target_upn="failed@contoso.com",
                    display_name="Failed",
                    password_enc=cipher.encrypt("Failed#Pass222"),
                    extra_json="{}",
                    status="failed",
                    message="timeout",
                ),
            ]
        )
        db.commit()
        tid = t.id

    monkeypatch.setattr(task_engine, "is_running", lambda check_id: check_id == tid)
    wind_down_claim = auth_client.post(
        f"/api/tasks/{tid}/credentials",
        json={"password": "Test-Workspace#18", "fmt": "txt", "burn_after_reading": True},
    )
    assert wind_down_claim.status_code == 400
    assert "正在收尾" in wind_down_claim.json()["detail"]

    monkeypatch.setattr(task_engine, "is_running", lambda check_id: False)
    exp_shred = auth_client.delete(f"/api/tasks/{tid}/credentials?exported_only=true")
    assert exp_shred.status_code == 200
    assert exp_shred.json()["shredded"] == 1
    with db_session() as db:
        rows = list(db.scalars(select(BatchTaskItem).where(BatchTaskItem.task_id == tid).order_by(BatchTaskItem.seq)).all())
        assert rows[0].password_enc is None
        assert rows[1].password_enc is not None
        assert cipher.decrypt(rows[1].password_enc) == "Failed#Pass222"

    # R2-L2: When PATCH /users/{uid} succeeds (changing password/status) and revokeSignInSessions fails,
    # PATCH endpoint returns 200 with sessions_revoked=False and revoke_warning so UI never loses the new password.
    async def fake_request(creds, method, path, params=None, json_body=None, extra_headers=None, allow_404=False):
        if method == "PATCH" and path == "/users/u-reset-1":
            return None
        if method == "POST" and path == "/users/u-reset-1/revokeSignInSessions":
            raise GraphAPIError("Transient Graph 503 on revokeSignInSessions", status_code=503)
        return {}

    monkeypatch.setattr(graph_client, "request", fake_request)
    patch_res = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u-reset-1",
        json={
            "new_password": "NewUser#Pass2026",
            "force_change_password": False,
            "revoke_sessions": True,
            "target_upn": "u1@contoso.com",
        },
    )
    assert patch_res.status_code == 200, patch_res.text
    body = patch_res.json()
    assert body["updated"] is True
    assert body["sessions_revoked"] is False
    assert "503" in body.get("revoke_warning", "")

