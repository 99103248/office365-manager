"""Tests for M365 multi-tenant defensive upgrades:
1. X.509 Certificate Authentication (RFC 7523 RS256 client_assertion) & lifecycle
2. Native Least-Privilege Safe Mode vs Full Admin Mode & role-management gating
3. Gentle Rate Mode defaults, settings validation, and cancel-aware jitter pacing
"""
import asyncio
import base64
import hashlib
import json
import time
import urllib.parse
from typing import Any, Dict, List

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from app.core.security import cipher
from app.db.database import db_session
from app.db.models import Organization
from app.services.graph_client import GraphAPIError, GraphClient, GraphCredentials, graph_client
from app.services.task_engine import task_engine


def _make_fake_jwt(roles: List[str], oid: str = "sp-fake-oid-1") -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(json.dumps({"roles": roles, "oid": oid}).encode()).rstrip(b"=").decode()
    return f"{header}.{payload}.sig"


def test_certificate_generation_org_lifecycle_and_public_cer_download(auth_client):
    # 1. Generate self-signed RSA-2048 X.509 certificate pair via API
    gen_res = auth_client.post(
        "/api/orgs/generate-certificate",
        json={"common_name": "Dev-Sandbox-Guard", "validity_days": 365},
    )
    assert gen_res.status_code == 200, gen_res.text
    bundle = gen_res.json()
    assert "-----BEGIN CERTIFICATE-----" in bundle["cert_pem"]
    assert "-----BEGIN PRIVATE KEY-----" in bundle["private_key_pem"]
    assert len(bundle["thumbprint"]) == 40
    assert bundle["expires_at"] is not None

    # 2. Reject mismatched certificate and private key
    gen_other = auth_client.post("/api/orgs/generate-certificate", json={"validity_days": 365}).json()
    bad_res = auth_client.post(
        "/api/orgs",
        json={
            "name": "Mismatched Cert Org",
            "cloud_env": "global",
            "tenant_id": "11111111-1111-1111-1111-111111111111",
            "client_id": "22222222-2222-2222-2222-222222222222",
            "auth_type": "certificate",
            "cert_pem": bundle["cert_pem"],
            "cert_private_key": gen_other["private_key_pem"],
        },
    )
    assert bad_res.status_code == 400
    assert "不匹配" in bad_res.json()["detail"]

    # 3. Create certificate-authenticated organization
    create_res = auth_client.post(
        "/api/orgs",
        json={
            "name": "EDU Cert Tenant",
            "cloud_env": "global",
            "tenant_id": "11111111-1111-1111-1111-111111111111",
            "client_id": "22222222-2222-2222-2222-222222222222",
            "auth_type": "certificate",
            "cert_pem": bundle["cert_pem"],
            "cert_private_key": bundle["private_key_pem"],
            "notes": "EDU A1P Certificate Auth",
        },
    )
    assert create_res.status_code == 200, create_res.text
    org_data = create_res.json()
    assert org_data["auth_type"] == "certificate"
    assert org_data["has_certificate"] is True
    assert org_data["cert_thumbprint"] == bundle["thumbprint"]
    # API response must never leak private key or encrypted blob
    serialized_str = json.dumps(org_data)
    assert "BEGIN PRIVATE KEY" not in serialized_str
    assert "cert_private_key" not in org_data
    assert "client_secret" not in org_data

    # 4. Verify private key is encrypted at rest in SQLite via Fernet
    with db_session() as db:
        row = db.get(Organization, org_data["id"])
        assert row is not None
        assert row.auth_type == "certificate"
        assert row.cert_private_key_enc is not None
        assert "BEGIN PRIVATE KEY" not in row.cert_private_key_enc
        decrypted_key = cipher.decrypt(row.cert_private_key_enc)
        assert "-----BEGIN PRIVATE KEY-----" in decrypted_key

    # 5. Download public .cer file for uploading to Entra ID
    cer_res = auth_client.get(f"/api/orgs/{org_data['id']}/certificate.cer")
    assert cer_res.status_code == 200
    assert cer_res.headers["content-type"].startswith("application/x-x509-ca-cert")
    cer_text = cer_res.content.decode("utf-8")
    assert "-----BEGIN CERTIFICATE-----" in cer_text
    assert "PRIVATE KEY" not in cer_text


def test_graph_client_certificate_client_assertion_rs256_verification(auth_client):
    bundle = auth_client.post(
        "/api/orgs/generate-certificate",
        json={"common_name": "GraphAssertionTest", "validity_days": 365},
    ).json()

    captured_forms: List[Dict[str, str]] = []
    captured_urls: List[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_urls.append(str(request.url))
        parsed = dict(urllib.parse.parse_qsl(request.content.decode("utf-8")))
        captured_forms.append(parsed)
        return httpx.Response(200, json={"access_token": "cert-issued-access-token", "expires_in": 3600})

    async def _run() -> None:
        local_gc = GraphClient()
        local_gc._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        try:
            creds = GraphCredentials(
                org_id="org-cert-1",
                tenant_id="11111111-1111-1111-1111-111111111111",
                client_id="22222222-2222-2222-2222-222222222222",
                cloud_env="china",
                auth_type="certificate",
                cert_pem=bundle["cert_pem"],
                cert_private_key=bundle["private_key_pem"],
                cert_thumbprint=bundle["thumbprint"],
            )
            token = await local_gc.get_access_token(creds)
            assert token == "cert-issued-access-token"
            # Cached peek should return without network hit
            assert local_gc.peek_cached_token(creds) == "cert-issued-access-token"
        finally:
            await local_gc.close()

    asyncio.run(_run())

    assert len(captured_forms) == 1
    form = captured_forms[0]
    assert "login.chinacloudapi.cn" in captured_urls[0]
    assert form["grant_type"] == "client_credentials"
    assert form["client_id"] == "22222222-2222-2222-2222-222222222222"
    assert form["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    assert "client_secret" not in form

    assertion = form["client_assertion"]
    h_b64, p_b64, s_b64 = assertion.split(".")
    header = json.loads(base64.urlsafe_b64decode(h_b64 + "=" * (-len(h_b64) % 4)))
    claims = json.loads(base64.urlsafe_b64decode(p_b64 + "=" * (-len(p_b64) % 4)))
    sig_bytes = base64.urlsafe_b64decode(s_b64 + "=" * (-len(s_b64) % 4))

    cert_obj = x509.load_pem_x509_certificate(bundle["cert_pem"].encode("utf-8"))
    der = cert_obj.public_bytes(serialization.Encoding.DER)
    expected_x5t = base64.urlsafe_b64encode(hashlib.sha1(der).digest()).rstrip(b"=").decode("ascii")
    expected_x5t_s256 = base64.urlsafe_b64encode(hashlib.sha256(der).digest()).rstrip(b"=").decode("ascii")

    assert header["alg"] == "RS256"
    assert header["typ"] == "JWT"
    assert header["x5t"] == expected_x5t
    assert header["x5t#S256"] == expected_x5t_s256

    assert claims["iss"] == "22222222-2222-2222-2222-222222222222"
    assert claims["sub"] == "22222222-2222-2222-2222-222222222222"
    assert claims["aud"] == captured_urls[0]
    assert claims["exp"] > claims["nbf"]
    assert len(claims["jti"]) >= 16

    # Cryptographically verify RS256 signature with the public X.509 certificate
    cert_obj.public_key().verify(
        sig_bytes,
        f"{h_b64}.{p_b64}".encode("ascii"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )


def test_certificate_org_masked_and_authenticated_export_reimport(auth_client):
    bundle = auth_client.post("/api/orgs/generate-certificate", json={"validity_days": 180}).json()
    created = auth_client.post(
        "/api/orgs",
        json={
            "name": "Dev Sandbox Backup Test",
            "cloud_env": "global",
            "tenant_id": "33333333-3333-3333-3333-333333333333",
            "client_id": "44444444-4444-4444-4444-444444444444",
            "auth_type": "certificate",
            "cert_pem": bundle["cert_pem"],
            "cert_private_key": bundle["private_key_pem"],
        },
    ).json()

    # Masked JSON export must scrub cert_private_key
    masked_res = auth_client.post("/api/orgs/export", json={"fmt": "json", "include_secrets": False})
    assert masked_res.status_code == 200
    masked_items = json.loads(masked_res.content.decode("utf-8"))
    assert masked_items[0]["auth_type"] == "certificate"
    assert masked_items[0]["cert_private_key"] == "********"

    # Full authenticated JSON + CSV export
    full_json_res = auth_client.post(
        "/api/orgs/export",
        json={"fmt": "json", "include_secrets": True, "password": "Test-Workspace#18"},
    )
    assert full_json_res.status_code == 200
    full_csv_res = auth_client.post(
        "/api/orgs/export",
        json={"fmt": "csv", "include_secrets": True, "password": "Test-Workspace#18"},
    )
    assert full_csv_res.status_code == 200

    # Delete original org
    assert auth_client.delete(f"/api/orgs/{created['id']}").status_code == 200

    # Importing masked backup must reject placeholder private key
    imp_masked = auth_client.post(
        "/api/orgs/import",
        files={"file": ("masked.json", masked_res.content, "application/json")},
    )
    assert imp_masked.status_code == 200
    assert imp_masked.json()["added"] == 0
    assert any("脱敏" in e for e in imp_masked.json()["errors"])

    # Importing authenticated CSV backup restores the certificate org losslessly
    imp_full = auth_client.post(
        "/api/orgs/import",
        files={"file": ("full.csv", full_csv_res.content, "text/csv")},
    )
    assert imp_full.status_code == 200
    assert imp_full.json()["added"] == 1
    assert imp_full.json()["errors"] == []

    orgs_after = auth_client.get("/api/orgs").json()
    assert len(orgs_after) == 1
    assert orgs_after[0]["auth_type"] == "certificate"
    assert orgs_after[0]["cert_thumbprint"] == bundle["thumbprint"]
    assert orgs_after[0]["has_certificate"] is True


def test_least_privilege_safe_mode_vs_full_admin_and_role_gating(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org(name="Least Privilege EDU Org")
    org_id = org["id"]

    least_priv_roles = [
        "User.ReadWrite.All",
        "User.DeleteRestore.All",
        "Directory.Read.All",
        "RoleManagement.Read.Directory",
        "Organization.Read.All",
        "Domain.Read.All",
    ]
    fake_lp_token = _make_fake_jwt(least_priv_roles)

    async def fake_get_token(creds, force_refresh=False):
        graph_client._token_cache[graph_client._cache_key(creds)] = (fake_lp_token, time.monotonic() + 3600)
        return fake_lp_token

    calls: List[str] = []

    async def fake_request(creds, method, endpoint, params=None, **kwargs):
        calls.append(f"{method} {endpoint}")
        if endpoint == "/organization":
            return {"value": [{"id": "t-edu", "displayName": "EDU Safe Tenant", "countryLetterCode": "HK"}]}
        if endpoint == "/servicePrincipals":
            return {"value": [{"id": "sp-edu-1"}]}
        if endpoint == "/applications":
            return {"value": []}
        if endpoint == "/users/$count":
            return "42"
        if endpoint == "/roleManagement/directory/roleAssignments" and method == "POST":
            from app.services.graph_client import GraphAPIError

            raise GraphAPIError(
                "Insufficient privileges to complete the operation.",
                status_code=403,
                error_code="Authorization_RequestDenied",
            )
        if endpoint == "/roleManagement/directory/roleAssignments" and method == "GET":
            return {"value": []}
        return {"value": []}

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        calls.append(f"PAGES {endpoint}")
        if endpoint == "/servicePrincipals":
            return [{"id": "sp-edu-1"}]
        if endpoint == "/roleManagement/directory/roleAssignments":
            # Only User Administrator granted (NO Privileged Role Administrator / Global Administrator)
            return [{"roleDefinition": {"displayName": "User Administrator"}}]
        if endpoint == "/domains":
            return [{"id": "edu.example.org", "isVerified": True, "isDefault": True, "isInitial": False}]
        if endpoint == "/subscribedSkus":
            return [
                {
                    "skuId": "sku-a1",
                    "skuPartNumber": "STANDARDWOFFPACK_STUDENT",
                    "capabilityStatus": "Enabled",
                    "consumedUnits": 10,
                    "prepaidUnits": {"enabled": 1000, "warning": 0, "suspended": 0},
                }
            ]
        if endpoint == "/directoryRoles":
            return [{"id": "r-ua", "roleTemplateId": "fe930be7-5e62-47db-91af-98c3a49a38b1", "displayName": "User Administrator"}]
        return []

    monkeypatch.setattr(graph_client, "get_access_token", fake_get_token)
    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    # 1. Check permissions -> recognized as full least_privilege!
    perm_res = auth_client.post(f"/api/orgs/{org_id}/check-permissions")
    assert perm_res.status_code == 200, perm_res.text
    pdata = perm_res.json()
    assert pdata["ok"] is True
    assert pdata["fully_authorized"] is True
    assert pdata["status"] == "full"
    assert pdata["privilege_mode"] == "least_privilege"
    assert pdata["can_manage_roles"] is False
    assert pdata["missing_required"] == []

    # 2. Warm summary, then call /meta -> must return can_manage_roles=False with 0 extra Graph API calls
    assert auth_client.get(f"/api/orgs/{org_id}/summary").status_code == 200
    calls_before_meta = len(calls)
    meta_res = auth_client.get(f"/api/orgs/{org_id}/meta")
    assert meta_res.status_code == 200
    assert meta_res.json()["can_manage_roles"] is False
    assert len(calls) == calls_before_meta

    # 3. Dashboard reflects least_priv_count
    dash = auth_client.get("/api/dashboard").json()
    assert dash["org_stats"]["least_priv_count"] >= 1

    # 4. Attempting role mutation under least-privilege returns friendly explanation
    role_mut = auth_client.put(
        f"/api/orgs/{org_id}/users/11111111-2222-3333-4444-555555555555/roles",
        json={"role_definition_ids": ["fe930be7-5e62-47db-91af-98c3a49a38b1"]},
    )
    assert role_mut.status_code == 400
    assert "最小权限安全模式" in role_mut.json()["detail"]
    assert "RoleManagement.ReadWrite.Directory" in role_mut.json()["detail"]

    # 5. Legacy high-privilege permissions remain backwards-compatible as full_admin
    fake_full_token = _make_fake_jwt(
        [
            "User.ReadWrite.All",
            "Directory.ReadWrite.All",
            "RoleManagement.ReadWrite.Directory",
            "Organization.Read.All",
            "Domain.Read.All",
        ]
    )

    async def fake_get_full_token(creds, force_refresh=False):
        graph_client._token_cache[graph_client._cache_key(creds)] = (fake_full_token, time.monotonic() + 3600)
        return fake_full_token

    monkeypatch.setattr(graph_client, "get_access_token", fake_get_full_token)
    full_perm = auth_client.post(f"/api/orgs/{org_id}/check-permissions").json()
    assert full_perm["fully_authorized"] is True
    assert full_perm["privilege_mode"] == "full_admin"
    assert full_perm["can_manage_roles"] is True
    delete_restore_item = next(p for p in full_perm["app_permissions"] if p["name"] == "User.DeleteRestore.All")
    assert delete_restore_item["granted"] is True
    assert delete_restore_item["matched_permission"] == "Directory.ReadWrite.All"


def test_gentle_rate_mode_defaults_live_update_and_cancel_aware_pacing(auth_client, create_sample_org, monkeypatch):
    # 1. Verify gentle defaults in system settings
    s_res = auth_client.get("/api/settings")
    assert s_res.status_code == 200
    settings_map = s_res.json()
    assert settings_map["default_concurrency"] == "2"
    assert settings_map["default_task_delay_ms"] == "600"

    # 2. Bounds validation on default_task_delay_ms (0..15000)
    assert (
        auth_client.put("/api/settings", json={"settings": {"default_task_delay_ms": "20000"}}).status_code == 400
    )
    assert (
        auth_client.put("/api/settings", json={"settings": {"default_task_delay_ms": "-10"}}).status_code == 400
    )
    assert (
        auth_client.put("/api/settings", json={"settings": {"default_task_delay_ms": "750"}}).status_code == 200
    )

    # 3. Create pending batch task -> defaults to concurrency=2 and supports live interval updates
    org = create_sample_org(name="Paced Dev Org")
    t_res = auth_client.post(
        "/api/tasks",
        json={
            "name": "Gentle Enable Task",
            "org_id": org["id"],
            "task_type": "batch_status",
            "config": {"account_enabled": True, "request_interval_ms": 120},
            "upn_text": "u1@dev.example.com\nu2@dev.example.com\nu3@dev.example.com",
            "auto_start": False,
        },
    )
    assert t_res.status_code == 200, t_res.text
    task_obj = t_res.json()
    assert task_obj["concurrency"] == 2
    assert task_obj["request_interval_ms"] == 120
    assert task_obj["config"]["request_interval_ms"] == 120

    upd_res = auth_client.put(
        f"/api/tasks/{task_obj['id']}",
        json={"concurrency": 1, "request_interval_ms": 110},
    )
    assert upd_res.status_code == 200, upd_res.text
    assert upd_res.json()["concurrency"] == 1
    assert upd_res.json()["request_interval_ms"] == 110

    # 4. Run the 3-item task with concurrency=1 and request_interval_ms=110 -> verify gentle pacing sleep occurs
    async def fake_request(creds, method, endpoint, **kwargs):
        return {}

    monkeypatch.setattr(graph_client, "request", fake_request)

    t0 = time.monotonic()
    start_res = auth_client.post(f"/api/tasks/{task_obj['id']}/start")
    assert start_res.status_code == 200

    # Poll task completion inside TestClient
    final_task: Dict[str, Any] = {}
    for _ in range(60):
        final_task = auth_client.get(f"/api/tasks/{task_obj['id']}").json()
        if final_task["status"] in ("completed", "failed", "cancelled"):
            break
        time.sleep(0.03)

    elapsed = time.monotonic() - t0
    assert final_task["status"] == "completed"
    assert final_task["success_count"] == 3
    # 2 inter-item sleeps at 110ms * (1 - 0.30 min jitter) = >= ~0.14s minimum
    assert elapsed >= 0.14

    # 5. Verify _paced_sleep wakes up immediately when cancel_event is triggered
    async def _check_cancel_wakeup() -> float:
        ev = asyncio.Event()
        t_start = time.monotonic()

        async def _trigger():
            await asyncio.sleep(0.03)
            ev.set()

        asyncio.create_task(_trigger())
        await task_engine._paced_sleep(ev, 5000)
        return time.monotonic() - t_start

    wake_elapsed = asyncio.run(_check_cancel_wakeup())
    assert wake_elapsed < 0.3


def test_bootstrap_multi_orgs_script_end_to_end_and_ps51_pkcs1_compat(auth_client, tmp_path):
    import os
    import stat
    import subprocess
    from pathlib import Path
    from app.core.security import build_client_assertion_jwt, generate_self_signed_certificate

    repo_root = Path(__file__).resolve().parent.parent.parent
    script_path = repo_root / "scripts" / "bootstrap-multi-orgs.sh"
    assert script_path.exists()

    # Create a mocked `az` CLI executable to simulate 2 consecutive global tenants (Global + 21Vianet China)
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    state_file = tmp_path / "az_state.json"
    state_file.write_text(json.dumps({"login_count": 0, "az_dirs": [], "app_posts": [], "role_grants": []}), encoding="utf-8")

    fake_az = fake_bin / "az"
    fake_az.write_text(
        f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

state_path = Path({str(state_file)!r})
state = json.loads(state_path.read_text(encoding="utf-8"))
args = sys.argv[1:]

if args[:2] == ["cloud", "set"]:
    sys.exit(0)
if args[:1] == ["logout"]:
    sys.exit(0)
if args[:1] == ["login"]:
    state["login_count"] += 1
    state["az_dirs"].append(os.environ.get("AZURE_CONFIG_DIR", ""))
    state_path.write_text(json.dumps(state), encoding="utf-8")
    sys.exit(0)

if args[:1] == ["rest"]:
    method = args[args.index("--method") + 1]
    url = args[args.index("--url") + 1]
    body = None
    if "--body" in args:
        b_arg = args[args.index("--body") + 1]
        if b_arg.startswith("@"):
            body = json.loads(Path(b_arg[1:]).read_text(encoding="utf-8"))
        else:
            body = json.loads(b_arg)

    round_no = state["login_count"]
    if "/organization" in url:
        if round_no == 1:
            print(json.dumps({{"value": [{{"id": "55555555-5555-5555-5555-555555555555", "displayName": "Contoso Dev", "verifiedDomains": [{{"name": "contosodev.onmicrosoft.com", "isDefault": True}}]}}]}}))
        else:
            print(json.dumps({{"value": [{{"id": "77777777-7777-7777-7777-777777777777", "displayName": "Edu China", "verifiedDomains": [{{"name": "educhina.partner.onmschina.cn", "isDefault": True}}]}}]}}))
        sys.exit(0)

    if "/servicePrincipals" in url and "00000003-0000-0000-c000-000000000000" in url:
        roles = [
            {{"id": f"00000000-0000-0000-0000-00000000000{{i}}", "value": name, "allowedMemberTypes": ["Application"]}}
            for i, name in enumerate([
                "User.ReadWrite.All",
                "User.DeleteRestore.All",
                "Directory.Read.All",
                "RoleManagement.Read.Directory",
                "Organization.Read.All",
                "Domain.Read.All",
                "RoleManagement.ReadWrite.Directory",
                "Directory.ReadWrite.All",
            ], start=1)
        ]
        print(json.dumps({{"value": [{{"id": "graph-sp-obj-id", "appId": "00000003-0000-0000-c000-000000000000", "appRoles": roles}}]}}))
        sys.exit(0)

    if "/applications" in url and method == "GET":
        print(json.dumps({{"value": []}}))
        sys.exit(0)

    if "/applications" in url and method == "POST":
        state["app_posts"].append(body)
        state_path.write_text(json.dumps(state), encoding="utf-8")
        cid = "66666666-6666-6666-6666-666666666666" if round_no == 1 else "88888888-8888-8888-8888-888888888888"
        print(json.dumps({{"id": f"app-obj-{{round_no}}", "appId": cid}}))
        sys.exit(0)

    if url.endswith("/servicePrincipals") and method == "POST":
        print(json.dumps({{"id": f"sp-obj-{{round_no}}"}}))
        sys.exit(0)

    if "/servicePrincipals?" in url and method == "GET":
        print(json.dumps({{"value": []}}))
        sys.exit(0)

    if "/appRoleAssignments" in url and method == "GET":
        print(json.dumps({{"value": []}}))
        sys.exit(0)

    if "/appRoleAssignments" in url and method == "POST":
        state["role_grants"].append(body["appRoleId"])
        state_path.write_text(json.dumps(state), encoding="utf-8")
        print(json.dumps({{"id": "grant-ok"}}))
        sys.exit(0)

    if "/roleDefinitions" in url:
        print(json.dumps({{"value": [{{"id": "fe930be7-5e62-47db-91af-98c3a49a38b1", "displayName": "User Administrator"}}]}}))
        sys.exit(0)

    if "/roleAssignments" in url and method == "GET":
        print(json.dumps({{"value": []}}))
        sys.exit(0)

    if "/roleAssignments" in url and method == "POST":
        print(json.dumps({{"id": "ua-assigned"}}))
        sys.exit(0)

sys.exit(0)
""",
        encoding="utf-8",
    )
    fake_az.chmod(0o755)

    out_json = tmp_path / "o365_orgs_import.json"
    # Interactive stdin sequence for 2 globals:
    # Global 1: cloud="1", name="" (accept suggested), notes="E5 Dev #1", continue="" (Enter)
    # Global 2: cloud="2", name="某高校教育版", notes="A1P", continue="q" (exit)
    user_input = "1\n\nE5 Dev #1\n\n2\n某高校教育版\nA1P\nq\n"

    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
    env["O365_BOOTSTRAP_AUTH_MODE"] = "az"

    proc = subprocess.run(
        [str(script_path), "--output", str(out_json), "--days", "365"],
        input=user_input,
        text=True,
        capture_output=True,
        env=env,
        check=True,
    )
    assert "本次共处理 2 个全局" in proc.stdout

    # Verify 0600 file mode on output JSON
    mode = stat.S_IMODE(out_json.stat().st_mode)
    assert mode == 0o600

    # Verify isolated AZURE_CONFIG_DIR per round and complete cleanup
    final_state = json.loads(state_file.read_text(encoding="utf-8"))
    assert final_state["login_count"] == 2
    assert len(final_state["az_dirs"]) == 2
    assert final_state["az_dirs"][0] != final_state["az_dirs"][1]
    assert not Path(final_state["az_dirs"][0]).exists()
    assert not Path(final_state["az_dirs"][1]).exists()

    # Verify strictly 6 least-privilege permissions per tenant (no high-privilege ReadWrite roles requested)
    assert len(final_state["app_posts"]) == 2
    for app_body in final_state["app_posts"]:
        req_roles = app_body["requiredResourceAccess"][0]["resourceAccess"]
        assert len(req_roles) == 6
        req_ids = {r["id"] for r in req_roles}
        assert "00000000-0000-0000-0000-000000000007" not in req_ids  # RoleManagement.ReadWrite.Directory excluded
        assert "00000000-0000-0000-0000-000000000008" not in req_ids  # Directory.ReadWrite.All excluded
    assert len(final_state["role_grants"]) == 12  # 6 per tenant

    # Verify distinct per-tenant X.509 certificates and lossless panel import
    exported_records = json.loads(out_json.read_text(encoding="utf-8"))
    assert len(exported_records) == 2
    assert exported_records[0]["cloud_env"] == "global"
    assert exported_records[1]["cloud_env"] == "china"
    assert exported_records[0]["cert_thumbprint"] != exported_records[1]["cert_thumbprint"]

    imp_res = auth_client.post(
        "/api/orgs/import",
        files={"file": ("o365_orgs_import.json", out_json.read_bytes(), "application/json")},
    )
    assert imp_res.status_code == 200, imp_res.text
    assert imp_res.json() == {"added": 2, "errors": [], "names": [r["name"] for r in exported_records]}

    # Also verify Windows PowerShell 5.1 PKCS#1 (-----BEGIN RSA PRIVATE KEY-----) compatibility
    b_ps51 = generate_self_signed_certificate("PS51-Compat", 365)
    priv_obj = serialization.load_pem_private_key(b_ps51["private_key_pem"].encode("utf-8"), password=None)
    pkcs1_pem = priv_obj.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    assert "-----BEGIN RSA PRIVATE KEY-----" in pkcs1_pem

    ps51_json = json.dumps(
        [
            {
                "name": "PS51 PKCS1 Cert Org",
                "cloud_env": "global",
                "tenant_id": "99999999-9999-9999-9999-999999999999",
                "client_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "auth_type": "certificate",
                "cert_pem": b_ps51["cert_pem"],
                "cert_private_key": pkcs1_pem,
            }
        ]
    ).encode("utf-8")
    imp_ps51 = auth_client.post(
        "/api/orgs/import",
        files={"file": ("ps51.json", ps51_json, "application/json")},
    )
    assert imp_ps51.status_code == 200
    assert imp_ps51.json() == {"added": 1, "errors": [], "names": ["PS51 PKCS1 Cert Org"]}
    jwt_token = build_client_assertion_jwt(
        "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "https://login.microsoftonline.com/99999999-9999-9999-9999-999999999999/oauth2/v2.0/token",
        b_ps51["cert_pem"],
        pkcs1_pem,
    )
    assert len(jwt_token.split(".")) == 3


def test_bootstrap_ps1_utf8_bom_and_graph_cli_oauth_scopes():
    from pathlib import Path

    repo_root = Path(__file__).resolve().parent.parent.parent
    ps1_path = repo_root / "scripts" / "bootstrap-multi-orgs.ps1"
    sh_path = repo_root / "scripts" / "bootstrap-multi-orgs.sh"

    ps1_bytes = ps1_path.read_bytes()
    # Windows PowerShell 5.1 strictly requires a 3-byte UTF-8 BOM to avoid CP936 misparsing of Chinese literals
    assert ps1_bytes.startswith(b"\xef\xbb\xbf"), "bootstrap-multi-orgs.ps1 must start with UTF-8 BOM for PowerShell 5.1"

    ps1_text = ps1_bytes.decode("utf-8-sig")
    sh_text = sh_path.read_text(encoding="utf-8")

    # Both scripts must use Microsoft Graph Command Line Tools (14d82eec-...) rather than Azure CLI's 04b07795
    # so AppRoleAssignment.ReadWrite.All and RoleManagement.ReadWrite.Directory delegated scopes are granted
    required_Scopes = [
        "14d82eec-204b-4c2f-b7e8-296a70dab67e",
        "AppRoleAssignment.ReadWrite.All",
        "RoleManagement.ReadWrite.Directory",
        "Application.ReadWrite.All",
        "Organization.Read.All",
        "Directory.Read.All",
    ]
    for token in required_Scopes:
        assert token in ps1_text, f"Missing {token} in bootstrap-multi-orgs.ps1"
        assert token in sh_text, f"Missing {token} in bootstrap-multi-orgs.sh"

    assert "& az " not in ps1_text
    assert "az.cmd" not in ps1_text
    assert ps1_text.count("{") == ps1_text.count("}")
    assert ps1_text.count("(") == ps1_text.count(")")


def test_v2710_certificate_duplicate_tenant_and_active_licenses_in_least_privilege(auth_client, monkeypatch):
    bundle = auth_client.post("/api/orgs/generate-certificate", json={"validity_days": 365}).json()
    org1 = auth_client.post(
        "/api/orgs",
        json={
            "name": "Cert Tenant Primary",
            "cloud_env": "global",
            "tenant_id": "12121212-1212-1212-1212-121212121212",
            "client_id": "34343434-3434-3434-3434-343434343434",
            "auth_type": "certificate",
            "cert_pem": bundle["cert_pem"],
            "cert_private_key": bundle["private_key_pem"],
        },
    )
    assert org1.status_code == 200, org1.text
    org1_id = org1.json()["id"]

    # Same tenant + different client_id returns 409 unless allow_duplicate_tenant=True
    dup_warn = auth_client.post(
        "/api/orgs",
        json={
            "name": "Cert Tenant Secondary App",
            "cloud_env": "global",
            "tenant_id": "12121212-1212-1212-1212-121212121212",
            "client_id": "56565656-5656-5656-5656-565656565656",
            "auth_type": "certificate",
            "cert_pem": bundle["cert_pem"],
            "cert_private_key": bundle["private_key_pem"],
        },
    )
    assert dup_warn.status_code == 409

    dup_confirmed = auth_client.post(
        "/api/orgs",
        json={
            "name": "Cert Tenant Secondary App",
            "cloud_env": "global",
            "tenant_id": "12121212-1212-1212-1212-121212121212",
            "client_id": "56565656-5656-5656-5656-565656565656",
            "auth_type": "certificate",
            "cert_pem": bundle["cert_pem"],
            "cert_private_key": bundle["private_key_pem"],
            "allow_duplicate_tenant": True,
        },
    )
    assert dup_confirmed.status_code == 200

    # Updating org1 notes while passing its own tenant_id in UPPERCASE must NOT trigger a false 409 against org2
    same_case_upd = auth_client.put(
        f"/api/orgs/{org1_id}",
        json={
            "tenant_id": "12121212-1212-1212-1212-121212121212".upper(),
            "notes": "Casing normalization safe update",
        },
    )
    assert same_case_upd.status_code == 200

    # Verify check-permissions returns both least_privilege and active_core_licenses
    lp_token = _make_fake_jwt(
        [
            "User.ReadWrite.All",
            "User.DeleteRestore.All",
            "Directory.Read.All",
            "RoleManagement.Read.Directory",
            "Organization.Read.All",
            "Domain.Read.All",
        ]
    )

    async def fake_get_token(creds, force_refresh=False):
        return lp_token

    async def fake_req(creds, method, endpoint, params=None, **kwargs):
        if endpoint == "/subscribedSkus":
            return {
                "value": [
                    {
                        "skuId": "sku-e5-dev",
                        "skuPartNumber": "DEVELOPERPACK_E5",
                        "capabilityStatus": "Enabled",
                        "consumedUnits": 3,
                        "prepaidUnits": {"enabled": 25, "warning": 0, "suspended": 0},
                    },
                    {
                        "skuId": "sku-free",
                        "skuPartNumber": "FLOW_FREE",
                        "capabilityStatus": "Enabled",
                        "consumedUnits": 1,
                        "prepaidUnits": {"enabled": 10000, "warning": 0, "suspended": 0},
                    },
                ]
            }
        if endpoint == "/servicePrincipals":
            return {"value": [{"id": "sp-cert-1"}]}
        return {"value": []}

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        if endpoint == "/roleManagement/directory/roleAssignments":
            return [{"roleDefinition": {"displayName": "User Administrator"}}]
        return []

    monkeypatch.setattr(graph_client, "get_access_token", fake_get_token)
    monkeypatch.setattr(graph_client, "request", fake_req)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    batch_perm = auth_client.post("/api/orgs/check-permissions-all")
    assert batch_perm.status_code == 200
    bjson = batch_perm.json()
    assert bjson["total"] == 2
    assert bjson["least_privilege"] == 2
    assert bjson["with_active_licenses"] == 2
    assert bjson["results"][0]["active_core_licenses"][0]["sku_part_number"] == "DEVELOPERPACK_E5"
    assert bjson["results"][0]["active_core_licenses"][0]["available"] == 22


def test_long_lived_2099_credential_inventory_issuance_policy_fallback_and_safe_delete(auth_client, create_sample_org, monkeypatch):
    import base64
    import hashlib
    import re
    from app.core.security import cipher
    from app.db.database import db_session
    from app.db.models import Organization

    # 1. Generate 2099 and 2299 certificates directly via /api/orgs/generate-certificate
    cert_2099 = auth_client.post("/api/orgs/generate-certificate", json={"lifetime_preset": "2099"})
    assert cert_2099.status_code == 200, cert_2099.text
    assert cert_2099.json()["expires_at"] == "2099-12-31T23:59:59Z"

    cert_2299 = auth_client.post("/api/orgs/generate-certificate", json={"lifetime_preset": "2299"})
    assert cert_2299.status_code == 200, cert_2299.text
    assert cert_2299.json()["expires_at"] == "2299-12-31T23:59:59Z"

    org = create_sample_org("Long Lived Entra Tenant")
    org_id = org["id"]

    # Mock cloud state for Entra Application
    cloud_state = {
        "enforce_2y_policy": False,
        "password_creds": [
            {
                "keyId": "old-expired-sec",
                "displayName": "ExpiredLegacy",
                "hint": "old",
                "startDateTime": "2023-01-01T00:00:00Z",
                "endDateTime": "2024-01-01T00:00:00Z",
            },
            {
                "keyId": "cur-active-sec",
                "displayName": "InitialPortal24m",
                "hint": "sup",
                "startDateTime": "2026-01-01T00:00:00Z",
                "endDateTime": "2028-01-01T00:00:00Z",
            },
        ],
        "key_creds": [
            {
                "keyId": "old-expired-cert",
                "displayName": "ExpiredCert",
                "type": "AsymmetricX509Cert",
                "customKeyIdentifier": base64.b64encode(bytes.fromhex("11" * 20)).decode("ascii"),
                "startDateTime": "2023-01-01T00:00:00Z",
                "endDateTime": "2024-01-01T00:00:00Z",
            }
        ],
    }

    owned_by_jwt = _make_fake_jwt(
        [
            "User.ReadWrite.All",
            "User.DeleteRestore.All",
            "Directory.Read.All",
            "RoleManagement.Read.Directory",
            "Organization.Read.All",
            "Domain.Read.All",
            "Application.ReadWrite.OwnedBy",
        ],
        oid="sp-self-owner-oid",
    )

    async def fake_get_token(creds, force_refresh=False):
        return owned_by_jwt

    async def fake_req(creds, method, endpoint, params=None, json_body=None, **kwargs):
        if endpoint == "/subscribedSkus":
            return {"value": []}
        if endpoint == "/applications" and method == "GET":
            return {
                "value": [
                    {
                        "id": "app-obj-long-1",
                        "appId": org["client_id"],
                        "displayName": "Office365-Manager-Agent",
                        "passwordCredentials": list(cloud_state["password_creds"]),
                        "keyCredentials": list(cloud_state["key_creds"]),
                    }
                ]
            }
        if endpoint == "/applications/app-obj-long-1/owners" and method == "GET":
            return {"value": [{"id": "sp-self-owner-oid", "appId": org["client_id"]}]}
        if endpoint == "/applications/app-obj-long-1/addPassword" and method == "POST":
            pc = (json_body or {}).get("passwordCredential") or {}
            end_str = pc.get("endDateTime") or ""
            if cloud_state["enforce_2y_policy"] and end_str > "2029-06-01T00:00:00Z":
                raise GraphAPIError("Credential lifetime exceeds defaultAppManagementPolicy maxLifetime P730D", status_code=400)
            new_kid = f"sec-{len(cloud_state['password_creds']) + 1}"
            sec_val = f" graph2099Secret#{len(cloud_state['password_creds']) + 1}".strip()
            entry = {
                "keyId": new_kid,
                "displayName": pc.get("displayName") or "O365Mgr",
                "hint": sec_val[:3],
                "startDateTime": "2026-12-30T00:00:00Z",
                "endDateTime": end_str,
                "secretText": sec_val,
            }
            stored = dict(entry)
            stored.pop("secretText", None)
            cloud_state["password_creds"].append(stored)
            return entry
        if endpoint == "/applications/app-obj-long-1/removePassword" and method == "POST":
            kid = (json_body or {}).get("keyId")
            cloud_state["password_creds"] = [p for p in cloud_state["password_creds"] if p["keyId"] != kid]
            return {}
        if endpoint == "/applications/app-obj-long-1" and method == "PATCH":
            if "keyCredentials" in (json_body or {}):
                incoming = json_body["keyCredentials"]
                normalized = []
                for idx, kc in enumerate(incoming):
                    if "key" in kc and "customKeyIdentifier" not in kc:
                        # Check cert expiry via cryptography
                        from cryptography import x509 as cx509

                        der = base64.b64decode(kc["key"])
                        parsed_cert = cx509.load_der_x509_certificate(der)
                        exp_iso = parsed_cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
                        if cloud_state["enforce_2y_policy"] and exp_iso > "2029-06-01T00:00:00Z":
                            raise GraphAPIError("Asymmetric key lifetime exceeds tenant policy", status_code=400)
                        sha1_b64 = base64.b64encode(hashlib.sha1(der).digest()).decode("ascii")
                        normalized.append(
                            {
                                "keyId": f"cert-kid-{idx + 1}",
                                "displayName": kc.get("displayName") or "Cert",
                                "type": "AsymmetricX509Cert",
                                "customKeyIdentifier": sha1_b64,
                                "startDateTime": "2026-12-30T00:00:00Z",
                                "endDateTime": exp_iso,
                            }
                        )
                    else:
                        normalized.append(kc)
                cloud_state["key_creds"] = normalized
            return {}
        return {"value": []}

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        if endpoint == "/roleManagement/directory/roleAssignments":
            return [{"roleDefinition": {"displayName": "User Administrator"}}]
        return []

    monkeypatch.setattr(graph_client, "get_access_token", fake_get_token)
    monkeypatch.setattr(graph_client, "request", fake_req)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    # 2. Application.ReadWrite.OwnedBy must stay in "least_privilege" while enabling can_manage_own_credentials
    perm_res = auth_client.post(f"/api/orgs/{org_id}/check-permissions")
    assert perm_res.status_code == 200
    assert perm_res.json()["privilege_mode"] == "least_privilege"
    assert perm_res.json()["can_manage_own_credentials"] is True

    # 3. Inspect cloud credentials inventory
    inv_res = auth_client.get(f"/api/orgs/{org_id}/app-credentials")
    assert inv_res.status_code == 200, inv_res.text
    inv = inv_res.json()
    assert inv["can_manage_credentials"] is True
    assert inv["write_permission_mode"] == "owned_by"
    assert len(inv["secrets"]) == 2
    # Active panel secret ("super-secret-value-xyz" starts with "sup") is badged active and protected from accidental delete
    active_sec = next(s for s in inv["secrets"] if s["key_id"] == "cur-active-sec")
    assert active_sec["is_active_in_panel"] is True
    del_active_sec = auth_client.delete(f"/api/orgs/{org_id}/app-credentials/secret/cur-active-sec")
    assert del_active_sec.status_code == 400
    assert "安全保护" in del_active_sec.json()["detail"]

    # 4. Issue 2099-12-31T23:59:59Z secret via addPassword without plaintext reveal + prune expired
    issue_2099 = auth_client.post(
        f"/api/orgs/{org_id}/app-credentials/issue",
        json={
            "credential_type": "secret",
            "lifetime_preset": "2099",
            "display_name": "LongLived2099",
            "auto_apply": True,
            "prune_expired": True,
            "reveal_secret_once": False,
        },
    )
    assert issue_2099.status_code == 200, issue_2099.text
    ijson = issue_2099.json()
    assert ijson["effective_end_date_time"] == "2099-12-31T23:59:59Z"
    assert ijson["policy_fallback_applied"] is False
    assert ijson["token_verified"] is True
    assert ijson["secret_text_once"] is None
    assert all(s["key_id"] != "old-expired-sec" for s in ijson["inventory"]["secrets"])
    with db_session() as db:
        row = db.get(Organization, org_id)
        assert cipher.decrypt(row.client_secret_enc) == "graph2099Secret#3"

    # Now old "cur-active-sec" is no longer active in panel and CAN be safely removed!
    del_old_sec = auth_client.delete(f"/api/orgs/{org_id}/app-credentials/secret/cur-active-sec")
    assert del_old_sec.status_code == 200

    # 5. Password gating on reveal_secret_once=True + appManagementPolicy automatic fallback to 729d
    cloud_state["enforce_2y_policy"] = True
    bad_pw = auth_client.post(
        f"/api/orgs/{org_id}/app-credentials/issue",
        json={
            "credential_type": "secret",
            "lifetime_preset": "2099",
            "reveal_secret_once": True,
            "password": "wrong-password",
        },
    )
    assert bad_pw.status_code == 400

    fb_res = auth_client.post(
        f"/api/orgs/{org_id}/app-credentials/issue",
        json={
            "credential_type": "secret",
            "lifetime_preset": "2099",
            "auto_fallback_policy": True,
            "reveal_secret_once": True,
            "password": "Test-Workspace#18",
        },
    )
    assert fb_res.status_code == 200, fb_res.text
    fb_json = fb_res.json()
    assert fb_json["policy_fallback_applied"] is True
    assert fb_json["effective_end_date_time"].startswith("2028-")
    assert fb_json["secret_text_once"].startswith("graph2099Secret#")

    # 6. Issue 2099 X.509 Certificate and hot-switch panel from secret -> certificate + protect active cert from delete
    cloud_state["enforce_2y_policy"] = False
    cert_rot = auth_client.post(
        f"/api/orgs/{org_id}/app-credentials/issue",
        json={
            "credential_type": "certificate",
            "lifetime_preset": "2099",
            "auto_apply": True,
            "prune_expired": True,
        },
    )
    assert cert_rot.status_code == 200, cert_rot.text
    cjson = cert_rot.json()
    assert cjson["credential_type"] == "certificate"
    assert cjson["effective_end_date_time"] == "2099-12-31T23:59:59Z"
    assert cjson["organization"]["auth_type"] == "certificate"
    active_cert_kid = next(c["key_id"] for c in cjson["inventory"]["certificates"] if c["is_active_in_panel"])
    del_active_cert = auth_client.delete(f"/api/orgs/{org_id}/app-credentials/certificate/{active_cert_kid}")
    assert del_active_cert.status_code == 400
    assert "安全保护" in del_active_cert.json()["detail"]


def test_bootstrap_sh_owned_by_and_2099_secret_mode(tmp_path, auth_client):
    import json
    import os
    import subprocess
    from pathlib import Path

    repo_root = Path(__file__).resolve().parent.parent.parent
    script_path = repo_root / "scripts" / "bootstrap-multi-orgs.sh"
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    state_file = tmp_path / "owned_by_state.json"
    state_file.write_text(json.dumps({"app_posts": [], "pw_posts": [], "owner_posts": [], "grants": []}), encoding="utf-8")

    fake_az = fake_bin / "az"
    fake_az.write_text(
        f"""#!/usr/bin/env python3
import json, sys
from pathlib import Path

state_path = Path({str(state_file)!r})
state = json.loads(state_path.read_text(encoding="utf-8"))
args = sys.argv[1:]

if args[:2] == ["rest", "--resource"] or (args and args[0] == "rest"):
    method = args[args.index("--method") + 1].upper()
    url = args[args.index("--url") + 1]
    body = None
    if "--body" in args:
        b_arg = args[args.index("--body") + 1]
        body = json.loads(Path(b_arg[1:]).read_text(encoding="utf-8") if b_arg.startswith("@") else b_arg)

    if "/organization" in url:
        print(json.dumps({{"value": [{{"id": "abababab-abab-abab-abab-abababababab", "displayName": "LongLived Org", "verifiedDomains": [{{"name": "longlived.onmicrosoft.com", "isDefault": True}}]}}]}}))
        sys.exit(0)
    if "/servicePrincipals" in url and "00000003-0000-0000-c000-000000000000" in url:
        roles = [
            {{"id": f"role-{{i}}", "value": name, "allowedMemberTypes": ["Application"]}}
            for i, name in enumerate([
                "User.ReadWrite.All",
                "User.DeleteRestore.All",
                "Directory.Read.All",
                "RoleManagement.Read.Directory",
                "Organization.Read.All",
                "Domain.Read.All",
                "Application.ReadWrite.OwnedBy",
            ], start=1)
        ]
        print(json.dumps({{"value": [{{"id": "gsp-1", "appId": "00000003-0000-0000-c000-000000000000", "appRoles": roles}}]}}))
        sys.exit(0)
    if "/applications?" in url and method == "GET":
        print(json.dumps({{"value": []}}))
        sys.exit(0)
    if url.endswith("/applications") and method == "POST":
        state["app_posts"].append(body)
        state_path.write_text(json.dumps(state), encoding="utf-8")
        print(json.dumps({{"id": "app-obj-owned-1", "appId": "cdcdcdcd-cdcd-cdcd-cdcd-cdcdcdcdcdcd"}}))
        sys.exit(0)
    if url.endswith("/addPassword") and method == "POST":
        state["pw_posts"].append(body)
        state_path.write_text(json.dumps(state), encoding="utf-8")
        end_dt = body["passwordCredential"]["endDateTime"]
        print(json.dumps({{"keyId": "pw-1", "secretText": "bootstrap-2099-secret-val", "endDateTime": end_dt}}))
        sys.exit(0)
    if "/owners/$ref" in url and method == "POST":
        state["owner_posts"].append(body)
        state_path.write_text(json.dumps(state), encoding="utf-8")
        sys.exit(0)
    if url.endswith("/servicePrincipals") and method == "POST":
        print(json.dumps({{"id": "sp-owned-1"}}))
        sys.exit(0)
    if "/servicePrincipals?" in url and method == "GET":
        print(json.dumps({{"value": []}}))
        sys.exit(0)
    if "/appRoleAssignments" in url and method == "GET":
        print(json.dumps({{"value": []}}))
        sys.exit(0)
    if "/appRoleAssignments" in url and method == "POST":
        state["grants"].append(body["appRoleId"])
        state_path.write_text(json.dumps(state), encoding="utf-8")
        print(json.dumps({{"id": "g-ok"}}))
        sys.exit(0)
    if "/roleDefinitions" in url:
        print(json.dumps({{"value": [{{"id": "ua-id", "displayName": "User Administrator"}}]}}))
        sys.exit(0)
    if "/roleAssignments" in url:
        print(json.dumps({{"value": []}} if method == "GET" else {{"id": "ra-ok"}}))
        sys.exit(0)
sys.exit(0)
""",
        encoding="utf-8",
    )
    fake_az.chmod(0o755)

    out_json = tmp_path / "secret_2099.json"
    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
    env["O365_BOOTSTRAP_AUTH_MODE"] = "az"

    proc = subprocess.run(
        [str(script_path), "--output", str(out_json), "--auth-type", "secret", "--end-date", "2099-12-31"],
        input="1\n\n2099 Secret Mode\nq\n",
        text=True,
        capture_output=True,
        env=env,
        check=True,
    )
    assert "客户端密钥已签发 (到期: 2099-12-31T23:59:59Z)" in proc.stdout
    assert "已绑定服务主体为应用自身 Owner" in proc.stdout

    st = json.loads(state_file.read_text(encoding="utf-8"))
    assert len(st["grants"]) == 7  # 6 required + Application.ReadWrite.OwnedBy
    assert st["pw_posts"][0]["passwordCredential"]["endDateTime"] == "2099-12-31T23:59:59Z"
    assert st["owner_posts"][0]["@odata.id"].endswith("/directoryObjects/sp-owned-1")

    imp = auth_client.post(
        "/api/orgs/import",
        files={"file": ("secret_2099.json", out_json.read_bytes(), "application/json")},
    )
    assert imp.status_code == 200
    assert imp.json() == {"added": 1, "errors": [], "names": ["LongLived Org (longlived.onmicrosoft.com)"]}


def test_app_credentials_stale_token_cache_refresh_and_403_recovery(auth_client, monkeypatch):
    from app.services.graph_client import graph_client

    org_res = auth_client.post(
        "/api/orgs",
        json={
            "name": "Stale Cache Org",
            "cloud_env": "global",
            "tenant_id": "11111111-2222-3333-4444-555555555555",
            "client_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "auth_type": "secret",
            "client_secret": "initial-secret-xyz",
        },
    )
    assert org_res.status_code == 200
    org_id = org_res.json()["id"]

    stale_jwt = _make_fake_jwt(
        [
            "User.ReadWrite.All",
            "User.DeleteRestore.All",
            "Directory.Read.All",
            "RoleManagement.Read.Directory",
            "Organization.Read.All",
            "Domain.Read.All",
        ],
        oid="sp-stale-1",
    )
    fresh_jwt = _make_fake_jwt(
        [
            "User.ReadWrite.All",
            "User.DeleteRestore.All",
            "Directory.Read.All",
            "RoleManagement.Read.Directory",
            "Organization.Read.All",
            "Domain.Read.All",
            "Application.ReadWrite.OwnedBy",
        ],
        oid="sp-stale-1",
    )
    state = {"current_jwt": stale_jwt}

    async def fake_get_token(creds, force_refresh=False):
        if force_refresh:
            state["current_jwt"] = fresh_jwt
        return state["current_jwt"]

    async def fake_req(creds, method, endpoint, params=None, json_body=None, **kwargs):
        if endpoint == "/applications" and method == "GET":
            return {
                "value": [
                    {
                        "id": "app-stale-obj-1",
                        "appId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                        "displayName": "O365Mgr",
                        "passwordCredentials": [],
                        "keyCredentials": [],
                    }
                ]
            }
        if endpoint == "/applications/app-stale-obj-1/owners" and method == "GET":
            return {"value": [{"id": "sp-stale-1", "appId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}]}
        if endpoint == "/applications/app-stale-obj-1/addPassword" and method == "POST":
            # Graph rejects write with 403 if token cache wasn't refreshed to fresh_jwt
            if state["current_jwt"] != fresh_jwt:
                raise GraphAPIError("Insufficient privileges to complete the operation.", status_code=403)
            return {
                "keyId": "new-2099-kid",
                "displayName": "O365Mgr-2099",
                "hint": "new",
                "startDateTime": "2027-01-01T00:00:00Z",
                "endDateTime": "2099-12-31T23:59:59Z",
                "secretText": "new2099SecretValue#1",
            }
        return {"value": []}

    monkeypatch.setattr(graph_client, "get_access_token", fake_get_token)
    monkeypatch.setattr(graph_client, "request", fake_req)

    # Without refresh=true, cached JWT still appears read_only
    inv_cached = auth_client.get(f"/api/orgs/{org_id}/app-credentials")
    assert inv_cached.status_code == 200
    assert inv_cached.json()["can_manage_credentials"] is False

    # Even without manually clicking refresh first, issuing automatically force-refreshes stale JWT and succeeds!
    issue_res = auth_client.post(
        f"/api/orgs/{org_id}/app-credentials/issue",
        json={"credential_type": "secret", "lifetime_preset": "2099", "auto_apply": True},
    )
    assert issue_res.status_code == 200, issue_res.text
    assert issue_res.json()["effective_end_date_time"] == "2099-12-31T23:59:59Z"

    # Reset to stale and verify ?refresh=true explicitly busts the token cache on GET
    state["current_jwt"] = stale_jwt
    inv_refreshed = auth_client.get(f"/api/orgs/{org_id}/app-credentials?refresh=true")
    assert inv_refreshed.status_code == 200
    assert inv_refreshed.json()["can_manage_credentials"] is True
    assert inv_refreshed.json()["write_permission_mode"] == "owned_by"


def test_device_code_one_stop_permission_and_owned_by_provisioning(auth_client, monkeypatch):
    import base64
    import json
    from app.services import org_service
    from app.services.graph_client import graph_client

    tenant_uuid = "88888888-4444-4444-4444-999999999999"
    client_uuid = "5e9ffd0e-d6d1-4057-8183-8b30a29ea70a"
    org_res = auth_client.post(
        "/api/orgs",
        json={
            "name": "DeviceCode OneStop Org",
            "cloud_env": "global",
            "tenant_id": tenant_uuid,
            "client_id": client_uuid,
            "auth_type": "secret",
            "client_secret": "seed-secret-value",
        },
    )
    assert org_res.status_code == 200
    org_id = org_res.json()["id"]

    role_defs = [
        {"id": f"role-guid-{idx}", "value": name, "allowedMemberTypes": ["Application"]}
        for idx, name in enumerate(org_service.ONE_STOP_APP_PERMISSIONS, start=1)
    ] + [{"id": "role-guid-rw-dir", "value": "RoleManagement.ReadWrite.Directory", "allowedMemberTypes": ["Application"]}]
    cloud = {
        "poll_count": 0,
        "wrong_tenant": False,
        "granted_role_ids": ["role-guid-1"],  # Only User.ReadWrite.All initially granted
        "owners": [],
        "ua_assigned": False,
        "rra_patched": False,
    }

    def _make_delegated_jwt(tid: str) -> str:
        hdr = base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=")
        payload = {
            "upn": "admin@dqrvvgudhpa.onmicrosoft.com",
            "tid": tid,
            "scp": "User.Read Directory.Read.All Organization.Read.All Application.ReadWrite.All AppRoleAssignment.ReadWrite.All RoleManagement.ReadWrite.Directory",
            "wids": [org_service.GLOBAL_ADMIN_TEMPLATE_ID],
        }
        pay = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
        return f"{hdr}.{pay}.sig"

    async def fake_delegated_http(method, url, *, headers=None, data=None, json_body=None):
        if url.endswith("/oauth2/v2.0/devicecode") and method == "POST":
            return (
                200,
                {
                    "device_code": "dc-secret-code-123",
                    "user_code": "ABCD-EFGH",
                    "verification_uri": "javascript:alert(1)",  # Must be sanitized to https://microsoft.com/devicelogin
                    "expires_in": 900,
                    "interval": 2,
                    "message": "To sign in, open https://microsoft.com/devicelogin and enter ABCD-EFGH",
                },
                "{}",
            )
        if url.endswith("/oauth2/v2.0/token") and method == "POST":
            cloud["poll_count"] += 1
            if cloud["poll_count"] == 1:
                return 400, {"error": "authorization_pending"}, '{"error":"authorization_pending"}'
            tid = "00000000-0000-0000-0000-000000000000" if cloud["wrong_tenant"] else tenant_uuid
            return 200, {"access_token": _make_delegated_jwt(tid)}, "{}"
        if "/me?" in url:
            return 200, {"id": "admin-1", "userPrincipalName": "admin@dqrvvgudhpa.onmicrosoft.com"}, "{}"
        if "/organization?" in url:
            tid = "00000000-0000-0000-0000-000000000000" if cloud["wrong_tenant"] else tenant_uuid
            return (
                200,
                {
                    "value": [
                        {
                            "id": tid,
                            "displayName": "Wrong Tenant" if cloud["wrong_tenant"] else "Target Tenant",
                            "verifiedDomains": [{"name": "dqrvvgudhpa.onmicrosoft.com", "isDefault": True}],
                        }
                    ]
                },
                "{}",
            )
        if "00000003-0000-0000-c000-000000000000" in url and "/servicePrincipals?" in url:
            return 200, {"value": [{"id": "graph-sp-1", "appId": org_service.GRAPH_RESOURCE_APP_ID, "appRoles": role_defs}]}, "{}"
        if "/applications?" in url and method == "GET":
            return 200, {"value": [{"id": "app-obj-5e9", "appId": client_uuid, "displayName": "O365Mgr", "requiredResourceAccess": []}]}, "{}"
        if url.endswith("/applications/app-obj-5e9") and method == "PATCH":
            cloud["rra_patched"] = True
            return 204, {}, ""
        if "/servicePrincipals?" in url and method == "GET":
            return 200, {"value": [{"id": "sp-5e9", "appId": client_uuid}]}, "{}"
        if "/servicePrincipals/sp-5e9/appRoleAssignments" in url and method == "GET":
            return (
                200,
                {"value": [{"id": f"ara-{rid}", "appRoleId": rid, "resourceId": "graph-sp-1"} for rid in cloud["granted_role_ids"]]},
                "{}",
            )
        if url.endswith("/servicePrincipals/sp-5e9/appRoleAssignments") and method == "POST":
            cloud["granted_role_ids"].append(json_body["appRoleId"])
            return 201, {"id": "ara-new"}, "{}"
        if "/applications/app-obj-5e9/owners" in url and method == "GET":
            return 200, {"value": list(cloud["owners"])}, "{}"
        if url.endswith("/applications/app-obj-5e9/owners/$ref") and method == "POST":
            cloud["owners"].append({"id": "sp-5e9", "appId": client_uuid})
            return 204, {}, ""
        if "/roleManagement/directory/roleDefinitions?" in url:
            return 200, {"value": [{"id": org_service.USER_ADMIN_TEMPLATE_ID, "displayName": "User Administrator"}]}, "{}"
        if "/roleManagement/directory/roleAssignments?" in url and method == "GET":
            vals = [{"id": "ra-1", "roleDefinitionId": org_service.USER_ADMIN_TEMPLATE_ID, "roleDefinition": {"displayName": "User Administrator"}}] if cloud["ua_assigned"] else []
            return 200, {"value": vals}, "{}"
        if url.endswith("/roleManagement/directory/roleAssignments") and method == "POST":
            cloud["ua_assigned"] = True
            return 201, {"id": "ra-created"}, "{}"
        return 200, {"value": []}, "{}"

    async def fake_app_get_token(creds, force_refresh=False):
        id_to_name = {r["id"]: r["value"] for r in role_defs}
        current_roles = [id_to_name[rid] for rid in cloud["granted_role_ids"] if rid in id_to_name]
        return _make_fake_jwt(current_roles, oid="sp-5e9")

    async def fake_app_req(creds, method, endpoint, params=None, json_body=None, **kwargs):
        if endpoint == "/subscribedSkus":
            return {"value": []}
        if endpoint == "/applications" and method == "GET":
            return {"value": [{"id": "app-obj-5e9", "appId": client_uuid, "displayName": "O365Mgr", "passwordCredentials": [], "keyCredentials": []}]}
        if endpoint == "/applications/app-obj-5e9/owners" and method == "GET":
            return {"value": list(cloud["owners"])}
        return {"value": []}

    async def fake_app_pages(creds, endpoint, params=None, **kwargs):
        if endpoint == "/roleManagement/directory/roleAssignments":
            return [{"roleDefinition": {"displayName": "User Administrator"}}] if cloud["ua_assigned"] else []
        return []

    monkeypatch.setattr(org_service, "_delegated_http_request", fake_delegated_http)
    monkeypatch.setattr(graph_client, "get_access_token", fake_app_get_token)
    monkeypatch.setattr(graph_client, "request", fake_app_req)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_app_pages)

    # 1. Start device code session & verify phishing/XSS verification_uri sanitization
    start_res = auth_client.post(f"/api/orgs/{org_id}/app-credentials/device-auth/start")
    assert start_res.status_code == 200, start_res.text
    sdata = start_res.json()
    assert sdata["user_code"] == "ABCD-EFGH"
    assert sdata["verification_uri"] == "https://microsoft.com/devicelogin"
    sid = sdata["session_id"]

    # 2. First poll -> authorization_pending
    p1 = auth_client.post(f"/api/orgs/{org_id}/app-credentials/device-auth/poll", json={"session_id": sid})
    assert p1.status_code == 200
    assert p1.json()["status"] == "pending"

    # Bypass poll rate-limit timer in unit test and test cross-tenant isolation guard
    org_service._DEVICE_AUTH_SESSIONS[sid].next_poll_at = 0.0
    cloud["wrong_tenant"] = True
    p_wrong = auth_client.post(f"/api/orgs/{org_id}/app-credentials/device-auth/poll", json={"session_id": sid})
    assert p_wrong.status_code == 403
    assert "不一致" in p_wrong.json()["detail"]

    # 3. Restart session and complete with matching tenant Global Admin
    cloud["wrong_tenant"] = False
    cloud["poll_count"] = 1  # Next poll immediately returns token
    sid2 = auth_client.post(f"/api/orgs/{org_id}/app-credentials/device-auth/start").json()["session_id"]
    p_ok = auth_client.post(f"/api/orgs/{org_id}/app-credentials/device-auth/poll", json={"session_id": sid2})
    assert p_ok.status_code == 200, p_ok.text
    done = p_ok.json()
    assert done["status"] == "completed"
    assert len(done["newly_granted_permissions"]) == 6
    assert "Application.ReadWrite.OwnedBy" in done["newly_granted_permissions"]
    assert done["already_granted_permissions"] == ["User.ReadWrite.All"]
    assert done["owner_bound"] is True
    assert done["owner_newly_added"] is True
    assert done["user_admin_assigned"] is True
    assert done["user_admin_newly_added"] is True
    assert cloud["rra_patched"] is True
    assert done["inventory"]["can_manage_credentials"] is True
    assert done["inventory"]["write_permission_mode"] == "owned_by"
    assert done["permission_check"]["fully_authorized"] is True
    assert done["permission_check"]["can_manage_own_credentials"] is True

    # 4. Consumed session_id cannot be replayed
    replay = auth_client.post(f"/api/orgs/{org_id}/app-credentials/device-auth/poll", json={"session_id": sid2})
    assert replay.status_code == 404

    # 5. Device-code session with include_role_write=True also grants RoleManagement.ReadWrite.Directory
    cloud["poll_count"] = 1
    s_rw = auth_client.post(
        f"/api/orgs/{org_id}/app-credentials/device-auth/start",
        json={"include_role_write": True},
    )
    assert s_rw.status_code == 200, s_rw.text
    assert s_rw.json()["include_role_write"] is True
    assert "RoleManagement.ReadWrite.Directory" in s_rw.json()["target_permissions"]
    p_rw = auth_client.post(
        f"/api/orgs/{org_id}/app-credentials/device-auth/poll",
        json={"session_id": s_rw.json()["session_id"]},
    )
    assert p_rw.status_code == 200, p_rw.text
    done_rw = p_rw.json()
    assert done_rw["status"] == "completed"
    assert done_rw["can_manage_roles"] is True
    assert "RoleManagement.ReadWrite.Directory" in done_rw["newly_granted_permissions"]


def test_tier0_global_admin_role_step_up_2fa_and_anti_lockout(auth_client, create_sample_org, monkeypatch):
    """Assigning or revoking Global Administrator / Tier-0 roles must enforce admin password + anti-replay 2FA
    and prevent removing the sole remaining Global Administrator.
    """
    from app.core import security as sec_mod

    base_ts = (int(time.time()) // 30) * 30 + 10
    clock = {"now": float(base_ts)}
    monkeypatch.setattr(sec_mod.time, "time", lambda: clock["now"])
    base_step = base_ts // 30
    admin_pw = "Test-Workspace#18"

    org = create_sample_org(name="Role Guard Org")
    org_id = org["id"]
    ga_rid = "62e90394-69f5-4237-9190-012177145e10"
    ua_rid = "fe930be7-5e62-47db-91af-98c3a49a38b1"
    target_uid = "11111111-aaaa-bbbb-cccc-222222222222"
    second_ga_uid = "99999999-aaaa-bbbb-cccc-888888888888"

    fake_token = _make_fake_jwt(
        [
            "User.ReadWrite.All",
            "User.DeleteRestore.All",
            "Directory.Read.All",
            "RoleManagement.Read.Directory",
            "RoleManagement.ReadWrite.Directory",
            "Organization.Read.All",
            "Domain.Read.All",
        ]
    )

    async def fake_get_token(creds, force_refresh=False):
        graph_client._token_cache[graph_client._cache_key(creds)] = (fake_token, time.monotonic() + 3600)
        return fake_token

    assignments = []
    created_users = []

    async def fake_get_all_pages(creds, endpoint, params=None, **kwargs):
        if endpoint == "/roleManagement/directory/roleDefinitions":
            return [
                {
                    "id": ga_rid,
                    "templateId": ga_rid,
                    "displayName": "Global Administrator",
                    "description": "Full access to all administrative features.",
                    "isBuiltIn": True,
                    "isEnabled": True,
                },
                {
                    "id": ua_rid,
                    "templateId": ua_rid,
                    "displayName": "User Administrator",
                    "description": "Manage all aspects of users and groups.",
                    "isBuiltIn": True,
                    "isEnabled": True,
                },
            ]
        if endpoint == "/roleManagement/directory/roleAssignments":
            flt = (params or {}).get("$filter") or ""
            if f"principalId eq '{target_uid}'" in flt:
                return [dict(a) for a in assignments if a["principalId"] == target_uid]
            if f"roleDefinitionId eq '{ga_rid}'" in flt:
                return [dict(a) for a in assignments if a["roleDefinitionId"] == ga_rid]
            return [dict(a) for a in assignments]
        if endpoint == "/domains":
            return [{"id": "contoso.com", "isVerified": True, "isDefault": True, "isInitial": True}]
        return []

    async def fake_request(creds, method, endpoint, params=None, json_body=None, **kwargs):
        if endpoint == "/roleManagement/directory/roleAssignments" and method == "POST":
            new_item = {
                "id": f"ra-{len(assignments) + 1}",
                "principalId": json_body["principalId"],
                "roleDefinitionId": json_body["roleDefinitionId"],
                "directoryScopeId": json_body.get("directoryScopeId", "/"),
            }
            assignments.append(new_item)
            return new_item
        if endpoint.startswith("/roleManagement/directory/roleAssignments/") and method == "DELETE":
            aid = endpoint.rsplit("/", 1)[-1]
            assignments[:] = [a for a in assignments if a["id"] != aid]
            return {}
        if endpoint == "/organization":
            return {"value": [{"countryLetterCode": "US"}]}
        if endpoint == "/users" and method == "POST":
            uid = f"new-u-{len(created_users) + 1}"
            created_users.append(json_body["userPrincipalName"])
            return {"id": uid, "userPrincipalName": json_body["userPrincipalName"]}
        return {"value": []}

    monkeypatch.setattr(graph_client, "get_access_token", fake_get_token)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_get_all_pages)
    monkeypatch.setattr(graph_client, "request", fake_request)

    # 1. Roles list returns Chinese names and is_privileged metadata, sorted with Global Administrator first
    roles_res = auth_client.get(f"/api/orgs/{org_id}/roles")
    assert roles_res.status_code == 200
    roles_list = roles_res.json()
    assert roles_list[0]["id"] == ga_rid
    assert roles_list[0]["zh_name"] == "全局管理员"
    assert roles_list[0]["is_privileged"] is True
    assert roles_list[1]["zh_name"] == "用户管理员"
    assert roles_list[1]["is_privileged"] is False

    # 2. Standard non-Tier-0 role assignment (User Administrator) succeeds without 2FA
    std_put = auth_client.put(
        f"/api/orgs/{org_id}/users/{target_uid}/roles",
        json={"role_definition_ids": [ua_rid], "original_role_ids": []},
    )
    assert std_put.status_code == 200, std_put.text
    assert std_put.json()["added"] == [ua_rid]
    assert std_put.json()["tier0_verified"] is False

    # 3. Assigning Global Administrator when admin has NOT enabled 2FA -> blocked with HTTP 403
    no_2fa = auth_client.put(
        f"/api/orgs/{org_id}/users/{target_uid}/roles",
        json={
            "role_definition_ids": [ua_rid, ga_rid],
            "original_role_ids": [ua_rid],
            "admin_password": admin_pw,
            "totp_code": "123456",
        },
    )
    assert no_2fa.status_code == 403
    assert "开启两步验证" in no_2fa.json()["detail"]

    # 4. Enable 2FA on the panel admin account (using base_step - 1)
    setup_res = auth_client.post("/api/auth/totp/setup", json={"password": admin_pw})
    assert setup_res.status_code == 200
    totp_secret = setup_res.json()["secret"]
    enable_res = auth_client.post(
        "/api/auth/totp/enable",
        json={
            "password": admin_pw,
            "secret": totp_secret,
            "code": sec_mod._compute_totp(totp_secret, base_step - 1),
        },
    )
    assert enable_res.status_code == 200

    # 5. Wrong admin password or wrong TOTP code -> blocked with HTTP 400 and no Graph write
    bad_pw = auth_client.put(
        f"/api/orgs/{org_id}/users/{target_uid}/roles",
        json={
            "role_definition_ids": [ua_rid, ga_rid],
            "original_role_ids": [ua_rid],
            "admin_password": "WrongPassword!99",
            "totp_code": sec_mod._compute_totp(totp_secret, base_step),
        },
    )
    assert bad_pw.status_code == 400
    assert "管理员密码不正确" in bad_pw.json()["detail"]

    bad_totp = auth_client.put(
        f"/api/orgs/{org_id}/users/{target_uid}/roles",
        json={
            "role_definition_ids": [ua_rid, ga_rid],
            "original_role_ids": [ua_rid],
            "admin_password": admin_pw,
            "totp_code": "000000",
        },
    )
    assert bad_totp.status_code == 400
    assert "二次验证码" in bad_totp.json()["detail"]

    # 6. Valid admin password + valid TOTP (base_step) -> Global Administrator granted!
    valid_totp_1 = sec_mod._compute_totp(totp_secret, base_step)
    ok_ga = auth_client.put(
        f"/api/orgs/{org_id}/users/{target_uid}/roles",
        json={
            "role_definition_ids": [ua_rid, ga_rid],
            "original_role_ids": [ua_rid],
            "target_upn": "alice@contoso.com",
            "admin_password": admin_pw,
            "totp_code": valid_totp_1,
        },
    )
    assert ok_ga.status_code == 200, ok_ga.text
    assert ok_ga.json()["added"] == [ga_rid]
    assert ok_ga.json()["tier0_verified"] is True

    # 7. Anti-lockout guard: removing the sole active Global Administrator is rejected BEFORE consuming TOTP!
    valid_totp_2 = sec_mod._compute_totp(totp_secret, base_step + 1)
    sole_ga_rm = auth_client.put(
        f"/api/orgs/{org_id}/users/{target_uid}/roles",
        json={
            "role_definition_ids": [ua_rid],
            "original_role_ids": [ua_rid, ga_rid],
            "admin_password": admin_pw,
            "totp_code": valid_totp_2,
        },
    )
    assert sole_ga_rm.status_code == 400
    assert "唯一活跃的「全局管理员" in sole_ga_rm.json()["detail"]

    # 8. Creating a new user directly with Global Administrator requires password + TOTP (and valid_totp_2 was NOT burned!)
    crt_no_auth = auth_client.post(
        f"/api/orgs/{org_id}/users",
        json={
            "display_name": "BreakGlass Admin",
            "local_part": "bg.admin",
            "domain": "contoso.com",
            "role_definition_ids": [ga_rid],
        },
    )
    assert crt_no_auth.status_code == 400
    assert created_users == []  # User was NOT created on Graph when step-up failed!

    crt_ok = auth_client.post(
        f"/api/orgs/{org_id}/users",
        json={
            "display_name": "BreakGlass Admin",
            "local_part": "bg.admin",
            "domain": "contoso.com",
            "role_definition_ids": [ga_rid],
            "admin_password": admin_pw,
            "totp_code": valid_totp_2,
        },
    )
    assert crt_ok.status_code == 200, crt_ok.text
    assert crt_ok.json()["role_status"] == "success"
    assert created_users == ["bg.admin@contoso.com"]

    # 9. Once a second Global Admin exists in the tenant, revoking GA from target_uid succeeds with next TOTP step
    assignments.append(
        {"id": "ra-second-ga", "principalId": second_ga_uid, "roleDefinitionId": ga_rid, "directoryScopeId": "/"}
    )
    clock["now"] = float(base_ts + 30)
    rm_ga_ok = auth_client.put(
        f"/api/orgs/{org_id}/users/{target_uid}/roles",
        json={
            "role_definition_ids": [ua_rid],
            "original_role_ids": [ua_rid, ga_rid],
            "admin_password": admin_pw,
            "totp_code": sec_mod._compute_totp(totp_secret, base_step + 2),
        },
    )
    assert rm_ga_ok.status_code == 200, rm_ga_ok.text
    assert rm_ga_ok.json()["removed"] == [ga_rid]





