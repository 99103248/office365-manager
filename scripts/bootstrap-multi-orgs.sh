#!/usr/bin/env bash
# ==============================================================================
# Office365 Manager — 多全局本地安全批量初始化脚本 (macOS / Linux)
#
# 功能特性：
#   1. 连续循环初始化任意多个 Microsoft 365 / Entra ID 全局（支持国际版与世纪互联）
#   2. 采用「设备码 (Device Code)」模式，可在每个全局各自的独立指纹浏览器/无痕窗口完成确认，
#      不同全局之间零 Cookie 混用、零账号密码落盘、零服务器机房 IP 登录真人管理员
#   3. 「一户一证」：为每个全局本地独立签发全新 RSA-2048 X.509 自签名证书，上传公钥至 Entra
#   4. 严格执行「最小权限安全模式」：仅授予 6 项 Graph 应用程序权限 + User Administrator 目录角色，
#      从微软云端底层硬件级隔离全局管理员
#   5. 每完成 1 个全局立即增量写入 JSON 文件（权限 0600，按 tenant_id 自动防重/更新），
#      并彻底销毁本轮临时 AZURE_CONFIG_DIR 令牌缓存，确保跨全局会话 100% 物理隔离
#
# 依赖工具：openssl、python3（无需安装 Azure CLI；兼容 O365_BOOTSTRAP_AUTH_MODE=az）
# 用法示例：
#   chmod +x scripts/bootstrap-multi-orgs.sh
#   ./scripts/bootstrap-multi-orgs.sh
#   ./scripts/bootstrap-multi-orgs.sh --output my_orgs.json --days 730 --app-name "O365-Manager-Agent"
# ==============================================================================

set -euo pipefail

OUTPUT_FILE="o365_orgs_import.json"
CERT_DAYS=365
APP_NAME="Office365-Manager-Agent"
DEFAULT_CLOUD="global"
AUTH_MODE="${O365_BOOTSTRAP_AUTH_MODE:-device_code}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    -o|--output)
      OUTPUT_FILE="$2"
      shift 2
      ;;
    -d|--days)
      CERT_DAYS="$2"
      shift 2
      ;;
    -a|--app-name)
      APP_NAME="$2"
      shift 2
      ;;
    -c|--cloud)
      DEFAULT_CLOUD="$2"
      shift 2
      ;;
    -h|--help)
      echo "用法: $0 [--output o365_orgs_import.json] [--days 365] [--app-name Office365-Manager-Agent] [--cloud global|china]"
      exit 0
      ;;
    *)
      echo "未知参数: $1 (使用 --help 查看说明)" >&2
      exit 1
      ;;
  esac
done

REQUIRED_CMDS=(openssl python3)
if [[ "$AUTH_MODE" == "az" ]]; then
  REQUIRED_CMDS+=(az)
fi
for cmd in "${REQUIRED_CMDS[@]}"; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "❌ 缺少依赖命令: $cmd" >&2
    exit 1
  fi
done

if ! [[ "$CERT_DAYS" =~ ^[0-9]+$ ]] || (( CERT_DAYS < 1 || CERT_DAYS > 1825 )); then
  echo "❌ --days 证书有效天数需在 1 ~ 1825 之间" >&2
  exit 1
fi

# 微软官方第一方公开客户端: Microsoft Graph Command Line Tools (支持动态申请 AppRoleAssignment.ReadWrite.All)
GRAPH_CLI_CLIENT_ID="14d82eec-204b-4c2f-b7e8-296a70dab67e"
GLOBAL_ADMIN_TPL_ID="62e90394-69f5-4237-9190-012177145e10"
PRIV_ROLE_ADMIN_TPL_ID="e8611ab8-c189-46e8-94e1-60213ab1f814"

ACTIVE_TMP_DIR=""
cleanup_tmp() {
  if [[ -n "$ACTIVE_TMP_DIR" && -d "$ACTIVE_TMP_DIR" ]]; then
    if [[ "$AUTH_MODE" == "az" ]]; then
      AZURE_CONFIG_DIR="$ACTIVE_TMP_DIR" az logout >/dev/null 2>&1 || true
    fi
    rm -rf "$ACTIVE_TMP_DIR" || true
  fi
  ACTIVE_TMP_DIR=""
}
trap cleanup_tmp EXIT INT TERM

graph_rest() {
  local method="$1"
  local url="$2"
  local body_file="${3:-}"
  if [[ "$AUTH_MODE" == "az" ]]; then
    if [[ -n "$body_file" ]]; then
      az rest --resource "$GRAPH_RESOURCE" --method "$method" --url "$url" --headers "Content-Type=application/json" --body "@${body_file}" --only-show-errors
    else
      az rest --resource "$GRAPH_RESOURCE" --method "$method" --url "$url" --only-show-errors
    fi
    return
  fi

  TOKEN_FILE="${ACTIVE_TMP_DIR}/access_token" \
  REQ_METHOD="$method" \
  REQ_URL="$url" \
  REQ_BODY_FILE="$body_file" \
  python3 - <<'PYEOF'
import os, sys, urllib.error, urllib.request
from pathlib import Path

token = Path(os.environ["TOKEN_FILE"]).read_text(encoding="utf-8").strip()
method = os.environ["REQ_METHOD"].upper()
url = os.environ["REQ_URL"]
body_file = os.environ.get("REQ_BODY_FILE") or ""
data = Path(body_file).read_bytes() if body_file else None

headers = {
    "Authorization": f"Bearer {token}",
    "Accept": "application/json",
}
if data is not None:
    headers["Content-Type"] = "application/json"

req = urllib.request.Request(url, data=data, headers=headers, method=method)
try:
    with urllib.request.urlopen(req, timeout=45) as resp:
        raw = resp.read().decode("utf-8")
        if raw.strip():
            sys.stdout.write(raw)
except urllib.error.HTTPError as e:
    err_body = e.read().decode("utf-8", errors="replace")
    sys.stderr.write(f"Graph API {method} 调用失败 (HTTP {e.code}, {url}): {err_body}\n")
    sys.exit(1)
PYEOF
}

# 初始化输出 JSON 文件（0600 仅当前用户可读写）
if [[ ! -f "$OUTPUT_FILE" ]]; then
  umask 077
  printf "[]\n" > "$OUTPUT_FILE"
fi
chmod 600 "$OUTPUT_FILE"

GRAPH_APP_ID="00000003-0000-0000-c000-000000000000"
USER_ADMIN_TEMPLATE_ID="fe930be7-5e62-47db-91af-98c3a49a38b1"

echo "========================================================================"
echo "  Office365 Manager · 多全局最小权限 + X.509 证书批量初始化工具"
echo "========================================================================"
echo "  输出文件 : $OUTPUT_FILE (权限 0600，可直接拖入面板「组织管理 → 导入配置」)"
echo "  应用名称 : $APP_NAME"
echo "  证书期限 : $CERT_DAYS 天 (每户独立签发全新 RSA-2048 证书)"
echo "  权限模式 : 6 项最小 Graph 应用权限 + User Administrator (物理隔离全局管理员)"
echo "  登录机制 : 官方 Graph OAuth2 设备码流 (无需安装 Azure CLI，单轮隔离销毁)"
echo "========================================================================"

ROUND=0
SUCCESS_TOTAL=0

while true; do
  ROUND=$((ROUND + 1))
  echo ""
  echo "------------------------------------------------------------------------"
  echo "▶ 准备初始化第 #${ROUND} 个全局租户"
  echo "------------------------------------------------------------------------"

  read -r -p "请选择云环境 [1=国际版 Global (默认), 2=世纪互联 21Vianet, q=结束退出]: " cloud_choice
  cloud_choice="${cloud_choice:-}"
  case "$cloud_choice" in
    q|Q|quit|exit)
      break
      ;;
    2|china|cn|CN)
      CLOUD_ENV="china"
      AZ_CLOUD_NAME="AzureChinaCloud"
      GRAPH_RESOURCE="https://microsoftgraph.chinacloudapi.cn"
      GRAPH_BASE="${GRAPH_RESOURCE}/v1.0"
      ;;
    ""|1|global|Global)
      if [[ -z "$cloud_choice" && "$DEFAULT_CLOUD" == "china" ]]; then
        CLOUD_ENV="china"
        AZ_CLOUD_NAME="AzureChinaCloud"
        GRAPH_RESOURCE="https://microsoftgraph.chinacloudapi.cn"
        GRAPH_BASE="${GRAPH_RESOURCE}/v1.0"
      else
        CLOUD_ENV="global"
        AZ_CLOUD_NAME="AzureCloud"
        GRAPH_RESOURCE="https://graph.microsoft.com"
        GRAPH_BASE="${GRAPH_RESOURCE}/v1.0"
      fi
      ;;
    *)
      echo "⚠️ 输入无效，请输入 1、2 或 q"
      ROUND=$((ROUND - 1))
      continue
      ;;
  esac

  TENANT_HINT="organizations"
  if [[ "$AUTH_MODE" != "az" && "$CLOUD_ENV" == "china" ]]; then
    read -r -p "请输入世纪互联租户域名或 Tenant ID (例如 xxx.partner.onmschina.cn): " CN_INPUT
    CN_INPUT="${CN_INPUT// /}"
    if [[ -z "$CN_INPUT" ]]; then
      echo "⚠️ 世纪互联设备码登录需指定租户域名或 Tenant ID。"
      ROUND=$((ROUND - 1))
      continue
    fi
    TENANT_HINT="$CN_INPUT"
  fi

  umask 077
  ACTIVE_TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/o365-bootstrap.XXXXXXXX")"

  if [[ "$AUTH_MODE" == "az" ]]; then
    export AZURE_CONFIG_DIR="$ACTIVE_TMP_DIR"
    az cloud set --name "$AZ_CLOUD_NAME" --only-show-errors >/dev/null
    echo ""
    echo "🔒 请在【该全局专属的独立浏览器窗口 / 无痕窗口】中打开下方提示的网址并输入设备码："
    echo ""
    if ! az login --use-device-code --allow-no-subscriptions --only-show-errors >/dev/null; then
      echo "❌ 登录已取消或失败，已清理本轮临时会话。"
      cleanup_tmp
      read -r -p "是否继续下一个全局？[Y/n]: " cont
      [[ "${cont:-Y}" =~ ^[Nn]$ ]] && break
      continue
    fi
  else
    if ! CLOUD_E="$CLOUD_ENV" GRAPH_RES="$GRAPH_RESOURCE" T_HINT="$TENANT_HINT" CLI_ID="$GRAPH_CLI_CLIENT_ID" GA_ID="$GLOBAL_ADMIN_TPL_ID" PRA_ID="$PRIV_ROLE_ADMIN_TPL_ID" OUT_TOK="${ACTIVE_TMP_DIR}/access_token" python3 - <<'PYEOF'
import base64, json, os, sys, time, urllib.error, urllib.parse, urllib.request

cloud = os.environ["CLOUD_E"]
graph_res = os.environ["GRAPH_RES"]
tenant_hint = os.environ["T_HINT"]
client_id = os.environ["CLI_ID"]
ga_id = os.environ["GA_ID"].lower()
pra_id = os.environ["PRA_ID"].lower()
out_tok = os.environ["OUT_TOK"]

auth_host = "https://login.partner.microsoftonline.cn" if cloud == "china" else "https://login.microsoftonline.com"
auth_base = f"{auth_host}/{tenant_hint}/oauth2/v2.0"
scopes = " ".join([
    "openid",
    "profile",
    f"{graph_res}/User.Read",
    f"{graph_res}/Directory.Read.All",
    f"{graph_res}/Organization.Read.All",
    f"{graph_res}/Application.ReadWrite.All",
    f"{graph_res}/AppRoleAssignment.ReadWrite.All",
    f"{graph_res}/RoleManagement.ReadWrite.Directory",
])

def post_form(url, fields):
    data = urllib.parse.urlencode(fields).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"error": f"HTTP_{e.code}", "error_description": raw}

code, dc = post_form(f"{auth_base}/devicecode", {"client_id": client_id, "scope": scopes})
if code != 200 or "device_code" not in dc:
    sys.stderr.write(f"发起设备码请求失败 (HTTP {code}): {dc}\n")
    sys.exit(1)

print("")
print("🔒 请在【该全局管理员所属的独立浏览器窗口 / 无痕窗口】中完成设备码授权：")
print(f"   1. 打开网址 : {dc.get('verification_uri')}")
print(f"   2. 输入代码 : {dc.get('user_code')}")
print("   3. 请务必登录该租户的【全局管理员 (Global Administrator)】账号，并在权限确认页点击【接受 / Accept】！")
print("")
print("⏳ 正在等待浏览器完成授权确认...")

interval = max(int(dc.get("interval") or 5), 2)
deadline = time.time() + int(dc.get("expires_in") or 900)
access_token = ""
while time.time() < deadline:
    time.sleep(interval)
    t_code, t_body = post_form(f"{auth_base}/token", {
        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
        "client_id": client_id,
        "device_code": dc["device_code"],
    })
    if t_code == 200 and t_body.get("access_token"):
        access_token = t_body["access_token"]
        break
    err = t_body.get("error") or ""
    if err == "authorization_pending":
        continue
    if err == "slow_down":
        interval += 5
        continue
    sys.stderr.write(f"令牌获取失败 ({err}): {t_body.get('error_description', '')}\n")
    sys.exit(1)

if not access_token:
    sys.stderr.write("等待浏览器设备码确认超时\n")
    sys.exit(1)

def graph_get(path):
    req = urllib.request.Request(f"{graph_res}/v1.0{path}", headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode("utf-8"))

me = graph_get("/me?$select=id,displayName,userPrincipalName")
upn = me.get("userPrincipalName") or "未知账号"
role_names = []
has_priv_admin = False
role_query_ok = False
for ep in ("/me/transitiveMemberOf/microsoft.graph.directoryRole?$select=id,displayName,roleTemplateId",
           "/me/memberOf/microsoft.graph.directoryRole?$select=id,displayName,roleTemplateId"):
    try:
        roles_resp = graph_get(ep)
        role_query_ok = True
        for dr in (roles_resp.get("value") or []):
            if dr.get("displayName"):
                role_names.append(dr["displayName"])
            if (dr.get("roleTemplateId") or "").lower() in (ga_id, pra_id):
                has_priv_admin = True
        break
    except Exception:
        continue

parts = access_token.split(".")
claims = {}
if len(parts) >= 2:
    pad = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode(pad).decode("utf-8"))
    except Exception:
        claims = {}

for wid in (claims.get("wids") or []):
    if str(wid).lower() in (ga_id, pra_id):
        has_priv_admin = True
        if not role_names:
            role_names.append("Global/Privileged Role Administrator")

role_summary = ", ".join(role_names) if role_names else "普通成员 / 无激活管理员角色"
print(f"👤 当前登录账号: {upn} | 目录角色: {role_summary}")

if role_query_ok and not has_priv_admin:
    sys.stderr.write(f"当前浏览器登录的账号「{upn}」不具备全局管理员权限（当前角色: {role_summary}）。请使用【全局管理员】或【特权角色管理员】账号登录。\n")
    sys.exit(1)

granted_scopes = (claims.get("scp") or "").split()
if granted_scopes and "AppRoleAssignment.ReadWrite.All" not in granted_scopes:
    sys.stderr.write(f"当前访问令牌缺少 AppRoleAssignment.ReadWrite.All 委托权限（已获取: {claims.get('scp')}）。\n")
    sys.exit(1)

fd = os.open(out_tok, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    f.write(access_token)
PYEOF
    then
      echo "❌ 登录或管理员权限预检未通过，已清理本轮临时会话。"
      cleanup_tmp
      read -r -p "是否继续下一个全局？[Y/n]: " cont
      [[ "${cont:-Y}" =~ ^[Nn]$ ]] && break
      continue
    fi
  fi

  echo "⏳ 正在读取租户基本信息..."
  ORG_JSON="$(graph_rest GET "${GRAPH_BASE}/organization?\$select=id,displayName,verifiedDomains")"

  TENANT_META="$(ORG_RAW="$ORG_JSON" python3 -c '
import json, os, sys
data = json.loads(os.environ["ORG_RAW"])
vals = data.get("value") or []
if not vals:
    sys.exit(1)
org = vals[0]
tid = (org.get("id") or "").strip()
dname = (org.get("displayName") or "").strip() or "M365 Tenant"
domains = org.get("verifiedDomains") or []
def_dom = next((d.get("name") for d in domains if d.get("isDefault") and d.get("name")), "")
if not def_dom and domains:
    def_dom = domains[0].get("name") or ""
print(json.dumps({"tenant_id": tid, "display_name": dname, "default_domain": def_dom}, ensure_ascii=False))
')"

  TENANT_ID="$(echo "$TENANT_META" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tenant_id"])')"
  TENANT_DISPLAY="$(echo "$TENANT_META" | python3 -c 'import json,sys; print(json.load(sys.stdin)["display_name"])')"
  DEFAULT_DOMAIN="$(echo "$TENANT_META" | python3 -c 'import json,sys; print(json.load(sys.stdin)["default_domain"])')"

  SUGGESTED_NAME="$TENANT_DISPLAY"
  if [[ -n "$DEFAULT_DOMAIN" && "$TENANT_DISPLAY" != *"$DEFAULT_DOMAIN"* ]]; then
    SUGGESTED_NAME="${TENANT_DISPLAY} (${DEFAULT_DOMAIN})"
  fi

  echo "✅ 已连接租户: ${TENANT_DISPLAY} | 默认域名: ${DEFAULT_DOMAIN:-未知} | Tenant ID: ${TENANT_ID}"
  read -r -p "面板显示名称 [直接回车使用「${SUGGESTED_NAME}」]: " CUSTOM_NAME
  FINAL_ORG_NAME="${CUSTOM_NAME:-$SUGGESTED_NAME}"
  read -r -p "备注信息 (可选，如 E5开发版/教育版A1，直接回车跳过): " ORG_NOTES

  # 1. 为该租户独立签发全新 RSA-2048 X.509 自签名证书
  echo "⏳ [1/5] 正在本地生成独立 RSA-2048 X.509 证书密钥对..."
  KEY_FILE="${ACTIVE_TMP_DIR}/tenant_key.pem"
  CERT_FILE="${ACTIVE_TMP_DIR}/tenant_cert.pem"
  SAFE_CN="$(echo "O365Mgr-${DEFAULT_DOMAIN:-$TENANT_ID}" | tr -cd 'A-Za-z0-9._-' | cut -c1-60)"

  openssl req -x509 -newkey rsa:2048 -nodes -sha256 \
    -keyout "$KEY_FILE" \
    -out "$CERT_FILE" \
    -days "$CERT_DAYS" \
    -subj "/CN=${SAFE_CN}" >/dev/null 2>&1

  CERT_INFO="$(KEY_PATH="$KEY_FILE" CERT_PATH="$CERT_FILE" DAYS="$CERT_DAYS" python3 -c '
import base64, datetime, hashlib, json, os, re
from pathlib import Path

cert_pem = Path(os.environ["CERT_PATH"]).read_text(encoding="utf-8").strip() + "\n"
key_pem = Path(os.environ["KEY_PATH"]).read_text(encoding="utf-8").strip() + "\n"
b64_body = re.sub(r"-----.*?-----|\s+", "", cert_pem)
der = base64.b64decode(b64_body)
thumb = hashlib.sha1(der).hexdigest().upper()
exp_dt = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=int(os.environ["DAYS"]))).strftime("%Y-%m-%dT%H:%M:%SZ")
print(json.dumps({
    "cert_pem": cert_pem,
    "key_pem": key_pem,
    "key_b64": b64_body,
    "thumbprint": thumb,
    "expires_at": exp_dt,
}))
')"

  THUMBPRINT="$(echo "$CERT_INFO" | python3 -c 'import json,sys; print(json.load(sys.stdin)["thumbprint"])')"

  # 2. 查询当前租户 Microsoft Graph 服务主体与 6 项最小权限的 appRoleId
  echo "⏳ [2/5] 正在解析 Microsoft Graph 6 项最小应用程序权限 ID..."
  GRAPH_SP_JSON="$(graph_rest GET "${GRAPH_BASE}/servicePrincipals?\$filter=appId%20eq%20'${GRAPH_APP_ID}'&\$select=id,appId,appRoles")"

  ROLE_MAP_FILE="${ACTIVE_TMP_DIR}/graph_roles.json"
  GRAPH_SP_RAW="$GRAPH_SP_JSON" python3 - "$ROLE_MAP_FILE" <<'PYEOF'
import json, os, sys

REQUIRED_PERMS = [
    "User.ReadWrite.All",
    "User.DeleteRestore.All",
    "Directory.Read.All",
    "RoleManagement.Read.Directory",
    "Organization.Read.All",
    "Domain.Read.All",
]
data = json.loads(os.environ["GRAPH_SP_RAW"])
sps = data.get("value") or []
if not sps:
    raise SystemExit("未能在当前租户找到 Microsoft Graph 服务主体")
sp = sps[0]
role_by_val = {
    r.get("value"): r.get("id")
    for r in (sp.get("appRoles") or [])
    if r.get("value") and r.get("id") and "Application" in (r.get("allowedMemberTypes") or [])
}
missing = [p for p in REQUIRED_PERMS if p not in role_by_val]
if missing:
    raise SystemExit(f"当前云环境缺少以下 Graph 应用权限定义: {missing}")

out = {
    "graph_sp_id": sp["id"],
    "role_ids": {p: role_by_val[p] for p in REQUIRED_PERMS},
}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(out, f)
PYEOF

  GRAPH_SP_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["graph_sp_id"])' "$ROLE_MAP_FILE")"

  # 3. 创建或更新 Entra 应用注册并绑定 X.509 公钥证书
  echo "⏳ [3/5] 正在配置应用注册「${APP_NAME}」并上传 X.509 公钥证书 (指纹: ${THUMBPRINT})..."
  ESCAPED_APP_NAME="$(APP_N="$APP_NAME" python3 -c 'import os,urllib.parse; print(urllib.parse.quote(os.environ["APP_N"].replace("\x27", "\x27\x27")))')"
  EXISTING_APPS_JSON="$(graph_rest GET "${GRAPH_BASE}/applications?\$filter=displayName%20eq%20'${ESCAPED_APP_NAME}'&\$select=id,appId,displayName,keyCredentials")"

  APP_PAYLOAD_FILE="${ACTIVE_TMP_DIR}/app_payload.json"
  APP_FALLBACK_FILE="${ACTIVE_TMP_DIR}/app_payload_fallback.json"
  EXISTING_META="$(EXISTING_RAW="$EXISTING_APPS_JSON" CERT_RAW="$CERT_INFO" APP_N="$APP_NAME" GRAPH_ID="$GRAPH_APP_ID" python3 - "$ROLE_MAP_FILE" "$APP_PAYLOAD_FILE" "$APP_FALLBACK_FILE" <<'PYEOF'
import datetime, json, os, sys

role_info = json.load(open(sys.argv[1], encoding="utf-8"))
cert_info = json.loads(os.environ["CERT_RAW"])
existing = (json.loads(os.environ["EXISTING_RAW"]).get("value") or [])
now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
today_tag = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")

req_access = [
    {
        "resourceAppId": os.environ["GRAPH_ID"],
        "resourceAccess": [{"id": rid, "type": "Role"} for rid in role_info["role_ids"].values()],
    }
]
new_key_cred = {
    "type": "AsymmetricX509Cert",
    "usage": "Verify",
    "displayName": f"O365Mgr-{today_tag}",
    "key": cert_info["key_b64"],
}

if existing:
    app_obj = existing[0]
    kept_creds = [
        kc for kc in (app_obj.get("keyCredentials") or [])
        if (kc.get("endDateTime") or "9999") > now_str
    ]
    payload = {
        "signInAudience": "AzureADMyOrg",
        "requiredResourceAccess": req_access,
        "keyCredentials": kept_creds + [new_key_cred],
    }
    fallback_payload = {
        "signInAudience": "AzureADMyOrg",
        "requiredResourceAccess": req_access,
        "keyCredentials": [new_key_cred],
    }
    with open(sys.argv[3], "w", encoding="utf-8") as fb:
        json.dump(fallback_payload, fb)
    mode = "patch"
    obj_id = app_obj["id"]
    client_id = app_obj["appId"]
else:
    payload = {
        "displayName": os.environ["APP_N"],
        "signInAudience": "AzureADMyOrg",
        "requiredResourceAccess": req_access,
        "keyCredentials": [new_key_cred],
    }
    mode = "post"
    obj_id = ""
    client_id = ""

with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(payload, f)
print(json.dumps({"mode": mode, "id": obj_id, "appId": client_id}))
PYEOF
)"

  APP_MODE="$(echo "$EXISTING_META" | python3 -c 'import json,sys; print(json.load(sys.stdin)["mode"])')"
  if [[ "$APP_MODE" == "patch" ]]; then
    APP_OBJ_ID="$(echo "$EXISTING_META" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
    CLIENT_ID="$(echo "$EXISTING_META" | python3 -c 'import json,sys; print(json.load(sys.stdin)["appId"])')"
    if ! graph_rest PATCH "${GRAPH_BASE}/applications/${APP_OBJ_ID}" "$APP_PAYLOAD_FILE" >/dev/null 2>&1; then
      graph_rest PATCH "${GRAPH_BASE}/applications/${APP_OBJ_ID}" "$APP_FALLBACK_FILE" >/dev/null
    fi
  else
    CREATED_APP_JSON="$(graph_rest POST "${GRAPH_BASE}/applications" "$APP_PAYLOAD_FILE")"
    CLIENT_ID="$(CREATED_RAW="$CREATED_APP_JSON" python3 -c 'import json,os; print(json.loads(os.environ["CREATED_RAW"])["appId"])')"
  fi

  # 4. 确保服务主体 (Enterprise Application) 就绪并授予 6 项最小权限管理员同意
  echo "⏳ [4/5] 正在确保企业应用服务主体就绪并授予 6 项最小权限管理员同意..."
  APP_SP_ID=""
  for attempt in 1 2 3 4 5; do
    SP_CHECK_JSON="$(graph_rest GET "${GRAPH_BASE}/servicePrincipals?\$filter=appId%20eq%20'${CLIENT_ID}'&\$select=id,appId" 2>/dev/null || echo '{"value":[]}')"
    APP_SP_ID="$(RAW="$SP_CHECK_JSON" python3 -c 'import json,os; v=json.loads(os.environ["RAW"]).get("value") or []; print(v[0]["id"] if v else "")')"
    if [[ -n "$APP_SP_ID" ]]; then
      break
    fi
    SP_BODY_FILE="${ACTIVE_TMP_DIR}/sp_create.json"
    printf '{"appId":"%s"}' "$CLIENT_ID" > "$SP_BODY_FILE"
    CREATED_SP_JSON="$(graph_rest POST "${GRAPH_BASE}/servicePrincipals" "$SP_BODY_FILE" 2>/dev/null || true)"
    if [[ -n "$CREATED_SP_JSON" ]]; then
      APP_SP_ID="$(RAW="$CREATED_SP_JSON" python3 -c 'import json,os; print(json.loads(os.environ["RAW"]).get("id",""))' 2>/dev/null || true)"
      [[ -n "$APP_SP_ID" ]] && break
    fi
    sleep 2
  done

  if [[ -z "$APP_SP_ID" ]]; then
    echo "❌ 未能创建企业应用服务主体 (Service Principal)，已跳过该租户。" >&2
    cleanup_tmp
    continue
  fi

  EXISTING_GRANTS_JSON="$(graph_rest GET "${GRAPH_BASE}/servicePrincipals/${APP_SP_ID}/appRoleAssignments?\$select=id,appRoleId,resourceId")"
  PENDING_ROLES="$(GRANTS_RAW="$EXISTING_GRANTS_JSON" GSP_ID="$GRAPH_SP_ID" python3 - "$ROLE_MAP_FILE" <<'PYEOF'
import json, os, sys
role_info = json.load(open(sys.argv[1], encoding="utf-8"))
grants = json.loads(os.environ["GRANTS_RAW"]).get("value") or []
granted_ids = {g.get("appRoleId") for g in grants if g.get("resourceId") == os.environ["GSP_ID"]}
for perm_name, role_id in role_info["role_ids"].items():
    if role_id not in granted_ids:
        print(f"{perm_name}:{role_id}")
PYEOF
)"

  GRANT_FAILED=0
  if [[ -n "$PENDING_ROLES" ]]; then
    while IFS=: read -r perm_name role_id; do
      [[ -z "$role_id" ]] && continue
      GRANT_FILE="${ACTIVE_TMP_DIR}/grant_${role_id}.json"
      printf '{"principalId":"%s","resourceId":"%s","appRoleId":"%s"}' "$APP_SP_ID" "$GRAPH_SP_ID" "$role_id" > "$GRANT_FILE"
      GRANT_OK=0
      GRANT_ERR=""
      for attempt in 1 2 3 4; do
        if GRANT_ERR="$(graph_rest POST "${GRAPH_BASE}/servicePrincipals/${APP_SP_ID}/appRoleAssignments" "$GRANT_FILE" 2>&1)"; then
          GRANT_OK=1
          break
        fi
        if [[ "$GRANT_ERR" == *"Permission being assigned already exists"* ]]; then
          GRANT_OK=1
          break
        fi
        sleep 2
      done
      if [[ "$GRANT_OK" == "1" ]]; then
        echo "   ✓ 已授予最小应用权限: ${perm_name}"
      else
        echo "❌ 授予权限 ${perm_name} 失败: ${GRANT_ERR}" >&2
        GRANT_FAILED=1
        break
      fi
    done <<< "$PENDING_ROLES"
  else
    echo "   ✓ 6 项最小应用权限此前均已就绪"
  fi

  if [[ "$GRANT_FAILED" == "1" ]]; then
    cleanup_tmp
    read -r -p "按回车继续初始化下一个全局，或输入 q 结束退出: " NEXT_ACT
    [[ "${NEXT_ACT:-}" =~ ^[Qq]$ ]] && break
    continue
  fi

  # 5. 分配 User Administrator 目录角色（不分配 Privileged Role Administrator / Global Administrator）
  echo "⏳ [5/5] 正在为服务主体分配 User Administrator（用户管理员）角色..."
  ROLE_DEF_JSON="$(graph_rest GET "${GRAPH_BASE}/roleManagement/directory/roleDefinitions?\$filter=displayName%20eq%20'User%20Administrator'&\$select=id,displayName" 2>/dev/null || echo '{"value":[]}')"
  UA_ROLE_DEF_ID="$(RAW="$ROLE_DEF_JSON" FALLBACK="$USER_ADMIN_TEMPLATE_ID" python3 -c 'import json,os; v=json.loads(os.environ["RAW"]).get("value") or []; print(v[0]["id"] if v else os.environ["FALLBACK"])')"

  EXISTING_DIR_ROLES="$(graph_rest GET "${GRAPH_BASE}/roleManagement/directory/roleAssignments?\$filter=principalId%20eq%20'${APP_SP_ID}'%20and%20roleDefinitionId%20eq%20'${UA_ROLE_DEF_ID}'&\$select=id" 2>/dev/null || echo '{"value":[]}')"
  HAS_UA="$(RAW="$EXISTING_DIR_ROLES" python3 -c 'import json,os; print("1" if (json.loads(os.environ["RAW"]).get("value") or []) else "0")')"

  if [[ "$HAS_UA" == "0" ]]; then
    UA_BODY_FILE="${ACTIVE_TMP_DIR}/assign_ua.json"
    printf '{"principalId":"%s","roleDefinitionId":"%s","directoryScopeId":"/"}' "$APP_SP_ID" "$UA_ROLE_DEF_ID" > "$UA_BODY_FILE"
    for attempt in 1 2 3 4; do
      if UA_ERR="$(graph_rest POST "${GRAPH_BASE}/roleManagement/directory/roleAssignments" "$UA_BODY_FILE" 2>&1)"; then
        HAS_UA="1"
        break
      fi
      if [[ "$UA_ERR" == *"RoleAssignmentExists"* || "$UA_ERR" == *"conflicting object"* ]]; then
        HAS_UA="1"
        break
      fi
      sleep 2
    done
  fi

  if [[ "$HAS_UA" == "1" ]]; then
    echo "   ✓ 已分配 User Administrator 目录角色（未授予任何特权角色管理员权限）"
  else
    echo "   ⚠️ 自动分配 User Administrator 未成功，请确认当前登录账号具备全局管理员或特权角色管理员权限。"
  fi

  # 6. 增量写入输出 JSON 文件并立即销毁本地登录态
  SAVED_COUNT="$(
    OUT_PATH="$OUTPUT_FILE" \
    CERT_RAW="$CERT_INFO" \
    ORG_NAME="$FINAL_ORG_NAME" \
    C_ENV="$CLOUD_ENV" \
    T_ID="$TENANT_ID" \
    C_ID="$CLIENT_ID" \
    NOTES="$ORG_NOTES" \
    python3 - <<'PYEOF'
import json, os
from pathlib import Path

out_path = Path(os.environ["OUT_PATH"])
try:
    items = json.loads(out_path.read_text(encoding="utf-8"))
    if not isinstance(items, list):
        items = []
except Exception:
    items = []

cert_info = json.loads(os.environ["CERT_RAW"])
tid = os.environ["T_ID"]
cid = os.environ["C_ID"]
desired_name = os.environ["ORG_NAME"].strip() or f"Tenant-{tid[:8]}"

# 确保不同 tenant_id 不会发生名称冲突（面板导入按 name 唯一校验）
other_names = {
    str(x.get("name") or "").strip()
    for x in items
    if isinstance(x, dict) and str(x.get("tenant_id") or "").strip().lower() != tid.lower()
}
final_name = desired_name
if final_name in other_names:
    final_name = f"{desired_name} [{tid[:8]}]"

record = {
    "name": final_name,
    "cloud_env": os.environ["C_ENV"],
    "client_id": cid,
    "tenant_id": tid,
    "auth_type": "certificate",
    "client_secret": "",
    "cert_thumbprint": cert_info["thumbprint"],
    "cert_pem": cert_info["cert_pem"],
    "cert_private_key": cert_info["key_pem"],
    "notes": os.environ["NOTES"].strip(),
    "secret_expires_at": cert_info["expires_at"],
}

updated = False
for idx, existing in enumerate(items):
    if isinstance(existing, dict) and str(existing.get("tenant_id") or "").strip().lower() == tid.lower():
        items[idx] = record
        updated = True
        break
if not updated:
    items.append(record)

tmp_path = out_path.with_suffix(out_path.suffix + ".tmp")
fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    json.dump(items, f, ensure_ascii=False, indent=2)
    f.write("\n")
os.replace(tmp_path, out_path)
os.chmod(out_path, 0o600)
print(len(items))
PYEOF
)"

  # 彻底登出并销毁本轮临时 AZURE_CONFIG_DIR
  cleanup_tmp
  SUCCESS_TOTAL=$((SUCCESS_TOTAL + 1))

  echo ""
  echo "🎉 已完成「${FINAL_ORG_NAME}」初始化并增量保存！(当前文件共 ${SAVED_COUNT} 个全局，本轮临时登录态已彻底清除)"
  read -r -p "按回车继续初始化下一个全局，或输入 q 结束退出: " NEXT_ACT
  if [[ "${NEXT_ACT:-}" =~ ^[Qq]$ ]]; then
    break
  fi
done

echo ""
echo "========================================================================"
echo "✅ 批量初始化结束！本次共处理 ${SUCCESS_TOTAL} 个全局。"
echo "📄 导出文件: $(cd "$(dirname "$OUTPUT_FILE")" && pwd)/$(basename "$OUTPUT_FILE")"
echo "👉 下一步: 打开 Office365 Manager 面板 → 组织管理 → 导入 / 导出 → 导入配置，"
echo "   将该 JSON 文件拖入即可一次性导入所有全局（导入后面板将以 Fernet 加密存储私钥，"
echo "   请及时粉碎或加密归档本地的 ${OUTPUT_FILE} 文件）。"
echo "========================================================================"
