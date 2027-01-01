# Office365 Manager

现代化的 Microsoft 365 / Office 365 多租户管理与批量运维平台（`v2.10.0`），基于 **FastAPI + React 18 + TypeScript + Tailwind CSS + SQLite** 构建，同时支持国际版与世纪互联，提供 Linux `amd64` 与 `arm64` 单容器多架构镜像。

[版本变更与升级检查 (v2.9.0)](docs/v2.9.0.md) · [历史版本说明 (v2.8.0)](docs/v2.8.0.md) · [GitHub 仓库](https://github.com/99103248/office365-manager)

## 核心功能与日常操作

- **双云多租户托管与 2099 长效凭证在线轮换**：同时支持 **国际版 (Global)** 与 **世纪互联 (21Vianet)**；支持 **X.509 证书 (`client_assertion`)** 与 **客户端密钥** 双认证，敏感密钥/私钥采用 MultiFernet 加密落盘（支持逗号分隔多密钥零停机平滑轮换），常规页面永不回显明文；内置 **「长效凭证与轮换」** 模块，突破 Entra 网页端 24 个月限制，通过 Graph API `POST /v1.0/applications/{objectId}/addPassword` 或 `keyCredentials` 一键在线签发至 `2099-12-31` / `2299-12-31`（遇租户 `appManagementPolicy` 策略限制自动降级至最长允许期限并零停机热切换）。
- **租户安全态势评分、目录配额、DNS 诊断与持久化快照**：默认每页 25 条，优先读取本地持久化概况快照（`OrganizationSnapshot`）并共享进程级 Graph 请求预算（`GraphGate`）；组织概况内置 **目录对象容量配额 (`directory_quota`)**、**5 项安全态势基线评分 (`security_posture`)**（含 `2–4` 名全局管理员基线与 `.onmicrosoft.com` 云原生应急管理员核验）、**SKU `service_plans` 子服务计划明细**，以及 **域名 DNS (`MX` / `SPF` / `Autodiscover`) DoH 在线实时比对诊断**（离线网络自动优雅降级）与 **目录群组浏览器**（区分 Microsoft 365 群组、安全组、动态规则及组绑定许可）。
- **全链路用户治理（UPN 改名与别名、子服务精细开关、MFA/TAP 救急、OneDrive 容量与登录风险审计）**：全局组织切换器（支持置顶与最近访问）、跨组织搜人（`⌘K` / `Ctrl+K`），支持按角色、域名、启用状态及 **特定订阅 SKU / 未分配许可 (`unlicensed`)** 精准筛选；支持 **修改登录名 UPN / 域名后缀与邮箱别名 (`otherMails`)**、**许可证 `disabledPlans` 子服务精细开关**、**MFA 认证方式管理与重置**、**一键签发 TAP 临时访问通行证**、**OneDrive 网盘站点与已用容量核查**、**最近登录时间 / IP / 国家与风险审计**，以及 **目录角色任免（全局管理员等 Tier-0 角色强制校验网站管理员密码 + 2FA 二次验证码与防唯一全局管理员锁死保护）**。
- **多入口自助注册与名额保留核实（`/self-register` & `/r/{slug}`）**：支持多公开入口、Turnstile 预检、通用口令与批量独立邀请码，入口可配置默认开通「密码永不过期」账号；当目录创建后许可结果待确认时，持久化保留名额（`RegistrationHold`）并后台轮询核实，绝不误退席位或误删账号。
- **异步批量任务引擎（6 类）与待核实隔离**：支持规则创建（支持统一启用密码永不过期）、CSV 创建（支持按行 `password_never_expires` 列）、批量删除、重置密码、分配/回收许可、批量启用/禁用；支持温和错峰间隔、暂停/继续/终止、服务重启断点恢复，并将结果未明项（`WriteUncertain`）独立隔离为「待核实」，防止盲目重放写入。
- **纵深凭据防护、TOTP 防重放与有界限流**：常规组织清单导出不含密钥；导出含密钥/私钥的迁移备份、单次明文查看新签发密钥、任免最高特权目录角色或领取批量任务初始密码时，均需验证当前管理员密码及 **2FA TOTP 动态口令**（严格执行 **RFC 6238 90 秒窗口防重放**，支持**阅后即焚**与定时自动擦除）；内置有界 LRU 防内存耗尽限流器与 `Cross-Origin-Opener-Policy: same-origin` 隔离头，审计日志全程脱敏留痕并记录所有 MFA 验证失败事件。

## 界面预览

以下截图均来自隔离环境，组织、账号和任务为虚构示例。

| 工作台（深色） | 工作台（浅色） |
| :---: | :---: |
| ![工作台深色](docs/screenshots/dashboard-dark.png) | ![工作台浅色](docs/screenshots/dashboard-light.png) |

| 用户管理 | 用户详情与许可 |
| :---: | :---: |
| ![用户管理](docs/screenshots/users.png) | ![用户详情与许可](docs/screenshots/user-drawer.png) |

| 批量任务中心 | 组织管理 |
| :---: | :---: |
| ![批量任务中心](docs/screenshots/batch-tasks.png) | ![组织管理](docs/screenshots/organizations.png) |

| 自助注册 | 注册记录 |
| :---: | :---: |
| ![自助注册](docs/screenshots/registration.png) | ![注册记录](docs/screenshots/registration-records.png) |

| 手机组织页 | 手机用户页 | 手机注册记录 |
| :---: | :---: | :---: |
| ![手机组织页](docs/screenshots/organizations-mobile.png) | ![手机用户页](docs/screenshots/users-mobile.png) | ![手机注册记录](docs/screenshots/registration-mobile.png) |

[查看系统设置与 SKU 映射](docs/screenshots/settings-sku.png)

## Docker Compose 部署

首次部署前建议通过交互输入设置管理员初始密码：

```bash
mkdir -p office365 && cd office365
curl -fsSL https://raw.githubusercontent.com/99103248/office365-manager/main/docker-compose.yml -o docker-compose.yml
read -rsp '管理员初始密码 ' ADMIN_PASSWORD && echo
ADMIN_PASSWORD="${ADMIN_PASSWORD:?初始密码不能为空}" docker compose up -d
unset ADMIN_PASSWORD
```

默认镜像地址：
- GHCR：`ghcr.io/99103248/office365-manager:latest`（同时提供 `:2.10.0`、`:2.10` 标签，支持通过 `O365_IMAGE` 固定版本或 `@sha256` 摘要）

默认仅绑定 `127.0.0.1:5000`。通过 HTTPS 反向代理对外服务时，在 Compose 的环境配置中启用 `COOKIE_SECURE=true`，并按实际代理地址设置 `FORWARDED_ALLOW_IPS`：

```caddyfile
m365.example.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:5000
}
```

> Caddy 默认自动注入 `X-Forwarded-For` 与 `X-Forwarded-Proto`，`docker-compose.yml` 已默认配置 `FORWARDED_ALLOW_IPS=127.0.0.1,172.16.0.0/12` 识别真实访客 IP。首次初始化若使用默认账号，请在接入租户前进入「系统设置 → 安全」修改密码并开启两步验证。

## 环境变量

| 变量名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `PORT` | `5000` | 容器内服务监听端口 |
| `DATA_DIR` | `/data` | SQLite 数据库、`.master.key` 与任务日志持久化目录 |
| `TZ` | `Asia/Shanghai` | 容器与默认显示时区 |
| `ADMIN_USERNAME` | `admin` | 初始管理员用户名（仅首次初始化生效） |
| `ADMIN_PASSWORD` | `admin` | 初始管理员密码（仅首次初始化生效） |
| `ENCRYPTION_KEY` | 自动生成 | MultiFernet 加密主密钥（支持逗号分隔多密钥平滑轮换）；未设置时持久化至 `$DATA_DIR/.master.key` |
| `SECRET_KEY` | 自动派生 | 会话与令牌签名密钥；未设置时基于主密钥自动派生 |
| `SESSION_TTL_HOURS` | `24` | 登录会话有效期（小时） |
| `COOKIE_SECURE` | `false` | HTTPS 反代部署时建议设为 `true` |
| `FORWARDED_ALLOW_IPS` | `127.0.0.1`（Compose 默认含 `172.16.0.0/12`） | 信任的反向代理 IP 或 CIDR；公网直连无反代时请保持 `127.0.0.1` |
| `ENABLE_API_DOCS` | `false` | 设为 `true` 时开放 `/docs`、`/redoc` 与 `/openapi.json` 交互式文档 |

> 升级或备份时请停止服务并完整备份 `data` 目录（包含隐藏文件 `.master.key`、`app.db` 与 `tasks/`）。

## 所需 Microsoft Entra 应用权限与目录角色

### 1. 最小权限安全模式（强烈推荐：E5 开发版 / 教育版多全局托管）

由于 E5 开发版与教育版租户默认不包含 Entra Workload ID Premium（无法配置服务主体 IP 条件访问），推荐仅授予以下 **6 项基础应用程序权限**（外加可选自管权限 `Application.ReadWrite.OwnedBy`）+ **1 项目录角色**，从微软云端底层硬件级隔离全局管理员（即使凭证泄露也无法提权或篡改管理员）：

| 权限名称 | 类型 | 用途说明 |
| :--- | :--- | :--- |
| `User.ReadWrite.All` | Application（必填） | 创建/编辑/删除普通用户、扩展组织档案、密码永不过期 (`passwordPolicies`)、启用与禁用、撤销会话、按 SKU 筛选及许可证分配/回收 |
| `User.DeleteRestore.All` | Application（必填） | 用户 30 天回收站恢复与永久清除（无需 `Directory.ReadWrite.All` 全目录写权） |
| `Directory.Read.All` | Application（必填） | 目录群组浏览器、用户所属群组 (`/memberOf`) 与组继承许可溯源、应用凭证到期只读盘点 |
| `RoleManagement.Read.Directory` | Application（必填） | 目录角色只读核验（支撑删除前管理员防误删保护，以及全局管理员人数与 `.onmicrosoft.com` 应急账号安全态势巡检，无需角色写权） |
| `Organization.Read.All` | Application（必填） | 读取租户名称、国家/地区代码（自动填充 `usageLocation`）、目录容量配额 (`directorySizeQuota`) 与订阅 SKU（含 `servicePlans` 子服务明细） |
| `Domain.Read.All` | Application（必填） | 读取已验证域名、默认域名及 `serviceConfigurationRecords`（`MX` / `SPF` / `Autodiscover`）域名 DNS 在线诊断 |
| `Application.ReadWrite.OwnedBy` | Application（可选自管） | 配合将服务主体设为应用自身 Owner，支持面板在线一键签发/轮换 2099 长效密钥与 X.509 证书（无法触碰租户内任何其他应用） |

> **兼容全量管理模式**：若确实需要通过本面板直接任免管理员角色，可额外授予 `RoleManagement.ReadWrite.Directory`（及 `Directory.ReadWrite.All`）；未授予时面板会自动隐藏并锁定角色变更入口，权限检测将标记为 **「最小权限安全就绪」**。

### 2. 目录角色（Directory Roles，**重置密码必填**）

> 仅授予上述 API 应用权限时，应用级重置普通用户密码会返回 `Insufficient privileges`。请在 Entra 管理中心 → **角色和管理员** 中，将以下角色分配给该应用的**企业应用程序（Service Principal）**：

- **`User Administrator`（用户管理员）** — **必填**：用于应用级重置普通用户密码与管理普通用户（微软 RBAC 硬限制该角色无法重置或删除全局管理员）。
- **`Privileged Role Administrator`（特权角色管理员）** — **可选高权（最小权限模式请勿分配）**：仅在需要在面板内任免目录角色时分配。

### 3. 长效 X.509 证书 (`client_assertion`) 与 Graph `addPassword` 2099 超长效密钥

- **突破 Entra 网页端 24 个月限制**：Microsoft Entra 管理中心网页端创建密钥最长仅支持 24 个月。在面板 **「组织管理 → 更多操作 → 长效凭证与轮换」** 中，可一键通过 Graph API `POST /v1.0/applications/{objectId}/addPassword` 或公钥证书 `keyCredentials` 签发自定义 `endDateTime`（支持 `2099-12-31T23:59:59Z`、`2299-12-31T23:59:59Z`、`10 年`、`5 年`、`2 年` 等）；若目标租户受 `appManagementPolicy` 寿命上限约束，系统会自动阶梯降级至该租户允许的最长有效期并执行 OAuth2 STS 实测与零停机热切换。
- **X.509 证书认证（推荐）**：换取 Token 时采用 RFC 7523 `RS256` 签名 JWT `client_assertion`，网络全程零共享密钥传输，私钥与客户端密钥均在本地 SQLite 中经 MultiFernet 加密存储，常规界面永不回显明文。
- **温和速率模式（防风控节流）**：面向开发版/教育版多全局场景，系统默认批量并发已调优为 `2`、单条操作间隔 `600 ms`（附带 `±30%` 随机抖动），配合 `GraphGate` 进程级请求预算与后台双路错峰巡检，避免触发 Entra / Graph 反滥用限流。

### 4. 多全局本地一键批量初始化脚本（免手点网页、防串号关联）

当需要接入多个开发版 / 教育版全局时，可在**你自己的本地电脑**运行仓库自带的交互式批量初始化脚本（基于微软官方 `Microsoft Graph Command Line Tools` 纯内存 OAuth 2.0 设备码授权流，**无需安装 Azure CLI**），无需逐个去 Entra 网页后台手动点选：

- **跨环境物理隔离**：采用设备码模式，可在每个全局各自独立的指纹浏览器窗口或无痕窗口确认授权（零浏览器 Cookie 混用、零本地令牌缓存落盘、全局管理员账密绝不经过云服务器机房 IP），并在登录后自动预检当前账号是否具备全局管理员权限。
- **一户一证 + 自动开启 OwnedBy 在线自管**：自动创建应用注册、签发独立 RSA-2048 X.509 证书（或 `-AuthType secret` 长效密钥，支持 `-EndDate 2099-12-31` 及策略自动回退）、授予 **6 项最小应用权限 + `Application.ReadWrite.OwnedBy` 自管绑定**并分配 **`User Administrator`** 角色，增量汇总至同一个 `o365_orgs_import.json`（仅当前系统用户可读）。

```powershell
# Windows (零外部依赖，原生支持 Windows PowerShell 5.1 与 PowerShell 7+)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\bootstrap-multi-orgs.ps1 -EndDate 2099-12-31
```

```bash
# macOS / Linux (仅需系统自带 openssl 与 python3，无需安装 az CLI)
./scripts/bootstrap-multi-orgs.sh --end-date 2099-12-31
```

全部全局循环跑完后，将生成的 `o365_orgs_import.json` 拖入面板 **「组织管理 → 更多操作 → 导入 CSV / config.json」** 预览确认即可一次性加密入库（导入后请及时删除或加密归档本地 JSON 文件）。

## 本地开发

```bash
# 在仓库根目录运行后端与测试
python3 -m venv backend/.venv
source backend/.venv/bin/activate
pip install -r backend/requirements-dev.txt
pytest -q backend/tests
ENABLE_API_DOCS=true DATA_DIR="$PWD/data" uvicorn app.main:app --app-dir backend --reload --port 5000

# 另开终端运行前端
cd frontend
npm ci
npm run dev
```

设置 `ENABLE_API_DOCS=true` 时，交互式 API 文档位于 `/docs`（生产环境默认关闭）。
