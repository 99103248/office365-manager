# Office365 Manager

现代化的 Microsoft 365 / Office 365 多租户管理与批量运维平台（`v2.8.0`），基于 **FastAPI + React 18 + TypeScript + Tailwind CSS** 构建，前后端打包为单容器多架构镜像（`linux/amd64` / `linux/arm64`）。

> 兼容原版 `office365-manager` 的 `config.json` 与 4 列 CSV 凭证一键导入，自动忽略旧密码哈希并使用 Fernet 加密存储租户密钥。

## 核心功能

- **双云多租户托管与 2099 长效凭证在线轮换**：同时支持 **国际版 (Global)** 与 **世纪互联 (21Vianet)**；支持 **X.509 证书 (`client_assertion`)** 与 **客户端密钥** 双认证，敏感密钥/私钥采用 MultiFernet 加密落盘，常规页面永不回显明文；内置 **「长效凭证与轮换」** 模块，突破 Entra 网页端 24 个月限制，通过 Graph API `POST /v1.0/applications/{objectId}/addPassword` 或 `keyCredentials` 一键在线签发至 `2099-12-31` / `2299-12-31`（遇租户 `appManagementPolicy` 策略限制自动降级至最长允许期限并零停机热切换）；支持 CSV / JSON 批量导入与完整迁移备份导出（含管理员密码 + TOTP 二次核验与审计记录）。
- **精细化用户与目录管理**：全局组织切换器、跨组织搜人（`⌘K` / `Ctrl+K`）、按显示名/UPN/邮箱/域名/目录角色/启用状态筛选、列表多选快捷批量操作（启用/禁用并踢下线/撤销会话/分配或回收许可/删除/Excel & CSV 导出）、单用户详情抽屉与 **30 天回收站**（支持批量恢复与彻底清除）。
- **多入口自助注册（`/self-register` & `/r/{slug}`）**：支持创建多个公开注册入口并分别绑定目标租户、允许域名、默认许可、密码策略、通用口令/批量独立邀请码、邮箱前缀强查重（覆盖活跃用户/别名/邮件组/回收站）、许可余量预检与失败自动回滚、Cloudflare Turnstile 人机验证及 IP 限流防护。
- **异步批量任务引擎（6 类）**：规则批量创建、CSV 导入创建（在线校验预览）、批量删除用户（全分页扫描目录角色与 PIM 资格防误删管理员、白名单与二次核对）、批量重置密码、批量分配/回收许可、批量启用/禁用。支持单步随机抖动错峰间隔、暂停、继续、终止、服务重启断点续跑与失败原因归类统计。
- **敏感凭据保护与管理员 2FA**：常规导出不含密码，需要导出账号密码时需进入任务详情验证管理员密码（及 TOTP 动态口令）后领取，支持**阅后即焚**与定时自动擦除，全程记录审计日志。
- **SKU 映射与审计**：内置 600+ 条 SKU 中文产品名映射，支持编辑、新增、导入 JSON/微软官方 Licensing CSV 与导出备份；可配置余量阈值、百分比阈值与密钥/证书到期预警天数；全量操作审计日志支持筛选与防公式注入 CSV 导出。
- **深浅色主题**：支持跟随系统 / 浅色 / 深色模式，自适应桌面与移动端布局。

## 界面预览

以下截图取自生产环境真实运行界面（敏感租户名称、域名与用户账号信息已脱敏打码）：

| 工作台（深色） | 工作台（浅色） |
| :---: | :---: |
| ![工作台深色](docs/screenshots/dashboard-dark.png) | ![工作台浅色](docs/screenshots/dashboard-light.png) |

| 用户管理 | 用户详情与许可 |
| :---: | :---: |
| ![用户管理](docs/screenshots/users.png) | ![用户详情与许可](docs/screenshots/user-drawer.png) |

| 批量任务中心 | 组织管理 |
| :---: | :---: |
| ![批量任务中心](docs/screenshots/batch-tasks.png) | ![组织管理](docs/screenshots/organizations.png) |

| 系统设置 · SKU 映射 |
| :---: |
| ![系统设置 SKU 映射](docs/screenshots/settings-sku.png) |

## 快速部署（推荐：Docker Compose + 镜像）

```bash
mkdir -p office365 && cd office365
curl -fsSL https://raw.githubusercontent.com/99103248/office365-manager/main/docker-compose.yml -o docker-compose.yml
docker compose up -d
```

默认镜像地址：
- GHCR：`ghcr.io/99103248/office365-manager:latest`（同时提供 `:2.8.0`、`:2.8` 标签）
- Docker Hub：配置 GitHub Secrets `DOCKERHUB_USERNAME` 与 `DOCKERHUB_TOKEN` 后可由 GitHub Actions 自动同步多架构镜像

默认端口绑定为 `127.0.0.1:5000`，仅本机可访问，推荐配合 Caddy / Nginx 配置 HTTPS 反向代理：

```caddyfile
m365.example.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:5000
}
```

> Caddy 默认自动注入 `X-Forwarded-For` 与 `X-Forwarded-Proto`，`docker-compose.yml` 已默认配置 `FORWARDED_ALLOW_IPS=127.0.0.1,172.16.0.0/12` 识别真实访客 IP。如需直接通过局域网或公网端口直连访问（无反向代理），请设置 `PORT_BIND=0.0.0.0:5000`、`FORWARDED_ALLOW_IPS=127.0.0.1` 并关闭 `COOKIE_SECURE`。新数据库默认账号和密码均为 `admin`，接入真实租户前请务必在「系统设置 → 安全」中修改密码。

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
| `User.ReadWrite.All` | Application（必填） | 创建/编辑/删除普通用户、启用与禁用、撤销登录会话、分配与回收许可证 |
| `User.DeleteRestore.All` | Application（必填） | 用户 30 天回收站恢复与永久清除（无需 `Directory.ReadWrite.All` 全目录写权） |
| `Directory.Read.All` | Application（必填） | 目录与群组成员只读扫描、应用凭证到期只读盘点 |
| `RoleManagement.Read.Directory` | Application（必填） | 目录角色只读核验（支撑删除前的管理员防误删保护，无需角色写权） |
| `Organization.Read.All` | Application（必填） | 读取租户名称、国家/地区代码（自动填充 `usageLocation`）与订阅概况 |
| `Domain.Read.All` | Application（必填） | 读取已验证域名与默认域名 |
| `Application.ReadWrite.OwnedBy` | Application（可选自管） | 配合将服务主体设为应用自身 Owner，支持面板在线一键签发/轮换 2099 长效密钥与 X.509 证书（无法触碰租户内任何其他应用） |

> **兼容全量管理模式**：若确实需要通过本面板直接任免管理员角色，可额外授予 `RoleManagement.ReadWrite.Directory`（及 `Directory.ReadWrite.All`）；未授予时面板会自动隐藏并锁定角色变更入口，权限检测将标记为 **「最小权限安全就绪」**。

### 2. 目录角色（Directory Roles，**重置密码必填**）

> 仅授予上述 API 应用权限时，应用级重置普通用户密码会返回 `Insufficient privileges`。请在 Entra 管理中心 → **角色和管理员** 中，将以下角色分配给该应用的**企业应用程序（Service Principal）**：

- **`User Administrator`（用户管理员）** — **必填**：用于应用级重置普通用户密码与管理普通用户（微软 RBAC 硬限制该角色无法重置或删除全局管理员）。
- **`Privileged Role Administrator`（特权角色管理员）** — **可选高权（最小权限模式请勿分配）**：仅在需要在面板内任免目录角色时分配。

### 3. 长效 X.509 证书 (`client_assertion`) 与 Graph `addPassword` 2099 超长效密钥

- **突破 Entra 网页端 24 个月限制**：Microsoft Entra 管理中心网页端创建密钥最长仅支持 24 个月。在面板 **「组织管理 → 更多操作 → 长效凭证与轮换」** 中，可一键通过 Graph API `POST /v1.0/applications/{objectId}/addPassword` 或公钥证书 `keyCredentials` 签发自定义 `endDateTime`（支持 `2099-12-31T23:59:59Z`、`2299-12-31T23:59:59Z`、`10 年`、`5 年`、`2 年` 等）；若目标租户受 `appManagementPolicy` 寿命上限约束，系统会自动阶梯降级至该租户允许的最长有效期并执行 OAuth2 STS 实测与零停机热切换。
- **X.509 证书认证（推荐）**：换取 Token 时采用 RFC 7523 `RS256` 签名 JWT `client_assertion`，网络全程零共享密钥传输，私钥与客户端密钥均在本地 SQLite 中经 MultiFernet 加密存储，常规界面永不回显明文。
- **温和速率模式（防风控节流）**：面向开发版/教育版多全局场景，系统默认批量并发已调优为 `2`、单条操作间隔 `600 ms`（附带 `±30%` 随机抖动），跨租户连通性/权限巡检与全局搜人默认双路错峰执行，避免触发 Entra / Graph 反滥用限流。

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

全部全局循环跑完后，将生成的 `o365_orgs_import.json` 拖入面板 **「组织管理 → 导入 / 导出 → 导入配置」** 即可一次性加密入库（导入后请及时删除或加密归档本地 JSON 文件）。

## 本地开发

```bash
# 后端
cd backend && python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
ENABLE_API_DOCS=true DATA_DIR=$(pwd)/../data uvicorn app.main:app --reload --port 5000

# 测试
pytest -v backend/tests

# 前端
cd frontend && npm install && npm run dev
```

设置 `ENABLE_API_DOCS=true` 时，交互式 API 文档位于 `/docs`（生产环境默认关闭）。
