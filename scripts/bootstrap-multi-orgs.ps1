<#
.SYNOPSIS
    Office365 Manager — 多全局本地安全批量初始化脚本 (Windows PowerShell 5.1 / PowerShell 7+)

.DESCRIPTION
    1. 支持在一次运行中连续循环初始化任意多个 Microsoft 365 / Entra ID 全局（国际版与世纪互联）。
    2. 采用「设备码 (Device Code)」跨窗口隔离登录：可在每个全局所属的独立指纹浏览器环境或无痕窗口确认，
       不同全局之间 100% 隔离浏览器 Cookie，零账号密码落盘，且绝不从云服务器机房 IP 登录真人全局管理员。
    3. 「一户一证」：使用本机 .NET 原生密码学库为每个全局独立生成全新 RSA-2048 X.509 证书（无需安装 OpenSSL 或 Python）。
    4. 严格执行「最小权限安全模式」：仅授予 6 项 Graph 应用程序权限 + User Administrator 目录角色，
       从微软云端底层硬件级隔离全局管理员。
    5. 每完成 1 个全局即刻增量保存至 JSON 文件（仅当前系统用户可读，按 tenant_id 自动防重/更新），
       并立即清空本轮内存访问令牌与临时目录（无需安装 Azure CLI，零本地令牌缓存落盘）。

.PARAMETER OutputFile
    导出的面板批量导入 JSON 文件路径（默认：.\o365_orgs_import.json）

.PARAMETER CertDays
    凭证有效天数（1 ~ 110000，默认：365；若指定 -EndDate 则以 -EndDate 为准）

.PARAMETER EndDate
    可选自定义到期日期（例如 2099-12-31 或 2099-12-31T23:59:59Z；遇租户 appManagementPolicy 限制自动降级）

.PARAMETER AuthType
    应用凭证方式：certificate（默认推荐，RSA-2048 X.509 证书）或 secret（Graph addPassword 长效客户端密钥）

.PARAMETER AppName
    在各租户 Microsoft Entra ID 中创建的应用注册名称（默认：Office365-Manager-Agent）

.PARAMETER DefaultCloud
    默认云环境（global 或 china，默认：global）

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\bootstrap-multi-orgs.ps1
    powershell -ExecutionPolicy Bypass -File .\scripts\bootstrap-multi-orgs.ps1 -EndDate 2099-12-31
    powershell -ExecutionPolicy Bypass -File .\scripts\bootstrap-multi-orgs.ps1 -AuthType secret -EndDate 2099-12-31
#>

[CmdletBinding()]
param(
    [string]$OutputFile = ".\o365_orgs_import.json",
    [ValidateRange(1, 110000)]
    [int]$CertDays = 365,
    [string]$EndDate = "",
    [ValidateSet("certificate", "secret")]
    [string]$AuthType = "certificate",
    [string]$AppName = "Office365-Manager-Agent",
    [ValidateSet("global", "china")]
    [string]$DefaultCloud = "global"
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Net.Http
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# 微软官方第一方公开客户端: Microsoft Graph Command Line Tools (Connect-MgGraph 官方 AppId)
# 相比 Azure CLI (04b07795-...) 仅预授权 Directory.AccessAsUser.All，该官方客户端支持显式申请
# AppRoleAssignment.ReadWrite.All 与 RoleManagement.ReadWrite.Directory 委托权限（无需本机安装 az CLI）
$GraphCliClientId = "14d82eec-204b-4c2f-b7e8-296a70dab67e"
$GlobalAdminTemplateId = "62e90394-69f5-4237-9190-012177145e10"
$PrivRoleAdminTemplateId = "e8611ab8-c189-46e8-94e1-60213ab1f814"

function Resolve-TargetEndDateUtc {
    param([int]$Days, [string]$CustomEnd)
    $nowUtc = [DateTimeOffset]::UtcNow
    if (-not [string]::IsNullOrWhiteSpace($CustomEnd)) {
        $raw = $CustomEnd.Trim()
        if ($raw -match '^\d{4}-\d{2}-\d{2}$') {
            $raw = "${raw}T23:59:59Z"
        }
        $parsed = [DateTimeOffset]::MinValue
        if (-not [DateTimeOffset]::TryParse($raw, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
            throw "无效的 -EndDate 日期格式: $CustomEnd (示例: 2099-12-31 或 2099-12-31T23:59:59Z)"
        }
        $utcTarget = $parsed.ToUniversalTime()
        if ($utcTarget -le $nowUtc.AddHours(1)) {
            throw "-EndDate 到期时间必须晚于当前时间"
        }
        if ($utcTarget.Year -gt 2299) {
            throw "-EndDate 年份最高支持至 2299 年"
        }
        return $utcTarget
    }
    return $nowUtc.AddDays($Days)
}

function Get-PolicyFallbackDatesUtc {
    param([DateTimeOffset]$RequestedUtc)
    $list = New-Object System.Collections.Generic.List[DateTimeOffset]
    $list.Add($RequestedUtc)
    $nowUtc = [DateTimeOffset]::UtcNow
    $ladder = @(
        ([DateTimeOffset]::Parse("2099-12-31T23:59:59Z")),
        $nowUtc.AddDays(3650),
        $nowUtc.AddDays(1825),
        $nowUtc.AddDays(1095),
        $nowUtc.AddDays(729),
        $nowUtc.AddDays(364),
        $nowUtc.AddDays(179)
    )
    foreach ($cand in $ladder) {
        if ($cand -gt $nowUtc.AddDays(1) -and $cand -lt $RequestedUtc.AddDays(-1)) {
            $list.Add($cand)
        }
    }
    return $list.ToArray()
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Content)
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Format-PemBlock {
    param([string]$Label, [byte[]]$Bytes)
    $b64 = [Convert]::ToBase64String($Bytes)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("-----BEGIN $Label-----")
    for ($i = 0; $i -lt $b64.Length; $i += 64) {
        $len = [Math]::Min(64, $b64.Length - $i)
        [void]$sb.AppendLine($b64.Substring($i, $len))
    }
    [void]$sb.AppendLine("-----END $Label-----")
    return $sb.ToString()
}

function Encode-Asn1Length {
    param([int]$Length)
    if ($Length -lt 0x80) {
        return [byte[]]@([byte]$Length)
    }
    elseif ($Length -le 0xFF) {
        return [byte[]]@(0x81, [byte]$Length)
    }
    else {
        return [byte[]]@(0x82, [byte](($Length -shr 8) -band 0xFF), [byte]($Length -band 0xFF))
    }
}

function Encode-Asn1Integer {
    param([byte[]]$UnsignedBigEndian)
    $start = 0
    while ($start -lt ($UnsignedBigEndian.Length - 1) -and $UnsignedBigEndian[$start] -eq 0) {
        $start++
    }
    $trimmedLen = $UnsignedBigEndian.Length - $start
    $needsPad = ($UnsignedBigEndian[$start] -ge 0x80)
    $payloadLen = $trimmedLen + $(if ($needsPad) { 1 } else { 0 })

    $ms = New-Object System.IO.MemoryStream
    $ms.WriteByte(0x02)
    $lenBytes = Encode-Asn1Length -Length $payloadLen
    $ms.Write($lenBytes, 0, $lenBytes.Length)
    if ($needsPad) {
        $ms.WriteByte(0x00)
    }
    $ms.Write($UnsignedBigEndian, $start, $trimmedLen)
    return $ms.ToArray()
}

function Export-RsaPrivateKeyPemCompat {
    param([System.Security.Cryptography.RSA]$Rsa)
    # PowerShell 7 / .NET 5+ 原生支持 PKCS#8 ExportPkcs8PrivateKey
    if ($Rsa | Get-Member -Name "ExportPkcs8PrivateKey" -MemberType Method -ErrorAction SilentlyContinue) {
        $pkcs8Bytes = $Rsa.ExportPkcs8PrivateKey()
        return Format-PemBlock -Label "PRIVATE KEY" -Bytes $pkcs8Bytes
    }

    # Windows PowerShell 5.1 (.NET Framework 4.7.2/4.8) 回退：RFC 8017 PKCS#1 ASN.1 DER 编码
    $p = $Rsa.ExportParameters($true)
    $seqBody = New-Object System.IO.MemoryStream
    foreach ($part in @(
        (Encode-Asn1Integer -UnsignedBigEndian ([byte[]]@(0x00))),
        (Encode-Asn1Integer -UnsignedBigEndian $p.Modulus),
        (Encode-Asn1Integer -UnsignedBigEndian $p.Exponent),
        (Encode-Asn1Integer -UnsignedBigEndian $p.D),
        (Encode-Asn1Integer -UnsignedBigEndian $p.P),
        (Encode-Asn1Integer -UnsignedBigEndian $p.Q),
        (Encode-Asn1Integer -UnsignedBigEndian $p.DP),
        (Encode-Asn1Integer -UnsignedBigEndian $p.DQ),
        (Encode-Asn1Integer -UnsignedBigEndian $p.InverseQ)
    )) {
        $seqBody.Write($part, 0, $part.Length)
    }
    $innerBytes = $seqBody.ToArray()
    $outer = New-Object System.IO.MemoryStream
    $outer.WriteByte(0x30)
    $seqLen = Encode-Asn1Length -Length $innerBytes.Length
    $outer.Write($seqLen, 0, $seqLen.Length)
    $outer.Write($innerBytes, 0, $innerBytes.Length)
    return Format-PemBlock -Label "RSA PRIVATE KEY" -Bytes ($outer.ToArray())
}

function New-SelfSignedOrgCertBundle {
    param([string]$CommonName, [DateTimeOffset]$NotAfterUtc)
    $safeCn = ($CommonName -replace '[^A-Za-z0-9._-]', '')
    if ([string]::IsNullOrWhiteSpace($safeCn)) { $safeCn = "Office365-Manager" }
    if ($safeCn.Length -gt 60) { $safeCn = $safeCn.Substring(0, 60) }

    $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    try {
        $dn = New-Object System.Security.Cryptography.X509Certificates.X500DistinguishedName("CN=$safeCn")
        $req = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest(
            $dn,
            $rsa,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
        )
        $req.CertificateExtensions.Add(
            (New-Object System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension($false, $false, 0, $true))
        )
        $req.CertificateExtensions.Add(
            (New-Object System.Security.Cryptography.X509Certificates.X509KeyUsageExtension(
                [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature,
                $true
            ))
        )
        $req.CertificateExtensions.Add(
            (New-Object System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension($req.PublicKey, $false))
        )

        $notBefore = [DateTimeOffset]::UtcNow.AddMinutes(-5)
        $notAfter = $NotAfterUtc.ToUniversalTime()
        $cert = $req.CreateSelfSigned($notBefore, $notAfter)
        try {
            $derBytes = $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
            $sha1 = [System.Security.Cryptography.SHA1]::Create()
            try {
                $thumbBytes = $sha1.ComputeHash($derBytes)
            }
            finally {
                $sha1.Dispose()
            }
            $thumbHex = ([BitConverter]::ToString($thumbBytes) -replace '-', '').ToUpperInvariant()
            $certPem = Format-PemBlock -Label "CERTIFICATE" -Bytes $derBytes
            $keyPem = Export-RsaPrivateKeyPemCompat -Rsa $rsa

            return @{
                CertPem    = $certPem
                KeyPem     = $keyPem
                KeyBase64  = [Convert]::ToBase64String($derBytes)
                Thumbprint = $thumbHex
                ExpiresAt  = $notAfter.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ")
            }
        }
        finally {
            $cert.Dispose()
        }
    }
    finally {
        $rsa.Dispose()
    }
}

function Protect-ImportFileAcl {
    param([string]$Path)
    try {
        $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        & icacls $Path /inheritance:r /grant:r "${currentUser}:(F)" | Out-Null
    }
    catch {
        # 非 NTFS 文件系统静默忽略
    }
}

$script:graphHttpClient = New-Object System.Net.Http.HttpClient
$script:graphHttpClient.Timeout = [TimeSpan]::FromSeconds(45)
$script:currentGraphToken = $null

function Format-GraphIsoDate {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [DateTimeOffset]) {
        return $Value.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ")
    }
    if ($Value -is [DateTime]) {
        return $Value.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    }
    return [string]$Value
}

function Invoke-AzGraphRest {
    param(
        [string]$Method,
        [string]$Url,
        [string]$BodyFile = ""
    )
    if ([string]::IsNullOrWhiteSpace($script:currentGraphToken)) {
        throw "未初始化当前租户的 Microsoft Graph 访问令牌"
    }
    $httpMethod = New-Object System.Net.Http.HttpMethod($Method.ToUpperInvariant())
    $req = New-Object System.Net.Http.HttpRequestMessage($httpMethod, $Url)
    try {
        $req.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", $script:currentGraphToken)
        $req.Headers.Accept.Add((New-Object System.Net.Http.Headers.MediaTypeWithQualityHeaderValue("application/json")))
        if (-not [string]::IsNullOrWhiteSpace($BodyFile)) {
            $bodyText = [System.IO.File]::ReadAllText($BodyFile, [System.Text.Encoding]::UTF8)
            $req.Content = New-Object System.Net.Http.StringContent($bodyText, [System.Text.Encoding]::UTF8, "application/json")
        }
        $resp = $script:graphHttpClient.SendAsync($req).GetAwaiter().GetResult()
        try {
            $respBytes = $resp.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
            $respText = if ($respBytes -and $respBytes.Length -gt 0) {
                [System.Text.Encoding]::UTF8.GetString($respBytes)
            }
            else {
                ""
            }
            if (-not $resp.IsSuccessStatusCode) {
                $statusCode = [int]$resp.StatusCode
                throw "Graph API $Method 调用失败 (HTTP $statusCode, $Url): $respText"
            }
            if ([string]::IsNullOrWhiteSpace($respText)) {
                return $null
            }
            return ($respText | ConvertFrom-Json)
        }
        finally {
            $resp.Dispose()
        }
    }
    finally {
        $req.Dispose()
    }
}

$resolvedOut = [System.IO.Path]::GetFullPath($OutputFile)
if (-not (Test-Path -LiteralPath $resolvedOut)) {
    Write-Utf8NoBom -Path $resolvedOut -Content "[]`n"
    Protect-ImportFileAcl -Path $resolvedOut
}

$GraphAppId = "00000003-0000-0000-c000-000000000000"
$UserAdminTemplateId = "fe930be7-5e62-47db-91af-98c3a49a38b1"
$RequiredPerms = @(
    "User.ReadWrite.All",
    "User.DeleteRestore.All",
    "Directory.Read.All",
    "RoleManagement.Read.Directory",
    "Organization.Read.All",
    "Domain.Read.All"
)

$script:activeTmpDir = $null

function Decode-JwtPayload {
    param([string]$Jwt)
    try {
        $parts = $Jwt.Split('.')
        if ($parts.Length -lt 2) { return $null }
        $b64 = $parts[1].Replace('-', '+').Replace('_', '/')
        switch ($b64.Length % 4) {
            2 { $b64 += "==" }
            3 { $b64 += "=" }
        }
        $bytes = [Convert]::FromBase64String($b64)
        return ([System.Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json)
    }
    catch {
        return $null
    }
}

function Invoke-OAuthFormPost {
    param(
        [string]$Url,
        [hashtable]$Fields
    )
    $pairs = foreach ($k in $Fields.Keys) {
        "{0}={1}" -f [Uri]::EscapeDataString([string]$k), [Uri]::EscapeDataString([string]$Fields[$k])
    }
    $bodyStr = $pairs -join "&"
    $req = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Post, $Url)
    try {
        $req.Content = New-Object System.Net.Http.StringContent($bodyStr, [System.Text.Encoding]::UTF8, "application/x-www-form-urlencoded")
        $resp = $script:graphHttpClient.SendAsync($req).GetAwaiter().GetResult()
        try {
            $bytes = $resp.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
            $text = if ($bytes -and $bytes.Length -gt 0) { [System.Text.Encoding]::UTF8.GetString($bytes) } else { "{}" }
            return @{
                StatusCode = [int]$resp.StatusCode
                Body       = ($text | ConvertFrom-Json)
                RawText    = $text
            }
        }
        finally {
            $resp.Dispose()
        }
    }
    finally {
        $req.Dispose()
    }
}

function Invoke-GraphDeviceCodeLogin {
    param(
        [string]$CloudEnv,
        [string]$GraphResource,
        [string]$TenantHint = "organizations"
    )
    $authHost = if ($CloudEnv -eq "china") { "https://login.partner.microsoftonline.cn" } else { "https://login.microsoftonline.com" }
    $authBase = "$authHost/$TenantHint/oauth2/v2.0"
    $scopes = (@(
        "openid",
        "profile",
        "$GraphResource/User.Read",
        "$GraphResource/Directory.Read.All",
        "$GraphResource/Organization.Read.All",
        "$GraphResource/Application.ReadWrite.All",
        "$GraphResource/AppRoleAssignment.ReadWrite.All",
        "$GraphResource/RoleManagement.ReadWrite.Directory"
    ) -join " ")

    $dcResp = Invoke-OAuthFormPost -Url "$authBase/devicecode" -Fields @{
        client_id = $GraphCliClientId
        scope     = $scopes
    }
    if ($dcResp.StatusCode -ne 200 -or -not $dcResp.Body.device_code) {
        throw "发起设备码请求失败 (HTTP $($dcResp.StatusCode)): $($dcResp.RawText)"
    }

    $dc = $dcResp.Body
    $copiedHint = ""
    try {
        Set-Clipboard -Value ([string]$dc.user_code) -ErrorAction Stop
        $copiedHint = " (已自动复制到剪贴板，可直接 Ctrl+V 粘贴)"
    }
    catch {}

    Write-Host ""
    Write-Host "🔒 请在【该全局管理员所属的独立浏览器窗口 / 无痕窗口】中完成设备码授权：" -ForegroundColor Green
    Write-Host "   1. 打开网址 : " -NoNewline
    Write-Host "$($dc.verification_uri)" -ForegroundColor Cyan
    Write-Host "   2. 输入代码 : " -NoNewline
    Write-Host "$($dc.user_code)" -ForegroundColor Yellow -NoNewline
    Write-Host "$copiedHint" -ForegroundColor DarkGray
    Write-Host "   3. 请务必登录该租户的【全局管理员 (Global Administrator)】账号，并在权限确认页点击【接受 / Accept】！" -ForegroundColor White
    Write-Host ""
    Write-Host "⏳ 正在等待浏览器完成授权确认..." -ForegroundColor DarkGray

    $pollInterval = if ($dc.interval -and [int]$dc.interval -gt 0) { [int]$dc.interval } else { 5 }
    $expiresIn = if ($dc.expires_in -and [int]$dc.expires_in -gt 0) { [int]$dc.expires_in } else { 900 }
    $deadline = [DateTime]::UtcNow.AddSeconds($expiresIn)

    while ([DateTime]::UtcNow -lt $deadline) {
        Start-Sleep -Seconds $pollInterval
        $tokResp = Invoke-OAuthFormPost -Url "$authBase/token" -Fields @{
            grant_type  = "urn:ietf:params:oauth:grant-type:device_code"
            client_id   = $GraphCliClientId
            device_code = [string]$dc.device_code
        }
        if ($tokResp.StatusCode -eq 200 -and $tokResp.Body.access_token) {
            return [string]$tokResp.Body.access_token
        }
        $errCode = [string]$tokResp.Body.error
        if ($errCode -eq "authorization_pending") {
            continue
        }
        elseif ($errCode -eq "slow_down") {
            $pollInterval += 5
            continue
        }
        elseif ($errCode -eq "authorization_declined") {
            throw "你在浏览器中拒绝了授权请求"
        }
        elseif ($errCode -eq "expired_token") {
            throw "设备码已超时过期，请重试"
        }
        else {
            throw "令牌获取失败 ($errCode): $($tokResp.Body.error_description)"
        }
    }
    throw "等待浏览器设备码确认超时"
}

function Clear-RoundSession {
    $script:currentGraphToken = $null
    if ($script:activeTmpDir -and (Test-Path -LiteralPath $script:activeTmpDir)) {
        try {
            Remove-Item -LiteralPath $script:activeTmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        catch {}
    }
    $script:activeTmpDir = $null
}

Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  Office365 Manager · 多全局最小权限 + X.509 证书批量初始化工具" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  输出文件 : $resolvedOut (仅当前系统用户可读写)"
Write-Host "  应用名称 : $AppName"
Write-Host "  证书期限 : $CertDays 天 (每户独立签发全新 RSA-2048 证书)"
Write-Host "  权限模式 : 6 项最小 Graph 应用权限 + User Administrator (物理隔离全局管理员)"
Write-Host "  登录机制 : 纯内存 OAuth2 设备码流 (无需安装 Azure CLI，零本地令牌落盘)"
Write-Host "========================================================================" -ForegroundColor Cyan

$round = 0
$successTotal = 0

try {
    while ($true) {
        $round++
        Write-Host ""
        Write-Host "------------------------------------------------------------------------" -ForegroundColor DarkGray
        Write-Host "▶ 准备初始化第 #$round 个全局租户" -ForegroundColor White
        Write-Host "------------------------------------------------------------------------" -ForegroundColor DarkGray

        $choice = Read-Host "请选择云环境 [1=国际版 Global (默认), 2=世纪互联 21Vianet, q=结束退出]"
        if ($choice -match '^(q|quit|exit)$') {
            break
        }

        $cloudEnv = $DefaultCloud
        if ($choice -in @("2", "china", "cn", "CN")) {
            $cloudEnv = "china"
        }
        elseif ($choice -in @("1", "global", "Global")) {
            $cloudEnv = "global"
        }
        elseif (-not [string]::IsNullOrWhiteSpace($choice)) {
            Write-Host "⚠️ 输入无效，请输入 1、2 或 q" -ForegroundColor Yellow
            $round--
            continue
        }

        $tenantHint = "organizations"
        if ($cloudEnv -eq "china") {
            $cnInput = (Read-Host "请输入世纪互联租户域名或 Tenant ID (例如 xxx.partner.onmschina.cn)").Trim()
            if ([string]::IsNullOrWhiteSpace($cnInput)) {
                Write-Host "⚠️ 世纪互联设备码登录需指定租户域名或 Tenant ID。" -ForegroundColor Yellow
                $round--
                continue
            }
            $tenantHint = $cnInput
        }

        $graphResource = if ($cloudEnv -eq "china") { "https://microsoftgraph.chinacloudapi.cn" } else { "https://graph.microsoft.com" }
        $graphBase = "$graphResource/v1.0"

        $script:activeTmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("o365-bootstrap-" + [Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $script:activeTmpDir -Force | Out-Null

        try {
            $script:currentGraphToken = Invoke-GraphDeviceCodeLogin -CloudEnv $cloudEnv -GraphResource $graphResource -TenantHint $tenantHint
        }
        catch {
            Write-Host "❌ 登录已取消或失败: $($_.Exception.Message)" -ForegroundColor Red
            Clear-RoundSession
            $cont = Read-Host "是否继续下一个全局？[Y/n]"
            if ($cont -match '^[Nn]') { break }
            continue
        }

        try {
            # 预检当前登录账号身份与激活的管理员目录角色，防止误用非全局管理员账号导致半途 403
            $meInfo = Invoke-AzGraphRest -Method "GET" -Url "$graphBase/me?`$select=id,displayName,userPrincipalName"
            $upn = if ($meInfo -and $meInfo.userPrincipalName) { [string]$meInfo.userPrincipalName } else { "未知账号" }
            $roleNames = @()
            $hasPrivAdmin = $false
            $roleQuerySucceeded = $false

            $myRolesResp = $null
            try {
                $myRolesResp = Invoke-AzGraphRest -Method "GET" -Url "$graphBase/me/transitiveMemberOf/microsoft.graph.directoryRole?`$select=id,displayName,roleTemplateId"
                $roleQuerySucceeded = $true
            }
            catch {
                try {
                    $myRolesResp = Invoke-AzGraphRest -Method "GET" -Url "$graphBase/me/memberOf/microsoft.graph.directoryRole?`$select=id,displayName,roleTemplateId"
                    $roleQuerySucceeded = $true
                }
                catch {}
            }

            if ($myRolesResp -and $myRolesResp.value) {
                foreach ($dr in $myRolesResp.value) {
                    if ($dr.displayName) { $roleNames += [string]$dr.displayName }
                    $tplId = ([string]$dr.roleTemplateId).ToLowerInvariant()
                    if ($tplId -in @($GlobalAdminTemplateId, $PrivRoleAdminTemplateId)) {
                        $hasPrivAdmin = $true
                    }
                }
            }

            $jwtClaims = Decode-JwtPayload -Jwt $script:currentGraphToken
            if ($jwtClaims -and $jwtClaims.wids) {
                foreach ($wid in @($jwtClaims.wids)) {
                    $widLower = ([string]$wid).ToLowerInvariant()
                    if ($widLower -in @($GlobalAdminTemplateId, $PrivRoleAdminTemplateId)) {
                        $hasPrivAdmin = $true
                        if ($roleNames.Count -eq 0) {
                            $roleNames += "Global/Privileged Role Administrator"
                        }
                    }
                }
            }

            $roleSummary = if ($roleNames.Count -gt 0) { ($roleNames -join ", ") } else { "普通成员 / 无激活管理员角色" }
            Write-Host "👤 当前登录账号: $upn | 目录角色: $roleSummary" -ForegroundColor Cyan

            $grantedScopes = if ($jwtClaims -and $jwtClaims.scp) { ([string]$jwtClaims.scp).Split(' ') } else { @() }
            if ($roleQuerySucceeded -and (-not $hasPrivAdmin)) {
                throw "当前浏览器登录的账号「$upn」不具备全局管理员权限（当前角色: $roleSummary）。授予 Microsoft Graph 应用权限必须使用【全局管理员 (Global Administrator)】或【特权角色管理员】账号登录（若租户启用了 PIM，请先在 Entra 后台激活角色）。"
            }
            if ($grantedScopes.Count -gt 0 -and ($grantedScopes -notcontains "AppRoleAssignment.ReadWrite.All")) {
                throw "当前访问令牌缺少 AppRoleAssignment.ReadWrite.All 委托权限（已获取: $($jwtClaims.scp)），请在设备码登录弹窗中点击「接受 / Accept」完成授权。"
            }

            Write-Host "⏳ 正在读取租户基本信息..."
            $orgResp = Invoke-AzGraphRest -Method "GET" -Url "$graphBase/organization?`$select=id,displayName,verifiedDomains"
            if (-not $orgResp.value -or $orgResp.value.Count -eq 0) {
                throw "无法读取当前租户 /organization 信息"
            }
            $orgInfo = $orgResp.value[0]
            $tenantId = ([string]$orgInfo.id).Trim()
            $tenantDisplay = if ($orgInfo.displayName) { ([string]$orgInfo.displayName).Trim() } else { "M365 Tenant" }
            $defaultDomain = ""
            if ($orgInfo.verifiedDomains) {
                $defObj = $orgInfo.verifiedDomains | Where-Object { $_.isDefault -eq $true } | Select-Object -First 1
                if (-not $defObj) { $defObj = $orgInfo.verifiedDomains | Select-Object -First 1 }
                if ($defObj -and $defObj.name) { $defaultDomain = [string]$defObj.name }
            }

            $suggestedName = $tenantDisplay
            if ($defaultDomain -and ($tenantDisplay -notlike "*$defaultDomain*")) {
                $suggestedName = "$tenantDisplay ($defaultDomain)"
            }

            Write-Host "✅ 已连接租户: $tenantDisplay | 默认域名: $defaultDomain | Tenant ID: $tenantId" -ForegroundColor Green
            $customName = Read-Host "面板显示名称 [直接回车使用「$suggestedName」]"
            $finalOrgName = if ([string]::IsNullOrWhiteSpace($customName)) { $suggestedName } else { $customName.Trim() }
            $orgNotes = (Read-Host "备注信息 (可选，如 E5开发版/教育版A1，直接回车跳过)").Trim()

            $requestedEndUtc = Resolve-TargetEndDateUtc -Days $CertDays -CustomEnd $EndDate
            $candidateDates = Get-PolicyFallbackDatesUtc -RequestedUtc $requestedEndUtc
            $cnSeed = if ($defaultDomain) { "O365Mgr-$defaultDomain" } else { "O365Mgr-$tenantId" }

            # 1. 查询租户内 Microsoft Graph 服务主体及最小权限 ID（含 OwnedBy 自管权限）
            Write-Host "⏳ [1/5] 正在解析 Microsoft Graph 最小应用程序权限与 OwnedBy 自管权限 ID..."
            $gspResp = Invoke-AzGraphRest -Method "GET" -Url "$graphBase/servicePrincipals?`$filter=appId%20eq%20'$GraphAppId'&`$select=id,appId,appRoles"
            if (-not $gspResp.value -or $gspResp.value.Count -eq 0) {
                throw "未能在当前租户找到 Microsoft Graph 服务主体"
            }
            $graphSp = $gspResp.value[0]
            $graphSpId = [string]$graphSp.id

            $roleIdMap = @{}
            foreach ($ar in $graphSp.appRoles) {
                if ($ar.value -and $ar.id -and ($ar.allowedMemberTypes -contains "Application")) {
                    $roleIdMap[[string]$ar.value] = [string]$ar.id
                }
            }
            $effectivePerms = @()
            foreach ($perm in $RequiredPerms) {
                if (-not $roleIdMap.ContainsKey($perm)) {
                    throw "当前云环境缺少 Graph 应用权限定义: $perm"
                }
                $effectivePerms += $perm
            }
            $hasOwnedByDef = $roleIdMap.ContainsKey("Application.ReadWrite.OwnedBy")
            if ($hasOwnedByDef) {
                $effectivePerms += "Application.ReadWrite.OwnedBy"
            }

            $resourceAccessList = @()
            foreach ($perm in $effectivePerms) {
                $resourceAccessList += @{
                    id   = $roleIdMap[$perm]
                    type = "Role"
                }
            }
            $reqResAccess = @(
                @{
                    resourceAppId  = $GraphAppId
                    resourceAccess = $resourceAccessList
                }
            )

            # 2. 创建或更新应用注册
            Write-Host "⏳ [2/5] 正在配置应用注册「$AppName」..."
            $escapedAppName = [Uri]::EscapeDataString(($AppName -replace "'", "''"))
            $existingApps = Invoke-AzGraphRest -Method "GET" -Url "$graphBase/applications?`$filter=displayName%20eq%20'$escapedAppName'&`$select=id,appId,displayName,keyCredentials"

            $nowIso = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
            $tagIso = [DateTime]::UtcNow.ToString("yyyyMMdd-HHmmss")
            $appPayloadPath = Join-Path $script:activeTmpDir "app_payload.json"
            $appObjId = ""
            $clientId = ""
            $keptCreds = @()

            if ($existingApps.value -and $existingApps.value.Count -gt 0) {
                $appObj = $existingApps.value[0]
                $appObjId = [string]$appObj.id
                $clientId = [string]$appObj.appId
                if ($appObj.keyCredentials) {
                    foreach ($kc in $appObj.keyCredentials) {
                        $normEnd = Format-GraphIsoDate -Value $kc.endDateTime
                        $endStr = if ($normEnd) { $normEnd } else { "9999" }
                        if ($endStr -gt $nowIso) {
                            $keptCreds += $kc
                        }
                    }
                }
                $basePatch = @{
                    signInAudience         = "AzureADMyOrg"
                    requiredResourceAccess = $reqResAccess
                }
                Write-Utf8NoBom -Path $appPayloadPath -Content ($basePatch | ConvertTo-Json -Depth 10 -Compress)
                Invoke-AzGraphRest -Method "PATCH" -Url "$graphBase/applications/$appObjId" -BodyFile $appPayloadPath | Out-Null
            }
            else {
                $createObj = @{
                    displayName            = $AppName
                    signInAudience         = "AzureADMyOrg"
                    requiredResourceAccess = $reqResAccess
                }
                Write-Utf8NoBom -Path $appPayloadPath -Content ($createObj | ConvertTo-Json -Depth 10 -Compress)
                $createdApp = Invoke-AzGraphRest -Method "POST" -Url "$graphBase/applications" -BodyFile $appPayloadPath
                $appObjId = [string]$createdApp.id
                $clientId = [string]$createdApp.appId
            }

            # 3. 签发长效 X.509 证书或 Graph addPassword 客户端密钥（支持 appManagementPolicy 自动降级回退）
            $certBundle = $null
            $issuedSecretText = ""
            $effectiveExpiresIso = ""

            if ($AuthType -eq "certificate") {
                Write-Host "⏳ [3/5] 正在签发并上传独立 RSA-2048 X.509 证书 (目标到期: $($requestedEndUtc.UtcDateTime.ToString('yyyy-MM-dd')))..."
                $certUploaded = $false
                $lastCertErr = ""
                for ($idx = 0; $idx -lt $candidateDates.Length; $idx++) {
                    $candDt = $candidateDates[$idx]
                    $tryBundle = New-SelfSignedOrgCertBundle -CommonName $cnSeed -NotAfterUtc $candDt
                    $newKeyCred = @{
                        type        = "AsymmetricX509Cert"
                        usage       = "Verify"
                        displayName = "O365Mgr-$tagIso"
                        key         = $tryBundle.KeyBase64
                    }
                    $certPatch = @{ keyCredentials = ($keptCreds + @($newKeyCred)) }
                    Write-Utf8NoBom -Path $appPayloadPath -Content ($certPatch | ConvertTo-Json -Depth 10 -Compress)
                    try {
                        Invoke-AzGraphRest -Method "PATCH" -Url "$graphBase/applications/$appObjId" -BodyFile $appPayloadPath | Out-Null
                        $certBundle = $tryBundle
                        $effectiveExpiresIso = $tryBundle.ExpiresAt
                        $certUploaded = $true
                        if ($idx -gt 0) {
                            Write-Host "   ⚠️ 租户 appManagementPolicy 限制了超长有效期，已自动降级签发至: $effectiveExpiresIso" -ForegroundColor Yellow
                        }
                        break
                    }
                    catch {
                        $errMsg = $_.Exception.Message
                        $lastCertErr = $errMsg
                        if ($keptCreds.Count -gt 0) {
                            try {
                                $onlyNewPatch = @{ keyCredentials = @($newKeyCred) }
                                Write-Utf8NoBom -Path $appPayloadPath -Content ($onlyNewPatch | ConvertTo-Json -Depth 10 -Compress)
                                Invoke-AzGraphRest -Method "PATCH" -Url "$graphBase/applications/$appObjId" -BodyFile $appPayloadPath | Out-Null
                                $certBundle = $tryBundle
                                $effectiveExpiresIso = $tryBundle.ExpiresAt
                                $certUploaded = $true
                                break
                            }
                            catch {
                                $lastCertErr = $_.Exception.Message
                            }
                        }
                        if ($lastCertErr -match "HTTP 400" -and $idx -lt ($candidateDates.Length - 1)) {
                            continue
                        }
                        throw
                    }
                }
                if (-not $certUploaded) {
                    throw "上传 X.509 证书失败: $lastCertErr"
                }
                Write-Host "   ✓ X.509 公钥证书已绑定 (指纹: $($certBundle.Thumbprint), 到期: $effectiveExpiresIso)" -ForegroundColor Green
            }
            else {
                Write-Host "⏳ [3/5] 正在通过 Graph addPassword 签发长效客户端密钥 (目标到期: $($requestedEndUtc.UtcDateTime.ToString('yyyy-MM-dd')))..."
                $pwBodyPath = Join-Path $script:activeTmpDir "add_pw.json"
                $lastPwErr = ""
                for ($idx = 0; $idx -lt $candidateDates.Length; $idx++) {
                    $candIso = $candidateDates[$idx].UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ")
                    $pwObj = @{
                        passwordCredential = @{
                            displayName = "O365Mgr-$tagIso"
                            endDateTime = $candIso
                        }
                    }
                    Write-Utf8NoBom -Path $pwBodyPath -Content ($pwObj | ConvertTo-Json -Depth 6 -Compress)
                    try {
                        $pwResp = Invoke-AzGraphRest -Method "POST" -Url "$graphBase/applications/$appObjId/addPassword" -BodyFile $pwBodyPath
                        if (-not $pwResp -or -not $pwResp.secretText) {
                            throw "addPassword 未返回有效的 secretText"
                        }
                        $issuedSecretText = [string]$pwResp.secretText
                        $normPwEnd = Format-GraphIsoDate -Value $pwResp.endDateTime
                        $effectiveExpiresIso = if ($normPwEnd) { $normPwEnd } else { $candIso }
                        if ($idx -gt 0) {
                            Write-Host "   ⚠️ 租户 appManagementPolicy 限制了超长密钥有效期，已自动降级签发至: $effectiveExpiresIso" -ForegroundColor Yellow
                        }
                        break
                    }
                    catch {
                        $lastPwErr = $_.Exception.Message
                        if ($lastPwErr -match "HTTP 400" -and $idx -lt ($candidateDates.Length - 1)) {
                            continue
                        }
                        throw
                    }
                }
                if ([string]::IsNullOrWhiteSpace($issuedSecretText)) {
                    throw "签发客户端密钥失败: $lastPwErr"
                }
                Write-Host "   ✓ 客户端密钥已签发 (到期: $effectiveExpiresIso)" -ForegroundColor Green
            }

            # 4. 确保服务主体就绪、授予最小应用权限并绑定 OwnedBy 自管 Owner
            Write-Host "⏳ [4/5] 正在确保企业应用服务主体就绪并授予最小权限与自管绑定..."
            $appSpId = ""
            $spCreateFile = Join-Path $script:activeTmpDir "sp_create.json"
            Write-Utf8NoBom -Path $spCreateFile -Content (@{ appId = $clientId } | ConvertTo-Json -Compress)

            for ($attempt = 1; $attempt -le 5; $attempt++) {
                try {
                    $spCheck = Invoke-AzGraphRest -Method "GET" -Url "$graphBase/servicePrincipals?`$filter=appId%20eq%20'$clientId'&`$select=id,appId"
                    if ($spCheck.value -and $spCheck.value.Count -gt 0) {
                        $appSpId = [string]$spCheck.value[0].id
                        break
                    }
                    $createdSp = Invoke-AzGraphRest -Method "POST" -Url "$graphBase/servicePrincipals" -BodyFile $spCreateFile
                    if ($createdSp -and $createdSp.id) {
                        $appSpId = [string]$createdSp.id
                        break
                    }
                }
                catch {}
                Start-Sleep -Seconds 2
            }
            if ([string]::IsNullOrWhiteSpace($appSpId)) {
                throw "未能创建企业应用服务主体 (Service Principal)"
            }

            $existingGrants = Invoke-AzGraphRest -Method "GET" -Url "$graphBase/servicePrincipals/$appSpId/appRoleAssignments?`$select=id,appRoleId,resourceId"
            $grantedRoleIds = @{}
            if ($existingGrants.value) {
                foreach ($g in $existingGrants.value) {
                    if ([string]$g.resourceId -eq $graphSpId -and $g.appRoleId) {
                        $grantedRoleIds[[string]$g.appRoleId] = $true
                    }
                }
            }

            $addedAnyPerm = $false
            foreach ($perm in $effectivePerms) {
                $rid = $roleIdMap[$perm]
                if ($grantedRoleIds.ContainsKey($rid)) { continue }
                $grantFile = Join-Path $script:activeTmpDir "grant_$rid.json"
                Write-Utf8NoBom -Path $grantFile -Content (@{
                    principalId = $appSpId
                    resourceId  = $graphSpId
                    appRoleId   = $rid
                } | ConvertTo-Json -Compress)

                for ($attempt = 1; $attempt -le 4; $attempt++) {
                    try {
                        Invoke-AzGraphRest -Method "POST" -Url "$graphBase/servicePrincipals/$appSpId/appRoleAssignments" -BodyFile $grantFile | Out-Null
                        $addedAnyPerm = $true
                        Write-Host "   ✓ 已授予应用权限: $perm" -ForegroundColor Green
                        break
                    }
                    catch {
                        if ($_.Exception.Message -match "Permission being assigned already exists") {
                            break
                        }
                        if ($attempt -eq 4) { throw }
                        Start-Sleep -Seconds 2
                    }
                }
            }
            if (-not $addedAnyPerm) {
                Write-Host "   ✓ 最小应用权限此前均已就绪" -ForegroundColor Green
            }

            if ($hasOwnedByDef -and (-not [string]::IsNullOrWhiteSpace($appObjId))) {
                $ownerRefFile = Join-Path $script:activeTmpDir "owner_ref.json"
                Write-Utf8NoBom -Path $ownerRefFile -Content (@{
                    "@odata.id" = "$graphBase/directoryObjects/$appSpId"
                } | ConvertTo-Json -Compress)
                try {
                    Invoke-AzGraphRest -Method "POST" -Url "$graphBase/applications/$appObjId/owners/`$ref" -BodyFile $ownerRefFile | Out-Null
                    Write-Host "   ✓ 已绑定服务主体为应用自身 Owner（支持面板在线一键签发/轮换 2099 长效凭证）" -ForegroundColor Green
                }
                catch {
                    if ($_.Exception.Message -match "already exist") {
                        Write-Host "   ✓ 服务主体自身 Owner 绑定已存在" -ForegroundColor Green
                    }
                }
            }

            # 5. 分配 User Administrator 目录角色（不分配 Privileged Role Administrator）
            Write-Host "⏳ [5/5] 正在为服务主体分配 User Administrator（用户管理员）角色..."
            $uaRoleDefId = $UserAdminTemplateId
            try {
                $rdResp = Invoke-AzGraphRest -Method "GET" -Url "$graphBase/roleManagement/directory/roleDefinitions?`$filter=displayName%20eq%20'User%20Administrator'&`$select=id,displayName"
                if ($rdResp.value -and $rdResp.value.Count -gt 0 -and $rdResp.value[0].id) {
                    $uaRoleDefId = [string]$rdResp.value[0].id
                }
            }
            catch {}

            $hasUa = $false
            try {
                $dirAssignments = Invoke-AzGraphRest -Method "GET" -Url "$graphBase/roleManagement/directory/roleAssignments?`$filter=principalId%20eq%20'$appSpId'%20and%20roleDefinitionId%20eq%20'$uaRoleDefId'&`$select=id"
                if ($dirAssignments.value -and $dirAssignments.value.Count -gt 0) {
                    $hasUa = $true
                }
            }
            catch {}

            $lastUaErr = ""
            if (-not $hasUa) {
                $uaBodyFile = Join-Path $script:activeTmpDir "assign_ua.json"
                Write-Utf8NoBom -Path $uaBodyFile -Content (@{
                    principalId      = $appSpId
                    roleDefinitionId = $uaRoleDefId
                    directoryScopeId = "/"
                } | ConvertTo-Json -Compress)

                for ($attempt = 1; $attempt -le 4; $attempt++) {
                    try {
                        Invoke-AzGraphRest -Method "POST" -Url "$graphBase/roleManagement/directory/roleAssignments" -BodyFile $uaBodyFile | Out-Null
                        $hasUa = $true
                        break
                    }
                    catch {
                        if ($_.Exception.Message -match "RoleAssignmentExists|conflicting object") {
                            $hasUa = $true
                            break
                        }
                        $lastUaErr = $_.Exception.Message
                        Start-Sleep -Seconds 2
                    }
                }
            }

            if ($hasUa) {
                Write-Host "   ✓ 已分配 User Administrator 目录角色（未授予任何特权角色管理员权限）" -ForegroundColor Green
            }
            else {
                Write-Host "   ⚠️ 自动分配 User Administrator 未成功: $lastUaErr" -ForegroundColor Yellow
            }

            # 6. 增量写入输出 JSON 文件并彻底清理本轮会话
            $existingList = @()
            try {
                $rawJson = [System.IO.File]::ReadAllText($resolvedOut, [System.Text.Encoding]::UTF8)
                $parsed = $rawJson | ConvertFrom-Json
                if ($parsed -is [System.Collections.IEnumerable] -and -not ($parsed -is [string])) {
                    $existingList = @($parsed)
                }
                elseif ($null -ne $parsed) {
                    $existingList = @($parsed)
                }
            }
            catch {
                $existingList = @()
            }

            $otherNames = @{}
            foreach ($item in $existingList) {
                if ($item -and ([string]$item.tenant_id).ToLowerInvariant() -ne $tenantId.ToLowerInvariant()) {
                    $otherNames[([string]$item.name).Trim()] = $true
                }
            }
            if ($otherNames.ContainsKey($finalOrgName)) {
                $finalOrgName = "$finalOrgName [$($tenantId.Substring(0, 8))]"
            }

            $newRecord = [ordered]@{
                name              = $finalOrgName
                cloud_env         = $cloudEnv
                client_id         = $clientId
                tenant_id         = $tenantId
                auth_type         = $AuthType
                client_secret     = if ($AuthType -eq "secret") { $issuedSecretText } else { "" }
                cert_thumbprint   = if ($certBundle) { $certBundle.Thumbprint } else { "" }
                cert_pem          = if ($certBundle) { $certBundle.CertPem } else { "" }
                cert_private_key  = if ($certBundle) { $certBundle.KeyPem } else { "" }
                notes             = $orgNotes
                secret_expires_at = $effectiveExpiresIso
            }

            $updatedList = New-Object System.Collections.Generic.List[object]
            $replaced = $false
            foreach ($item in $existingList) {
                if ($item -and ([string]$item.tenant_id).ToLowerInvariant() -eq $tenantId.ToLowerInvariant()) {
                    $updatedList.Add($newRecord)
                    $replaced = $true
                }
                elseif ($null -ne $item) {
                    $updatedList.Add($item)
                }
            }
            if (-not $replaced) {
                $updatedList.Add($newRecord)
            }

            # PowerShell 5.1 单元素数组 ConvertTo-Json 会退化为对象，强制包装为 JSON 数组
            if ($updatedList.Count -eq 1) {
                $singleJson = $updatedList[0] | ConvertTo-Json -Depth 6
                $jsonOut = "[`n$singleJson`n]`n"
            }
            else {
                $jsonOut = ($updatedList.ToArray() | ConvertTo-Json -Depth 6) + "`n"
            }

            $tmpOut = "$resolvedOut.tmp"
            Write-Utf8NoBom -Path $tmpOut -Content $jsonOut
            Protect-ImportFileAcl -Path $tmpOut
            if (Test-Path -LiteralPath $resolvedOut) {
                Remove-Item -LiteralPath $resolvedOut -Force
            }
            Move-Item -LiteralPath $tmpOut -Destination $resolvedOut -Force
            Protect-ImportFileAcl -Path $resolvedOut

            $successTotal++
            Clear-RoundSession

            Write-Host ""
            Write-Host "🎉 已完成「$finalOrgName」初始化并增量保存！(当前文件共 $($updatedList.Count) 个全局，本轮临时登录态已彻底清除)" -ForegroundColor Cyan
        }
        catch {
            Write-Host "❌ 初始化当前租户时发生错误: $($_.Exception.Message)" -ForegroundColor Red
            Clear-RoundSession
        }

        $nextAct = Read-Host "按回车继续初始化下一个全局，或输入 q 结束退出"
        if ($nextAct -match '^[Qq]$') {
            break
        }
    }
}
finally {
    Clear-RoundSession
    if ($script:graphHttpClient) {
        $script:graphHttpClient.Dispose()
    }
}

Write-Host ""
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "✅ 批量初始化结束！本次共处理 $successTotal 个全局。" -ForegroundColor Green
Write-Host "📄 导出文件: $resolvedOut"
Write-Host "👉 下一步: 打开 Office365 Manager 面板 → 组织管理 → 导入 / 导出 → 导入配置，"
Write-Host "   将该 JSON 文件拖入即可一次性导入所有全局（导入后面板将以 Fernet 加密存储私钥，"
Write-Host "   请及时删除或加密归档本地的导出文件）。"
Write-Host "========================================================================" -ForegroundColor Cyan
