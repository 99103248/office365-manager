import { friendlyError } from '../utils/errors'
import type {
  AuditLogItem,
  AuthUser,
  BatchPermissionCheckResult,
  BatchTask,
  BatchTaskDetail,
  CredentialLifetimePreset,
  CsvPreviewResult,
  DashboardData,
  DeletedUser,
  DomainInfo,
  GeneratedCertificateBundle,
  GlobalUserSearchHit,
  IssuedAppCredentialResult,
  IssuedTapResult,
  OrgAppCredentialsInventory,
  OrgAuthType,
  OrgDeviceCodeAuthPollResult,
  OrgDeviceCodeAuthStartResult,
  OrgDomainsDiagnosticsResult,
  OrgGroupsResult,
  OrgImpact,
  Organization,
  OrgMeta,
  OrgPermissionCheckResult,
  OverviewResponse,
  PaginatedResponse,
  PublicAvailabilityResult,
  PublicRegisterConfig,
  PublicRegisterSubmitResult,
  RegistrationCampaign,
  RegistrationCampaignPayload,
  RegistrationCode,
  RegistrationRecord,
  RegistrationReviewResult,
  RoleSummary,
  Scan,
  ScanKind,
  SkuInfo,
  SkuMappingItem,
  TenantSummary,
  TestCredentialsResult,
  TotpSetupData,
  TurnstileSettings,
  UserAuthMethodsResponse,
  UserDetail,
  UserOneDriveResponse,
  UserRow,
  UserSignInsResponse,
} from './types'

let inflightCount = 0
const inflightListeners = new Set<(count: number) => void>()

export function subscribeInflight(listener: (count: number) => void): () => void {
  inflightListeners.add(listener)
  listener(inflightCount)
  return () => {
    inflightListeners.delete(listener)
  }
}

function trackInflight(delta: 1 | -1) {
  inflightCount = Math.max(0, inflightCount + delta)
  inflightListeners.forEach((fn) => fn(inflightCount))
}

export class ApiError extends Error {
  status: number
  totpRequired: boolean
  constructor(status: number, message: string, totpRequired = false) {
    super(message)
    this.status = status
    this.totpRequired = totpRequired
  }
}

export function uncertainWrite(err: unknown) {
  return !(err instanceof ApiError) || err.status === 0 || err.status >= 500 ||
    err.status === 408 || /结果.*(待核实|不确定|未知)|请勿重复|未确认/.test(err.message)
}

let onUnauthorized: (() => void) | null = null
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn
}

const enc = (segment: string) => encodeURIComponent(segment)

// Transport replays of a single submission retain the same key. Never retry a write on a read timeout.
const writes = new Set<string>()

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const method = options.method || 'GET'
  const isDevicePoll = path.endsWith('/device-auth/poll')
  if (method === 'GET' || path.endsWith('/check-availability') || isDevicePoll) {
    return send<T>(path, options, isDevicePoll)
  }
  const key = method + ':' + path
  if (writes.has(key)) throw new ApiError(409, '正在处理，请勿重复提交')
  const operationId = Array.from(crypto.getRandomValues(new Uint8Array(16)), n => n.toString(16).padStart(2, '0')).join('')
  writes.add(key)
  try {
    return await send<T>(path, { ...options, headers: { 'Idempotency-Key': operationId, ...options.headers } })
  } finally {
    writes.delete(key)
  }
}

async function send<T>(path: string, options: RequestInit, silent = false): Promise<T> {
  const headers: Record<string, string> = {
    'X-Requested-With': 'XMLHttpRequest',
    ...(options.headers as Record<string, string> | undefined),
  }
  if (options.body && !(options.body instanceof FormData) && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json'
  }

  let resp: Response
  if (!silent) trackInflight(1)
  try {
    resp = await fetch(path, {
      credentials: 'include',
      ...options,
      headers,
    })
  } catch (err: any) {
    if (err?.name === 'AbortError') throw err
    if (options.method && !path.includes('/auth/') && !path.endsWith('/check-availability') && !silent) {
      throw new ApiError(0, '连接中断，操作结果待核实。请先刷新查看，勿重复提交。')
    }
    throw new ApiError(0, friendlyError(err?.message || 'NetworkError'))
  } finally {
    if (!silent) trackInflight(-1)
  }

  if (resp.status === 401 && !path.includes('/api/auth/login') && !path.startsWith('/api/public/')) {
    onUnauthorized?.()
    throw new ApiError(401, '未登录或会话已过期，请重新登录')
  }

  if (!resp.ok) {
    let msg = resp.status >= 500 ? '服务暂时无法响应，请稍后重试' : '请求未完成，请检查输入'
    let totpRequired = false
    const raw = await resp.text()
    try {
      const data = JSON.parse(raw)
      if (data?.totp_required === true) totpRequired = true
      const detail = data?.detail ?? data?.message
      if (typeof detail === 'string') msg = detail
      if (Array.isArray(detail)) msg = '部分字段格式不正确，请检查后重新提交'
    } catch {
      if (raw && !raw.includes('<') && raw.length < 100 && resp.status < 500) msg = raw
    }
    throw new ApiError(resp.status, friendlyError(msg), totpRequired)
  }

  if (resp.status === 204) return {} as T
  return resp.json() as Promise<T>
}

export async function requestText(path: string, options: RequestInit = {}): Promise<string> {
  const headers: Record<string, string> = {
    'X-Requested-With': 'XMLHttpRequest',
    ...(options.headers as Record<string, string> | undefined),
  }
  if (options.body && !(options.body instanceof FormData) && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json'
  }
  let resp: Response
  trackInflight(1)
  try {
    resp = await fetch(path, {
      credentials: 'include',
      ...options,
      headers,
    })
  } catch (err: any) {
    if (err?.name === 'AbortError') throw err
    if (options.method && !path.includes('/auth/') && !path.endsWith('/check-availability')) {
      throw new ApiError(0, '连接中断，操作结果待核实。请先刷新查看，勿重复提交。')
    }
    throw new ApiError(0, friendlyError(err?.message || 'NetworkError'))
  } finally {
    trackInflight(-1)
  }

  if (resp.status === 401 && !path.includes('/api/auth/login') && !path.startsWith('/api/public/')) {
    onUnauthorized?.()
    throw new ApiError(401, '未登录或会话已过期，请重新登录')
  }

  if (!resp.ok) {
    let msg = resp.status >= 500 ? '服务暂时无法响应，请稍后重试' : '请求未完成，请检查输入'
    let totpRequired = false
    const raw = await resp.text()
    try {
      const data = JSON.parse(raw)
      if (data?.totp_required === true) totpRequired = true
      const detail = data?.detail ?? data?.message
      if (typeof detail === 'string') msg = detail
      if (Array.isArray(detail)) msg = '部分字段格式不正确，请检查后重新提交'
    } catch {
      if (raw && !raw.includes('<') && raw.length < 100 && resp.status < 500) msg = raw
    }
    throw new ApiError(resp.status, friendlyError(msg), totpRequired)
  }
  return resp.text()
}

export async function downloadFile(
  path: string,
  fallbackName: string,
  extra: RequestInit = {},
): Promise<Headers> {
  const headers: Record<string, string> = {
    'X-Requested-With': 'XMLHttpRequest',
    ...(extra.headers as Record<string, string> | undefined),
  }
  if (extra.body && !(extra.body instanceof FormData) && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json'
  }
  trackInflight(1)
  let resp: Response
  try {
    resp = await fetch(path, { credentials: 'include', ...extra, headers })
  } catch (err: any) {
    if (err?.name === 'AbortError') throw err
    throw new ApiError(0, friendlyError(err?.message || 'NetworkError'))
  } finally {
    trackInflight(-1)
  }
  if (resp.status === 401) {
    onUnauthorized?.()
    throw new ApiError(401, '未登录或会话已过期')
  }
  if (!resp.ok) {
    let msg = resp.status >= 500 ? '服务暂时无法响应，请稍后重试' : '下载失败'
    let totpRequired = false
    const raw = await resp.text()
    try {
      const data = JSON.parse(raw)
      if (data?.totp_required === true) totpRequired = true
      const detail = data?.detail ?? data?.message
      if (typeof detail === 'string') msg = detail
      if (Array.isArray(detail)) msg = '部分字段格式不正确，请检查后重新提交'
    } catch {
      if (raw && !raw.includes('<') && raw.length < 100 && resp.status < 500) msg = raw
    }
    throw new ApiError(resp.status, friendlyError(msg), totpRequired)
  }
  const blob = await resp.blob()
  const disposition = resp.headers.get('Content-Disposition') || ''
  let filename = fallbackName
  const utf8Match = disposition.match(/filename\*\s*=\s*UTF-8''([^;]+)/i)
  if (utf8Match && utf8Match[1]) {
    try {
      filename = decodeURIComponent(utf8Match[1].trim().replace(/^"|"$/g, ''))
    } catch {
      filename = utf8Match[1].trim().replace(/^"|"$/g, '')
    }
  } else {
    const match = disposition.match(/filename="?([^";]+)"?/i)
    if (match && match[1]) filename = match[1]
  }

  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
  return resp.headers
}

export const api = {
  // Auth
  login: (username: string, password: string, totp_code?: string) =>
    request<AuthUser>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password, ...(totp_code ? { totp_code } : {}) }),
    }),
  logout: () => request<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }),
  me: () => request<AuthUser>('/api/auth/me'),
  changePassword: (
    current_password: string,
    new_password: string,
    confirm_password: string,
    keep_session = true,
  ) =>
    request<{ ok: boolean; is_default_password: boolean; session_rotated?: boolean }>('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password, new_password, confirm_password, keep_session }),
    }),
  revokeOtherSessions: () =>
    request<{ ok: boolean; revoked: number }>('/api/auth/revoke-other-sessions', { method: 'POST' }),
  totpSetup: (password: string) =>
    request<TotpSetupData>('/api/auth/totp/setup', {
      method: 'POST',
      body: JSON.stringify({ password }),
    }),
  totpEnable: (password: string, secret: string, code: string) =>
    request<{ ok: boolean; totp_enabled: boolean }>('/api/auth/totp/enable', {
      method: 'POST',
      body: JSON.stringify({ password, secret, code }),
    }),
  totpDisable: (password: string, code: string) =>
    request<{ ok: boolean; totp_enabled: boolean }>('/api/auth/totp/disable', {
      method: 'POST',
      body: JSON.stringify({ password, code }),
    }),

  // Dashboard
  dashboard: (signal?: AbortSignal) => request<DashboardData>('/api/dashboard', { signal }),

  // Organizations
  listOrgs: () => request<Organization[]>('/api/orgs'),
  generateOrgCertificate: (
    common_name = 'Office365-Manager',
    validity_days = 365,
    opts?: { lifetime_preset?: CredentialLifetimePreset; custom_end_date?: string },
  ) =>
    request<GeneratedCertificateBundle>('/api/orgs/generate-certificate', {
      method: 'POST',
      body: JSON.stringify({
        common_name,
        validity_days,
        ...(opts?.lifetime_preset ? { lifetime_preset: opts.lifetime_preset } : {}),
        ...(opts?.custom_end_date ? { custom_end_date: opts.custom_end_date } : {}),
      }),
    }),
  downloadOrgCertificate: (orgId: string, fallbackName = 'organization.cer') =>
    downloadFile(`/api/orgs/${enc(orgId)}/certificate.cer`, fallbackName),
  listOrgAppCredentials: (orgId: string, refresh = false) =>
    request<OrgAppCredentialsInventory>(
      `/api/orgs/${enc(orgId)}/app-credentials${refresh ? '?refresh=true' : ''}`,
    ),
  startOrgDeviceCodeAuth: (
    orgId: string,
    opts?: {
      include_role_write?: boolean
      include_auth_methods?: boolean
      include_onedrive_read?: boolean
      include_audit_read?: boolean
    },
  ) =>
    request<OrgDeviceCodeAuthStartResult>(
      `/api/orgs/${enc(orgId)}/app-credentials/device-auth/start`,
      {
        method: 'POST',
        ...(opts
          ? {
              body: JSON.stringify({
                include_role_write: Boolean(opts.include_role_write),
                include_auth_methods: Boolean(opts.include_auth_methods),
                include_onedrive_read: Boolean(opts.include_onedrive_read),
                include_audit_read: Boolean(opts.include_audit_read),
              }),
            }
          : {}),
      },
    ),
  pollOrgDeviceCodeAuth: (orgId: string, sessionId: string, signal?: AbortSignal) =>
    request<OrgDeviceCodeAuthPollResult>(
      `/api/orgs/${enc(orgId)}/app-credentials/device-auth/poll`,
      {
        method: 'POST',
        body: JSON.stringify({ session_id: sessionId }),
        signal,
      },
    ),
  issueOrgAppCredential: (
    orgId: string,
    body: {
      credential_type: OrgAuthType
      lifetime_preset: CredentialLifetimePreset
      custom_end_date?: string
      display_name?: string
      auto_apply?: boolean
      auto_fallback_policy?: boolean
      prune_expired?: boolean
      reveal_secret_once?: boolean
      password?: string
      totp_code?: string
    },
  ) =>
    request<IssuedAppCredentialResult>(`/api/orgs/${enc(orgId)}/app-credentials/issue`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  deleteOrgAppCredential: (orgId: string, credentialType: OrgAuthType, keyId: string) =>
    request<OrgAppCredentialsInventory>(
      `/api/orgs/${enc(orgId)}/app-credentials/${enc(credentialType)}/${enc(keyId)}`,
      { method: 'DELETE' },
    ),
  createOrg: (body: {
    name: string
    cloud_env: 'global' | 'china'
    tenant_id: string
    client_id: string
    auth_type?: OrgAuthType
    client_secret?: string
    cert_pem?: string
    cert_private_key?: string
    notes?: string
    secret_expires_at?: string | null
    allow_duplicate_tenant?: boolean
  }) => request<Organization>('/api/orgs', { method: 'POST', body: JSON.stringify(body) }),
  updateOrg: (
    orgId: string,
    body: {
      name?: string
      cloud_env?: 'global' | 'china'
      tenant_id?: string
      client_id?: string
      auth_type?: OrgAuthType
      client_secret?: string
      cert_pem?: string
      cert_private_key?: string
      notes?: string
      secret_expires_at?: string | null
      allow_duplicate_tenant?: boolean
    },
  ) => request<Organization>(`/api/orgs/${enc(orgId)}`, { method: 'PUT', body: JSON.stringify(body) }),
  deleteOrg: (orgId: string) => request<{ ok: boolean }>(`/api/orgs/${enc(orgId)}`, { method: 'DELETE' }),
  testOrg: (orgId: string) => request<Organization>(`/api/orgs/${enc(orgId)}/test`, { method: 'POST' }),
  testAllOrgs: () =>
    request<{ total: number; ok: number; error: number; results: Organization[] }>('/api/orgs/test-all', {
      method: 'POST',
    }),
  checkOrgPermissions: (orgId: string) =>
    request<OrgPermissionCheckResult>(`/api/orgs/${enc(orgId)}/check-permissions`, {
      method: 'POST',
    }),
  checkAllOrgsPermissions: () =>
    request<BatchPermissionCheckResult>('/api/orgs/check-permissions-all', {
      method: 'POST',
    }),
  overview: (ids: string[], signal?: AbortSignal) =>
    request<OverviewResponse>(`/api/orgs/overview?ids=${ids.map(enc).join(',')}`, { signal }),
  impact: (orgId: string, signal?: AbortSignal) =>
    request<OrgImpact>(`/api/orgs/${enc(orgId)}/impact`, { signal }),
  startScan: (kind: ScanKind) => request<Scan>(`/api/orgs/scans/${kind}`, { method: 'POST' }),
  scanStatus: (kind: ScanKind, signal?: AbortSignal) => request<Scan>(`/api/orgs/scans/${kind}`, { signal }),
  cancelScan: (scan: Scan) => request<Scan>(`/api/orgs/scans/${scan.kind}?run_id=${enc(scan.id)}`, { method: 'DELETE' }),
  backupOrgs: (body: { password: string; fmt: 'csv' | 'json'; count: number; totp_code?: string }) =>
    downloadFile('/api/orgs/backup', `organizations_backup.${body.fmt}`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  exportOrgs: (body: {
    fmt: 'csv' | 'json'
    include_secrets: boolean
    password?: string
    totp_code?: string
  }) =>
    downloadFile(
      '/api/orgs/export',
      `organizations_${body.include_secrets ? 'backup' : 'sanitized'}.${body.fmt}`,
      {
        method: 'POST',
        body: JSON.stringify(body),
      },
    ),
  importOrgs: (file: File, preview = false) => {
    const fd = new FormData()
    fd.append('file', file)
    return request<{ added: number; errors: string[]; names?: string[] }>(
      preview ? '/api/orgs/import?preview=true' : '/api/orgs/import',
      { method: 'POST', body: fd },
    )
  },
  globalSearchUsers: (q: string, signal?: AbortSignal) =>
    request<GlobalUserSearchHit[]>(`/api/orgs/search-users?q=${encodeURIComponent(q)}`, { signal }),
  searchUsersAcrossOrgs: (q: string, signal?: AbortSignal) =>
    request<GlobalUserSearchHit[]>(`/api/orgs/search-users?q=${encodeURIComponent(q)}`, { signal }),
  getOrgSummary: (orgId: string, refresh = false, signal?: AbortSignal, background = false) => {
    const qs = new URLSearchParams()
    if (refresh) qs.set('refresh', 'true')
    if (background) qs.set('background', 'true')
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return request<TenantSummary>(`/api/orgs/${enc(orgId)}/summary${suffix}`, { signal })
  },
  getOrgDomains: (orgId: string, refresh = false) =>
    request<{ domains: DomainInfo[]; default_domain: string | null }>(
      `/api/orgs/${enc(orgId)}/domains${refresh ? '?refresh=true' : ''}`,
    ),
  getOrgDomainsDiagnostics: (
    orgId: string,
    opts?: { domain?: string; live_dns?: boolean; refresh?: boolean },
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams()
    if (opts?.domain) qs.set('domain', opts.domain)
    if (opts?.live_dns !== undefined) qs.set('live_dns', String(opts.live_dns))
    if (opts?.refresh) qs.set('refresh', 'true')
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return request<OrgDomainsDiagnosticsResult>(`/api/orgs/${enc(orgId)}/domains/diagnostics${suffix}`, { signal })
  },
  listOrgGroups: (
    orgId: string,
    opts?: { search?: string; refresh?: boolean },
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams()
    if (opts?.search) qs.set('search', opts.search)
    if (opts?.refresh) qs.set('refresh', 'true')
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return request<OrgGroupsResult>(`/api/orgs/${enc(orgId)}/groups${suffix}`, { signal })
  },
  getOrgSkus: (orgId: string, refresh = false) =>
    request<SkuInfo[]>(`/api/orgs/${enc(orgId)}/skus${refresh ? '?refresh=true' : ''}`),
  getOrgRoles: (orgId: string, activatedOnly = false, refresh = false) => {
    const qs = new URLSearchParams({ activated_only: String(activatedOnly) })
    if (refresh) qs.set('refresh', 'true')
    return request<RoleSummary[]>(`/api/orgs/${enc(orgId)}/roles?${qs.toString()}`)
  },
  getOrgMeta: (orgId: string, refresh = false, signal?: AbortSignal) =>
    request<OrgMeta>(`/api/orgs/${enc(orgId)}/meta${refresh ? '?refresh=true' : ''}`, { signal }),
  testCredentials: (body: {
    cloud_env: 'global' | 'china'
    tenant_id: string
    client_id: string
    auth_type?: OrgAuthType
    client_secret?: string
    cert_pem?: string
    cert_private_key?: string
    org_id?: string
  }) =>
    request<TestCredentialsResult>('/api/orgs/test-credentials', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  // Users
  listUsers: (
    orgId: string,
    params: {
      search?: string
      role_id?: string
      domain?: string
      sku_id?: string
      account_enabled?: string
      page?: number
      page_size?: number
      refresh?: boolean
      expanded?: boolean
    },
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams()
    qs.set('expanded', String(!!params.expanded))
    if (params.search) qs.set('search', params.search)
    if (params.role_id) qs.set('role_id', params.role_id)
    if (params.domain) qs.set('domain', params.domain)
    if (params.sku_id) qs.set('sku_id', params.sku_id)
    if (params.account_enabled === 'true' || params.account_enabled === 'false') {
      qs.set('account_enabled', params.account_enabled)
    }
    if (params.refresh) qs.set('refresh', 'true')
    qs.set('page', String(params.page || 1))
    qs.set('page_size', String(params.page_size || 50))
    return request<PaginatedResponse<UserRow>>(`/api/orgs/${enc(orgId)}/users?${qs.toString()}`, { signal })
  },
  verifyUsers: (orgId: string, ids: string[], signal?: AbortSignal) =>
    request<UserRow[]>(`/api/orgs/${enc(orgId)}/users/verify?ids=${encodeURIComponent(ids.join(','))}`, { signal }),
  createUser: (
    orgId: string,
    body: Record<string, any> & {
      password_never_expires?: boolean
      department?: string
      job_title?: string
      office_location?: string
      mobile_phone?: string
    },
  ) =>
    request<{
      id: string
      user_principal_name: string
      password: string
      usage_location: string
      warnings: string[]
      license_status: string
      role_status: string
      status: string
    }>(`/api/orgs/${enc(orgId)}/users`, { method: 'POST', body: JSON.stringify(body) }),
  getUserDetail: (orgId: string, userId: string) =>
    request<UserDetail>(`/api/orgs/${enc(orgId)}/users/${enc(userId)}`),
  updateUser: (
    orgId: string,
    userId: string,
    body: {
      display_name?: string
      given_name?: string
      surname?: string
      usage_location?: string
      department?: string
      job_title?: string
      office_location?: string
      mobile_phone?: string
      user_principal_name?: string
      other_mails?: string[]
      password_never_expires?: boolean
      account_enabled?: boolean
      new_password?: string
      force_change_password?: boolean
      revoke_sessions?: boolean
      allow_privileged?: boolean
      target_upn?: string
      original?: Record<string, any>
      admin_password?: string
      totp_code?: string
    },
  ) =>
    request<{
      updated: boolean
      fields?: string[]
      user_principal_name?: string
      other_mails?: string[]
      sessions_revoked?: boolean
      revoke_warning?: string
    }>(
      `/api/orgs/${enc(orgId)}/users/${enc(userId)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(body),
      },
    ),
  updateUserLicenses: (
    orgId: string,
    userId: string,
    target_sku_ids: string[],
    original_sku_ids?: string[],
    opts?: {
      disabled_plans_by_sku?: Record<string, string[]>
      original_disabled_plans_by_sku?: Record<string, string[]>
    },
  ) =>
    request<{ added: string[]; removed: string[]; updated_plans?: string[] }>(
      `/api/orgs/${enc(orgId)}/users/${enc(userId)}/licenses`,
      {
        method: 'PUT',
        body: JSON.stringify({
          target_sku_ids,
          original_sku_ids,
          ...(opts?.disabled_plans_by_sku ? { disabled_plans_by_sku: opts.disabled_plans_by_sku } : {}),
          ...(opts?.original_disabled_plans_by_sku
            ? { original_disabled_plans_by_sku: opts.original_disabled_plans_by_sku }
            : {}),
        }),
      },
    ),
  updateUserRoles: (
    orgId: string,
    userId: string,
    role_definition_ids: string[],
    original_role_ids?: string[],
    extra?: { admin_password?: string; totp_code?: string; target_upn?: string },
  ) =>
    request<{ added: string[]; removed: string[]; tier0_verified?: boolean; tier0_roles?: string[] }>(
      `/api/orgs/${enc(orgId)}/users/${enc(userId)}/roles`,
      {
        method: 'PUT',
        body: JSON.stringify({
          role_definition_ids,
          original_role_ids,
          ...(extra?.target_upn ? { target_upn: extra.target_upn } : {}),
          ...(extra?.admin_password ? { admin_password: extra.admin_password } : {}),
          ...(extra?.totp_code ? { totp_code: extra.totp_code } : {}),
        }),
      },
    ),
  getUserAuthMethods: (orgId: string, userId: string, signal?: AbortSignal) =>
    request<UserAuthMethodsResponse>(`/api/orgs/${enc(orgId)}/users/${enc(userId)}/authentication`, { signal }),
  deleteUserAuthMethod: (
    orgId: string,
    userId: string,
    methodSegment: string,
    methodId: string,
    extra?: { target_upn?: string; admin_password?: string; totp_code?: string },
  ) =>
    request<{
      deleted: boolean
      segment: string
      type_label: string
      method_id: string
      tier0_verified?: boolean
      tier0_roles?: string[]
    }>(`/api/orgs/${enc(orgId)}/users/${enc(userId)}/authentication/${enc(methodSegment)}/${enc(methodId)}`, {
      method: 'DELETE',
      ...(extra ? { body: JSON.stringify(extra) } : {}),
    }),
  resetUserMfa: (
    orgId: string,
    userId: string,
    body?: {
      include_tap?: boolean
      revoke_sessions?: boolean
      target_upn?: string
      admin_password?: string
      totp_code?: string
    },
  ) =>
    request<{
      deleted_count: number
      failed_count: number
      deleted_labels: string[]
      errors: string[]
      sessions_revoked: boolean
      revoke_warning?: string | null
      tier0_verified?: boolean
      tier0_roles?: string[]
    }>(`/api/orgs/${enc(orgId)}/users/${enc(userId)}/authentication/reset-mfa`, {
      method: 'POST',
      body: JSON.stringify(body || {}),
    }),
  issueUserTap: (
    orgId: string,
    userId: string,
    body: {
      lifetime_in_minutes: number
      is_usable_once: boolean
      target_upn?: string
      admin_password?: string
      totp_code?: string
    },
  ) =>
    request<IssuedTapResult>(`/api/orgs/${enc(orgId)}/users/${enc(userId)}/authentication/tap`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  getUserOneDrive: (orgId: string, userId: string, signal?: AbortSignal) =>
    request<UserOneDriveResponse>(`/api/orgs/${enc(orgId)}/users/${enc(userId)}/onedrive`, { signal }),
  getUserSignIns: (orgId: string, userId: string, top = 15, signal?: AbortSignal) =>
    request<UserSignInsResponse>(`/api/orgs/${enc(orgId)}/users/${enc(userId)}/sign-ins?top=${top}`, { signal }),
  revokeUserSessions: (orgId: string, userId: string) =>
    request<{ revoked: boolean }>(`/api/orgs/${enc(orgId)}/users/${enc(userId)}/revoke-sessions`, { method: 'POST' }),
  deleteUser: (orgId: string, userId: string) =>
    request<{ deleted: boolean }>(`/api/orgs/${enc(orgId)}/users/${enc(userId)}`, { method: 'DELETE' }),
  quickBatchUsers: (
    orgId: string,
    body: {
      user_ids: string[]
      action: string
      sku_ids?: string[]
      target_domain?: string
      revoke_sessions?: boolean
      allow_privileged?: boolean
      admin_password?: string
      totp_code?: string
    },
  ) =>
    request<{
      total: number
      success: number
      fail: number
      pending: number
      results: any[]
      switched_upns?: Record<string, string>
    }>(
      `/api/orgs/${enc(orgId)}/users/quick-batch`,
      { method: 'POST', body: JSON.stringify(body) },
    ),

  // Recycle Bin
  listDeletedUsers: (orgId: string, signal?: AbortSignal, refresh = false) =>
    request<DeletedUser[]>(`/api/orgs/${enc(orgId)}/deleted-users${refresh ? '?refresh=true' : ''}`, { signal }),
  restoreDeletedUser: (orgId: string, userId: string) =>
    request<{ restored: boolean }>(`/api/orgs/${enc(orgId)}/deleted-users/${enc(userId)}/restore`, { method: 'POST' }),
  permanentDeleteUser: (orgId: string, userId: string) =>
    request<{ deleted: boolean }>(`/api/orgs/${enc(orgId)}/deleted-users/${enc(userId)}`, { method: 'DELETE' }),
  batchDeletedUsers: (orgId: string, user_ids: string[], action: 'restore' | 'permanent_delete') =>
    request<{
      total: number
      success: number
      fail: number
      pending: number
      results?: { id: string; success: boolean; message?: string; pending?: boolean }[]
    }>(`/api/orgs/${enc(orgId)}/deleted-users/batch`, {
      method: 'POST',
      body: JSON.stringify({ user_ids, action }),
    }),

  // Tasks
  listTasks: (
    params: { page: number; org_id?: string; status?: string; task_type?: string; search?: string },
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams()
    if (params?.org_id) qs.set('org_id', params.org_id)
    if (params?.status) qs.set('status', params.status)
    qs.set('page', String(params.page))
    qs.set('limit', '25')
    if (params?.task_type) qs.set('task_type', params.task_type)
    if (params?.search) qs.set('search', params.search)
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return request<PaginatedResponse<BatchTask>>(`/api/tasks${suffix}`, { signal })
  },
  getDeletionTargets: (id: number, retry: boolean, signal: AbortSignal) =>
    request<string[]>(`/api/tasks/${id}/deletion-targets?retry=${retry}`, { signal }),
  getTaskDetail: (
    taskId: number,
    signal?: AbortSignal,
    filter: boolean | 'all' | 'success' | 'failed' | 'review' = false,
    extra?: { item_page?: number; item_search?: string; item_limit?: number },
  ) => {
    const qs = new URLSearchParams()
    if (filter === 'review' || filter === 'failed') {
      qs.set('item_status', filter === 'review' ? 'review' : 'retryable')
    } else if (filter === true) {
      qs.set('failed_only', 'true')
      qs.set('item_status', 'failed')
    } else if (filter === 'success') {
      qs.set('failed_only', 'false')
      qs.set('item_status', 'success')
    } else {
      qs.set('failed_only', 'false')
    }
    if (extra?.item_page && extra.item_page > 1) qs.set('item_page', String(extra.item_page))
    if (extra?.item_search?.trim()) qs.set('item_search', extra.item_search.trim())
    if (extra?.item_limit) qs.set('item_limit', String(extra.item_limit))
    return request<BatchTaskDetail>(`/api/tasks/${taskId}?${qs.toString()}`, { signal })
  },
  createTask: (body: Record<string, any>) =>
    request<BatchTask>('/api/tasks', { method: 'POST', body: JSON.stringify(body) }),
  updateTask: (taskId: number, body: Record<string, any>) =>
    request<BatchTask>(`/api/tasks/${taskId}`, { method: 'PUT', body: JSON.stringify(body) }),
  startTask: (taskId: number) => request<{ ok: boolean }>(`/api/tasks/${taskId}/start`, { method: 'POST' }),
  pauseTask: (taskId: number) => request<{ ok: boolean }>(`/api/tasks/${taskId}/pause`, { method: 'POST' }),
  resumeTask: (taskId: number) => request<{ ok: boolean }>(`/api/tasks/${taskId}/resume`, { method: 'POST' }),
  cancelTask: (taskId: number) => request<{ ok: boolean }>(`/api/tasks/${taskId}/cancel`, { method: 'POST' }),
  retryFailedTask: (taskId: number) =>
    request<{ ok: boolean; retried: number }>(`/api/tasks/${taskId}/retry-failed`, { method: 'POST' }),
  deleteTask: (taskId: number) => request<{ ok: boolean }>(`/api/tasks/${taskId}`, { method: 'DELETE' }),
  claimTaskCredentials: (
    taskId: number,
    body: {
      password: string
      totp_code?: string
      fmt: string
      separator: string
      burn_after_reading?: boolean
    },
  ) =>
    downloadFile(`/api/tasks/${taskId}/credentials`, `task_${taskId}_credentials.${body.fmt}`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  shredTaskCredentials: (taskId: number, exportedOnly = false) =>
    request<{ ok: boolean; shredded: number }>(
      `/api/tasks/${taskId}/credentials${exportedOnly ? '?exported_only=true' : ''}`,
      { method: 'DELETE' },
    ),
  previewCsv: (file: File, defaultDomain: string, defaultSkuIds: string[]) => {
    const fd = new FormData()
    fd.append('file', file)
    fd.append('default_domain', defaultDomain)
    fd.append('default_sku_ids', defaultSkuIds.join(','))
    return request<CsvPreviewResult>('/api/tasks/preview-csv', { method: 'POST', body: fd })
  },
  previewDelete: (org_id: string, exclude_upns: string[], upn_text?: string) =>
    request<{
      review_token: string
      count: number
      sample: { id: string; display_name: string; user_principal_name: string }[]
    }>('/api/tasks/preview-delete', { method: 'POST', body: JSON.stringify({ org_id, exclude_upns, upn_text }) }),

  // Settings, SKUs, Audit
  getSettings: () => request<Record<string, string>>('/api/settings'),
  updateSettings: (settings: Record<string, string>) =>
    request<Record<string, string>>('/api/settings', { method: 'PUT', body: JSON.stringify({ settings }) }),
  getTurnstileSettings: () => request<TurnstileSettings>('/api/settings/turnstile'),
  updateTurnstileSettings: (body: { site_key: string; secret_key?: string; clear_secret?: boolean }) =>
    request<TurnstileSettings>('/api/settings/turnstile', { method: 'PUT', body: JSON.stringify(body) }),
  reviewRegistration: (id: number, action: 'check' | 'repair' | 'release' | 'confirm', confirmation = '', object_id = '') =>
    request<RegistrationReviewResult>(`/api/self-register/records/${id}/review`, {
      method: 'POST',
      body: JSON.stringify({ action, confirmation, object_id }),
    }),
  selfRegister: {
    listCampaigns: (signal?: AbortSignal) =>
      request<RegistrationCampaign[]>('/api/self-register/campaigns', { signal }),
    createCampaign: (body: RegistrationCampaignPayload) =>
      request<RegistrationCampaign>('/api/self-register/campaigns', { method: 'POST', body: JSON.stringify(body) }),
    updateCampaign: (campaignId: string, body: RegistrationCampaignPayload) =>
      request<RegistrationCampaign>(`/api/self-register/campaigns/${enc(campaignId)}`, {
        method: 'PUT',
        body: JSON.stringify(body),
      }),
    cloneCampaign: (campaignId: string) =>
      request<RegistrationCampaign>(`/api/self-register/campaigns/${enc(campaignId)}/clone`, { method: 'POST' }),
    deleteCampaign: (campaignId: string) =>
      request<{ ok: boolean }>(`/api/self-register/campaigns/${enc(campaignId)}`, { method: 'DELETE' }),
    listCodes: (
      campaignId: string,
      params: { status?: string; code_type?: string; search?: string; page?: number; page_size?: number },
      signal?: AbortSignal,
    ) => {
      const qs = new URLSearchParams()
      if (params.status) qs.set('status', params.status)
      if (params.code_type) qs.set('code_type', params.code_type)
      if (params.search) qs.set('search', params.search)
      qs.set('page', String(params.page || 1))
      qs.set('page_size', String(params.page_size || 50))
      return request<PaginatedResponse<RegistrationCode>>(
        `/api/self-register/campaigns/${enc(campaignId)}/codes?${qs.toString()}`,
        { signal },
      )
    },
    createSharedCode: (
      campaignId: string,
      body: { code: string; max_uses?: number | null; expires_at?: string | null; batch_note?: string },
    ) =>
      request<RegistrationCode>(`/api/self-register/campaigns/${enc(campaignId)}/codes/shared`, {
        method: 'POST',
        body: JSON.stringify(body),
      }),
    batchGenerateCodes: (
      campaignId: string,
      body: {
        count: number
        prefix?: string
        code_length?: number
        max_uses?: number
        expires_at?: string | null
        batch_note?: string
      },
    ) =>
      request<{ created: number; codes: string[] }>(`/api/self-register/campaigns/${enc(campaignId)}/codes/batch`, {
        method: 'POST',
        body: JSON.stringify(body),
      }),
    revokeCodes: (campaignId: string, code_ids: number[], versions: Record<number, string>, revoked = true) =>
      request<{ ok: boolean; updated: number }>(`/api/self-register/campaigns/${enc(campaignId)}/codes/revoke`, {
        method: 'POST',
        body: JSON.stringify({ code_ids, versions, revoked }),
      }),
    deleteCodes: (campaignId: string, code_ids: number[], versions: Record<number, string>) =>
      request<{ ok: boolean; deleted: number }>(`/api/self-register/campaigns/${enc(campaignId)}/codes/delete`, {
        method: 'POST',
        body: JSON.stringify({ code_ids, versions }),
      }),
    review: (id: number, action: 'check' | 'repair' | 'release' | 'confirm', confirmation = '', object_id = '') =>
      request<RegistrationReviewResult>(`/api/self-register/records/${id}/review`, {
        method: 'POST',
        body: JSON.stringify({ action, confirmation, object_id }),
      }),
    listRecords: (
      params: { campaign_id?: string; status?: string; search?: string; page?: number; page_size?: number },
      signal?: AbortSignal,
    ) => {
      const qs = new URLSearchParams()
      if (params.campaign_id) qs.set('campaign_id', params.campaign_id)
      if (params.status) qs.set('status', params.status)
      if (params.search) qs.set('search', params.search)
      qs.set('page', String(params.page || 1))
      qs.set('page_size', String(params.page_size || 50))
      return request<PaginatedResponse<RegistrationRecord>>(`/api/self-register/records?${qs.toString()}`, {
        signal,
      })
    },
  },
  publicRegister: {
    getConfig: (slug: string, signal?: AbortSignal) =>
      request<PublicRegisterConfig>(`/api/public/register/${encodeURIComponent(slug)}`, { signal }),
    checkAvailability: (slug: string, body: { code: string; prefix: string; domain: string }) =>
      request<PublicAvailabilityResult>(
        `/api/public/register/${encodeURIComponent(slug)}/check-availability`,
        { method: 'POST', body: JSON.stringify(body) },
      ),
    submit: (
      slug: string,
      body: {
        code: string
        prefix: string
        domain: string
        display_name?: string
        password?: string
        turnstile_token?: string
      },
    ) =>
      request<PublicRegisterSubmitResult>(`/api/public/register/${encodeURIComponent(slug)}/submit`, {
        method: 'POST',
        body: JSON.stringify(body),
      }),
  },
  listSkuMappings: (
    params: { search?: string; custom_only?: boolean; page?: number; page_size?: number },
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams()
    if (params.search) qs.set('search', params.search)
    if (params.custom_only) qs.set('custom_only', 'true')
    qs.set('page', String(params.page || 1))
    qs.set('page_size', String(params.page_size || 50))
    return request<PaginatedResponse<SkuMappingItem>>(`/api/skus?${qs.toString()}`, { signal })
  },
  saveSkuMapping: (sku_part_number: string, product_name: string) =>
    request<SkuMappingItem>('/api/skus', {
      method: 'POST',
      body: JSON.stringify({ sku_part_number, product_name }),
    }),
  deleteSkuMapping: (sku_part_number: string) =>
    request<{ ok: boolean; action?: string }>(`/api/skus/${encodeURIComponent(sku_part_number)}`, { method: 'DELETE' }),
  importSkuMappings: (file: File) => {
    const fd = new FormData()
    fd.append('file', file)
    return request<{ added: number; updated: number; skipped: number }>('/api/skus/import', {
      method: 'POST',
      body: fd,
    })
  },
  listAuditLogs: (
    params: {
      category?: string
      org_id?: string
      status?: string
      search?: string
      start_date?: string
      end_date?: string
      page?: number
    },
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams()
    if (params.category) qs.set('category', params.category)
    if (params.org_id) qs.set('org_id', params.org_id)
    if (params.status) qs.set('status', params.status)
    if (params.search) qs.set('search', params.search)
    if (params.start_date) qs.set('start_date', params.start_date)
    if (params.end_date) qs.set('end_date', params.end_date)
    qs.set('page', String(params.page || 1))
    qs.set('page_size', '50')
    return request<PaginatedResponse<AuditLogItem>>(`/api/audit-logs?${qs.toString()}`, { signal })
  },
}
