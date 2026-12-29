export interface AuthUser {
  username: string
  is_default_password: boolean
  totp_enabled?: boolean
  active_sessions?: number
  timezone?: string
  version?: string
}

export interface TotpSetupData {
  secret: string
  otpauth_uri: string
  issuer: string
  account: string
}

export interface GlobalUserSearchHit {
  org_id: string
  org_name: string
  cloud_env: 'global' | 'china'
  id: string
  display_name: string
  user_principal_name: string
  account_enabled: boolean
}

export type OrgAuthType = 'secret' | 'certificate'
export type PrivilegeMode = 'least_privilege' | 'full_admin' | 'partial' | 'error'

export interface GeneratedCertificateBundle {
  cert_pem: string
  private_key_pem: string
  thumbprint: string
  expires_at: string | null
}

export interface Organization {
  id: string
  name: string
  cloud_env: 'global' | 'china'
  cloud_env_label: string
  tenant_id: string
  client_id: string
  auth_type?: OrgAuthType
  auth_type_label?: string
  cert_thumbprint?: string | null
  has_certificate?: boolean
  notes: string
  api_status: 'untested' | 'ok' | 'error'
  api_last_error: string | null
  api_latency_ms: number | null
  api_checked_at: string | null
  perm_status?: 'untested' | 'full' | 'partial' | 'error'
  privilege_mode?: PrivilegeMode | null
  perm_missing?: string[]
  perm_checked_at?: string | null
  secret_expires_at?: string | null
  secret_days_remaining?: number | null
  secret_expiring_soon?: boolean
  secret_expired?: boolean
  cached_total_users?: number | null
  cached_alerts_count?: number | null
  created_at: string | null
  updated_at: string | null
}

export interface OrgPermissionItem {
  name: string
  label: string
  required: boolean
  granted: boolean
  matched_permission?: string | null
}

export interface OrgDirectoryRoleItem {
  name: string
  label: string
  required: boolean
  granted: boolean
  matched_role: string | null
  unknown: boolean
}

export interface OrgPermissionCheckResult {
  org_id: string
  org_name: string
  organization: Organization | null
  ok: boolean
  status: 'full' | 'partial' | 'error'
  privilege_mode?: PrivilegeMode
  can_manage_roles?: boolean
  fully_authorized: boolean
  latency_ms: number | null
  error: string | null
  app_permissions: OrgPermissionItem[]
  directory_roles: OrgDirectoryRoleItem[]
  granted_app_permissions: string[]
  granted_directory_roles: string[]
  directory_roles_unknown: boolean
  directory_roles_error: string | null
  missing_required: string[]
  missing_recommended: string[]
  checked_at: string | null
}

export interface BatchPermissionCheckResult {
  total: number
  ok: number
  full: number
  least_privilege?: number
  full_admin?: number
  partial: number
  error: number
  results: OrgPermissionCheckResult[]
}

export interface DomainInfo {
  id: string
  is_verified?: boolean
  is_default: boolean
  is_initial: boolean
}

export interface SkuInfo {
  sku_id: string
  sku_part_number: string
  product_name: string
  is_free_or_viral?: boolean
  total: number
  used: number
  available: number
  enabled: number
  warning: number
  suspended: number
  usage_percent: number
  capability_status: string
  status_label: string
  renewal_date: string | null
  days_until_renewal: number | null
  is_low_stock: boolean
  is_expiring_soon: boolean
  alerts: string[]
}

export interface RoleSummary {
  id: string
  display_name: string
  role_template_id?: string
  member_count?: number
  description?: string
}

export interface TenantSummary {
  organization: Organization | null
  tenant_display_name: string
  country_code: string
  total_users: number | null
  global_admin_count: number | null
  privileged_admin_count: number | null
  active_roles_count: number | null
  roles: RoleSummary[]
  verified_domains: DomainInfo[]
  licenses: SkuInfo[]
  alerts_count: number
  alert_settings: {
    low_threshold: number
    low_percent: number
    expiry_days: number
  }
}

export interface UserRow {
  roles_unknown?: boolean
  licenses_unknown?: boolean
  id: string
  display_name: string
  given_name: string
  surname: string
  user_principal_name: string
  mail: string
  account_enabled: boolean
  usage_location: string
  created_at: string | null
  roles: { id: string; display_name: string }[]
  licenses: { inherited?: boolean; sku_id: string; product_name: string }[]
}

export interface UserDetail extends UserRow {
  user_type: string
  last_password_change_at: string | null
  roles: { assignment_id?: string; id: string; display_name: string }[]
  licenses: { inherited?: boolean; sku_id: string; sku_part_number: string; product_name: string }[]
}

export interface PaginatedResponse<T> {
  items: T[]
  total: number
  page: number
  page_size: number
  total_pages: number
}

export interface DeletedUser {
  id: string
  display_name: string
  user_principal_name: string
  mail: string
  deleted_at: string | null
  days_remaining: number | null
}

export type BatchTaskType =
  | 'batch_create_rule'
  | 'batch_create_csv'
  | 'batch_delete'
  | 'batch_reset_password'
  | 'batch_license'
  | 'batch_status'

export type BatchTaskStatus = 'pending' | 'running' | 'paused' | 'completed' | 'cancelled' | 'failed'

export interface BatchTask {
  id: number
  name: string
  org_id: string | null
  org_name: string
  task_type: BatchTaskType
  task_type_label: string
  status: BatchTaskStatus
  status_label: string
  config: Record<string, any>
  total_count: number
  skipped_count?: number
  processed_count: number
  success_count: number
  fail_count: number
  progress_percent: number
  concurrency: number
  eta_seconds: number | null
  rate_per_min: number | null
  last_error: string | null
  created_at: string | null
  started_at: string | null
  completed_at: string | null
}

export interface BatchTaskDetail extends BatchTask {
  failures: { reason: string; count: number }[]
  logs: string[]
  log_truncated: boolean
  has_stored_passwords?: boolean
  items_total?: number
  items_page?: number
  items_total_pages?: number
  recent_items: {
    id: number
    seq: number
    target_upn: string
    display_name: string | null
    password: string | null
    status: string
    message: string | null
    processed_at: string | null
  }[]
}

export interface CsvPreviewRow {
  row_num: number
  display_name: string
  given_name: string
  surname: string
  username: string
  domain: string
  upn: string
  password: string
  auto_password: boolean
  sku_ids: string[]
  usage_location: string
  valid: boolean
  errors: string[]
}

export interface CsvPreviewResult {
  total: number
  valid_count: number
  error_count: number
  rows: CsvPreviewRow[]
}

export interface SkuMappingItem {
  sku_part_number: string
  product_name: string
  is_custom: boolean
  is_builtin?: boolean
  updated_at: string | null
}

export interface AuditLogItem {
  id: number
  timestamp: string | null
  actor: string
  category: string
  action: string
  org_id: string | null
  org_name: string | null
  target: string | null
  detail: string | null
  status: string
  ip_address: string | null
}

export interface OrgMeta {
  domains: DomainInfo[]
  default_domain: string | null
  skus: SkuInfo[]
  roles: RoleSummary[]
  can_manage_roles?: boolean
  errors: {
    domains?: string
    skus?: string
    roles?: string
  }
}

export interface TestCredentialsResult {
  ok: boolean
  latency_ms: number | null
  error: string | null
}

export interface DashboardData {
  is_default_password: boolean
  totp_enabled?: boolean
  org_stats: {
    total: number
    ok: number
    error: number
    untested: number
    china: number
    global: number
    known_users_total?: number
    known_users_org_count?: number
    license_alerts_total?: number
    secret_expiring_count?: number
    partial_perm_count?: number
    least_priv_count?: number
    cert_auth_count?: number
  }
  task_stats: {
    total: number
    running: number
    paused: number
  }
  error_orgs: Organization[]
  secret_expiring_orgs?: Organization[]
  recent_tasks: BatchTask[]
  recent_logs: AuditLogItem[]
}
