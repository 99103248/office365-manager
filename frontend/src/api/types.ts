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
  account_enabled: boolean | null
}

export type OrgAuthType = 'secret' | 'certificate'
export type PrivilegeMode = 'least_privilege' | 'full_admin' | 'partial' | 'error'

export interface GeneratedCertificateBundle {
  cert_pem: string
  private_key_pem: string
  thumbprint: string
  expires_at: string | null
}

export interface OverviewLicense {
  sku_part_number: string
  product_name: string
  used: number
  total: number
  available: number
  capability_status: string
}

export interface DirectoryQuota {
  used: number
  total: number
  usage_percent: number
}

export interface Overview {
  id: string
  checked_at: string | null
  stale: boolean
  retry_at?: string | null
  last_known?: {
    total_users?: { value: number; at: string }
    global_admin_count?: { value: number; at: string }
    domain_at?: string
  }
  incomplete: string[]
  default_domain?: string | null
  country_code?: string | null
  total_users?: number | null
  global_admin_count?: number | null
  roles_unknown?: boolean
  pending?: number
  alerts?: number
  first_alert?: string | null
  renewal_days?: number | null
  products?: number
  seats_used?: number
  seats_total?: number
  seats_available?: number
  licenses?: OverviewLicense[]
  directory_quota?: DirectoryQuota | null
}

export type ScanKind = 'connection' | 'permissions' | 'summary'
export interface Scan {
  id: string
  kind: ScanKind
  total: number
  done: number
  running: boolean
  cancelled: boolean
  result: { total: number; ok: number; error: number; partial?: number; results: (OrgPermissionCheckResult | Organization)[] } | null
}

export interface OverviewResponse {
  items: Overview[]
  scans: Scan[]
}

export interface OrgImpact {
  campaigns: number
  pending: number
  tasks: number
}

export type DashboardMetrics = Record<string, number>

export interface RegistrationReviewResult {
  status: string
  message: string
}

export interface Organization {
  default_domain?: string | null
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
  permission_status?: 'full' | 'partial' | 'error' | null
  permission_checked_at?: string | null
  perm_status?: 'untested' | 'full' | 'partial' | 'error' | null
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

export type CredentialLifetimePreset = '2099' | '2299' | '10y' | '5y' | '3y' | '2y' | '1y' | 'custom'

export interface EntraSecretCredential {
  key_id: string
  display_name: string
  hint: string
  start_date_time: string | null
  end_date_time: string | null
  days_remaining: number | null
  is_expired: boolean
  is_active_in_panel?: boolean
}

export interface EntraCertificateCredential {
  key_id: string
  display_name: string
  thumbprint: string | null
  type: string
  start_date_time: string | null
  end_date_time: string | null
  days_remaining: number | null
  is_expired: boolean
  is_active_in_panel: boolean
}

export interface OrgAppCredentialsInventory {
  org_id: string
  org_name: string
  cloud_env: 'global' | 'china'
  tenant_id: string
  client_id: string
  app_object_id: string
  service_principal_id?: string | null
  app_display_name: string
  current_auth_type: OrgAuthType
  current_cert_thumbprint?: string | null
  can_manage_credentials: boolean
  write_permission_mode: 'owned_by' | 'tenant_wide' | 'missing_owner' | 'read_only'
  is_app_owner: boolean
  secrets: EntraSecretCredential[]
  certificates: EntraCertificateCredential[]
}

export interface IssuedAppCredentialResult {
  ok: boolean
  credential_type: OrgAuthType
  display_name: string
  key_id: string
  hint?: string | null
  cert_thumbprint?: string | null
  requested_end_date_time: string | null
  effective_end_date_time: string | null
  policy_fallback_applied: boolean
  policy_rejection_detail?: string | null
  token_verified: boolean
  auto_applied: boolean
  secret_text_once?: string | null
  organization?: Organization | null
  inventory: OrgAppCredentialsInventory
}

export interface OrgDeviceCodeAuthStartResult {
  session_id: string
  org_id: string
  org_name: string
  cloud_env: 'global' | 'china'
  tenant_id: string
  default_domain?: string | null
  client_id: string
  user_code: string
  verification_uri: string
  verification_uri_complete?: string | null
  expires_in: number
  interval: number
  message: string
  include_role_write?: boolean
  include_auth_methods?: boolean
  include_onedrive_read?: boolean
  include_audit_read?: boolean
  target_permissions: string[]
  target_directory_role: string
}

export type OrgDeviceCodeAuthPollResult =
  | {
      status: 'pending'
      interval: number
      expires_in: number
    }
  | {
      status: 'completed'
      org_id: string
      org_name: string
      admin_upn?: string | null
      include_role_write?: boolean
      include_auth_methods?: boolean
      include_onedrive_read?: boolean
      include_audit_read?: boolean
      can_manage_roles?: boolean
      can_manage_auth_methods?: boolean
      can_read_onedrive?: boolean
      can_read_audit_logs?: boolean
      newly_granted_permissions: string[]
      already_granted_permissions: string[]
      owner_bound: boolean
      owner_newly_added: boolean
      user_admin_assigned: boolean
      user_admin_newly_added: boolean
      user_admin_warning?: string | null
      organization?: Organization | null
      permission_check: OrgPermissionCheckResult
      inventory: OrgAppCredentialsInventory
    }

export interface OrgPermissionCheckResult {
  org_id: string
  org_name: string
  organization: Organization | null
  ok: boolean
  status: 'full' | 'partial' | 'error'
  privilege_mode?: PrivilegeMode
  can_manage_roles?: boolean
  can_manage_own_credentials?: boolean
  can_manage_auth_methods?: boolean
  can_read_onedrive?: boolean
  can_read_audit_logs?: boolean
  fully_authorized: boolean
  latency_ms: number | null
  error: string | null
  secret_expires_at?: string | null
  app_permissions: OrgPermissionItem[]
  directory_roles: OrgDirectoryRoleItem[]
  granted_app_permissions: string[]
  granted_directory_roles: string[]
  directory_roles_unknown: boolean
  directory_roles_error: string | null
  missing_required: string[]
  missing_recommended: string[]
  has_active_core_licenses?: boolean
  active_core_licenses?: OrgPermissionCoreLicense[]
  checked_at: string | null
}

export interface OrgPermissionCoreLicense {
  sku_id: string
  sku_part_number: string
  product_name: string
  capability_status: string
  status_label: string
  total: number
  used: number
  available: number
}

export interface BatchPermissionCheckResult {
  total: number
  ok: number
  full: number
  least_privilege?: number
  full_admin?: number
  partial: number
  error: number
  with_active_licenses?: number
  results: OrgPermissionCheckResult[]
}

export interface DomainInfo {
  id: string
  is_verified?: boolean
  is_default: boolean
  is_initial: boolean
  authentication_type?: string
  supported_services?: string[]
}

export interface SkuServicePlan {
  id?: string
  name: string
  label: string
  status: string
  applies_to: string
  can_toggle?: boolean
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
  service_plans?: SkuServicePlan[]
}

export interface RoleSummary {
  id: string
  display_name: string
  zh_name?: string
  template_id?: string
  role_template_id?: string
  is_privileged?: boolean
  member_count?: number
  description?: string
}

export interface SecurityPostureCheck {
  key: string
  label: string
  status: 'pass' | 'warn' | 'fail' | 'unknown'
  detail: string
  score?: number
  max_score?: number
}

export interface SecurityPosture {
  score: number
  grade: 'excellent' | 'good' | 'warning' | 'critical'
  grade_label: string
  passed_count?: number
  warning_count?: number
  failed_count?: number
  unknown_count?: number
  checks: SecurityPostureCheck[]
}

export interface DomainDiagnosticRecord {
  id: string
  record_type: string
  supported_service: string
  label: string
  expected_value: string
  priority?: number | null
  ttl?: number | null
  is_optional?: boolean
  dns_status: 'matched' | 'mismatch' | 'missing' | 'skipped'
  live_values: string[]
}

export interface DomainDiagnosticItem {
  id: string
  is_verified: boolean
  is_default: boolean
  is_initial: boolean
  authentication_type: string
  supported_services: string[]
  health_status: 'healthy' | 'warning' | 'unverified' | 'unknown'
  records_error?: string | null
  error?: string | null
  records_total?: number
  matched_count?: number
  issue_count?: number
  records: DomainDiagnosticRecord[]
}

export interface OrgDomainsDiagnosticsResult {
  org_id: string
  org_name?: string
  default_domain?: string | null
  live_dns?: boolean
  live_dns_checked?: boolean
  checked_at?: string | null
  total_domains?: number
  healthy_count?: number
  warning_count?: number
  unverified_count?: number
  domains: DomainDiagnosticItem[]
}

export interface DirectoryGroupItem {
  id: string
  display_name: string
  description: string
  mail: string
  group_type: 'm365' | 'mail_security' | 'security' | 'distribution'
  group_type_label: string
  mail_enabled?: boolean
  security_enabled?: boolean
  is_dynamic: boolean
  membership_rule?: string
  has_licenses?: boolean
  licenses: {
    sku_id: string
    product_name: string
    sku_part_number?: string
    disabled_plans_count?: number
  }[]
  created_at?: string | null
}

export interface OrgGroupsResult {
  org_id: string
  total: number
  licensed_groups_count: number
  dynamic_groups_count: number
  items: DirectoryGroupItem[]
}

export interface TenantSummary {
  overview: Overview
  incomplete: string[]
  organization: Organization | null
  tenant_display_name: string
  country_code: string
  total_users: number | null
  global_admin_count: number | null
  privileged_admin_count: number | null
  active_roles_count: number | null
  roles_unknown?: boolean
  roles: RoleSummary[]
  verified_domains: DomainInfo[]
  licenses: SkuInfo[]
  directory_quota?: DirectoryQuota | null
  security_posture?: SecurityPosture | null
  alerts_count: number
  alert_settings: {
    low_threshold: number
    low_percent: number
    expiry_days: number
    secret_expiry_days?: number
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
  account_enabled: boolean | null
  usage_location: string
  created_at: string | null
  password_never_expires?: boolean
  department?: string
  job_title?: string
  on_premises_sync_enabled?: boolean
  roles: { id: string; display_name: string }[]
  licenses: { inherited?: boolean; source_unknown?: boolean; sku_id: string; product_name: string }[]
}

export interface UserGroupItem {
  id: string
  display_name: string
  mail: string
  group_type: string
  group_type_label: string
  is_dynamic: boolean
}

export interface UserDetail extends UserRow {
  user_type: string
  other_mails?: string[]
  last_password_change_at: string | null
  password_never_expires?: boolean
  password_policies?: string
  department?: string
  job_title?: string
  office_location?: string
  mobile_phone?: string
  on_premises_sync_enabled?: boolean
  groups_unknown?: boolean
  groups?: UserGroupItem[]
  roles: { assignment_id?: string; id: string; display_name: string }[]
  licenses: {
    inherited?: boolean
    source_unknown?: boolean
    assigned_by_group_id?: string | null
    assigned_by_group_name?: string | null
    disabled_plans?: string[]
    disabled_plans_count?: number
    sku_id: string
    sku_part_number: string
    product_name: string
  }[]
}

export interface UserAuthMethodItem {
  id: string
  kind:
    | 'password'
    | 'phone'
    | 'authenticator'
    | 'authenticator_passwordless'
    | 'fido2'
    | 'email'
    | 'software_oath'
    | 'tap'
    | 'windows_hello'
    | 'platform_credential'
    | 'other'
  segment: string
  type_label: string
  detail: string
  sub_detail: string
  created_at: string | null
  deletable: boolean
  extra?: Record<string, any>
}

export interface UserAuthMethodsResponse {
  permission_missing: boolean
  target_admin_restricted?: boolean
  required_permission: string
  error: string | null
  methods: UserAuthMethodItem[]
  mfa_registered_count: number
  sspr_email_count?: number
  removable_mfa_count: number
  active_tap: UserAuthMethodItem | null
}

export interface IssuedTapResult {
  id: string
  temporary_access_pass: string
  lifetime_in_minutes: number
  is_usable_once: boolean
  start_date_time: string | null
  expires_at: string | null
  tier0_verified?: boolean
  tier0_roles?: string[]
}

export interface UserOneDriveQuota {
  used: number
  total: number
  remaining: number
  deleted: number
  state: string
  state_label: string
  usage_percent: number
}

export interface UserOneDriveResponse {
  provisioned: boolean
  permission_missing: boolean
  required_permission: string
  error: string | null
  message?: string
  drive_id?: string
  name?: string
  drive_type?: string
  web_url: string | null
  last_modified_at?: string | null
  quota: UserOneDriveQuota | null
}

export interface UserSignInEventItem {
  id: string
  created_at: string | null
  ip_address: string
  country: string
  city: string
  location_label: string
  app_display_name: string
  client_app_used: string
  os: string
  browser: string
  is_interactive: boolean
  status_ok: boolean
  error_code: number
  failure_reason: string
  additional_details: string
  risk_level: string
  risk_level_label: string
  risk_state: string
  risk_state_label: string
  conditional_access_status: string
  conditional_access_label: string
}

export interface UserSignInsResponse {
  permission_missing: boolean
  license_unsupported: boolean
  required_permission: string
  error: string | null
  warnings: string[]
  summary: {
    last_sign_in_at: string | null
    last_non_interactive_sign_in_at: string | null
    last_successful_sign_in_at: string | null
  }
  items: UserSignInEventItem[]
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
  mail_nickname?: string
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
  pending_review: number
  skipped_count?: number
  processed_count: number
  success_count: number
  fail_count: number
  progress_percent: number
  concurrency: number
  request_interval_ms?: number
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
    pending_review: boolean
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
  password_never_expires?: boolean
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
  overview: Overview[]
  scans: Scan[]
  metrics: Record<string, number>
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
    pending_review: number
    total: number
    running: number
    paused: number
  }
  error_orgs: Organization[]
  secret_expiring_orgs?: Organization[]
  recent_tasks: BatchTask[]
  recent_logs: AuditLogItem[]
}

export interface TurnstileSettings {
  site_key: string
  secret_configured: boolean
}

export type RegistrationPasswordMode = 'auto_generate' | 'user_defined'
export type RegistrationDisplayNameMode = 'hidden' | 'optional' | 'required'
export type RegistrationCampaignStatus =
  | 'active'
  | 'disabled'
  | 'org_missing'
  | 'verification_missing'
  | 'not_started'
  | 'expired'
  | 'exhausted'
export type RegistrationCodeStatus = 'unused' | 'active' | 'exhausted' | 'revoked' | 'expired'

export interface RegistrationCampaign {
  id: string
  slug: string
  name: string
  org_id: string | null
  org_name: string
  org_exists: boolean
  enabled: boolean
  available: boolean
  status_code: RegistrationCampaignStatus
  status_label: string
  status_reason: string
  allowed_domains: string[]
  default_domain: string
  sku_ids: string[]
  check_license_quota: boolean
  usage_location: string
  password_mode: RegistrationPasswordMode
  force_change_password: boolean
  password_never_expires?: boolean
  display_name_mode: RegistrationDisplayNameMode
  prefix_min_len: number
  prefix_max_len: number
  reserved_prefixes: string[]
  max_registrations: number | null
  used_count: number
  starts_at: string | null
  expires_at: string | null
  turnstile_enabled: boolean
  public_title: string
  public_description: string
  success_message: string
  total_codes: number
  active_codes: number
  pending_count: number
  success_count: number
  failed_count: number
  created_at: string | null
  updated_at: string | null
}

export interface RegistrationCampaignPayload {
  name?: string
  slug?: string
  org_id?: string
  enabled?: boolean
  allowed_domains?: string[]
  default_domain?: string
  sku_ids?: string[]
  check_license_quota?: boolean
  usage_location?: string
  password_mode?: RegistrationPasswordMode
  force_change_password?: boolean
  password_never_expires?: boolean
  display_name_mode?: RegistrationDisplayNameMode
  prefix_min_len?: number
  prefix_max_len?: number
  reserved_prefixes?: string[]
  max_registrations?: number | null
  starts_at?: string | null
  expires_at?: string | null
  turnstile_enabled?: boolean
  public_title?: string
  public_description?: string
  success_message?: string
}

export interface RegistrationCode {
  id: number
  version: string
  campaign_id: string
  code: string
  code_type: 'shared' | 'unique'
  code_type_label: string
  max_uses: number | null
  used_count: number
  is_revoked: boolean
  status: RegistrationCodeStatus
  status_label: string
  expires_at: string | null
  batch_note: string
  used_upns: string[]
  created_at: string | null
  last_used_at: string | null
}

export interface RegistrationRecord {
  id: number
  campaign_id: string | null
  campaign_name: string
  code_id: number | null
  code: string
  org_id: string | null
  org_name: string
  user_principal_name: string
  display_name: string
  assigned_sku_ids: string[]
  status: 'success' | 'failed' | 'pending' | 'partial'
  review_step?: string | null
  object_id?: string | null
  next_check?: string | null
  status_label: string
  message: string
  ip_address: string
  created_at: string | null
}

export interface PublicRegisterConfig {
  slug: string
  available: boolean
  status: RegistrationCampaignStatus
  status_message: string
  public_title: string
  public_description: string
  allowed_domains: string[]
  default_domain: string
  password_mode: RegistrationPasswordMode
  force_change_password: boolean
  display_name_mode: RegistrationDisplayNameMode
  prefix_min_len: number
  prefix_max_len: number
  turnstile_enabled: boolean
  turnstile_site_key: string
}

export interface PublicAvailabilityResult {
  available: boolean
  upn: string
  reason: string | null
}

export interface PublicRegisterSubmitResult {
  user_principal_name: string
  display_name: string
  password: string | null
  password_mode: RegistrationPasswordMode
  force_change_password: boolean
  cloud_env: 'global' | 'china'
  login_url: string
  success_message: string
}
