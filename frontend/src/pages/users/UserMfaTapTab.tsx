import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  CheckCircle2,
  Clock,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Lock,
  Mail,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Ticket,
  Trash2,
  X,
} from 'lucide-react'
import { api, uncertainWrite } from '../../api/client'
import type { IssuedTapResult, UserAuthMethodItem, UserAuthMethodsResponse, UserDetail } from '../../api/types'
import { useToast } from '../../components/Toast'
import { Badge, Button, Checkbox, ConfirmDialog, CopyButton, DetailSkeleton, Field, IconButton, Notice, Select } from '../../ui'
import { copyToClipboard, formatDateTime } from '../../utils/format'
import { Tier0RoleAuthModal, formatRoleBilingual, isTier0PrivilegedRole } from './Tier0RoleAuthModal'

const TAP_DURATION_OPTIONS = [
  { value: 30, label: '30 分钟（紧急救急）' },
  { value: 60, label: '1 小时（标准推荐）' },
  { value: 120, label: '2 小时' },
  { value: 480, label: '8 小时（新员工首日入职）' },
  { value: 1440, label: '24 小时（跨时区入职）' },
  { value: 4320, label: '3 天（4320 分钟）' },
  { value: 10080, label: '7 天（10080 分钟）' },
]

function isStepUp2faRequiredError(err: any): boolean {
  const status = Number(err?.status || 0)
  const msg = String(err?.message || '')
  return (status === 400 || status === 403) && (msg.includes('2FA') || msg.includes('二次验证码') || msg.includes('两步验证'))
}

function maskTapCode(code: string): string {
  if (!code) return '••••••••'
  if (code.length <= 4) return '•'.repeat(code.length)
  return `${code.slice(0, 2)}${'•'.repeat(Math.min(12, Math.max(6, code.length - 4)))}${code.slice(-2)}`
}

function methodIcon(kind: UserAuthMethodItem['kind']) {
  switch (kind) {
    case 'phone':
      return <Smartphone className="w-4 h-4 text-blue-600 shrink-0" />
    case 'authenticator':
    case 'authenticator_passwordless':
      return <ShieldCheck className="w-4 h-4 text-emerald-600 shrink-0" />
    case 'fido2':
    case 'windows_hello':
    case 'platform_credential':
      return <Fingerprint className="w-4 h-4 text-indigo-600 shrink-0" />
    case 'email':
      return <Mail className="w-4 h-4 text-sky-600 shrink-0" />
    case 'tap':
      return <Ticket className="w-4 h-4 text-amber-600 shrink-0" />
    case 'password':
      return <Lock className="w-4 h-4 text-slate-400 shrink-0" />
    default:
      return <KeyRound className="w-4 h-4 text-slate-500 shrink-0" />
  }
}

type PendingProtectedOp =
  | { type: 'delete_one'; item: UserAuthMethodItem }
  | { type: 'reset_all' }
  | { type: 'issue_tap' }

export function UserMfaTapTab({
  orgId,
  orgName,
  cloudEnv = 'global',
  user,
  refreshNonce = 0,
  onRequestEnableAuthMethods,
}: {
  orgId: string
  orgName: string
  cloudEnv?: 'global' | 'china'
  user: UserDetail
  refreshNonce?: number
  onRequestEnableAuthMethods?: () => void
}) {
  const { showToast } = useToast()
  const [data, setData] = useState<UserAuthMethodsResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')
  const [busy, setBusy] = useState(false)

  // TAP issuance form
  const [tapLifetime, setTapLifetime] = useState(60)
  const [tapOnce, setTapOnce] = useState(true)
  const [issuedTap, setIssuedTap] = useState<IssuedTapResult | null>(null)
  const [tapVisible, setTapVisible] = useState(true)

  // Standard confirmations
  const [deleteTarget, setDeleteTarget] = useState<UserAuthMethodItem | null>(null)
  const [resetConfirmOpen, setResetConfirmOpen] = useState(false)
  const [resetIncludeTap, setResetIncludeTap] = useState(false)
  const [resetRevokeSessions, setResetRevokeSessions] = useState(true)

  // Tier-0 2FA step-up state (mandatory when target user holds Global Admin / Privileged Admin)
  const [stepUpOp, setStepUpOp] = useState<PendingProtectedOp | null>(null)
  const [stepUpError, setStepUpError] = useState('')

  const reqSeq = useRef(0)
  const lastNonceRef = useRef(refreshNonce)

  const tier0Labels = useMemo(() => {
    const out: string[] = []
    for (const r of user.roles || []) {
      if (isTier0PrivilegedRole(r)) {
        const lbl = formatRoleBilingual(r)
        if (!out.includes(lbl)) out.push(lbl)
      }
    }
    return out
  }, [user.roles])

  const isTargetTier0 = tier0Labels.length > 0

  const loadMethods = useCallback(async () => {
    const seq = ++reqSeq.current
    setLoading(true)
    setLoadError('')
    try {
      const res = await api.getUserAuthMethods(orgId, user.id)
      if (seq !== reqSeq.current) return
      setData(res)
    } catch (err: any) {
      if (seq !== reqSeq.current) return
      setLoadError(err.message || '读取用户 MFA 认证方式失败')
    } finally {
      if (seq === reqSeq.current) setLoading(false)
    }
  }, [orgId, user.id])

  useEffect(() => {
    setIssuedTap(null)
    setTapVisible(true)
    void loadMethods()
    return () => {
      ++reqSeq.current
    }
  }, [loadMethods])

  // Silently reload methods on external refreshNonce (e.g. device-code authorization or password reset) WITHOUT clearing issuedTap!
  useEffect(() => {
    if (refreshNonce === lastNonceRef.current) return
    lastNonceRef.current = refreshNonce
    void loadMethods()
  }, [refreshNonce, loadMethods])

  // Auto-mask plaintext TAP after 30s to prevent shoulder-surfing
  useEffect(() => {
    if (!issuedTap || !tapVisible) return
    const timer = window.setTimeout(() => setTapVisible(false), 30_000)
    return () => window.clearTimeout(timer)
  }, [issuedTap, tapVisible])

  const executeDeleteOne = async (
    item: UserAuthMethodItem,
    creds?: { admin_password: string; totp_code: string },
  ) => {
    setBusy(true)
    if (creds) setStepUpError('')
    try {
      await api.deleteUserAuthMethod(orgId, user.id, item.segment, item.id, {
        target_upn: user.user_principal_name,
        ...(creds || {}),
      })
      setDeleteTarget(null)
      setStepUpOp(null)
      if (item.kind === 'tap') setIssuedTap(null)
      showToast(`已移除 ${item.type_label}`, 'success')
      await loadMethods()
    } catch (err: any) {
      if (creds && !uncertainWrite(err)) {
        setStepUpError(err.message || '安全验证或移除失败')
        return
      }
      if (!creds && isStepUp2faRequiredError(err)) {
        setDeleteTarget(null)
        setStepUpError('')
        setStepUpOp({ type: 'delete_one', item })
        return
      }
      setDeleteTarget(null)
      showToast(err.message || '移除认证方式失败', 'error')
    } finally {
      setBusy(false)
    }
  }

  const executeResetAll = async (creds?: { admin_password: string; totp_code: string }) => {
    setBusy(true)
    if (creds) setStepUpError('')
    try {
      const res = await api.resetUserMfa(orgId, user.id, {
        include_tap: resetIncludeTap,
        revoke_sessions: resetRevokeSessions,
        target_upn: user.user_principal_name,
        ...(creds || {}),
      })
      setResetConfirmOpen(false)
      setStepUpOp(null)
      if (resetIncludeTap) setIssuedTap(null)
      if (res.failed_count > 0) {
        showToast(
          `已移除 ${res.deleted_count} 项，${res.failed_count} 项失败：${res.errors[0] || ''}`,
          'warning',
        )
      } else if (res.revoke_warning) {
        showToast(
          `已清空 ${res.deleted_count} 项 MFA 方式，但自动撤销活跃会话失败（${res.revoke_warning}），请手动点击顶部「撤销会话」`,
          'warning',
        )
      } else {
        showToast(
          res.deleted_count > 0
            ? `已清空 ${res.deleted_count} 项 MFA 方式${res.sessions_revoked ? '并撤销活跃会话' : ''}，用户下次登录将重新绑定`
            : '当前无可移除的 MFA 方式',
          'success',
        )
      }
      await loadMethods()
    } catch (err: any) {
      if (creds && !uncertainWrite(err)) {
        setStepUpError(err.message || '安全验证或重置失败')
        return
      }
      if (!creds && isStepUp2faRequiredError(err)) {
        setResetConfirmOpen(false)
        setStepUpError('')
        setStepUpOp({ type: 'reset_all' })
        return
      }
      setResetConfirmOpen(false)
      showToast(err.message || '重置 MFA 失败', 'error')
    } finally {
      setBusy(false)
    }
  }

  const executeIssueTap = async (creds?: { admin_password: string; totp_code: string }) => {
    setBusy(true)
    if (creds) setStepUpError('')
    try {
      const res = await api.issueUserTap(orgId, user.id, {
        lifetime_in_minutes: tapLifetime,
        is_usable_once: tapOnce,
        target_upn: user.user_principal_name,
        ...(creds || {}),
      })
      setIssuedTap(res)
      setTapVisible(true)
      setStepUpOp(null)
      showToast('已签发 TAP 临时访问通行证，请立即复制发送给用户（30 秒后自动遮罩）', 'success')
      await loadMethods()
    } catch (err: any) {
      if (creds && !uncertainWrite(err)) {
        setStepUpError(err.message || '安全验证或签发失败')
        return
      }
      if (!creds && isStepUp2faRequiredError(err)) {
        setStepUpError('')
        setStepUpOp({ type: 'issue_tap' })
        return
      }
      showToast(err.message || '签发 TAP 通行证失败', 'error')
    } finally {
      setBusy(false)
    }
  }

  const signInPortalUrl =
    cloudEnv === 'china' ? 'https://myaccount.partner.microsoftonline.cn' : 'https://myaccount.microsoft.com'
  const securitySetupUrl =
    cloudEnv === 'china' ? 'https://aka.ms/mysecurityinfo' : 'https://mysignins.microsoft.com/security-info'

  const buildOnboardingSnippet = (tap: IssuedTapResult) =>
    [
      `【Microsoft 365 临时免密访问通行证 (TAP)】`,
      `登录账号：${user.user_principal_name}`,
      `临时通行证码：${tap.temporary_access_pass}`,
      `有效截止：${formatDateTime(tap.expires_at)}（${tap.is_usable_once ? '仅限单次登录有效' : '有效期内可多次使用'}）`,
      `安全绑定入口：${securitySetupUrl} （登录后请立即绑定 Microsoft Authenticator 或通行密钥 Passkey）`,
      `办公门户：${signInPortalUrl}`,
    ].join('\n')

  const stepUpSummary = useMemo(() => {
    if (!stepUpOp) return ''
    if (stepUpOp.type === 'delete_one') return `移除认证方式：${stepUpOp.item.type_label} (${stepUpOp.item.detail})`
    if (stepUpOp.type === 'reset_all') return '一键清空并重置该特权账号已绑定的全部 MFA 多因素认证设备'
    return `签发免密登录 TAP 临时访问通行证（有效期 ${tapLifetime} 分钟 · ${tapOnce ? '单次有效' : '多次有效'}）`
  }, [stepUpOp, tapLifetime, tapOnce])

  return (
    <div className="space-y-4">
      {(isTargetTier0 || user.roles_unknown) && (
        <div className="rounded-xl border border-rose-200 bg-rose-50/70 px-3.5 py-2.5 text-xs text-rose-900 flex items-start gap-2">
          <ShieldAlert className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
          <div className="leading-relaxed">
            <strong>最高特权防劫持保护已生效：</strong>
            {isTargetTier0 ? (
              <>
                该账号持有 <span className="font-semibold">{tier0Labels.join('、')}</span>，
              </>
            ) : (
              <>当前账号角色状态待实时核验（若涉及群组继承或特权管理员角色），</>
            )}
            删除/重置其 MFA 或签发免密 TAP 通行证时将强制要求校验<strong>网站管理员密码 + 6 位动态二次验证码 (2FA)</strong>。
          </div>
        </div>
      )}

      {/* Section 1: TAP Issuance Card */}
      <div className="rounded-xl border border-slate-200 bg-surface p-3.5 sm:p-4 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="space-y-0.5">
            <div className="text-sm font-semibold text-slate-900 flex items-center gap-1.5">
              <Ticket className="w-4 h-4 text-amber-600 shrink-0" />
              <span>签发 TAP 临时访问通行证（一次性限时免密登录码）</span>
            </div>
            <p className="text-xs text-slate-500 leading-relaxed">
              适用于<strong>新员工首日无密码入职引导绑定 Passkey / Authenticator</strong>，或员工<strong>丢失手机/更换设备无法通过 MFA</strong> 时的限时应急登录。
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-end">
          <Field label="通行证有效时长">
            <Select
              value={tapLifetime}
              disabled={busy || Boolean(data?.permission_missing)}
              onChange={(e) => setTapLifetime(Number(e.target.value))}
              className="text-xs"
            >
              {TAP_DURATION_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </Select>
          </Field>

          <div className="pb-1">
            <Checkbox
              checked={tapOnce}
              disabled={busy || Boolean(data?.permission_missing)}
              onChange={(e) => setTapOnce(e.target.checked)}
              label="仅限单次登录使用（推荐，使用一次后立即自动作废）"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
          <span className="text-[11.5px] text-slate-500">
            注：同一用户仅保留一个有效 TAP，新签发将自动覆盖旧通行证（需租户在 Entra「身份验证方法」策略中启用 TAP）。
          </span>
          <Button
            size="sm"
            variant={isTargetTier0 ? 'danger' : 'primary'}
            loading={busy}
            disabled={Boolean(data?.permission_missing || data?.target_admin_restricted)}
            icon={<Ticket className="w-3.5 h-3.5" />}
            onClick={() => {
              if (isTargetTier0) {
                setStepUpError('')
                setStepUpOp({ type: 'issue_tap' })
              } else {
                void executeIssueTap()
              }
            }}
          >
            {isTargetTier0 ? '安全验证并签发 TAP' : '签发 TAP 通行证'}
          </Button>
        </div>

        {issuedTap && (
          <div className="rounded-xl border border-emerald-200 bg-emerald-50/70 p-3.5 space-y-2.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-semibold text-emerald-900 flex items-center gap-1.5">
                <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                <span>TAP 通行证已生成（仅本次弹窗暂存，服务端审计日志不落盘明文）</span>
              </div>
              <div className="flex items-center gap-1.5">
                <Badge tone="success">
                  {issuedTap.is_usable_once ? '单次有效' : '有效期内多次'} · {issuedTap.lifetime_in_minutes} 分钟
                </Badge>
                <IconButton
                  label="我已复制，立即清除通行证内存明文"
                  size="sm"
                  onClick={() => setIssuedTap(null)}
                >
                  <X className="w-3.5 h-3.5" />
                </IconButton>
              </div>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 rounded-lg border border-emerald-200 bg-surface px-3.5 py-2.5">
              <div className="min-w-0">
                <div className="text-[11px] text-slate-500">
                  一次性免密通行证码{tapVisible ? '（30 秒后自动遮罩）' : '（已自动遮罩保护）'}
                </div>
                <div className="font-mono text-lg sm:text-xl font-bold tracking-[0.12em] text-slate-900 break-all select-all mt-0.5">
                  {tapVisible ? issuedTap.temporary_access_pass : maskTapCode(issuedTap.temporary_access_pass)}
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                <IconButton
                  label={tapVisible ? '隐藏通行证码' : '显示通行证码'}
                  size="sm"
                  variant="secondary"
                  onClick={() => setTapVisible((v) => !v)}
                >
                  {tapVisible ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                </IconButton>
                <CopyButton value={issuedTap.temporary_access_pass} label="复制 TAP 码" />
                <Button
                  size="xs"
                  variant="secondary"
                  onClick={async () => {
                    const ok = await copyToClipboard(buildOnboardingSnippet(issuedTap))
                    showToast(ok ? '已复制完整入职/救急登录指引' : '复制失败，请手动选中复制', ok ? 'success' : 'warning')
                  }}
                >
                  复制完整登录指引
                </Button>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-emerald-800">
              <span className="inline-flex items-center gap-1">
                <Clock className="w-3.5 h-3.5" />
                过期时间：<strong className="tabular-nums">{formatDateTime(issuedTap.expires_at)}</strong>
              </span>
              <span>用户在微软登录页输入账号后将自动跳转至 TAP 通行证输入框完成免密登录</span>
            </div>
          </div>
        )}
      </div>

      {/* Section 2: Registered MFA Methods List */}
      <div className="rounded-xl border border-slate-200 bg-surface p-3.5 sm:p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-semibold text-slate-900">已绑定 MFA 与身份认证方式</span>
            {data && !data.permission_missing && (
              <Badge tone={data.mfa_registered_count > 0 ? 'success' : 'warning'}>
                {data.mfa_registered_count > 0 ? `已注册 ${data.mfa_registered_count} 项强 MFA` : '未注册强 MFA'}
              </Badge>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              size="xs"
              variant="secondary"
              disabled={loading || busy}
              icon={<RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />}
              onClick={() => void loadMethods()}
            >
              刷新
            </Button>
            {data && data.removable_mfa_count > 0 && (
              <Button
                size="xs"
                variant="danger-soft"
                disabled={loading || busy}
                icon={<RotateCcw className="w-3.5 h-3.5" />}
                onClick={() => {
                  setResetIncludeTap(false)
                  setResetRevokeSessions(true)
                  setResetConfirmOpen(true)
                }}
              >
                重置全部 MFA ({data.removable_mfa_count})
              </Button>
            )}
          </div>
        </div>

        {loading && !data ? (
          <DetailSkeleton />
        ) : loadError ? (
          <Notice
            tone="danger"
            action={
              <Button size="xs" variant="secondary" onClick={() => void loadMethods()}>
                重试
              </Button>
            }
          >
            {loadError}
          </Notice>
        ) : data?.permission_missing ? (
          <div className="rounded-xl border border-amber-200 bg-amber-50/70 p-3.5 text-xs space-y-2.5">
            <div className="text-amber-900 leading-relaxed">
              <strong>尚未开启用户认证方式管理权限：</strong>当前组织应用未授予{' '}
              <code className="font-mono">UserAuthenticationMethod.ReadWrite.All</code>，无法读取或重置用户的手机短信、Authenticator、FIDO2 及签发 TAP 通行证。
            </div>
            {onRequestEnableAuthMethods && (
              <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-amber-200/80">
                <span className="text-amber-800">点击右侧按钮可通过微软官方设备码一键在线补齐该权限：</span>
                <Button
                  size="xs"
                  variant="primary"
                  icon={<ShieldCheck className="w-3.5 h-3.5" />}
                  onClick={onRequestEnableAuthMethods}
                >
                  在线设备码开启认证管理权限
                </Button>
              </div>
            )}
          </div>
        ) : data?.target_admin_restricted ? (
          <Notice tone="warning">{data.error}</Notice>
        ) : !data || data.methods.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-200 py-8 text-center text-xs text-slate-400">
            暂未查询到任何已注册的认证方式
          </div>
        ) : (
          <div className="border border-slate-200 rounded-xl divide-y divide-slate-200/70 overflow-hidden">
            {data.methods.map((m) => (
              <div
                key={`${m.kind}:${m.id}`}
                className="px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-xs hover:bg-surface-2/60 transition-colors"
              >
                <div className="flex items-start gap-2.5 min-w-0">
                  <div className="mt-0.5">{methodIcon(m.kind)}</div>
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-slate-900">{m.type_label}</span>
                      {m.kind === 'tap' && (
                        <Badge tone={m.extra?.is_usable === false ? 'neutral' : 'warning'}>
                          {m.extra?.is_usable === false ? '已使用/过期' : '限时免密'}
                        </Badge>
                      )}
                      {m.kind === 'email' && <Badge tone="neutral">自助改密验证</Badge>}
                      {m.kind === 'password' && <Badge tone="neutral">基础凭据</Badge>}
                    </div>
                    <div className="text-slate-700 break-all">{m.detail}</div>
                    {(m.sub_detail || m.created_at) && (
                      <div className="text-[11px] text-slate-400 flex flex-wrap items-center gap-x-2">
                        {m.sub_detail && <span>{m.sub_detail}</span>}
                        {m.created_at && <span className="tabular-nums">注册于 {formatDateTime(m.created_at)}</span>}
                      </div>
                    )}
                  </div>
                </div>

                <div className="self-end sm:self-auto shrink-0">
                  {m.deletable ? (
                    <Button
                      size="xs"
                      variant="danger-soft"
                      disabled={busy}
                      icon={<Trash2 className="w-3.5 h-3.5" />}
                      onClick={() => {
                        if (isTargetTier0) {
                          setStepUpError('')
                          setStepUpOp({ type: 'delete_one', item: m })
                        } else {
                          setDeleteTarget(m)
                        }
                      }}
                    >
                      移除
                    </Button>
                  ) : (
                    <span className="text-[11px] text-slate-400 px-1.5">系统保留</span>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Delete Single Method Confirm */}
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="移除 MFA 认证方式"
        danger
        loading={busy}
        confirmText="确认移除"
        message={
          deleteTarget && (
            <div className="space-y-1.5">
              <div>
                确定为 <strong>{user.user_principal_name}</strong> 移除以下认证方式吗？
              </div>
              <div className="rounded-lg border border-slate-200 bg-surface-2/65 px-3 py-2 text-xs">
                <strong>{deleteTarget.type_label}</strong> · {deleteTarget.detail}
              </div>
            </div>
          )
        }
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && void executeDeleteOne(deleteTarget)}
      />

      {/* Reset All MFA Confirm */}
      <ConfirmDialog
        open={resetConfirmOpen}
        title="一键重置用户全部 MFA"
        danger
        loading={busy}
        confirmText={isTargetTier0 ? '下一步：双重安全验证' : '确认清空 MFA'}
        message={
          <div className="space-y-2">
            <div>
              确定清空 <strong>{user.user_principal_name}</strong> 已绑定的全部可移除 MFA 设备（手机短信、Authenticator、FIDO2、备用邮箱等）吗？
            </div>
            <div className="text-xs text-slate-500">
              清空后，若租户开启了安全默认值或条件访问 MFA 要求，该用户在下次登录时将被引导重新绑定新的验证设备。
            </div>
          </div>
        }
        extra={
          <div className="space-y-2">
            <Checkbox
              checked={resetRevokeSessions}
              onChange={(e) => setResetRevokeSessions(e.target.checked)}
              label="同时撤销当前所有登录会话（强制立即重新登录并重新注册 MFA）"
            />
            {Boolean(data?.active_tap) && (
              <Checkbox
                checked={resetIncludeTap}
                onChange={(e) => setResetIncludeTap(e.target.checked)}
                label="同时删除当前已签发的 TAP 临时访问通行证"
              />
            )}
          </div>
        }
        onCancel={() => setResetConfirmOpen(false)}
        onConfirm={() => {
          if (isTargetTier0) {
            setResetConfirmOpen(false)
            setStepUpError('')
            setStepUpOp({ type: 'reset_all' })
          } else {
            void executeResetAll()
          }
        }}
      />

      {/* Tier-0 Admin Password + 2FA Step-Up Modal */}
      <Tier0RoleAuthModal
        open={Boolean(stepUpOp)}
        orgName={orgName}
        targetUpn={user.user_principal_name}
        tier0RoleLabels={
          tier0Labels.length > 0 ? tier0Labels : ['最高特权管理员 (Tier-0)']
        }
        customTitle="特权账号 MFA / 通行证双重安全验证"
        customActionSummary={stepUpSummary}
        customConfirmText="验证并执行操作"
        loading={busy}
        error={stepUpError}
        onCancel={() => {
          if (busy) return
          setStepUpOp(null)
          setStepUpError('')
        }}
        onConfirm={(creds) => {
          if (!stepUpOp) return
          if (stepUpOp.type === 'delete_one') void executeDeleteOne(stepUpOp.item, creds)
          else if (stepUpOp.type === 'reset_all') void executeResetAll(creds)
          else void executeIssueTap(creds)
        }}
      />
    </div>
  )
}
