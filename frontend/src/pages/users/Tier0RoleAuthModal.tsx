import React, { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Eye, EyeOff, KeyRound, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react'
import { useAuth } from '../../context/AuthContext'
import { Badge, Button, Checkbox, Field, Input, Modal, Notice } from '../../ui'

const TIER0_ROLE_TEMPLATE_IDS = new Set([
  '62e90394-69f5-4237-9190-012177145e10', // Global Administrator
  'e8611ab8-c189-46e8-94e1-60213ab1f814', // Privileged Role Administrator
  '7be44c8a-adaf-4e2a-84d6-ab2649e08a13', // Privileged Authentication Administrator
])

const TIER0_ROLE_NAMES = new Set([
  'global administrator',
  'company administrator',
  'privileged role administrator',
  'privileged authentication administrator',
])

export const ROLE_ZH_LABELS: Record<string, string> = {
  'Global Administrator': '全局管理员',
  'Privileged Role Administrator': '特权角色管理员',
  'Privileged Authentication Administrator': '特权身份验证管理员',
  'User Administrator': '用户管理员',
  'Password Administrator': '密码管理员',
  'Authentication Administrator': '身份验证管理员',
  'Helpdesk Administrator': '技术支持管理员',
  'Exchange Administrator': 'Exchange 邮箱管理员',
  'SharePoint Administrator': 'SharePoint 管理员',
  'Teams Administrator': 'Teams 管理员',
  'Teams Communications Administrator': 'Teams 通信管理员',
  'License Administrator': '许可证管理员',
  'Billing Administrator': '账单管理员',
  'Security Administrator': '安全管理员',
  'Security Reader': '安全只读管理员',
  'Security Operator': '安全操作员',
  'Global Reader': '全局只读管理员',
  'Directory Readers': '目录读取者',
  'Directory Writers': '目录写入者',
  'Application Administrator': '应用程序管理员',
  'Cloud Application Administrator': '云应用程序管理员',
  'Groups Administrator': '群组管理员',
  'Conditional Access Administrator': '条件访问管理员',
  'Intune Administrator': 'Intune 设备管理员',
  'Compliance Administrator': '合规性管理员',
  'Power BI Administrator': 'Power BI 管理员',
  'AI Administrator': 'AI 与 Copilot 管理员',
  'Service Support Administrator': '服务支持管理员',
}

export function getRoleZhName(role: { display_name?: string; zh_name?: string }): string {
  const explicit = (role.zh_name || '').trim()
  if (explicit) return explicit
  const dname = (role.display_name || '').trim()
  return ROLE_ZH_LABELS[dname] || ''
}

export function formatRoleBilingual(role: { display_name: string; zh_name?: string }): string {
  const zh = getRoleZhName(role)
  return zh ? `${zh} (${role.display_name})` : role.display_name
}

export function isTier0PrivilegedRole(role: {
  id?: string
  template_id?: string
  role_template_id?: string
  display_name?: string
  is_privileged?: boolean
}): boolean {
  if (role.is_privileged) return true
  const id = (role.id || '').trim().toLowerCase()
  const tid = (role.template_id || role.role_template_id || '').trim().toLowerCase()
  const dname = (role.display_name || '').trim().toLowerCase()
  return (
    TIER0_ROLE_TEMPLATE_IDS.has(id) ||
    TIER0_ROLE_TEMPLATE_IDS.has(tid) ||
    TIER0_ROLE_NAMES.has(dname)
  )
}

export function matchesRoleQuery(
  role: { display_name: string; zh_name?: string; description?: string },
  rawQuery: string,
): boolean {
  const q = rawQuery.trim().toLowerCase()
  if (!q) return true
  const zh = getRoleZhName(role).toLowerCase()
  return (
    role.display_name.toLowerCase().includes(q) ||
    zh.includes(q) ||
    (role.description || '').toLowerCase().includes(q)
  )
}

export function Tier0RoleAuthModal({
  open,
  orgName,
  targetUpn,
  addingRoles = [],
  removingRoles = [],
  tier0RoleLabels,
  customTitle,
  customActionSummary,
  customConfirmText,
  loading = false,
  error = '',
  onConfirm,
  onCancel,
}: {
  open: boolean
  orgName: string
  targetUpn: string
  addingRoles?: string[]
  removingRoles?: string[]
  tier0RoleLabels: string[]
  customTitle?: string
  customActionSummary?: string
  customConfirmText?: string
  loading?: boolean
  error?: string
  onConfirm: (creds: { admin_password: string; totp_code: string }) => void
  onCancel: () => void
}) {
  const { user, refreshMe } = useAuth()
  const navigate = useNavigate()
  const [adminPassword, setAdminPassword] = useState('')
  const [totpCode, setTotpCode] = useState('')
  const [acknowledged, setAcknowledged] = useState(false)
  const [showPassword, setShowPassword] = useState(false)
  const [refreshingAuth, setRefreshingAuth] = useState(false)

  useEffect(() => {
    setAdminPassword('')
    setTotpCode('')
    setAcknowledged(false)
    setShowPassword(false)
    return () => {
      setAdminPassword('')
      setTotpCode('')
      setAcknowledged(false)
      setShowPassword(false)
    }
  }, [open])

  const totpEnabled = Boolean(user?.totp_enabled)
  const cleanTotp = totpCode.replace(/\s+/g, '')
  const canSubmit = totpEnabled && acknowledged && adminPassword.length > 0 && /^\d{6}$/.test(cleanTotp) && !loading

  const handleRefresh2fa = async () => {
    setRefreshingAuth(true)
    try {
      await refreshMe()
    } finally {
      setRefreshingAuth(false)
    }
  }

  return (
    <Modal
      open={open}
      title={customTitle || '最高特权目录角色双重安全验证'}
      subtitle={orgName ? `${orgName} · 敏感权限变更审计保护` : '敏感权限变更审计保护'}
      size="md"
      busy={loading}
      closeOnBackdrop={!loading}
      onClose={onCancel}
      footer={
        totpEnabled ? (
          <div className="flex items-center justify-end gap-2 w-full">
            <Button size="sm" variant="secondary" disabled={loading} onClick={onCancel}>
              取消
            </Button>
            <Button
              size="sm"
              variant="danger"
              loading={loading}
              disabled={!canSubmit}
              icon={<ShieldCheck className="w-4 h-4" />}
              type="submit"
              form="tier0-role-stepup-form"
            >
              {customConfirmText || '验证并执行角色变更'}
            </Button>
          </div>
        ) : (
          <div className="flex items-center justify-between gap-2 w-full flex-wrap">
            <Button
              size="sm"
              variant="secondary"
              loading={refreshingAuth}
              icon={<RefreshCw className="w-3.5 h-3.5" />}
              onClick={() => void handleRefresh2fa()}
            >
              我已开启，刷新状态
            </Button>
            <div className="flex items-center gap-2">
              <Button size="sm" variant="secondary" onClick={onCancel}>
                暂不操作
              </Button>
              <Button
                size="sm"
                variant="primary"
                icon={<ShieldCheck className="w-4 h-4" />}
                onClick={() => {
                  onCancel()
                  navigate('/settings?tab=security')
                }}
              >
                前往安全设置开启 2FA
              </Button>
            </div>
          </div>
        )
      }
    >
      <div className="space-y-4 text-xs">
        <div className="rounded-xl border border-rose-200 bg-rose-50/75 p-3.5 space-y-2 text-rose-950">
          <div className="flex items-center gap-2 font-semibold text-sm text-rose-900">
            <ShieldAlert className="w-4 h-4 text-rose-600 shrink-0" />
            <span>正在操作租户最高特权账号或角色（Tier-0）</span>
          </div>
          <div className="space-y-1 text-xs leading-relaxed">
            <div>
              目标账号：<strong className="font-mono break-all">{targetUpn}</strong>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <span>持有/涉及特权角色：</span>
              {tier0RoleLabels.map((lbl) => (
                <Badge key={lbl} tone="danger">
                  {lbl}
                </Badge>
              ))}
            </div>
            {customActionSummary && (
              <div className="text-rose-900 pt-0.5">
                <strong>敏感操作：</strong>
                {customActionSummary}
              </div>
            )}
            {addingRoles.length > 0 && (
              <div className="text-emerald-900 pt-0.5">
                <strong>新增角色：</strong>
                {addingRoles.join('、')}
              </div>
            )}
            {removingRoles.length > 0 && (
              <div className="text-rose-900">
                <strong>移除角色：</strong>
                {removingRoles.join('、')}
              </div>
            )}
          </div>
        </div>

        {error && <Notice tone="danger">{error}</Notice>}

        {!totpEnabled ? (
          <Notice tone="warning">
            <div className="space-y-1.5 leading-relaxed">
              <div className="font-semibold">当前网站管理员账号（{user?.username || 'admin'}）尚未启用两步验证 (2FA)</div>
              <div>
                根据面板最高特权安全策略，分配或撤销<strong>「全局管理员 (Global Administrator)」</strong>等特权角色时，必须同时校验<strong>网站管理员密码 + 6 位动态二次验证码 (TOTP)</strong>。请先前往「系统设置 → 安全设置」绑定验证器开启 2FA 后再执行本操作。
              </div>
            </div>
          </Notice>
        ) : (
          <form
            id="tier0-role-stepup-form"
            className="space-y-3.5"
            onSubmit={(e) => {
              e.preventDefault()
              if (!canSubmit) return
              onConfirm({ admin_password: adminPassword, totp_code: cleanTotp })
            }}
          >
            <Field label={`当前网站管理员密码（${user?.username || 'admin'}）`} required>
              <div className="relative">
                <Input
                  required
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  placeholder="请输入面板管理员登录密码"
                  value={adminPassword}
                  onChange={(e) => setAdminPassword(e.target.value)}
                  className="pr-9"
                />
                <button
                  type="button"
                  tabIndex={-1}
                  onClick={() => setShowPassword((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 cursor-pointer"
                  aria-label={showPassword ? '隐藏密码' : '显示密码'}
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </Field>

            <Field
              label="6 位两步验证动态口令 (2FA 二次验证码)"
              required
              hint="打开身份验证器 App（如 Microsoft Authenticator / Google Authenticator）输入当前 6 位数字，防重放保护同一周期仅限使用一次。"
            >
              <div className="relative">
                <KeyRound className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <Input
                  required
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={6}
                  placeholder="000000"
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value.replace(/[^\d]/g, '').slice(0, 6))}
                  className="pl-9 font-mono tracking-[0.28em] text-base"
                />
              </div>
            </Field>

            <label className="flex items-start gap-2.5 rounded-xl border border-slate-200 bg-slate-50/70 p-3 cursor-pointer hover:border-slate-300 transition-colors">
              <Checkbox
                className="mt-0.5"
                checked={acknowledged}
                onChange={(e) => setAcknowledged(e.target.checked)}
              />
              <span className="text-slate-700 leading-relaxed">
                我已核实目标账号 <strong>{targetUpn}</strong> 的真实身份，知晓「全局管理员」等角色拥有整个 Microsoft 365 租户的最高控制权，并确认执行本次变更（操作将写入安全审计日志）。
              </span>
            </label>
          </form>
        )}
      </div>
    </Modal>
  )
}
