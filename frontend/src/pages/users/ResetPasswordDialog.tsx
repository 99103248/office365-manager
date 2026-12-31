import React, { useEffect, useState } from 'react'
import { Copy, Eye, EyeOff, KeyRound } from 'lucide-react'
import { api, uncertainWrite } from '../../api/client'
import { PasswordGeneratorInput } from '../../components/PasswordGeneratorInput'
import { useToast } from '../../components/Toast'
import { useOrg } from '../../context/OrgContext'
import { usePasswordPolicy } from '../../lib/passwordPolicy'
import { Button, Checkbox, CopyButton, Modal, Notice } from '../../ui'
import { copyToClipboard, generateRandomPassword } from '../../utils/format'

export function ResetPasswordDialog({
  open,
  orgId,
  user,
  onClose,
  onDone,
}: {
  open: boolean
  orgId: string
  user: {
    id: string
    display_name: string
    user_principal_name: string
    roles?: { id: string; display_name: string }[]
  } | null
  onClose: () => void
  onDone?: () => void
}) {
  const { showToast } = useToast()
  const { activeOrg } = useOrg()
  const [password, setPassword] = useState('')
  const { required: forceChange, setChoice: setForceChange, loading, error: policyError } = usePasswordPolicy(open)
  const [revokeSessions, setRevokeSessions] = useState(true)
  const [allowPrivileged, setAllowPrivileged] = useState(false)
  const [needsPrivilegedConfirm, setNeedsPrivilegedConfirm] = useState(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  const [result, setResult] = useState<{
    upn: string
    password: string
    forceChange: boolean
    sessionsRevoked: boolean
  } | null>(null)
  const [reveal, setReveal] = useState(false)

  const hasKnownAdminRoles = Boolean(user?.roles && user.roles.length > 0)
  const showPrivilegedConfirm = hasKnownAdminRoles || needsPrivilegedConfirm

  useEffect(() => {
    if (open) {
      setPassword(generateRandomPassword(14))
      setForceChange(undefined)
      setRevokeSessions(true)
      setAllowPrivileged(false)
      setNeedsPrivilegedConfirm(false)
      setPending(false)
      setError('')
      setResult(null)
      setReveal(false)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, user?.id])

  useEffect(() => {
    if (!result || !reveal) return
    const timer = window.setTimeout(() => setReveal(false), 20_000)
    return () => window.clearTimeout(timer)
  }, [result, reveal])

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!user || saving || pending || loading) return
    const cleanPassword = password.trim()
    if (!cleanPassword) {
      setError('请输入新密码')
      return
    }
    if (showPrivilegedConfirm && !allowPrivileged) {
      setError('该账号拥有目录管理员角色，请先勾选下方确认项')
      return
    }
    if (cleanPassword !== password) {
      setPassword(cleanPassword)
    }
    setError('')
    setSaving(true)
    try {
      const res = await api.updateUser(orgId, user.id, {
        new_password: cleanPassword,
        force_change_password: forceChange,
        revoke_sessions: revokeSessions,
        allow_privileged: allowPrivileged,
        target_upn: user.user_principal_name,
      })
      const revokedOk = res.sessions_revoked !== false && Boolean(revokeSessions ? res.sessions_revoked ?? true : false)
      setResult({
        upn: user.user_principal_name,
        password: cleanPassword,
        forceChange,
        sessionsRevoked: revokedOk,
      })
      if (revokeSessions && !revokedOk) {
        showToast('密码已重置，但登录会话未能撤销，请稍后单独重试撤销会话', 'warning')
      } else {
        showToast(revokeSessions ? '密码已重置并撤销登录会话' : '密码已重置', 'success')
      }
      onDone?.()
    } catch (err: any) {
      if (uncertainWrite(err)) setPending(true)
      const msg = err.message || '重置失败'
      if (msg.includes('特权角色') || msg.includes('管理员')) {
        setNeedsPrivilegedConfirm(true)
      }
      setError(msg)
    } finally {
      setSaving(false)
    }
  }

  return (
    <Modal
      open={open && Boolean(user)}
      title="重置密码"
      subtitle={user ? `${activeOrg?.name} · ${user.display_name} · ${user.user_principal_name}` : undefined}
      busy={saving}
      closeOnBackdrop={false}
      onClose={onClose}
      size="sm"
      footer={
        result || pending ? (
          <Button variant="primary" onClick={onClose}>
            完成
          </Button>
        ) : (
          <>
            <Button variant="secondary" onClick={onClose} disabled={saving}>
              取消
            </Button>
            <Button
              variant="primary"
              loading={saving}
              disabled={loading || (showPrivilegedConfirm && !allowPrivileged)}
              type="submit"
              form="reset-pw-form"
            >
              确认重置
            </Button>
          </>
        )
      }
    >
      {result ? (
        <div className="space-y-3">
          <Notice tone={revokeSessions && !result.sessionsRevoked ? 'warning' : 'success'}>
            {revokeSessions && !result.sessionsRevoked
              ? '密码已重置（现有登录会话暂未撤销，请先保存下方新密码，随后可单独点击撤销会话）。'
              : `密码已重置${result.sessionsRevoked ? '（已同时撤销现有登录会话）' : ''}，请及时保存。`}
          </Notice>
          <div className="bg-slate-50 border border-slate-200 rounded-xl p-3.5 space-y-2.5 text-xs">
            <div className="space-y-0.5">
              <div className="text-[11.5px] text-slate-500">登录账号 (UPN)</div>
              <div className="flex items-center justify-between gap-2 font-mono">
                <span className="text-slate-800 break-all">{result.upn}</span>
                <CopyButton
                  value={result.upn}
                  label="复制登录账号"
                  onCopied={(ok) => showToast(ok ? '已复制登录账号' : '复制失败', ok ? 'success' : 'error')}
                />
              </div>
            </div>
            <div className="border-t border-slate-200/80 pt-2 space-y-0.5">
              <div className="text-[11.5px] text-slate-500">新密码</div>
              <div className="flex items-center justify-between gap-2 font-mono">
                <span className="text-slate-900 font-medium break-all">
                  {reveal ? result.password : '••••••••••••••'}
                </span>
                <div className="inline-flex items-center gap-1 shrink-0">
                  <button
                    type="button"
                    onClick={() => setReveal((v) => !v)}
                    className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-blue-600 font-sans hover:bg-blue-50 cursor-pointer"
                  >
                    {reveal ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    {reveal ? '隐藏' : '显示'}
                  </button>
                  <CopyButton
                    value={result.password}
                    label="仅复制新密码"
                    onCopied={(ok) => showToast(ok ? '已复制纯密码' : '复制失败', ok ? 'success' : 'error')}
                  />
                </div>
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="primary"
              size="sm"
              icon={<KeyRound className="w-3.5 h-3.5" />}
              onClick={async () => {
                const ok = await copyToClipboard(result.password)
                showToast(ok ? '已复制纯密码（可直接粘贴登录）' : '复制失败', ok ? 'success' : 'error')
              }}
            >
              仅复制密码
            </Button>
            <Button
              variant="secondary"
              size="sm"
              icon={<Copy className="w-3.5 h-3.5" />}
              onClick={async () => {
                const ok = await copyToClipboard(`${result.upn} ---- ${result.password}`)
                showToast(ok ? '已复制完整账密 (账号 ---- 密码)' : '复制失败', ok ? 'success' : 'error')
              }}
            >
              复制完整账密
            </Button>
          </div>
          <p className="text-[12px] text-slate-500 leading-relaxed">
            提示：登录微软服务或 Copilot（推荐 <span className="font-mono">copilot.cloud.microsoft</span>）时请选择<strong>工作或学校账户</strong>
            {result.forceChange ? '；首次登录将提示验证当前临时密码并设置新密码。' : '。'}
          </p>
        </div>
      ) : (
        <form id="reset-pw-form" onSubmit={handleSubmit} className="space-y-3.5">
          {pending && <Notice tone="warning">密码重置结果待核实。请勿重复提交或在确认前发放密码。</Notice>}
          {policyError && <Notice tone="warning">默认策略未读取，请核对下方选项。</Notice>}
          <fieldset disabled={saving || pending} className="space-y-3.5 min-w-0">
            {showPrivilegedConfirm && (
              <Notice tone="warning">
                该用户拥有管理员角色
                {user?.roles?.length ? `（${user.roles.map((r) => r.display_name).join('、')}）` : ''}
                ，重置密码可能导致管理访问中断，请谨慎操作。
              </Notice>
            )}
            <div className="space-y-1">
              <PasswordGeneratorInput
                label="新密码"
                required
                value={password}
                error={error}
                onChange={(val) => {
                  setPassword(val)
                  if (error) setError('')
                }}
              />
              <p className="text-xs text-slate-500">至少 8 位，需同时包含大小写字母、数字和特殊符号</p>
            </div>
            <div className="space-y-2 pt-0.5">
              <Checkbox
                checked={forceChange}
                onChange={(e) => setForceChange(e.target.checked)}
                label="下次登录须修改密码"
              />
              <Checkbox
                checked={revokeSessions}
                onChange={(e) => setRevokeSessions(e.target.checked)}
                label="同时撤销该用户所有已登录会话"
              />
              {showPrivilegedConfirm && (
                <Checkbox
                  checked={allowPrivileged}
                  onChange={(e) => {
                    setAllowPrivileged(e.target.checked)
                    if (error) setError('')
                  }}
                  label="我确认重置该管理员账号的密码"
                />
              )}
            </div>
          </fieldset>
        </form>
      )}
    </Modal>
  )
}
