import React, { useEffect, useState } from 'react'
import { Copy, Eye, EyeOff } from 'lucide-react'
import { api } from '../../api/client'
import { PasswordGeneratorInput } from '../../components/PasswordGeneratorInput'
import { useToast } from '../../components/Toast'
import { Button, Checkbox, Modal, Notice } from '../../ui'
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
  const [password, setPassword] = useState('')
  const [forceChange, setForceChange] = useState(true)
  const [revokeSessions, setRevokeSessions] = useState(true)
  const [allowPrivileged, setAllowPrivileged] = useState(false)
  const [needsPrivilegedConfirm, setNeedsPrivilegedConfirm] = useState(false)
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  const [result, setResult] = useState<{ upn: string; password: string } | null>(null)
  const [reveal, setReveal] = useState(false)

  const hasKnownAdminRoles = Boolean(user?.roles && user.roles.length > 0)
  const showPrivilegedConfirm = hasKnownAdminRoles || needsPrivilegedConfirm

  useEffect(() => {
    if (open) {
      setPassword(generateRandomPassword(14))
      setForceChange(true)
      setRevokeSessions(true)
      setAllowPrivileged(false)
      setNeedsPrivilegedConfirm(false)
      setError('')
      setResult(null)
      setReveal(false)
    }
  }, [open, user?.id])

  useEffect(() => {
    if (!result || !reveal) return
    const timer = window.setTimeout(() => setReveal(false), 20_000)
    return () => window.clearTimeout(timer)
  }, [result, reveal])

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!user) return
    if (!password.trim()) {
      setError('请输入新密码')
      return
    }
    if (showPrivilegedConfirm && !allowPrivileged) {
      setError('该账号拥有目录管理员角色，请先勾选下方确认项')
      return
    }
    setError('')
    setSaving(true)
    try {
      await api.updateUser(orgId, user.id, {
        new_password: password,
        force_change_password: forceChange,
        revoke_sessions: revokeSessions,
        allow_privileged: allowPrivileged,
      })
      setResult({ upn: user.user_principal_name, password })
      showToast(revokeSessions ? '密码已重置并撤销登录会话' : '密码已重置', 'success')
      onDone?.()
    } catch (err: any) {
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
      subtitle={user ? `${user.display_name} · ${user.user_principal_name}` : undefined}
      busy={saving}
      closeOnBackdrop={false}
      onClose={onClose}
      size="sm"
      footer={
        result ? (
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
              disabled={showPrivilegedConfirm && !allowPrivileged}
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
          <Notice tone="success">
            密码已重置{revokeSessions ? '（已同时撤销现有登录会话）' : ''}，请及时保存。
          </Notice>
          <div className="bg-slate-50 border border-slate-200 rounded-xl p-3.5 space-y-2 text-xs font-mono">
            <div className="text-slate-700 break-all">{result.upn}</div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-900 break-all">{reveal ? result.password : '••••••••••••'}</span>
              <button
                type="button"
                onClick={() => setReveal((v) => !v)}
                className="inline-flex items-center gap-1 text-blue-600 font-sans hover:underline cursor-pointer shrink-0"
              >
                {reveal ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                {reveal ? '隐藏' : '显示'}
              </button>
            </div>
          </div>
          <Button
            variant="primary"
            size="sm"
            icon={<Copy className="w-3.5 h-3.5" />}
            onClick={async () => {
              const ok = await copyToClipboard(`${result.upn} ---- ${result.password}`)
              showToast(ok ? '已复制账密' : '复制失败', ok ? 'success' : 'error')
            }}
          >
            复制账密
          </Button>
        </div>
      ) : (
        <form id="reset-pw-form" onSubmit={handleSubmit} className="space-y-3.5">
          {showPrivilegedConfirm && (
            <Notice tone="warning">
              该用户拥有管理员角色
              {user?.roles?.length ? `（${user.roles.map((r) => r.display_name).join('、')}）` : ''}
              ，重置密码可能导致管理访问中断，请谨慎操作。
            </Notice>
          )}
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
        </form>
      )}
    </Modal>
  )
}
