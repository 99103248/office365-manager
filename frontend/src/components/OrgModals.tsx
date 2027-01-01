import React, { useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Eye,
  EyeOff,
  FileDown,
  Globe,
  HelpCircle,
  KeyRound,
  Layers,
  RefreshCw,
  Search,
  ShieldCheck,
  Terminal,
  Trash2,
  Upload,
  Users,
  XCircle,
} from 'lucide-react'
import { api, downloadFile } from '../api/client'
import type {
  CredentialLifetimePreset,
  DirectoryGroupItem,
  DomainDiagnosticItem,
  DomainDiagnosticRecord,
  IssuedAppCredentialResult,
  OrgAppCredentialsInventory,
  OrgAuthType,
  OrgDeviceCodeAuthPollResult,
  OrgDeviceCodeAuthStartResult,
  OrgDomainsDiagnosticsResult,
  OrgGroupsResult,
  Organization,
  OrgPermissionCheckResult,
  SecurityPosture,
  TenantSummary,
  TestCredentialsResult,
} from '../api/types'
import { useAuth } from '../context/AuthContext'
import { useUnsaved } from '../context/LeaveGuard'
import { useOrg } from '../context/OrgContext'
import { useDebouncedValue } from '../lib/hooks'
import { markSummaryFailure } from '../lib/inventory'
import { getQueryData, invalidate, prefetchQuery, setQueryData, useQuery } from '../lib/query'
import {
  Badge,
  Button,
  Checkbox,
  ConfirmDialog,
  CopyButton,
  DetailSkeleton,
  EmptyState,
  Field,
  IconButton,
  InlineProgress,
  Input,
  Modal,
  Notice,
  ProgressBar,
  Select,
  StatusDot,
  Tabs,
  Textarea,
  type BadgeTone,
} from '../ui'
import {
  classifyLicenseAlerts,
  copyToClipboard,
  formatDateOnly,
  formatDateTime,
  formatSeatSummary,
  isFreeOrViralSku,
  isUpcomingRenewalAlert,
  safeHttpsUrl,
} from '../utils/format'
import { CollapsibleSection } from './CollapsibleSection'
import { useToast } from './Toast'

interface OrgFormState {
  name: string
  cloud_env: 'global' | 'china'
  tenant_id: string
  client_id: string
  auth_type: 'secret' | 'certificate'
  client_secret: string
  cert_pem: string
  cert_private_key: string
  cert_thumbprint: string
  cert_preset: CredentialLifetimePreset
  secret_expires_at: string
  notes: string
}

const EMPTY_FORM: OrgFormState = {
  name: '',
  cloud_env: 'global',
  tenant_id: '',
  client_id: '',
  auth_type: 'secret',
  client_secret: '',
  cert_pem: '',
  cert_private_key: '',
  cert_thumbprint: '',
  cert_preset: '2099',
  secret_expires_at: '',
  notes: '',
}

const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const DOMAIN_RE = /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i

function initialOrgForm(editingOrg: Organization | null): OrgFormState {
  if (!editingOrg) return EMPTY_FORM
  return {
    name: editingOrg.name,
    cloud_env: editingOrg.cloud_env,
    tenant_id: editingOrg.tenant_id,
    client_id: editingOrg.client_id,
    auth_type: editingOrg.auth_type === 'certificate' ? 'certificate' : 'secret',
    client_secret: '',
    cert_pem: '',
    cert_private_key: '',
    cert_thumbprint: editingOrg.cert_thumbprint || '',
    cert_preset: '2099',
    secret_expires_at: editingOrg.secret_expires_at ? editingOrg.secret_expires_at.slice(0, 10) : '',
    notes: editingOrg.notes || '',
  }
}

export function OrgFormModal({
  open,
  editingOrg,
  orgs,
  onClose,
  onSaved,
}: {
  open: boolean
  editingOrg: Organization | null
  orgs: Organization[]
  onClose: () => void
  onSaved?: (saved: Organization, opts: { isCreate: boolean; testAfter: boolean }) => void
}) {
  const { showToast } = useToast()
  const { setActiveOrgId, refreshOrgs } = useOrg()

  const [form, setForm] = useState<OrgFormState>(EMPTY_FORM)
  const [formErrors, setFormErrors] = useState<Partial<Record<keyof OrgFormState, string>>>({})
  const [saving, setSaving] = useState(false)
  const [testAfter, setTestAfter] = useState(true)
  const [credTesting, setCredTesting] = useState(false)
  const [certGenerating, setCertGenerating] = useState(false)
  const [showManualPem, setShowManualPem] = useState(false)
  const [credResult, setCredResult] = useState<TestCredentialsResult | null>(null)
  const [showSecret, setShowSecret] = useState(false)
  const [confirmSameTenant, setConfirmSameTenant] = useState(false)
  const [changing, setChanging] = useState(false)
  const impact = useQuery(changing && editingOrg ? 'impact:' + editingOrg.id : null,
    signal => api.impact(editingOrg!.id, signal), { staleTime: 0 })
  const counts = impact.data
  const baseline = useMemo(() => initialOrgForm(editingOrg), [editingOrg])
  const newIdentity = !!editingOrg && (
    editingOrg.cloud_env !== form.cloud_env ||
    editingOrg.tenant_id !== form.tenant_id.trim() ||
    editingOrg.client_id !== form.client_id.trim()
  )
  const credChanged = !!editingOrg && (
    baseline.auth_type !== form.auth_type ||
    !!form.client_secret.trim() ||
    !!form.cert_pem.trim() ||
    !!form.cert_private_key.trim()
  )
  const dirty = (Object.keys(EMPTY_FORM) as (keyof OrgFormState)[]).some(k => form[k] !== baseline[k])
  const close = useUnsaved(open && dirty, onClose)

  useEffect(() => {
    if (!open) return
    setForm(initialOrgForm(editingOrg))
    if (!editingOrg) setTestAfter(true)
    setFormErrors({})
    setCredResult(null)
    setChanging(false)
    setShowSecret(false)
    setShowManualPem(false)
    setConfirmSameTenant(false)
  }, [open, editingOrg])

  const { dupApiOrg, sameTenantOrgs } = useMemo(() => {
    const tid = form.tenant_id.trim().toLowerCase()
    const cid = form.client_id.trim().toLowerCase()
    if (!tid) return { dupApiOrg: null as Organization | null, sameTenantOrgs: [] as Organization[] }
    const candidates = orgs.filter(
      (o) =>
        o.id !== editingOrg?.id &&
        o.cloud_env === form.cloud_env &&
        o.tenant_id.trim().toLowerCase() === tid,
    )
    const exact = cid ? candidates.find((o) => o.client_id.trim().toLowerCase() === cid) || null : null
    return {
      dupApiOrg: exact,
      sameTenantOrgs: exact ? [] : candidates,
    }
  }, [orgs, editingOrg?.id, form.cloud_env, form.tenant_id, form.client_id])

  const handleGenerateCertificate = async () => {
    if (certGenerating || saving || credTesting) return
    setCertGenerating(true)
    setCredResult(null)
    try {
      const cn = form.name.trim() ? `O365Manager-${form.name.trim()}` : 'Office365-Manager'
      const bundle = await api.generateOrgCertificate(cn, 365, {
        lifetime_preset: form.cert_preset || '2099',
      })
      setForm((prev) => ({
        ...prev,
        auth_type: 'certificate',
        cert_pem: bundle.cert_pem,
        cert_private_key: bundle.private_key_pem,
        cert_thumbprint: bundle.thumbprint,
        secret_expires_at: bundle.expires_at ? bundle.expires_at.slice(0, 10) : prev.secret_expires_at,
      }))
      setFormErrors((prev) => ({ ...prev, cert_pem: undefined, cert_private_key: undefined }))
      showToast('已生成长效 RSA-2048 证书，请下载 .cer 公钥并上传至微软 Entra 应用注册', 'success')
    } catch (err: any) {
      showToast(err.message || '生成证书失败', 'error')
    } finally {
      setCertGenerating(false)
    }
  }

  const handleDownloadPublicCer = () => {
    if (form.cert_pem.trim()) {
      const safeName = (form.name.trim() || 'O365Manager').replace(/[^a-zA-Z0-9\u4e00-\u9fff_-]+/g, '_')
      const thumbPrefix = (form.cert_thumbprint || 'cert').slice(0, 12)
      const blob = new Blob([form.cert_pem], { type: 'application/x-x509-ca-cert' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `${safeName}_${thumbPrefix}.cer`
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
      return
    }
    if (editingOrg?.id && editingOrg.has_certificate) {
      api
        .downloadOrgCertificate(editingOrg.id, `${editingOrg.name}.cer`)
        .catch((err) => showToast(err.message || '下载公钥证书失败', 'error'))
    }
  }

  const validateForm = (forTest = false) => {
    const errs: Partial<Record<keyof OrgFormState, string>> = {}
    const tid = form.tenant_id.trim()
    const cid = form.client_id.trim()
    if (!forTest && !form.name.trim()) errs.name = '请填写组织名称'
    if (!GUID_RE.test(tid) && !DOMAIN_RE.test(tid)) {
      errs.tenant_id = '请输入有效的 GUID 或租户域名（如 contoso.onmicrosoft.com）'
    }
    if (!GUID_RE.test(cid)) errs.client_id = '请输入有效的 GUID 格式'
    if (form.auth_type === 'certificate') {
      const hasExistingCert = Boolean(editingOrg?.has_certificate && !form.cert_pem.trim() && !form.cert_private_key.trim())
      if (!hasExistingCert) {
        if (!form.cert_pem.trim()) errs.cert_pem = '请先一键生成证书或粘贴 PEM 公钥证书'
        if (!form.cert_private_key.trim()) errs.cert_private_key = '请先一键生成证书或粘贴 PEM 私钥'
      }
    } else {
      const switchingFromCert = Boolean(editingOrg && editingOrg.auth_type === 'certificate')
      if ((!editingOrg || switchingFromCert) && !form.client_secret.trim()) {
        errs.client_secret = '请填写应用密钥值'
      }
    }
    if (!forTest && dupApiOrg) {
      errs.client_id = `该 API 配置已存在于组织「${dupApiOrg.name}」，请勿重复添加`
    }
    setFormErrors(errs)
    if (!forTest && !dupApiOrg && sameTenantOrgs.length > 0 && !confirmSameTenant) {
      showToast('检测到相同租户已存在，请先勾选下方确认后再保存', 'warning')
      return false
    }
    return Object.keys(errs).length === 0
  }

  const handleTestCredentials = async () => {
    if (!validateForm(true)) return
    setCredTesting(true)
    setCredResult(null)
    try {
      const res = await api.testCredentials({
        cloud_env: form.cloud_env,
        tenant_id: form.tenant_id.trim(),
        client_id: form.client_id.trim(),
        auth_type: form.auth_type,
        client_secret: form.auth_type === 'secret' ? form.client_secret.trim() || undefined : undefined,
        cert_pem: form.auth_type === 'certificate' ? form.cert_pem.trim() || undefined : undefined,
        cert_private_key: form.auth_type === 'certificate' ? form.cert_private_key.trim() || undefined : undefined,
        org_id: editingOrg?.id,
      })
      setCredResult(res)
    } catch (err: any) {
      setCredResult({ ok: false, latency_ms: null, error: err.message || '检测失败' })
    } finally {
      setCredTesting(false)
    }
  }

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault()
    if (saving || credTesting || certGenerating || !validateForm(false)) return
    if (newIdentity || credChanged) {
      setChanging(true)
      return
    }
    await save()
  }

  const save = async () => {
    if (saving) return
    setSaving(true)
    try {
      const allowDupTenant = sameTenantOrgs.length > 0 && confirmSameTenant
      let saved: Organization
      const isCreate = !editingOrg
      if (editingOrg) {
        const body: Record<string, any> = {
          name: form.name.trim(),
          cloud_env: form.cloud_env,
          tenant_id: form.tenant_id.trim(),
          client_id: form.client_id.trim(),
          auth_type: form.auth_type,
          notes: form.notes,
          secret_expires_at: form.secret_expires_at.trim(),
          allow_duplicate_tenant: allowDupTenant,
        }
        if (form.auth_type === 'certificate') {
          if (form.cert_pem.trim()) body.cert_pem = form.cert_pem.trim()
          if (form.cert_private_key.trim()) body.cert_private_key = form.cert_private_key.trim()
        } else if (form.client_secret.trim()) {
          body.client_secret = form.client_secret.trim()
        }
        saved = await api.updateOrg(editingOrg.id, body)
        for (const key of ['summary', 'meta', 'users', 'recycle']) invalidate(`${key}:${editingOrg.id}`, true)
        showToast('已更新', 'success')
      } else {
        saved = await api.createOrg({
          name: form.name.trim(),
          cloud_env: form.cloud_env,
          tenant_id: form.tenant_id.trim(),
          client_id: form.client_id.trim(),
          auth_type: form.auth_type,
          ...(form.auth_type === 'certificate'
            ? {
                cert_pem: form.cert_pem.trim(),
                cert_private_key: form.cert_private_key.trim(),
              }
            : {
                client_secret: form.client_secret.trim(),
              }),
          notes: form.notes,
          ...(form.secret_expires_at.trim() ? { secret_expires_at: form.secret_expires_at.trim() } : {}),
          allow_duplicate_tenant: allowDupTenant,
        })
        setActiveOrgId(saved.id)
        showToast('已添加组织', 'success')
      }
      onClose()
      invalidate('overview:', true)
      invalidate('dashboard:')
      await refreshOrgs()
      if (onSaved) {
        onSaved(saved, { isCreate, testAfter })
      } else if (isCreate && testAfter) {
        void api
          .testOrg(saved.id)
          .then((updated) => {
            if (updated.api_status === 'ok') {
              showToast(`${saved.name} 正常 (${updated.api_latency_ms}ms)`, 'success')
            } else {
              showToast(`${saved.name} 异常：${updated.api_last_error}`, 'error')
            }
            invalidate(`summary:${saved.id}`)
            invalidate('dashboard:')
            return refreshOrgs()
          })
          .catch(() => {})
      }
    } catch (err: any) {
      showToast(err.message || '保存失败', 'error')
    } finally {
      setSaving(false)
      setChanging(false)
    }
  }

  return <>
    <Modal
      open={open}
      title={editingOrg ? '编辑组织' : '新增组织'}
      subtitle="密钥与证书私钥均采用本地对称加密存储，保存后不再回显。"
      busy={saving || credTesting || certGenerating}
      closeOnBackdrop={false}
      onClose={close}
      size="md"
      footer={
        <div className="w-full flex flex-col-reverse sm:flex-row sm:items-center sm:justify-between gap-2">
          <Button
            variant="secondary"
            size="sm"
            className="w-full sm:w-auto"
            loading={credTesting}
            disabled={saving || certGenerating}
            icon={<RefreshCw className="w-3.5 h-3.5" />}
            onClick={handleTestCredentials}
          >
            {credTesting ? '检测中…' : '测试连接'}
          </Button>
          <div className="grid grid-cols-2 sm:flex sm:items-center gap-2">
            <Button
              variant="secondary"
              onClick={close}
              disabled={saving || credTesting || certGenerating}
            >
              取消
            </Button>
            <Button
              variant="primary"
              loading={saving}
              disabled={
                credTesting ||
                certGenerating ||
                Boolean(dupApiOrg) ||
                (sameTenantOrgs.length > 0 && !confirmSameTenant)
              }
              type="submit"
              form="org-form"
            >
              保存
            </Button>
          </div>
        </div>
      }
    >
      <form id="org-form" onSubmit={handleSave} className="space-y-4">
        <fieldset disabled={saving || credTesting || certGenerating} className="min-w-0 space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <Field label="组织名称" required error={formErrors.name}>
              <Input
                value={form.name}
                invalid={Boolean(formErrors.name)}
                placeholder="例如：研发沙盒 / 教育租户"
                onChange={(e) => {
                  setForm({ ...form, name: e.target.value })
                  setFormErrors((prev) => ({ ...prev, name: undefined }))
                }}
              />
            </Field>
            <Field label="云环境" required>
              <Select
                value={form.cloud_env}
                onChange={(e) => {
                  setForm({ ...form, cloud_env: e.target.value as 'global' | 'china' })
                  setConfirmSameTenant(false)
                  setCredResult(null)
                }}
              >
                <option value="global">国际版 (Global)</option>
                <option value="china">世纪互联 (21Vianet)</option>
              </Select>
            </Field>
          </div>

          <Field label="目录 (Tenant) ID 或域名" required error={formErrors.tenant_id}>
            <Input
              className="font-mono"
              invalid={Boolean(formErrors.tenant_id)}
              placeholder="GUID 或 contoso.onmicrosoft.com"
              value={form.tenant_id}
              onChange={(e) => {
                setForm({ ...form, tenant_id: e.target.value.trim() })
                setFormErrors((prev) => ({ ...prev, tenant_id: undefined }))
                setConfirmSameTenant(false)
                setCredResult(null)
              }}
            />
          </Field>

          <Field label="应用程序 (Client) ID" required error={formErrors.client_id}>
            <Input
              className="font-mono"
              invalid={Boolean(formErrors.client_id)}
              placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
              value={form.client_id}
              onChange={(e) => {
                setForm({ ...form, client_id: e.target.value.trim() })
                setFormErrors((prev) => ({ ...prev, client_id: undefined }))
                setCredResult(null)
              }}
            />
          </Field>

          {dupApiOrg ? (
            <Notice tone="danger">
              该 API 配置（Tenant ID + Client ID）已存在于组织「{dupApiOrg.name}」，不允许重复添加。
            </Notice>
          ) : sameTenantOrgs.length > 0 ? (
            <div className="space-y-2">
              <Notice tone="warning">
                相同租户（Tenant ID）已存在于组织「{sameTenantOrgs.map((o) => o.name).join('、')}」，请确认是否避免重复添加同一租户。
              </Notice>
              <Checkbox
                checked={confirmSameTenant}
                onChange={(e) => setConfirmSameTenant(e.target.checked)}
                label="我已确认该租户已存在，仍要使用不同应用凭证继续保存"
              />
            </div>
          ) : null}

          <Field label="认证凭据方式" hint="开发版与教育版推荐使用 X.509 证书认证（私钥不出服务器，网络请求零明文密钥）">
            <div className="grid grid-cols-2 gap-2">
              {(
                [
                  { key: 'secret', title: '客户端密钥', sub: 'Client Secret' },
                  { key: 'certificate', title: 'X.509 证书（推荐）', sub: 'client_assertion 签名' },
                ] as const
              ).map((opt) => {
                const active = form.auth_type === opt.key
                return (
                  <button
                    key={opt.key}
                    type="button"
                    onClick={() => {
                      setForm((prev) => ({ ...prev, auth_type: opt.key }))
                      setFormErrors((prev) => ({
                        ...prev,
                        client_secret: undefined,
                        cert_pem: undefined,
                        cert_private_key: undefined,
                      }))
                      setCredResult(null)
                    }}
                    className={`px-3 py-2 rounded-xl border text-left transition-colors cursor-pointer ${
                      active
                        ? 'border-blue-500 bg-blue-50/60 text-blue-900'
                        : 'border-slate-200 hover:border-slate-300 text-slate-700'
                    }`}
                  >
                    <div className="text-xs font-semibold">{opt.title}</div>
                    <div className="text-[11.5px] text-slate-500 font-mono">{opt.sub}</div>
                  </button>
                )
              })}
            </div>
          </Field>

          {form.auth_type === 'secret' ? (
            <div className="space-y-2">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
                <div className="sm:col-span-2">
                  <Field
                    label={
                      editingOrg && editingOrg.auth_type !== 'certificate'
                        ? '客户端密钥（留空保留原密钥）'
                        : '客户端密钥 (Client Secret)'
                    }
                    required={!editingOrg || editingOrg.auth_type === 'certificate'}
                    error={formErrors.client_secret}
                  >
                    <div className="relative">
                      <Input
                        type={showSecret ? 'text' : 'password'}
                        className="font-mono pr-10"
                        invalid={Boolean(formErrors.client_secret)}
                        placeholder={
                          editingOrg && editingOrg.auth_type !== 'certificate' ? '••••••••' : '输入 Entra 应用密钥值'
                        }
                        value={form.client_secret}
                        onChange={(e) => {
                          setForm({ ...form, client_secret: e.target.value })
                          setFormErrors((prev) => ({ ...prev, client_secret: undefined }))
                          setCredResult(null)
                        }}
                      />
                      <button
                        type="button"
                        onClick={() => setShowSecret((v) => !v)}
                        aria-label={showSecret ? '隐藏密钥' : '显示密钥'}
                        className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 cursor-pointer"
                      >
                        {showSecret ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                  </Field>
                </div>
                <Field label="密钥到期日（选填）" hint="权限检测时也可自动识别">
                  <Input
                    type="date"
                    value={form.secret_expires_at}
                    onChange={(e) => setForm({ ...form, secret_expires_at: e.target.value })}
                  />
                </Field>
              </div>
              <p className="text-[11.5px] text-slate-500 leading-relaxed">
                提示：Entra 网页端创建密钥最长仅支持 24 个月；接入组织后可在「长效凭证与轮换」通过 Graph API{' '}
                <code className="font-mono">addPassword</code> 一键签发至 <code className="font-mono">2099-12-31</code>{' '}
                或无缝切换为长效 X.509 证书。
              </p>
            </div>
          ) : (
            <div className="rounded-xl border border-slate-200 bg-surface-2/60 p-3.5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto">
                  <Select
                    value={form.cert_preset}
                    onChange={(e) => setForm({ ...form, cert_preset: e.target.value as CredentialLifetimePreset })}
                    className="w-full sm:w-44 h-8 text-xs"
                  >
                    <option value="2099">至 2099-12-31（超长效）</option>
                    <option value="2299">至 2299-12-31（极长效）</option>
                    <option value="10y">有效期 10 年</option>
                    <option value="5y">有效期 5 年</option>
                    <option value="3y">有效期 3 年</option>
                    <option value="2y">有效期 2 年（兼容策略）</option>
                    <option value="1y">有效期 1 年</option>
                  </Select>
                  <Button
                    size="sm"
                    variant="primary"
                    loading={certGenerating}
                    icon={<KeyRound className="w-3.5 h-3.5" />}
                    onClick={handleGenerateCertificate}
                  >
                    {form.cert_pem || editingOrg?.has_certificate ? '重新生成证书' : '一键生成证书'}
                  </Button>
                </div>
                {(Boolean(form.cert_pem.trim()) || Boolean(editingOrg?.has_certificate)) && (
                  <Button
                    size="sm"
                    variant="secondary"
                    icon={<FileDown className="w-3.5 h-3.5" />}
                    onClick={handleDownloadPublicCer}
                  >
                    下载公钥 (.cer)
                  </Button>
                )}
              </div>

              {(form.cert_thumbprint || editingOrg?.cert_thumbprint) && (
                <div className="bg-surface border border-slate-200 rounded-lg px-3 py-2 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-500">SHA-1 证书指纹：</span>
                    <CopyButton
                      value={form.cert_thumbprint || editingOrg?.cert_thumbprint || ''}
                      label="复制证书指纹"
                    />
                  </div>
                  <div className="font-mono text-[11.5px] text-slate-800 break-all">
                    {form.cert_thumbprint || editingOrg?.cert_thumbprint}
                  </div>
                  <div className="text-[11.5px] text-emerald-700">
                    {form.cert_pem
                      ? '新证书密钥对已就绪：请点击「下载公钥 (.cer)」上传至微软 Entra「证书和密码 -> 证书」后再点击测试连接或保存。'
                      : '当前使用已加密保存的证书私钥（留空保留原证书）。'}
                  </div>
                </div>
              )}

              {(formErrors.cert_pem || formErrors.cert_private_key) && (
                <p className="text-xs text-rose-600">{formErrors.cert_pem || formErrors.cert_private_key}</p>
              )}

              <div>
                <button
                  type="button"
                  onClick={() => setShowManualPem((v) => !v)}
                  className="text-xs text-blue-600 hover:underline cursor-pointer"
                >
                  {showManualPem ? '收起手动粘贴 PEM 证书与私钥' : '已有现成证书？手动粘贴 PEM 公钥与 RSA 私钥'}
                </button>
                {showManualPem && (
                  <div className="space-y-2.5 pt-2.5">
                    <Field label="公钥证书 (PEM)" error={formErrors.cert_pem}>
                      <Textarea
                        rows={3}
                        className="font-mono text-[11.5px]"
                        placeholder="-----BEGIN CERTIFICATE----- ..."
                        value={form.cert_pem}
                        onChange={(e) => {
                          setForm({ ...form, cert_pem: e.target.value })
                          setFormErrors((prev) => ({ ...prev, cert_pem: undefined }))
                          setCredResult(null)
                        }}
                      />
                    </Field>
                    <Field label="RSA 私钥 (未加密 PEM，>=2048 位)" error={formErrors.cert_private_key}>
                      <Textarea
                        rows={3}
                        className="font-mono text-[11.5px]"
                        placeholder="-----BEGIN PRIVATE KEY----- ..."
                        value={form.cert_private_key}
                        onChange={(e) => {
                          setForm({ ...form, cert_private_key: e.target.value })
                          setFormErrors((prev) => ({ ...prev, cert_private_key: undefined }))
                          setCredResult(null)
                        }}
                      />
                    </Field>
                  </div>
                )}
              </div>
            </div>
          )}

          <Field label="备注">
            <Textarea
              rows={2}
              value={form.notes}
              onChange={(e) => setForm({ ...form, notes: e.target.value })}
            />
          </Field>

          {!editingOrg && (
            <Checkbox
              checked={testAfter}
              onChange={(e) => setTestAfter(e.target.checked)}
              label="保存后自动检测连接"
            />
          )}

          {credResult && (
            <Notice tone={credResult.ok ? 'success' : 'danger'}>
              {credResult.ok ? (
                <span className="font-medium">
                  连接测试通过{credResult.latency_ms ? `（延迟 ${credResult.latency_ms}ms）` : ''}
                </span>
              ) : (
                <span className="break-words">
                  {credResult.error || '连接失败，请核对凭证与云环境'}
                </span>
              )}
            </Notice>
          )}

          <CollapsibleSection title="如何配置最小权限与证书？（开发版 / 教育版推荐）">
            <div className="text-xs text-slate-600 space-y-2 leading-relaxed">
              <p>
                1. 在 Microsoft Entra 管理中心注册单租户应用，推荐仅授予以下 <strong>最小权限安全组合</strong> 并点击「代表组织授予管理员同意」（可物理阻断全局管理员被提权或篡改）：
              </p>
              <ul className="list-disc pl-4 space-y-0.5 font-mono text-[12px] text-slate-700">
                <li>User.ReadWrite.All（用户与许可证读写）</li>
                <li>User.DeleteRestore.All（用户回收站恢复与彻底删除）</li>
                <li>Directory.Read.All（目录与群组只读，无需 Directory.ReadWrite.All）</li>
                <li>RoleManagement.Read.Directory（角色只读防误删，无需 ReadWrite）</li>
                <li>Organization.Read.All &amp; Domain.Read.All</li>
              </ul>
              <p>2. 在 Entra「角色和管理员」中为该企业应用<strong>仅分配</strong>以下角色：</p>
              <ul className="list-disc pl-4 space-y-0.5 text-[12px] text-slate-700">
                <li>
                  <code className="font-mono">User Administrator</code>（用户管理员：可改普通用户密码，微软底层禁止其触碰任何全局管理员）
                </li>
              </ul>
              <p className="text-slate-500">
                3. 若使用 <strong>X.509 证书认证</strong>：点击上方「一键生成证书」并「下载公钥 (.cer)」，在 Entra 应用注册的「证书和密码 → 证书」中上传该 <code className="font-mono">.cer</code> 文件即可，全程无需创建客户端密钥。仅当您需要在面板内任免管理员角色时，才需额外授予 <code className="font-mono">RoleManagement.ReadWrite.Directory</code>。中国版租户请选择「世纪互联」。
              </p>
            </div>
          </CollapsibleSection>
        </fieldset>
      </form>
    </Modal>
    <ConfirmDialog open={open && changing} title={newIdentity ? '确认更换租户或应用' : '确认更新应用凭证'}
      message={<><strong className="break-all">{editingOrg?.name}</strong> 将使用新凭证，旧概况会失效。
        {newIdentity && <div className="break-all mt-2">目标租户 {form.tenant_id}<br />应用 {form.client_id}</div>}</>}
      extra={!counts ? <p role="status">{impact.error || '正在核对关联数据…'}</p> : <Notice tone="warning">
        关联入口 {counts.campaigns} 个 · 未结束任务 {counts.tasks} 个 · 待核实注册 {counts.pending} 条
        {newIdentity && !!counts.campaigns && <div>关联入口将暂停。请核实域名、许可后重新开放。</div>}
        {!!(counts.tasks || (newIdentity && counts.pending)) && <div>请先处理未完成的任务或注册。</div>}
      </Notice>}
      danger={newIdentity} requireText={newIdentity ? editingOrg?.name : undefined} confirmText="确认更换"
      disabled={impact.fetching || !!impact.error || !counts || !!counts.tasks || (newIdentity && !!counts.pending)}
      loading={saving} onConfirm={save} onCancel={() => setChanging(false)} />
  </>
}

export function OrgImportModal({
  open,
  onClose,
  onImported,
}: {
  open: boolean
  onClose: () => void
  onImported?: () => void
}) {
  const { showToast } = useToast()
  const { refreshOrgs } = useOrg()
  const fileRef = useRef<HTMLInputElement>(null)

  const [dragging, setDragging] = useState(false)
  const [importFile, setImportFile] = useState<File | null>(null)
  const [importing, setImporting] = useState(false)
  const [importResult, setImportResult] = useState<{ added: number; errors: string[]; names?: string[] } | null>(null)

  useEffect(() => {
    if (!open) return
    setDragging(false)
    setImportFile(null)
    setImportResult(null)
    if (fileRef.current) fileRef.current.value = ''
  }, [open])

  const chooseFile = (file: File) => {
    if (importing) return
    setImportResult(null)
    setImportFile(null)
    if (fileRef.current) fileRef.current.value = ''
    if (!/\.(csv|json)$/i.test(file.name) || file.size > 10 * 1024 * 1024 || !file.size) {
      showToast('请选择非空的 CSV 或 JSON 文件，最大 10 MB。', 'warning')
      return
    }
    setImportFile(file)
  }

  const processImportFile = async (file: File) => {
    if (importing) return
    setImporting(true)
    setImportResult(null)
    try {
      const preview = !importResult
      const res = await api.importOrgs(file, preview)
      setImportResult(res)
      if (preview) return
      setImportFile(null)
      invalidate('overview:', true)
      invalidate('dashboard:')
      await refreshOrgs()
      if (res.added > 0) {
        onImported?.()
        if (res.errors.length === 0) {
          showToast(`已导入 ${res.added} 个组织`, 'success')
        }
      }
    } catch (err: any) {
      showToast(err.message || '导入失败', 'error')
    } finally {
      setImporting(false)
      if (fileRef.current) fileRef.current.value = ''
    }
  }

  return (
    <Modal
      open={open}
      title="导入组织配置"
      subtitle="先预览再导入。支持 CSV、旧版 config.json 与批量初始化脚本 JSON 数组，重复配置将自动跳过。"
      onClose={() => {
        setImportFile(null)
        onClose()
      }}
      busy={importing}
      size="md"
      footer={
        <div className="w-full flex flex-wrap items-center justify-between gap-2">
          <Button
            size="sm"
            variant="ghost"
            icon={<FileDown className="w-3.5 h-3.5" />}
            onClick={() =>
              downloadFile('/api/orgs/template', 'organizations_template.csv').catch((e) =>
                showToast(e.message, 'error'),
              )
            }
          >
            下载模板
          </Button>
          <div className="flex items-center gap-2">
            <Button
              onClick={() => {
                setImportFile(null)
                onClose()
              }}
              disabled={importing}
            >
              关闭
            </Button>
            <Button
              variant="primary"
              loading={importing}
              disabled={!importFile || importResult?.added === 0}
              onClick={() => importFile && processImportFile(importFile)}
            >
              {importFile && importResult ? '确认导入 ' + importResult.added + ' 个' : '预览导入'}
            </Button>
          </div>
        </div>
      }
    >
      <div className="space-y-4">
        <input
          ref={fileRef}
          type="file"
          accept=".csv,.json"
          className="hidden"
          onChange={(e) => {
            const f = e.target.files?.[0]
            if (f) chooseFile(f)
          }}
        />
        <button
          type="button"
          disabled={importing}
          onDragOver={(e) => {
            e.preventDefault()
            setDragging(true)
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault()
            setDragging(false)
            const f = e.dataTransfer.files?.[0]
            if (f) chooseFile(f)
          }}
          onClick={() => !importing && fileRef.current?.click()}
          className={`w-full border-2 border-dashed break-all rounded-xl p-8 text-center transition-colors cursor-pointer ${
            dragging ? 'border-blue-500 bg-blue-50' : 'border-slate-200 hover:border-slate-300 bg-slate-50/50'
          }`}
        >
          <Upload className="w-6 h-6 text-slate-400 mx-auto mb-2" />
          <div className="text-sm font-medium text-slate-800">
            {importing ? '正在处理…' : importFile?.name || '选择文件或拖到这里'}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            {importFile ? '点击可重新选择' : 'CSV 或 JSON，最大 10 MB'}
          </div>
        </button>

        {importResult && (
          <div className="space-y-2.5">
            <Notice tone={importResult.errors.length ? 'warning' : 'success'}>
              {importFile ? '预计新增' : '已导入'} {importResult.added} 个组织
              {importResult.errors.length ? `，${importResult.errors.length} 条异常` : ''}
            </Notice>
            {importFile && !!importResult.names?.length && <div className="text-sm max-h-32 overflow-y-auto break-all">
              {importResult.names.join('、')}
            </div>}
            {importResult.errors.length > 0 && (
              <div className="max-h-44 overflow-y-auto border border-amber-200 rounded-xl p-3 bg-amber-50/40 text-xs text-amber-900 space-y-1 scrollbar-thin">
                {importResult.errors.map((m, i) => (
                  <div key={i}>{m}</div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </Modal>
  )
}

type OrgSummaryTab = 'overview' | 'posture' | 'domains' | 'groups'

function postureGradeTone(grade?: SecurityPosture['grade']): BadgeTone {
  if (grade === 'excellent') return 'success'
  if (grade === 'good') return 'primary'
  if (grade === 'warning') return 'warning'
  if (grade === 'critical') return 'danger'
  return 'neutral'
}

function dnsStatusMeta(status: DomainDiagnosticRecord['dns_status']): { label: string; tone: BadgeTone } {
  if (status === 'matched') return { label: '已生效', tone: 'success' }
  if (status === 'mismatch') return { label: '未匹配', tone: 'warning' }
  if (status === 'missing') return { label: '未检出', tone: 'danger' }
  return { label: '仅云端配置', tone: 'neutral' }
}

function domainHealthMeta(status: DomainDiagnosticItem['health_status']): { label: string; tone: BadgeTone } {
  if (status === 'healthy') return { label: 'DNS 健康', tone: 'success' }
  if (status === 'warning') return { label: '记录待完善', tone: 'warning' }
  if (status === 'unverified') return { label: '未验证', tone: 'danger' }
  return { label: '状态未知', tone: 'neutral' }
}

function groupTypeTone(groupType: DirectoryGroupItem['group_type']): BadgeTone {
  if (groupType === 'm365') return 'primary'
  if (groupType === 'mail_security') return 'warning'
  return 'neutral'
}

export function OrgSummaryModal({
  open,
  org,
  initialData,
  checkingPermissions = false,
  onClose,
  onCheckPermissions,
  onManageUsers,
  onRefreshed,
}: {
  open: boolean
  org: Organization | null
  initialData?: TenantSummary | null
  checkingPermissions?: boolean
  onClose: () => void
  onCheckPermissions?: (org: Organization) => void
  onManageUsers: (org: Organization) => void
  onRefreshed?: (org: Organization, summary: TenantSummary) => void
}) {
  const { showToast } = useToast()
  const { mergeOrgStatus, refreshOrgs } = useOrg()

  const [summaryTab, setSummaryTab] = useState<OrgSummaryTab>('overview')
  const [expandedSkuPlans, setExpandedSkuPlans] = useState<Record<string, boolean>>({})

  const [loading, setLoading] = useState(false)
  const [data, setData] = useState<TenantSummary | null>(null)
  const [outdated, setOutdated] = useState(false)
  const seqRef = useRef(0)

  // Tab 3: Domains & Live DNS Diagnostics
  const [domainsData, setDomainsData] = useState<OrgDomainsDiagnosticsResult | null>(null)
  const [domainsLoading, setDomainsLoading] = useState(false)
  const [domainsError, setDomainsError] = useState<string | null>(null)
  const domainsSeqRef = useRef(0)

  // Tab 4: Directory Groups
  const [groupsData, setGroupsData] = useState<OrgGroupsResult | null>(null)
  const [groupsLoading, setGroupsLoading] = useState(false)
  const [groupsError, setGroupsError] = useState<string | null>(null)
  const [groupSearch, setGroupSearch] = useState('')
  const debouncedGroupSearch = useDebouncedValue(groupSearch.trim(), 280)
  const [groupsRefreshNonce, setGroupsRefreshNonce] = useState(0)

  const load = async (target: Organization, forceRefresh = false) => {
    const seq = ++seqRef.current
    setLoading(true)
    const cacheKey = `summary:${target.id}`
    if (!forceRefresh) {
      setOutdated(false)
      setData(initialData ?? getQueryData<TenantSummary>(cacheKey) ?? null)
    }
    try {
      const res = forceRefresh
        ? await api.getOrgSummary(target.id, true)
        : await prefetchQuery(cacheKey, () => api.getOrgSummary(target.id), 120_000)
      if (!res) throw new Error('概况读取失败，请检查组织连接后重试。')
      if (seq !== seqRef.current) return
      setOutdated(false)
      setData(res)
      if (res.organization) mergeOrgStatus({ ...res.organization, default_domain: res.overview.default_domain })
      onRefreshed?.(target, res)
      if (forceRefresh) {
        setQueryData(cacheKey, res)
        showToast('已刷新', 'success')
        void refreshOrgs()
      }
    } catch (err: any) {
      if (seq === seqRef.current) {
        showToast(err.message || '获取概况失败', 'error')
        const canKeep = forceRefresh ? !!data : !!(initialData ?? getQueryData<TenantSummary>(cacheKey))
        setOutdated(true)
        markSummaryFailure(target.id)
        if (!canKeep) onClose()
      }
    } finally {
      if (seq === seqRef.current) setLoading(false)
    }
  }

  const loadDomains = async (targetOrgId: string, forceRefresh = false) => {
    const seq = ++domainsSeqRef.current
    setDomainsLoading(true)
    setDomainsError(null)
    try {
      const res = await api.getOrgDomainsDiagnostics(targetOrgId, {
        live_dns: true,
        refresh: forceRefresh,
      })
      if (seq !== domainsSeqRef.current) return
      setDomainsData(res)
      if (forceRefresh) showToast('已完成 DNS 实时检测', 'success')
    } catch (err: any) {
      if (seq === domainsSeqRef.current) {
        setDomainsError(err.message || '读取域名与 DNS 诊断失败')
      }
    } finally {
      if (seq === domainsSeqRef.current) setDomainsLoading(false)
    }
  }

  useEffect(() => {
    if (!open || !org) return
    setSummaryTab('overview')
    setExpandedSkuPlans({})
    setDomainsData(null)
    setDomainsError(null)
    setDomainsLoading(false)
    setGroupsData(null)
    setGroupsError(null)
    setGroupsLoading(false)
    setGroupSearch('')
    setGroupsRefreshNonce(0)
    void load(org, false)
    return () => {
      ++seqRef.current
      ++domainsSeqRef.current
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, org?.id])

  useEffect(() => {
    if (!open || !org || summaryTab !== 'domains') return
    if (!domainsData && !domainsLoading && !domainsError) {
      void loadDomains(org.id, false)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, org?.id, summaryTab])

  useEffect(() => {
    if (!open || !org || summaryTab !== 'groups') return
    const ctrl = new AbortController()
    setGroupsLoading(true)
    setGroupsError(null)
    api
      .listOrgGroups(
        org.id,
        {
          search: debouncedGroupSearch || undefined,
          refresh: groupsRefreshNonce > 0,
        },
        ctrl.signal,
      )
      .then((res) => {
        if (!ctrl.signal.aborted) setGroupsData(res)
      })
      .catch((err: any) => {
        if (err?.name !== 'AbortError' && !ctrl.signal.aborted) {
          setGroupsError(err.message || '读取目录群组失败')
        }
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setGroupsLoading(false)
      })
    return () => ctrl.abort()
  }, [open, org?.id, summaryTab, debouncedGroupSearch, groupsRefreshNonce])

  const filteredGroups = useMemo(() => {
    const list = groupsData?.items || []
    const q = groupSearch.trim().toLowerCase()
    if (!q) return list
    return list.filter(
      (g) =>
        g.display_name.toLowerCase().includes(q) ||
        (g.mail || '').toLowerCase().includes(q) ||
        (g.description || '').toLowerCase().includes(q) ||
        (g.group_type_label || '').toLowerCase().includes(q) ||
        (g.membership_rule || '').toLowerCase().includes(q) ||
        g.licenses.some((l) => l.product_name.toLowerCase().includes(q)),
    )
  }, [groupsData, groupSearch])

  const directoryQuota = data?.directory_quota ?? data?.overview?.directory_quota ?? null
  const posture = data?.security_posture ?? null

  return (
    <Modal
      open={open}
      title={org ? org.name : '租户概况'}
      subtitle={data ? [data.tenant_display_name, data.country_code].filter(Boolean).join(' · ') : org?.cloud_env_label}
      onClose={() => {
        ++seqRef.current
        ++domainsSeqRef.current
        onClose()
      }}
      size="xl"
      footer={
        org && (
          <div className="w-full grid grid-cols-2 sm:flex sm:items-center sm:justify-between gap-2">
            <div className="contents sm:flex sm:items-center sm:gap-2">
              {onCheckPermissions && (
                <Button
                  size="sm"
                  variant="secondary"
                  className="w-full sm:w-auto sm:min-w-[88px]"
                  loading={checkingPermissions}
                  icon={<ShieldCheck className="w-3.5 h-3.5" />}
                  onClick={() => onCheckPermissions(org)}
                >
                  检测权限
                </Button>
              )}
              <Button
                size="sm"
                variant="secondary"
                className={`${onCheckPermissions ? '' : 'col-span-2 sm:col-span-1 '}w-full sm:w-auto sm:min-w-[88px]`}
                loading={loading || domainsLoading || groupsLoading}
                icon={<RefreshCw className="w-3.5 h-3.5" />}
                onClick={() => {
                  void load(org, true)
                  if (summaryTab === 'domains') void loadDomains(org.id, true)
                  if (summaryTab === 'groups') setGroupsRefreshNonce((n) => n + 1)
                }}
              >
                刷新
              </Button>
            </div>
            <Button
              size="sm"
              variant="primary"
              className="col-span-2 sm:col-span-1 w-full sm:w-auto sm:min-w-[96px]"
              icon={<Users className="w-3.5 h-3.5" />}
              onClick={() => onManageUsers(org)}
            >
              管理用户
            </Button>
          </div>
        )
      }
    >
      <div className="space-y-3.5">
        {org && (
          <div className="bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1 text-xs text-slate-500">
            <span className="inline-flex items-center gap-1 min-w-0">
              <span className="shrink-0">Tenant ID:</span>
              <code className="font-mono text-slate-700 truncate">{org.tenant_id}</code>
              <CopyButton value={org.tenant_id} label="复制 Tenant ID" />
            </span>
            <span className="inline-flex items-center gap-1 min-w-0">
              <span className="shrink-0">Client ID:</span>
              <code className="font-mono text-slate-700 truncate">{org.client_id}</code>
              <CopyButton value={org.client_id} label="复制 Client ID" />
            </span>
          </div>
        )}

        <Tabs
          value={summaryTab}
          onChange={setSummaryTab}
          items={[
            { key: 'overview', label: '概况与订阅', icon: <Layers className="w-3.5 h-3.5" /> },
            {
              key: 'posture',
              label: '安全态势',
              icon: <ShieldCheck className="w-3.5 h-3.5" />,
              count: posture ? posture.score : undefined,
            },
            {
              key: 'domains',
              label: '域名与 DNS',
              icon: <Globe className="w-3.5 h-3.5" />,
              count: domainsData?.domains.length ?? data?.verified_domains.length,
            },
            {
              key: 'groups',
              label: '目录群组',
              icon: <Users className="w-3.5 h-3.5" />,
              count: groupsData?.total,
            },
          ]}
        />

        {/* Tab 1: Overview & Subscriptions */}
        {summaryTab === 'overview' && (
          loading && !data ? (
            <DetailSkeleton />
          ) : data ? (
            <div className="space-y-3.5">
              {outdated && (
                <Notice tone="warning">更新失败，以下为 {formatDateTime(data.overview.checked_at)} 的概况。</Notice>
              )}
              {!!data.incomplete.length && (
                <Notice tone="warning">{data.incomplete.join('、')}未核实。可检测权限或稍后刷新。</Notice>
              )}
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5">
                <div className="bg-slate-50 rounded-xl p-3 border border-slate-200">
                  <div className="text-xs text-slate-500">总用户数</div>
                  <div className="text-xl font-semibold text-slate-900 mt-0.5 tabular-nums">
                    {data.total_users != null ? data.total_users.toLocaleString('zh-CN') : '—'}
                  </div>
                </div>
                <div className="bg-slate-50 rounded-xl p-3 border border-slate-200">
                  <div className="text-xs text-slate-500">全局管理员</div>
                  <div className="text-xl font-semibold text-rose-600 mt-0.5 tabular-nums">
                    {data.global_admin_count ?? '—'}
                  </div>
                </div>
                <div className="bg-slate-50 rounded-xl p-3 border border-slate-200 flex flex-col justify-between gap-1">
                  <div className="flex items-center justify-between gap-1.5">
                    <span className="text-xs text-slate-500">特权管理员</span>
                    {posture && (
                      <button
                        type="button"
                        onClick={() => setSummaryTab('posture')}
                        title="查看安全态势检查"
                        className="cursor-pointer"
                      >
                        <Badge tone={postureGradeTone(posture.grade)}>
                          安全 {posture.score} · {posture.grade_label}
                        </Badge>
                      </button>
                    )}
                  </div>
                  <div className="text-xl font-semibold text-amber-600 tabular-nums">
                    {data.privileged_admin_count ?? '—'}
                  </div>
                </div>
                <div className="bg-slate-50 rounded-xl p-3 border border-slate-200 space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs text-slate-500">
                      {directoryQuota ? '地区与目录配额' : '地区 / 预警'}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <span className="text-sm font-semibold text-slate-900">{data.country_code || '—'}</span>
                      {(() => {
                        const { seriousCount, renewalCount } = classifyLicenseAlerts(data.licenses)
                        if (seriousCount > 0) {
                          return (
                            <Badge tone="warning">
                              <AlertTriangle className="w-3 h-3" />
                              {seriousCount}
                            </Badge>
                          )
                        }
                        if (renewalCount > 0) {
                          return (
                            <span className="text-[11px] font-normal text-slate-500 bg-slate-100 px-1.5 py-0.5 rounded-full whitespace-nowrap">
                              近期续期
                            </span>
                          )
                        }
                        return null
                      })()}
                    </div>
                  </div>
                  {directoryQuota ? (
                    <div className="space-y-1">
                      <ProgressBar
                        value={directoryQuota.usage_percent}
                        tone={directoryQuota.usage_percent >= 85 ? 'warning' : 'primary'}
                      />
                      <div className="flex items-center justify-between gap-1 text-[11px] text-slate-500 tabular-nums">
                        <span className="truncate">
                          目录配额 {directoryQuota.used.toLocaleString('zh-CN')} /{' '}
                          {directoryQuota.total.toLocaleString('zh-CN')}
                        </span>
                        <span className="shrink-0">({directoryQuota.usage_percent}%)</span>
                      </div>
                    </div>
                  ) : (
                    <div className="text-xs text-slate-400">目录对象配额未返回</div>
                  )}
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <h4 className="text-xs font-semibold text-slate-600">已验证域名</h4>
                  <button
                    type="button"
                    onClick={() => setSummaryTab('domains')}
                    className="text-xs text-blue-600 hover:underline cursor-pointer"
                  >
                    DNS 诊断 →
                  </button>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {data.verified_domains.map((d) => (
                    <Badge key={d.id} tone={d.is_default ? 'primary' : 'neutral'}>
                      <span>{d.id}</span>
                      {d.is_default && <span>(默认)</span>}
                      {d.authentication_type === 'Federated' && (
                        <span className="ml-1 px-1 rounded bg-amber-100 text-amber-800 text-[10.5px]">
                          Federated
                        </span>
                      )}
                    </Badge>
                  ))}
                </div>
              </div>

              <div className="space-y-1.5">
                <h4 className="text-xs font-semibold text-slate-600">订阅许可证</h4>
                {data.licenses.length === 0 ? (
                  <div className="border border-slate-200 rounded-xl py-6 text-center text-xs text-slate-400">
                    无订阅信息
                  </div>
                ) : (
                  (() => {
                    const hasSerious = (l: TenantSummary['licenses'][number]) =>
                      l.alerts.some((a) => !isUpcomingRenewalAlert(a))
                    const coreLics = data.licenses.filter((l) => !isFreeOrViralSku(l) || hasSerious(l))
                    const freeLics = data.licenses.filter((l) => isFreeOrViralSku(l) && !hasSerious(l))
                    const renderLicRow = (lic: TenantSummary['licenses'][number]) => {
                      const seriousAlerts = lic.alerts.filter((a) => !isUpcomingRenewalAlert(a))
                      const hasUpcomingRenewal = lic.alerts.some(isUpcomingRenewalAlert)
                      const hasHighlight = seriousAlerts.length > 0 || lic.suspended > 0 || lic.warning > 0
                      const plans = lic.service_plans || []
                      const plansExpanded = Boolean(expandedSkuPlans[lic.sku_id])
                      return (
                        <div key={lic.sku_id} className={`p-3 space-y-1.5 ${hasHighlight ? 'bg-amber-50/35' : ''}`}>
                          <div className="flex flex-wrap items-start justify-between gap-2">
                            <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="text-sm font-medium text-slate-900">{lic.product_name}</span>
                                {plans.length > 0 && (
                                  <button
                                    type="button"
                                    onClick={() =>
                                      setExpandedSkuPlans((prev) => ({
                                        ...prev,
                                        [lic.sku_id]: !prev[lic.sku_id],
                                      }))
                                    }
                                    className="inline-flex items-center gap-0.5 text-xs text-blue-600 hover:text-blue-700 hover:underline cursor-pointer"
                                  >
                                    {plansExpanded ? (
                                      <ChevronDown className="w-3.5 h-3.5" />
                                    ) : (
                                      <ChevronRight className="w-3.5 h-3.5" />
                                    )}
                                    包含 {plans.length} 项子服务
                                  </button>
                                )}
                              </div>
                              <div className="text-[12.5px] font-mono text-slate-400">{lic.sku_part_number}</div>
                            </div>
                            <div className="flex items-center gap-1.5">
                              <Badge
                                tone={
                                  lic.capability_status === 'Enabled'
                                    ? 'success'
                                    : lic.capability_status === 'Warning'
                                      ? 'warning'
                                      : 'danger'
                                }
                              >
                                {lic.status_label}
                              </Badge>
                              {lic.renewal_date && (
                                <span className="text-[12.5px] text-slate-500 tabular-nums">
                                  {formatDateOnly(lic.renewal_date)}
                                  {hasUpcomingRenewal &&
                                    lic.days_until_renewal !== null &&
                                    lic.days_until_renewal >= 0 && (
                                      <span
                                        className={
                                          lic.days_until_renewal <= 3
                                            ? 'ml-1 text-amber-600/80'
                                            : 'ml-1 text-slate-400'
                                        }
                                      >
                                        ({lic.days_until_renewal === 0 ? '今日续期' : `${lic.days_until_renewal} 天后续期`})
                                      </span>
                                    )}
                                </span>
                              )}
                            </div>
                          </div>
                          <div className="flex flex-col sm:flex-row sm:items-center gap-1.5 sm:gap-3">
                            <ProgressBar
                              value={lic.usage_percent}
                              tone={lic.is_low_stock ? 'warning' : 'primary'}
                              className="flex-1"
                            />
                            <span className="self-end sm:self-auto text-xs text-slate-600 tabular-nums shrink-0">
                              {formatSeatSummary(lic.used, lic.available, lic.total)}
                            </span>
                          </div>
                          {plans.length > 0 && plansExpanded && (
                            <div className="pt-1 flex flex-wrap gap-1.5">
                              {plans.map((p) => {
                                const activePlan = !p.status || p.status === 'Success'
                                return (
                                  <span
                                    key={p.name}
                                    title={`${p.name} (${p.status || 'Success'})`}
                                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[11.5px] ${
                                      activePlan
                                        ? 'bg-surface-2/60 border-slate-200 text-slate-700'
                                        : 'bg-slate-50 border-slate-200/70 text-slate-400'
                                    }`}
                                  >
                                    <span>{p.label || p.name}</span>
                                    {!activePlan && <span className="text-[10.5px]">({p.status})</span>}
                                  </span>
                                )
                              })}
                            </div>
                          )}
                          {(seriousAlerts.length > 0 || lic.suspended > 0 || lic.warning > 0) && (
                            <div className="flex flex-wrap gap-1.5">
                              {!!(lic.suspended || lic.warning) && (
                                <Badge tone="warning">
                                  暂停 {lic.suspended} · 警告 {lic.warning}
                                </Badge>
                              )}
                              {seriousAlerts.map((a, i) => (
                                <Badge key={i} tone="warning">
                                  {a}
                                </Badge>
                              ))}
                            </div>
                          )}
                        </div>
                      )
                    }
                    return (
                      <div className="space-y-3">
                        {coreLics.length > 0 && (
                          <div className="border border-slate-200 rounded-xl overflow-hidden divide-y divide-slate-100">
                            {coreLics.map(renderLicRow)}
                          </div>
                        )}
                        {freeLics.length > 0 && (
                          <CollapsibleSection
                            title={`免费与自助试用附带订阅 (${freeLics.length})`}
                            summary="点击展开"
                            defaultOpen={coreLics.length === 0}
                          >
                            <div className="-mx-3.5 -my-3 divide-y divide-slate-100">
                              {freeLics.map(renderLicRow)}
                            </div>
                          </CollapsibleSection>
                        )}
                      </div>
                    )
                  })()
                )}
              </div>
            </div>
          ) : null
        )}

        {/* Tab 2: Security Posture */}
        {summaryTab === 'posture' && (
          loading && !data ? (
            <DetailSkeleton />
          ) : !posture ? (
            <EmptyState
              icon={<ShieldCheck className="w-5 h-5" />}
              title="暂无安全态势评估数据"
              description="请点击底部「刷新」以拉取 Microsoft Entra 最新安全态势检查结果。"
            />
          ) : (
            <div className="space-y-3.5">
              <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold text-slate-500">Microsoft Entra 租户安全评分</span>
                    <Badge tone={postureGradeTone(posture.grade)}>{posture.grade_label}</Badge>
                  </div>
                  <div className="flex items-baseline gap-1.5">
                    <span className="text-3xl font-bold text-slate-900 tabular-nums">{posture.score}</span>
                    <span className="text-sm text-slate-400">/ 100</span>
                  </div>
                  <p className="text-xs text-slate-500">
                    基于全局管理员收敛度、应用认证方式、最小权限隔离、凭证有效期与订阅健康度综合评估。
                  </p>
                </div>
                <div className="w-full sm:w-56 space-y-1.5 shrink-0">
                  <ProgressBar
                    value={posture.score}
                    tone={
                      posture.grade === 'excellent'
                        ? 'success'
                        : posture.grade === 'good'
                          ? 'primary'
                          : posture.grade === 'warning'
                            ? 'warning'
                            : 'danger'
                    }
                  />
                  <div className="flex justify-between text-[11px] text-slate-400 tabular-nums">
                    <span>通过 {posture.checks.filter((c) => c.status === 'pass').length} 项</span>
                    <span>共 {posture.checks.length} 项检查</span>
                  </div>
                </div>
              </div>

              <div className="border border-slate-200 rounded-xl divide-y divide-slate-100 overflow-hidden bg-surface">
                {posture.checks.map((chk) => (
                  <div key={chk.key} className="p-3.5 flex items-start justify-between gap-3">
                    <div className="flex items-start gap-2.5 min-w-0">
                      {chk.status === 'pass' ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
                      ) : chk.status === 'warn' ? (
                        <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
                      ) : chk.status === 'fail' ? (
                        <XCircle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
                      ) : (
                        <HelpCircle className="w-4 h-4 text-slate-400 shrink-0 mt-0.5" />
                      )}
                      <div className="min-w-0 space-y-0.5">
                        <div className="text-sm font-medium text-slate-900">{chk.label}</div>
                        <div className="text-xs text-slate-500 leading-relaxed break-words">{chk.detail}</div>
                      </div>
                    </div>
                    <Badge
                      tone={
                        chk.status === 'pass'
                          ? 'success'
                          : chk.status === 'warn'
                            ? 'warning'
                            : chk.status === 'fail'
                              ? 'danger'
                              : 'neutral'
                      }
                      className="shrink-0"
                    >
                      {chk.status === 'pass'
                        ? '已达标'
                        : chk.status === 'warn'
                          ? '需关注'
                          : chk.status === 'fail'
                            ? '高风险'
                            : '未核实'}
                    </Badge>
                  </div>
                ))}
              </div>
            </div>
          )
        )}

        {/* Tab 3: Domains & Live DNS Diagnostics */}
        {summaryTab === 'domains' && (
          <div className="relative space-y-3.5">
            <InlineProgress active={domainsLoading} />
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs text-slate-500">
                校验 Microsoft 365 域名期望服务配置记录（MX / SPF / CNAME / SRV）及公网 DNS 实时解析生效状态。
              </div>
              {org && (
                <Button
                  size="xs"
                  variant="secondary"
                  loading={domainsLoading}
                  icon={<RefreshCw className="w-3.5 h-3.5" />}
                  onClick={() => void loadDomains(org.id, true)}
                >
                  重新检测 DNS
                </Button>
              )}
            </div>

            {domainsLoading && !domainsData ? (
              <DetailSkeleton />
            ) : domainsError ? (
              <Notice
                tone="danger"
                action={
                  org ? (
                    <Button size="xs" variant="secondary" onClick={() => void loadDomains(org.id, true)}>
                      重试
                    </Button>
                  ) : undefined
                }
              >
                {domainsError}
              </Notice>
            ) : domainsData && domainsData.domains.length === 0 ? (
              <EmptyState icon={<Globe className="w-5 h-5" />} title="未读取到任何绑定域名" />
            ) : domainsData ? (
              <div className="space-y-3">
                {domainsData.domains.map((dom) => {
                  const health = domainHealthMeta(dom.health_status)
                  return (
                    <div key={dom.id} className="border border-slate-200 rounded-xl overflow-hidden bg-surface">
                      <div className="px-3.5 py-2.5 bg-slate-50/80 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                          <span className="font-mono font-semibold text-sm text-slate-900">{dom.id}</span>
                          {dom.is_default && <Badge tone="primary">默认域名</Badge>}
                          {dom.is_initial && <Badge tone="neutral">初始 onmicrosoft</Badge>}
                          <Badge tone={dom.is_verified ? 'success' : 'warning'}>
                            {dom.is_verified ? '已验证' : '待验证'}
                          </Badge>
                          <Badge tone={dom.authentication_type === 'Federated' ? 'warning' : 'neutral'}>
                            {dom.authentication_type === 'Federated' ? 'Federated' : dom.authentication_type || 'Managed'}
                          </Badge>
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          {dom.supported_services.map((svc) => (
                            <span
                              key={svc}
                              className="px-2 py-0.5 rounded-md bg-surface border border-slate-200 text-[11px] text-slate-600"
                            >
                              {svc}
                            </span>
                          ))}
                          <Badge tone={health.tone}>{health.label}</Badge>
                        </div>
                      </div>

                      <div className="p-3.5 space-y-2.5">
                        {(dom.records_error || dom.error) && (
                          <Notice tone="warning">{dom.records_error || dom.error}</Notice>
                        )}
                        {dom.records.length === 0 ? (
                          <div className="text-xs text-slate-400 py-2">
                            {dom.is_initial
                              ? '微软内置初始域名由云端自动托管 DNS，无需手工添加外部解析记录。'
                              : '当前域名暂无额外服务 DNS 配置记录。'}
                          </div>
                        ) : (
                          <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg overflow-hidden">
                            {dom.records.map((rec) => {
                              const dnsMeta = dnsStatusMeta(rec.dns_status)
                              return (
                                <div key={rec.id} className="p-2.5 text-xs space-y-1.5 bg-surface">
                                  <div className="flex flex-wrap items-center justify-between gap-2">
                                    <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                                      <Badge tone="primary" className="font-mono">
                                        {rec.record_type}
                                      </Badge>
                                      <span className="font-medium text-slate-800">
                                        {rec.label || rec.supported_service}
                                      </span>
                                      {rec.supported_service && rec.label && rec.supported_service !== rec.label && (
                                        <span className="text-slate-400">({rec.supported_service})</span>
                                      )}
                                      {rec.is_optional && <Badge tone="neutral">可选</Badge>}
                                      {rec.priority != null && (
                                        <span className="font-mono text-[11px] text-slate-500">
                                          优先级 {rec.priority}
                                        </span>
                                      )}
                                      {rec.ttl != null && (
                                        <span className="font-mono text-[11px] text-slate-400">TTL {rec.ttl}</span>
                                      )}
                                    </div>
                                    <Badge tone={dnsMeta.tone}>{dnsMeta.label}</Badge>
                                  </div>

                                  <div className="flex items-center justify-between gap-2 rounded-md bg-slate-50 border border-slate-200/80 px-2.5 py-1.5">
                                    <div className="min-w-0 flex-1">
                                      <span className="text-[11px] text-slate-400 mr-1.5">期望值:</span>
                                      <code className="font-mono text-[11.5px] text-slate-800 break-all">
                                        {rec.expected_value}
                                      </code>
                                    </div>
                                    <CopyButton value={rec.expected_value} label="复制期望记录值" />
                                  </div>

                                  {rec.live_values.length > 0 && (
                                    <div className="text-[11px] text-slate-500 pl-1 break-all">
                                      <span className="text-slate-400 mr-1.5">实测解析:</span>
                                      <span className="font-mono">{rec.live_values.join(' ； ')}</span>
                                    </div>
                                  )}
                                </div>
                              )
                            })}
                          </div>
                        )}
                      </div>
                    </div>
                  )
                })}
              </div>
            ) : null}
          </div>
        )}

        {/* Tab 4: Directory Groups */}
        {summaryTab === 'groups' && (
          <div className="relative space-y-3">
            <InlineProgress active={groupsLoading} />
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge tone="neutral">共 {groupsData?.total ?? 0} 个群组</Badge>
                <Badge tone={(groupsData?.licensed_groups_count || 0) > 0 ? 'primary' : 'neutral'}>
                  绑定许可群组 {groupsData?.licensed_groups_count ?? 0}
                </Badge>
                <Badge tone={(groupsData?.dynamic_groups_count || 0) > 0 ? 'primary' : 'neutral'}>
                  动态成员群组 {groupsData?.dynamic_groups_count ?? 0}
                </Badge>
              </div>
              <div className="flex items-center gap-2 w-full sm:w-auto">
                <div className="relative flex-1 sm:w-60">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <Input
                    aria-label="搜索目录群组"
                    value={groupSearch}
                    onChange={(e) => setGroupSearch(e.target.value)}
                    placeholder="搜索群组名、邮箱或规则…"
                    className="pl-8 h-8 text-xs"
                  />
                </div>
                <Button
                  size="xs"
                  variant="secondary"
                  loading={groupsLoading}
                  icon={<RefreshCw className="w-3.5 h-3.5" />}
                  onClick={() => setGroupsRefreshNonce((n) => n + 1)}
                >
                  刷新
                </Button>
              </div>
            </div>

            {groupsLoading && !groupsData ? (
              <DetailSkeleton />
            ) : groupsError ? (
              <Notice
                tone="danger"
                action={
                  <Button size="xs" variant="secondary" onClick={() => setGroupsRefreshNonce((n) => n + 1)}>
                    重试
                  </Button>
                }
              >
                {groupsError}
              </Notice>
            ) : filteredGroups.length === 0 ? (
              <EmptyState
                icon={<Users className="w-5 h-5" />}
                title={groupSearch.trim() ? '未找到匹配的目录群组' : '当前租户暂无目录群组'}
                description={groupSearch.trim() ? '请尝试更换关键词检索' : '可在 Microsoft Entra 管理中心创建安全组或 M365 群组'}
              />
            ) : (
              <div className="max-h-[54vh] overflow-y-auto border border-slate-200 rounded-xl divide-y divide-slate-100 scrollbar-thin bg-surface">
                {filteredGroups.map((g) => (
                  <div key={g.id} className="p-3 space-y-1.5 text-xs">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-sm font-semibold text-slate-900 break-all">{g.display_name}</span>
                          <Badge tone={groupTypeTone(g.group_type)}>{g.group_type_label}</Badge>
                          {g.is_dynamic && <Badge tone="primary">动态成员</Badge>}
                        </div>
                        {g.mail && (
                          <div className="inline-flex items-center gap-1 font-mono text-slate-500 break-all">
                            <span>{g.mail}</span>
                            <CopyButton value={g.mail} label="复制群组邮箱" className="w-5 h-5" />
                          </div>
                        )}
                        {g.description && <div className="text-slate-500 break-words">{g.description}</div>}
                      </div>
                      {g.created_at && (
                        <span className="text-[11px] text-slate-400 tabular-nums shrink-0">
                          创建于 {formatDateOnly(g.created_at)}
                        </span>
                      )}
                    </div>

                    {g.licenses.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                        <span className="text-[11px] text-slate-400">绑定许可:</span>
                        {g.licenses.map((lic) => (
                          <Badge key={lic.sku_id} tone="primary">
                            {lic.product_name}
                          </Badge>
                        ))}
                      </div>
                    )}

                    {g.is_dynamic && g.membership_rule && (
                      <div
                        title={g.membership_rule}
                        className="flex items-center justify-between gap-2 rounded-md bg-slate-50 border border-slate-200/80 px-2.5 py-1.5"
                      >
                        <div className="min-w-0 flex-1">
                          <span className="text-[11px] text-slate-400 mr-1.5">动态规则:</span>
                          <code className="font-mono text-[11px] text-slate-700 break-all">{g.membership_rule}</code>
                        </div>
                        <CopyButton value={g.membership_rule} label="复制动态成员规则" />
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </Modal>
  )
}

export type CompletedDeviceCodeAuth = Extract<OrgDeviceCodeAuthPollResult, { status: 'completed' }>

export function OrgPermissionModal({
  open,
  title,
  results,
  onOpenDeviceAuth,
  onClose,
}: {
  open: boolean
  title: string
  results: OrgPermissionCheckResult[]
  onOpenDeviceAuth?: (orgId: string) => void
  onClose: () => void
}) {
  const [expandedPermIds, setExpandedPermIds] = useState<Record<string, boolean>>({})

  useEffect(() => {
    if (open) {
      // Single-org permission check opens expanded immediately; multi-org batch check defaults to compact summary
      if (results.length === 1 && results[0]?.ok) {
        setExpandedPermIds({ [results[0].org_id]: true })
      } else {
        setExpandedPermIds({})
      }
    }
  }, [open, results])

  return (
    <Modal
      open={open}
      title={title}
      subtitle="校验 Microsoft Graph 连通性、活跃正式订阅、JWT 应用程序权限与 Entra ID 目录角色（支持最小权限安全模式）。"
      size="lg"
      onClose={onClose}
      footer={
        <div className="w-full flex items-center justify-between gap-2">
          {results.filter((r) => r.ok).length > 1 ? (
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                const okIds = results.filter((r) => r.ok).map((r) => r.org_id)
                const allOpen = okIds.every((id) => expandedPermIds[id])
                if (allOpen) {
                  setExpandedPermIds({})
                } else {
                  const next: Record<string, boolean> = {}
                  for (const id of okIds) next[id] = true
                  setExpandedPermIds(next)
                }
              }}
            >
              {results.filter((r) => r.ok).every((r) => expandedPermIds[r.org_id])
                ? '全部折叠'
                : '全部展开'}
            </Button>
          ) : (
            <span />
          )}
          <Button variant="primary" size="sm" onClick={onClose}>
            关闭
          </Button>
        </div>
      }
    >
      <div className="space-y-3">
        {results.map((res) => {
          const isExpanded = Boolean(expandedPermIds[res.org_id])
          const coreLics = res.active_core_licenses || []
          const hasActiveCore = Boolean(res.has_active_core_licenses ?? coreLics.length > 0)
          const needsOneStopAuth = !res.fully_authorized || !res.can_manage_own_credentials
          const toggleExpand = () => {
            if (!res.ok) return
            setExpandedPermIds((prev) => ({ ...prev, [res.org_id]: !prev[res.org_id] }))
          }
          return (
            <div key={res.org_id} className="border border-slate-200 rounded-xl overflow-hidden bg-slate-50/40">
              <div className="p-3.5 space-y-2.5">
                <div
                  role={res.ok ? 'button' : undefined}
                  tabIndex={res.ok ? 0 : undefined}
                  aria-expanded={res.ok ? isExpanded : undefined}
                  onClick={toggleExpand}
                  onKeyDown={(e) => {
                    if (res.ok && (e.key === 'Enter' || e.key === ' ')) {
                      e.preventDefault()
                      toggleExpand()
                    }
                  }}
                  className={`flex flex-wrap items-center justify-between gap-2 ${res.ok ? 'cursor-pointer select-none' : ''}`}
                >
                  <div className="flex items-center gap-2 min-w-0">
                    {res.ok &&
                      (isExpanded ? (
                        <ChevronDown className="w-4 h-4 text-slate-400 shrink-0" />
                      ) : (
                        <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
                      ))}
                    <StatusDot status={res.ok ? 'ok' : 'error'} />
                    <span className="font-semibold text-slate-900 truncate">{res.org_name}</span>
                    {res.latency_ms !== null && (
                      <span className="text-xs text-slate-500 tabular-nums">{res.latency_ms} ms</span>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                    {onOpenDeviceAuth && res.ok && needsOneStopAuth && (
                      <Button
                        size="xs"
                        variant="secondary"
                        icon={<ShieldCheck className="w-3.5 h-3.5" />}
                        onClick={(e) => {
                          e.stopPropagation()
                          onOpenDeviceAuth(res.org_id)
                        }}
                      >
                        {res.fully_authorized ? '在线开启自管' : '在线一键补齐'}
                      </Button>
                    )}
                    {res.ok && (
                      <Badge tone={hasActiveCore ? 'primary' : 'warning'}>
                        {hasActiveCore ? `活跃订阅 ${coreLics.length}` : '无活跃订阅'}
                      </Badge>
                    )}
                    <Badge
                      tone={res.status === 'full' ? 'success' : res.status === 'partial' ? 'warning' : 'danger'}
                    >
                      {res.status === 'full'
                        ? res.privilege_mode === 'least_privilege'
                          ? '最小权限安全就绪'
                          : '全量授权（含角色写权）'
                        : res.status === 'partial'
                          ? res.directory_roles_unknown
                            ? '角色未核实'
                            : `缺 ${res.missing_required.length} 项必填`
                          : '连接异常'}
                    </Badge>
                  </div>
                </div>

                {!res.ok && res.error && <Notice tone="danger">{res.error}</Notice>}

                {res.ok && (
                  <div className="pl-6 flex flex-wrap items-center gap-1.5 text-xs">
                    {hasActiveCore ? (
                      coreLics.map((lic) => (
                        <span
                          key={lic.sku_id || lic.sku_part_number}
                          title={`已用 ${lic.used.toLocaleString('zh-CN')} / 总计 ${lic.total.toLocaleString('zh-CN')} · 剩 ${lic.available.toLocaleString('zh-CN')}`}
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-white border border-slate-200 text-slate-700 tabular-nums"
                        >
                          <span className="font-medium text-slate-800">{lic.product_name}</span>
                          <span className="text-slate-400">·</span>
                          <span>
                            {lic.used.toLocaleString('zh-CN')} / {lic.total.toLocaleString('zh-CN')}
                          </span>
                          {lic.capability_status === 'Warning' && (
                            <span className="text-amber-600 ml-0.5">({lic.status_label})</span>
                          )}
                        </span>
                      ))
                    ) : (
                      <span className="text-slate-500">
                        无活跃正式订阅许可证（不含免费与自助试用附带订阅）
                      </span>
                    )}
                  </div>
                )}
              </div>

              {res.ok && isExpanded && (
                <div className="px-3.5 pb-3.5 pt-3 border-t border-slate-200 bg-white space-y-3 text-xs">
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div className="space-y-1.5">
                      <div className="font-medium text-slate-700">
                        Graph 应用程序权限 ({res.app_permissions.length})
                      </div>
                      <div className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-100">
                        {res.app_permissions.map((p) => (
                          <div key={p.name} className="px-2.5 py-1.5 flex items-center justify-between gap-2">
                            <div className="min-w-0">
                              <div className="font-mono text-[12px] text-slate-800 truncate">
                                {p.name}
                                {!p.required && <span className="font-sans text-slate-400 ml-1">(可选自管)</span>}
                                {p.granted && p.matched_permission && p.matched_permission !== p.name && (
                                  <span className="font-sans text-[11px] text-amber-600 ml-1">
                                    (由 {p.matched_permission} 满足)
                                  </span>
                                )}
                              </div>
                              <div className="text-[11.5px] text-slate-500 truncate">{p.label}</div>
                            </div>
                            {p.granted ? (
                              <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                            ) : p.required ? (
                              <XCircle className="w-4 h-4 text-rose-600 shrink-0" />
                            ) : (
                              <span className="text-[11px] text-slate-500 bg-slate-100 border border-slate-200 rounded px-1.5 py-0.5 shrink-0">
                                未启用
                              </span>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>

                    <div className="space-y-1.5">
                      <div className="font-medium text-slate-700">
                        Entra ID 目录角色 ({res.directory_roles.length})
                      </div>
                      <div className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-100">
                        {res.directory_roles.map((r) => (
                          <div key={r.name} className="px-2.5 py-1.5 flex items-center justify-between gap-2">
                            <div className="min-w-0">
                              <div className="font-mono text-[12px] text-slate-800 truncate">
                                {r.name}
                                {!r.required && <span className="font-sans text-slate-400 ml-1">(可选高权)</span>}
                              </div>
                              <div className="text-[11.5px] text-slate-500 truncate">{r.label}</div>
                            </div>
                            {r.unknown ? (
                              <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0" />
                            ) : r.granted ? (
                              <CheckCircle2
                                className={`w-4 h-4 shrink-0 ${r.required ? 'text-emerald-600' : 'text-amber-500'}`}
                              />
                            ) : r.required ? (
                              <XCircle className="w-4 h-4 shrink-0 text-rose-600" />
                            ) : (
                              <span className="text-[11px] text-emerald-700 bg-emerald-50 border border-emerald-200 rounded px-1.5 py-0.5 shrink-0">
                                已隔离
                              </span>
                            )}
                          </div>
                        ))}
                      </div>
                      {res.directory_roles_unknown && res.directory_roles_error && (
                        <div className="text-[11.5px] text-amber-700 break-words">
                          无法核实目录角色：{res.directory_roles_error}
                        </div>
                      )}
                      {!res.directory_roles_unknown && res.missing_required.length > 0 && (
                        <div className="text-[11.5px] text-rose-700">
                          可点击右上角「在线一键补齐」通过浏览器设备码一次性补全，或在 Entra「API 权限」授予上述 6 项最小权限并分配 User Administrator。
                        </div>
                      )}
                    </div>
                  </div>

                  {res.privilege_mode === 'full_admin' && (
                    <Notice tone="info">
                      当前应用持有目录角色写入或全目录读写高权（如 <code className="font-mono">RoleManagement.ReadWrite.Directory</code> / <code className="font-mono">Directory.ReadWrite.All</code>）。若用于管理开发版 (E5 Dev) 或教育版全局，建议在 Entra ID 中移除高权收敛为「最小权限安全模式」，从云端彻底隔离全局管理员。
                    </Notice>
                  )}
                </div>
              )}
            </div>
          )
        })}
      </div>
    </Modal>
  )
}

function buildOwnedByBootstrapSnippet(inv: OrgAppCredentialsInventory): string {
  const psQuote = (s: string) => (s || '').replace(/'/g, "''")
  const cleanOrgName = (inv.org_name || '').replace(/[\r\n]+/g, ' ')
  const isChina = inv.cloud_env === 'china'
  const loginBase = isChina ? 'https://login.partner.microsoftonline.cn' : 'https://login.microsoftonline.com'
  const graphHost = isChina ? 'https://microsoftgraph.chinacloudapi.cn' : 'https://graph.microsoft.com'
  const graphBase = `${graphHost}/v1.0`
  const spExpr = inv.service_principal_id
    ? `'${psQuote(inv.service_principal_id)}'`
    : `(Invoke-RestMethod -Headers $H -Uri ('${graphBase}/servicePrincipals?$filter=appId%20eq%20''' + $ClientId + '''&$select=id')).value[0].id`

  return [
    `# 为组织「${cleanOrgName}」一站式补齐 6 项基础权限 + Application.ReadWrite.OwnedBy + 自身 Owner + User Administrator`,
    `$TenantId = '${psQuote(inv.tenant_id)}'; $AppObjId = '${psQuote(inv.app_object_id)}'; $ClientId = '${psQuote(inv.client_id)}'`,
    `$Tok = $null`,
    `$Dc = Invoke-RestMethod -Method POST -Uri "${loginBase}/$TenantId/oauth2/v2.0/devicecode" -Body @{ client_id='14d82eec-204b-4c2f-b7e8-296a70dab67e'; scope='${graphHost}/Application.ReadWrite.All ${graphHost}/AppRoleAssignment.ReadWrite.All ${graphHost}/RoleManagement.ReadWrite.Directory' }`,
    `Write-Host $Dc.message -ForegroundColor Yellow`,
    `do { Start-Sleep -Seconds 3; try { $Tok = Invoke-RestMethod -Method POST -Uri "${loginBase}/$TenantId/oauth2/v2.0/token" -Body @{ grant_type='urn:ietf:params:oauth:grant-type:device_code'; client_id='14d82eec-204b-4c2f-b7e8-296a70dab67e'; device_code=$Dc.device_code } } catch {} } until ($Tok)`,
    `$H = @{ Authorization = "Bearer $($Tok.access_token)"; 'Content-Type' = 'application/json' }`,
    `$AppSpId = ${spExpr}`,
    `$GraphSp = (Invoke-RestMethod -Headers $H -Uri '${graphBase}/servicePrincipals?$filter=appId%20eq%20''00000003-0000-0000-c000-000000000000''&$select=id,appRoles').value[0]`,
    `foreach ($Perm in @('User.ReadWrite.All','User.DeleteRestore.All','Directory.Read.All','RoleManagement.Read.Directory','Organization.Read.All','Domain.Read.All','Application.ReadWrite.OwnedBy')) {`,
    `  $RoleObj = ($GraphSp.appRoles | Where-Object { $_.value -eq $Perm -and ($_.allowedMemberTypes -contains 'Application') }) | Select-Object -First 1`,
    `  if ($RoleObj) { try { Invoke-RestMethod -Method POST -Headers $H -Uri "${graphBase}/servicePrincipals/$AppSpId/appRoleAssignments" -Body (@{ principalId=$AppSpId; resourceId=$GraphSp.id; appRoleId=$RoleObj.id } | ConvertTo-Json) | Out-Null } catch { if ($_.Exception.Message -notmatch '400|already exist') { throw } } }`,
    `}`,
    `try { Invoke-RestMethod -Method POST -Headers $H -Uri ("${graphBase}/applications/$AppObjId/owners/" + '$ref') -Body (@{ '@odata.id'="${graphBase}/directoryObjects/$AppSpId" } | ConvertTo-Json) | Out-Null } catch { if ($_.Exception.Message -notmatch '400|already exist') { throw } }`,
    `try { Invoke-RestMethod -Method POST -Headers $H -Uri "${graphBase}/roleManagement/directory/roleAssignments" -Body (@{ principalId=$AppSpId; roleDefinitionId='fe930be7-5e62-47db-91af-98c3a49a38b1'; directoryScopeId='/' } | ConvertTo-Json) | Out-Null } catch {}`,
    `Write-Host "✅ 最小权限与 OwnedBy 自管授权已完成，请返回面板点击「刷新云端凭证」即可一键签发 2099 长效密钥/证书！" -ForegroundColor Green`,
  ].join('\n')
}

function formatCountdownMmSs(seconds: number): string {
  const safe = Math.max(0, Math.floor(seconds))
  const mm = String(Math.floor(safe / 60)).padStart(2, '0')
  const ss = String(safe % 60).padStart(2, '0')
  return `${mm}:${ss}`
}

export function OrgDeviceAuthModal({
  open,
  initialOrg,
  queueOrgs,
  defaultIncludeRoleWrite = false,
  defaultIncludeAuthMethods = false,
  defaultIncludeOneDriveRead = false,
  defaultIncludeAuditRead = false,
  onAuthorized,
  onClose,
}: {
  open: boolean
  initialOrg: Organization | null
  queueOrgs?: Organization[]
  defaultIncludeRoleWrite?: boolean
  defaultIncludeAuthMethods?: boolean
  defaultIncludeOneDriveRead?: boolean
  defaultIncludeAuditRead?: boolean
  onAuthorized?: (res: CompletedDeviceCodeAuth) => void
  onClose: () => void
}) {
  const { orgs, mergeOrgStatus, refreshOrgs } = useOrg()
  const { showToast } = useToast()

  const orgQueue = useMemo(() => {
    const base = queueOrgs && queueOrgs.length > 0 ? queueOrgs : orgs
    if (!initialOrg) return base
    return [initialOrg, ...base.filter((o) => o.id !== initialOrg.id)]
  }, [queueOrgs, orgs, initialOrg?.id])

  const [activeOrgId, setActiveOrgId] = useState('')
  const [includeRoleWrite, setIncludeRoleWrite] = useState(Boolean(defaultIncludeRoleWrite))
  const [includeAuthMethods, setIncludeAuthMethods] = useState(Boolean(defaultIncludeAuthMethods))
  const [includeOneDriveRead, setIncludeOneDriveRead] = useState(Boolean(defaultIncludeOneDriveRead))
  const [includeAuditRead, setIncludeAuditRead] = useState(Boolean(defaultIncludeAuditRead))
  const [session, setSession] = useState<OrgDeviceCodeAuthStartResult | null>(null)
  const [starting, setStarting] = useState(false)
  const [startError, setStartError] = useState<string | null>(null)
  const [pollError, setPollError] = useState<string | null>(null)
  const [secondsLeft, setSecondsLeft] = useState(0)
  const [completedByOrg, setCompletedByOrg] = useState<Record<string, CompletedDeviceCodeAuth>>({})

  const wasOpenRef = useRef(false)
  const startSeqRef = useRef(0)
  const onAuthorizedRef = useRef(onAuthorized)
  onAuthorizedRef.current = onAuthorized

  const activeOrg = useMemo(
    () => orgQueue.find((o) => o.id === activeOrgId) || initialOrg || orgQueue[0] || null,
    [orgQueue, activeOrgId, initialOrg],
  )
  const activeCompleted = activeOrg ? completedByOrg[activeOrg.id] : undefined
  const nextPendingOrg = useMemo(
    () => orgQueue.find((o) => o.id !== activeOrg?.id && !completedByOrg[o.id]) || null,
    [orgQueue, activeOrg?.id, completedByOrg],
  )

  const startDeviceSession = async (
    targetOrgId: string,
    opts?: {
      roleWrite?: boolean
      authMethods?: boolean
      oneDriveRead?: boolean
      auditRead?: boolean
    },
  ) => {
    const seq = ++startSeqRef.current
    const effRole = opts?.roleWrite ?? includeRoleWrite
    const effAuth = opts?.authMethods ?? includeAuthMethods
    const effDrive = opts?.oneDriveRead ?? includeOneDriveRead
    const effAudit = opts?.auditRead ?? includeAuditRead
    setStarting(true)
    setStartError(null)
    setPollError(null)
    setSession(null)
    try {
      const res = await api.startOrgDeviceCodeAuth(targetOrgId, {
        include_role_write: effRole,
        include_auth_methods: effAuth,
        include_onedrive_read: effDrive,
        include_audit_read: effAudit,
      })
      if (seq !== startSeqRef.current) return
      setSession(res)
      setSecondsLeft(res.expires_in)
    } catch (err: any) {
      if (seq !== startSeqRef.current) return
      setStartError(err.message || '生成微软设备验证码失败')
    } finally {
      if (seq === startSeqRef.current) setStarting(false)
    }
  }

  useEffect(() => {
    if (!open) {
      ++startSeqRef.current
      wasOpenRef.current = false
      setSession(null)
      setStartError(null)
      setPollError(null)
      setSecondsLeft(0)
      return
    }
    if (!wasOpenRef.current) {
      wasOpenRef.current = true
      const initRoleWrite = Boolean(defaultIncludeRoleWrite)
      const initAuthMethods = Boolean(defaultIncludeAuthMethods)
      const initOneDrive = Boolean(defaultIncludeOneDriveRead)
      const initAudit = Boolean(defaultIncludeAuditRead)
      setIncludeRoleWrite(initRoleWrite)
      setIncludeAuthMethods(initAuthMethods)
      setIncludeOneDriveRead(initOneDrive)
      setIncludeAuditRead(initAudit)
      setCompletedByOrg({})
      const targetId = initialOrg?.id || orgQueue[0]?.id || ''
      setActiveOrgId(targetId)
      if (targetId) {
        void startDeviceSession(targetId, {
          roleWrite: initRoleWrite,
          authMethods: initAuthMethods,
          oneDriveRead: initOneDrive,
          auditRead: initAudit,
        })
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    open,
    initialOrg?.id,
    orgQueue,
    defaultIncludeRoleWrite,
    defaultIncludeAuthMethods,
    defaultIncludeOneDriveRead,
    defaultIncludeAuditRead,
  ])

  const selectQueueOrg = (targetOrg: Organization) => {
    ++startSeqRef.current
    setActiveOrgId(targetOrg.id)
    setStartError(null)
    setPollError(null)
    setSession(null)
    if (!completedByOrg[targetOrg.id]) {
      void startDeviceSession(targetOrg.id)
    }
  }

  useEffect(() => {
    if (!open || !session || activeCompleted || pollError) return
    const tick = window.setInterval(() => {
      setSecondsLeft((prev) => (prev > 0 ? prev - 1 : 0))
    }, 1000)
    return () => window.clearInterval(tick)
  }, [open, session?.session_id, Boolean(activeCompleted), pollError])

  useEffect(() => {
    if (!open || !activeOrg || !session || session.org_id !== activeOrg.id || activeCompleted || pollError) {
      return
    }
    let cancelled = false
    let timerId: number | undefined
    const controller = new AbortController()

    const scheduleNext = (delaySec: number) => {
      if (cancelled) return
      timerId = window.setTimeout(() => void runPoll(), Math.max(2, delaySec) * 1000)
    }

    const runPoll = async () => {
      if (cancelled) return
      try {
        const res = await api.pollOrgDeviceCodeAuth(activeOrg.id, session.session_id, controller.signal)
        if (cancelled) return
        if (res.status === 'pending') {
          setSecondsLeft(res.expires_in)
          scheduleNext(res.interval || session.interval || 4)
          return
        }
        setCompletedByOrg((prev) => ({ ...prev, [res.org_id]: res }))
        setSession(null)
        if (res.organization) {
          mergeOrgStatus(res.organization)
        }
        invalidate(`meta:${res.org_id}`)
        invalidate(`summary:${res.org_id}`)
        invalidate('overview:', true)
        invalidate('dashboard:')
        void refreshOrgs()
        onAuthorizedRef.current?.(res)
        showToast(
          res.can_manage_roles
            ? `✅ ${res.org_name} 云端权限、OwnedBy 自管与目录角色任免权限已就绪`
            : `✅ ${res.org_name} 全部最小权限与 OwnedBy 自管已授权就绪`,
          'success',
        )
      } catch (err: any) {
        if (cancelled || err?.name === 'AbortError') return
        if (err?.status === 0) {
          scheduleNext(session.interval || 5)
          return
        }
        setPollError(err.message || '设备码授权校验失败')
      }
    }

    scheduleNext(session.interval || 4)
    return () => {
      cancelled = true
      if (timerId !== undefined) window.clearTimeout(timerId)
      controller.abort()
    }
  }, [open, activeOrg?.id, session?.session_id, Boolean(activeCompleted), pollError])

  const safeVerifyUrl = safeHttpsUrl(session?.verification_uri)
  const safeCompleteVerifyUrl = safeHttpsUrl(session?.verification_uri_complete) || safeVerifyUrl

  const handleCopyAndOpenMicrosoft = async () => {
    if (!session) return
    const copied = await copyToClipboard(session.user_code)
    showToast(
      copied
        ? `已复制验证码 ${session.user_code}，请在打开的微软页面粘贴并登录该租户全局管理员`
        : `请在打开的微软页面输入验证码 ${session.user_code}`,
      'info',
    )
    if (safeCompleteVerifyUrl) {
      window.open(safeCompleteVerifyUrl, '_blank', 'noopener,noreferrer')
    }
  }

  const completedCount = Object.keys(completedByOrg).length

  return (
    <Modal
      open={open}
      title="一站式云端权限与 OwnedBy 自管在线授权"
      subtitle="无需本地打开 PowerShell 或 Azure CLI，通过微软官方设备码流一次性补齐 6 项基础权限、OwnedBy 自身 Owner 绑定、User Administrator 及可选的目录角色任免权限（零管理员令牌落盘）。"
      size="lg"
      onClose={onClose}
      footer={
        <div className="w-full flex items-center justify-between gap-2">
          <div className="text-xs text-slate-500">
            {orgQueue.length > 1
              ? `本次弹窗已授权 ${completedCount} / ${orgQueue.length} 个组织`
              : activeCompleted
                ? '当前组织权限与 OwnedBy 自管已就绪'
                : '等待浏览器完成微软官方设备码确认'}
          </div>
          <div className="flex items-center gap-2">
            {activeCompleted && nextPendingOrg && (
              <Button
                size="sm"
                variant="primary"
                icon={<ChevronRight className="w-4 h-4" />}
                onClick={() => selectQueueOrg(nextPendingOrg)}
              >
                继续授权下一个：{nextPendingOrg.name}
              </Button>
            )}
            <Button
              size="sm"
              variant={activeCompleted && !nextPendingOrg ? 'primary' : 'secondary'}
              onClick={onClose}
            >
              {activeCompleted && !nextPendingOrg ? '完成并返回' : '关闭'}
            </Button>
          </div>
        </div>
      }
    >
      <div className="space-y-4">
        {orgQueue.length > 1 && (
          <div className="rounded-xl border border-slate-200 bg-surface-2/60 p-3 space-y-2">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-slate-800">
                多组织连续授权队列（同一弹窗即可一次性授权全部分租户）
              </span>
              <span className="text-slate-500 tabular-nums">
                已完成 {completedCount} / {orgQueue.length}
              </span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {orgQueue.map((item, idx) => {
                const isDone = Boolean(completedByOrg[item.id])
                const isCurrent = item.id === activeOrg?.id
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => selectQueueOrg(item)}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs transition-colors cursor-pointer ${
                      isCurrent
                        ? 'border-blue-500 bg-blue-50/80 text-blue-900 font-semibold'
                        : isDone
                          ? 'border-emerald-200 bg-emerald-50/70 text-emerald-800 hover:border-emerald-300'
                          : 'border-slate-200 bg-surface text-slate-700 hover:border-slate-300'
                    }`}
                  >
                    {isDone ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                    ) : (
                      <span className="w-4 h-4 rounded-full bg-slate-200/80 text-slate-700 text-[10.5px] inline-flex items-center justify-center font-mono shrink-0">
                        {idx + 1}
                      </span>
                    )}
                    <span className="truncate max-w-[200px]">{item.name}</span>
                  </button>
                )
              })}
            </div>
          </div>
        )}

        {activeOrg && (
          <div className="rounded-xl border border-slate-200 bg-surface p-3.5 text-xs space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-sm font-semibold text-slate-900">{activeOrg.name}</span>
                <Badge tone="neutral">{activeOrg.cloud_env === 'china' ? '世纪互联' : '国际版'}</Badge>
                {(session?.default_domain || activeOrg.default_domain) && (
                  <Badge tone="primary" className="font-mono">
                    {session?.default_domain || activeOrg.default_domain}
                  </Badge>
                )}
              </div>
              <span className="font-mono text-[11px] text-slate-500">
                AppId: {activeOrg.client_id}
              </span>
            </div>
            <div className="text-slate-600 leading-relaxed">
              本次授权将在 Microsoft Entra 云端自动核验并一次性补齐：
              <span className="font-medium text-slate-800"> ① 6 项最小 Graph 应用权限</span>、
              <span className="font-medium text-slate-800"> ② Application.ReadWrite.OwnedBy + 企业应用自身 Owner 绑定</span>
              （支持在线签发 2099 长效密钥与证书）、
              <span className="font-medium text-slate-800"> ③ User Administrator 目录角色</span>
              {includeRoleWrite && (
                <>
                  、<span className="font-semibold text-amber-800"> RoleManagement.ReadWrite.Directory</span>
                </>
              )}
              {includeAuthMethods && (
                <>
                  、<span className="font-semibold text-blue-800"> UserAuthenticationMethod.ReadWrite.All</span>
                </>
              )}
              {includeOneDriveRead && (
                <>
                  、<span className="font-semibold text-blue-800"> Files.Read.All</span>
                </>
              )}
              {includeAuditRead && (
                <>
                  、<span className="font-semibold text-blue-800"> AuditLog.Read.All</span>
                </>
              )}
              。
            </div>

            {!activeCompleted && (
              <div className="space-y-2">
                <label className="flex items-start gap-2.5 rounded-xl border border-amber-200 bg-amber-50/60 p-3 cursor-pointer hover:border-amber-300 transition-colors">
                  <Checkbox
                    className="mt-0.5"
                    checked={includeRoleWrite}
                    disabled={starting}
                    onChange={(e) => {
                      const next = e.target.checked
                      setIncludeRoleWrite(next)
                      void startDeviceSession(activeOrg.id, { roleWrite: next })
                    }}
                  />
                  <div className="space-y-0.5 leading-relaxed">
                    <div className="font-semibold text-slate-900">
                      同时授予面板内用户目录角色任免权限（<code className="font-mono">RoleManagement.ReadWrite.Directory</code>）
                    </div>
                    <div className="text-slate-600">
                      勾选后可直接在面板内为用户分配或撤销目录角色（含<strong>全局管理员</strong>，受密码+2FA双重验证保护）。
                    </div>
                  </div>
                </label>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <label className="flex items-start gap-2 rounded-xl border border-slate-200 bg-surface-2/60 p-2.5 cursor-pointer hover:border-slate-300 transition-colors">
                    <Checkbox
                      className="mt-0.5"
                      checked={includeAuthMethods}
                      disabled={starting}
                      onChange={(e) => {
                        const next = e.target.checked
                        setIncludeAuthMethods(next)
                        void startDeviceSession(activeOrg.id, { authMethods: next })
                      }}
                    />
                    <div className="min-w-0 leading-snug space-y-0.5">
                      <div className="font-semibold text-slate-800">MFA 与 TAP 通行证管理</div>
                      <div className="font-mono text-[10.5px] text-slate-500 break-all">
                        UserAuthenticationMethod.ReadWrite.All
                      </div>
                    </div>
                  </label>

                  <label className="flex items-start gap-2 rounded-xl border border-slate-200 bg-surface-2/60 p-2.5 cursor-pointer hover:border-slate-300 transition-colors">
                    <Checkbox
                      className="mt-0.5"
                      checked={includeOneDriveRead}
                      disabled={starting}
                      onChange={(e) => {
                        const next = e.target.checked
                        setIncludeOneDriveRead(next)
                        void startDeviceSession(activeOrg.id, { oneDriveRead: next })
                      }}
                    />
                    <div className="min-w-0 leading-snug space-y-0.5">
                      <div className="font-semibold text-slate-800">OneDrive 容量交接只读</div>
                      <div className="font-mono text-[10.5px] text-slate-500 break-all">Files.Read.All</div>
                    </div>
                  </label>

                  <label className="flex items-start gap-2 rounded-xl border border-slate-200 bg-surface-2/60 p-2.5 cursor-pointer hover:border-slate-300 transition-colors">
                    <Checkbox
                      className="mt-0.5"
                      checked={includeAuditRead}
                      disabled={starting}
                      onChange={(e) => {
                        const next = e.target.checked
                        setIncludeAuditRead(next)
                        void startDeviceSession(activeOrg.id, { auditRead: next })
                      }}
                    />
                    <div className="min-w-0 leading-snug space-y-0.5">
                      <div className="font-semibold text-slate-800">最近登录 IP 与风险只读</div>
                      <div className="font-mono text-[10.5px] text-slate-500 break-all">AuditLog.Read.All</div>
                    </div>
                  </label>
                </div>
              </div>
            )}
          </div>
        )}

        {activeCompleted ? (
          <div className="rounded-xl border border-emerald-200 bg-emerald-50/70 p-4 space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-sm font-semibold text-emerald-900 flex items-center gap-1.5">
                <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                「{activeCompleted.org_name}」云端权限与 OwnedBy 自管已全部就绪！
              </div>
              <Button
                size="xs"
                variant="secondary"
                icon={<RefreshCw className="w-3.5 h-3.5" />}
                onClick={() => activeOrg && void startDeviceSession(activeOrg.id)}
              >
                重新生成设备码核验
              </Button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5">
              <div className="rounded-lg border border-emerald-200 bg-surface p-2.5 space-y-0.5">
                <div className="text-[11px] text-slate-500">Graph 应用权限</div>
                <div className="font-semibold text-emerald-800">
                  {activeCompleted.newly_granted_permissions.length > 0
                    ? `新补齐 ${activeCompleted.newly_granted_permissions.length} 项`
                    : '全部已就绪'}
                </div>
              </div>
              <div className="rounded-lg border border-emerald-200 bg-surface p-2.5 space-y-0.5">
                <div className="text-[11px] text-slate-500">OwnedBy + 自身 Owner</div>
                <div className="font-semibold text-emerald-800">
                  {activeCompleted.owner_newly_added ? '已自动完成绑定' : '已绑定就绪'}
                </div>
              </div>
              <div className="rounded-lg border border-emerald-200 bg-surface p-2.5 space-y-0.5">
                <div className="text-[11px] text-slate-500">User Administrator</div>
                <div className="font-semibold text-emerald-800">
                  {activeCompleted.user_admin_assigned
                    ? activeCompleted.user_admin_newly_added
                      ? '已自动分配'
                      : '已分配就绪'
                    : '待人工核实'}
                </div>
              </div>
              <div className="rounded-lg border border-emerald-200 bg-surface p-2.5 space-y-0.5">
                <div className="text-[11px] text-slate-500">面板角色任免写权</div>
                <div className="font-semibold text-emerald-800">
                  {activeCompleted.can_manage_roles ? '已开启 (含 2FA 保护)' : '只读隔离模式'}
                </div>
              </div>
            </div>

            {activeCompleted.newly_granted_permissions.length > 0 && (
              <div className="text-emerald-900">
                本次新增授予：
                <span className="font-mono ml-1">
                  {activeCompleted.newly_granted_permissions.join(', ')}
                </span>
              </div>
            )}
            {activeCompleted.admin_upn && (
              <div className="text-slate-600">
                授权确认管理员：<span className="font-mono text-slate-800">{activeCompleted.admin_upn}</span>
                （临时委托令牌已在服务端内存即时销毁，面板已自动刷新应用长效令牌缓存）
              </div>
            )}
            {activeCompleted.user_admin_warning && (
              <Notice tone="warning">{activeCompleted.user_admin_warning}</Notice>
            )}

            {nextPendingOrg && (
              <div className="pt-1 flex items-center justify-between gap-2 border-t border-emerald-200/80">
                <span className="text-emerald-900 font-medium">
                  队列中还有待授权组织「{nextPendingOrg.name}」，可直接在当前弹窗继续完成：
                </span>
                <Button
                  size="sm"
                  variant="primary"
                  icon={<ChevronRight className="w-4 h-4" />}
                  onClick={() => selectQueueOrg(nextPendingOrg)}
                >
                  授权下一个：{nextPendingOrg.name}
                </Button>
              </div>
            )}
          </div>
        ) : starting ? (
          <DetailSkeleton />
        ) : startError || pollError ? (
          <Notice
            tone="danger"
            action={
              activeOrg ? (
                <Button
                  size="xs"
                  variant="secondary"
                  icon={<RefreshCw className="w-3.5 h-3.5" />}
                  onClick={() => void startDeviceSession(activeOrg.id)}
                >
                  重新生成验证码
                </Button>
              ) : undefined
            }
          >
            {startError || pollError}
          </Notice>
        ) : session ? (
          <div className="rounded-xl border border-blue-200 bg-blue-50/50 p-4 space-y-3.5">
            <div className="space-y-1 text-xs text-slate-700">
              <div className="font-semibold text-slate-900">
                请使用「{activeOrg?.name}」的【全局管理员 (Global Administrator)】账号在浏览器完成确认
              </div>
              <p className="text-slate-600 leading-relaxed">
                若当前浏览器已登录其他微软租户账号，建议右键复制下方链接在<strong>无痕/隐私窗口</strong>中打开，输入验证码并点击「接受 / Accept」，本窗口将自动感应并完成全部配置：
              </p>
            </div>

            <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 rounded-xl border border-slate-200 bg-surface p-3.5">
              <div className="space-y-1 min-w-0">
                <div className="text-[11px] text-slate-500">微软官方一次性设备验证码（点击右侧按钮自动复制并跳转）</div>
                <div className="flex items-center gap-2 min-w-0">
                  <span className="font-mono text-2xl font-bold tracking-[0.18em] text-slate-900 select-all break-all">
                    {session.user_code}
                  </span>
                  <CopyButton value={session.user_code} label="复制设备验证码" />
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  size="sm"
                  variant="primary"
                  disabled={!safeCompleteVerifyUrl}
                  icon={<ExternalLink className="w-4 h-4" />}
                  onClick={() => void handleCopyAndOpenMicrosoft()}
                >
                  复制验证码并打开微软授权页
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  icon={<RefreshCw className="w-3.5 h-3.5" />}
                  title="换一个新验证码"
                  onClick={() => activeOrg && void startDeviceSession(activeOrg.id)}
                >
                  换码
                </Button>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600">
              <div className="flex items-center gap-2 min-w-0">
                <span className="inline-block w-2 h-2 rounded-full bg-blue-600 animate-pulse shrink-0" />
                <span className="break-all">
                  正在等待微软浏览器页面确认授权…
                  {safeVerifyUrl && (
                    <>
                      （授权页地址：
                      <a
                        href={safeVerifyUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="font-mono text-blue-600 hover:underline ml-1"
                      >
                        {safeVerifyUrl}
                      </a>
                      ）
                    </>
                  )}
                </span>
              </div>
              <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                有效倒计时 {formatCountdownMmSs(secondsLeft)}
              </span>
            </div>
          </div>
        ) : null}
      </div>
    </Modal>
  )
}

export function OrgCredentialModal({
  open,
  org,
  onOpenDeviceAuth,
  latestAuthorized,
  onClose,
}: {
  open: boolean
  org: Organization | null
  onOpenDeviceAuth?: (org: Organization) => void
  latestAuthorized?: CompletedDeviceCodeAuth | null
  onClose: () => void
}) {
  const { user } = useAuth()
  const { mergeOrgStatus, refreshOrgs } = useOrg()
  const { showToast } = useToast()

  const [inventory, setInventory] = useState<OrgAppCredentialsInventory | null>(null)
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [showEnableGuide, setShowEnableGuide] = useState(false)
  const [localDeviceAuthOpen, setLocalDeviceAuthOpen] = useState(false)

  const [credType, setCredType] = useState<OrgAuthType>('secret')
  const [lifetimePreset, setLifetimePreset] = useState<CredentialLifetimePreset>('2099')
  const [customEndDate, setCustomEndDate] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [autoApply, setAutoApply] = useState(true)
  const [autoFallbackPolicy, setAutoFallbackPolicy] = useState(true)
  const [pruneExpired, setPruneExpired] = useState(false)
  const [revealSecretOnce, setRevealSecretOnce] = useState(false)
  const [password, setPassword] = useState('')
  const [totpCode, setTotpCode] = useState('')

  const [issuing, setIssuing] = useState(false)
  const [issuedResult, setIssuedResult] = useState<IssuedAppCredentialResult | null>(null)
  const [deletingTarget, setDeletingTarget] = useState<{
    type: OrgAuthType
    keyId: string
    label: string
  } | null>(null)
  const [deleting, setDeleting] = useState(false)

  const loadInventory = async (targetOrgId: string, forceRefresh = false) => {
    setLoading(true)
    setLoadError(null)
    try {
      const data = await api.listOrgAppCredentials(targetOrgId, forceRefresh)
      setInventory(data)
    } catch (err: any) {
      setLoadError(err.message || '读取云端凭证列表失败')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    if (!open || !org) return
    setInventory(null)
    setLoadError(null)
    setShowEnableGuide(false)
    setLocalDeviceAuthOpen(false)
    setCredType(org.auth_type === 'certificate' ? 'certificate' : 'secret')
    setLifetimePreset('2099')
    setCustomEndDate('')
    setDisplayName('')
    setAutoApply(true)
    setAutoFallbackPolicy(true)
    setPruneExpired(false)
    setRevealSecretOnce(false)
    setPassword('')
    setTotpCode('')
    setIssuedResult(null)
    setDeletingTarget(null)
    void loadInventory(org.id)
  }, [open, org?.id])

  useEffect(() => {
    if (open && org && latestAuthorized && latestAuthorized.org_id === org.id) {
      setInventory(latestAuthorized.inventory)
      setLoadError(null)
    }
  }, [open, org?.id, latestAuthorized])

  const triggerDeviceAuth = () => {
    if (!org) return
    if (onOpenDeviceAuth) {
      onOpenDeviceAuth(org)
    } else {
      setLocalDeviceAuthOpen(true)
    }
  }

  const handleIssue = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!org || issuing) return
    if (lifetimePreset === 'custom' && !customEndDate.trim()) {
      showToast('请选择自定义到期日期', 'warning')
      return
    }
    if (credType === 'secret' && revealSecretOnce && !password.trim()) {
      showToast('单次查看新密钥明文需输入当前管理员密码', 'warning')
      return
    }
    setIssuing(true)
    setIssuedResult(null)
    try {
      const res = await api.issueOrgAppCredential(org.id, {
        credential_type: credType,
        lifetime_preset: lifetimePreset,
        ...(lifetimePreset === 'custom' ? { custom_end_date: customEndDate.trim() } : {}),
        ...(displayName.trim() ? { display_name: displayName.trim() } : {}),
        auto_apply: autoApply,
        auto_fallback_policy: autoFallbackPolicy,
        prune_expired: pruneExpired,
        reveal_secret_once: credType === 'secret' ? revealSecretOnce : false,
        ...(credType === 'secret' && revealSecretOnce
          ? {
              password,
              ...(user?.totp_enabled ? { totp_code: totpCode.trim() } : {}),
            }
          : {}),
      })
      setIssuedResult(res)
      setInventory(res.inventory)
      setPassword('')
      setTotpCode('')
      setDisplayName('')
      if (res.organization) {
        mergeOrgStatus(res.organization)
      }
      invalidate(`summary:${org.id}`)
      invalidate('overview:', true)
      invalidate('dashboard:')
      await refreshOrgs()
      showToast(
        res.policy_fallback_applied
          ? `已按租户策略上限自动降级签发（有效期至 ${formatDateOnly(res.effective_end_date_time)}）`
          : `已成功签发长效${credType === 'certificate' ? ' X.509 证书' : '客户端密钥'}（至 ${formatDateOnly(res.effective_end_date_time)}）`,
        res.policy_fallback_applied ? 'warning' : 'success',
      )
    } catch (err: any) {
      showToast(err.message || '签发云端凭证失败', 'error')
    } finally {
      setIssuing(false)
    }
  }

  const handleConfirmDelete = async () => {
    if (!org || !deletingTarget || deleting) return
    setDeleting(true)
    try {
      const updated = await api.deleteOrgAppCredential(org.id, deletingTarget.type, deletingTarget.keyId)
      setInventory(updated)
      setDeletingTarget(null)
      invalidate('overview:', true)
      invalidate('dashboard:')
      showToast('已从 Entra 云端移除该旧凭证', 'success')
    } catch (err: any) {
      showToast(err.message || '移除云端凭证失败', 'error')
    } finally {
      setDeleting(false)
    }
  }

  const renderRemainingBadge = (days: number | null, isExpired: boolean) => {
    if (isExpired) return <Badge tone="danger">已过期</Badge>
    if (days === null) return null
    if (days <= 30) return <Badge tone="warning">剩 {days} 天</Badge>
    if (days >= 3650) return <Badge tone="success">长效 ({Math.floor(days / 365)} 年)</Badge>
    return <Badge tone="neutral">剩 {days} 天</Badge>
  }

  return (
    <>
      <Modal
        open={open}
        title={org ? `${org.name} · 云端长效凭证与无损轮换` : '云端长效凭证与无损轮换'}
        subtitle="突破 Entra 网页端 24 个月限制，通过 Microsoft Graph API 签发 2099 长效密钥或 X.509 证书（MultiFernet 加密存储，常规界面永不回显明文）。"
        size="lg"
        busy={issuing || deleting}
        onClose={() => !issuing && !deleting && onClose()}
        footer={
          <div className="w-full flex items-center justify-between gap-2">
            <Button
              size="sm"
              variant="secondary"
              loading={loading}
              disabled={!org || issuing || deleting}
              icon={<RefreshCw className="w-3.5 h-3.5" />}
              onClick={() => org && void loadInventory(org.id, true)}
            >
              刷新云端凭证
            </Button>
            <Button size="sm" variant="primary" disabled={issuing || deleting} onClick={onClose}>
              关闭
            </Button>
          </div>
        }
      >
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-3.5 text-xs text-slate-600 leading-relaxed space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-slate-800">Microsoft Graph 长效凭证机制与策略自适应</span>
              {inventory && (
                <Badge
                  tone={
                    inventory.can_manage_credentials
                      ? 'success'
                      : inventory.write_permission_mode === 'missing_owner'
                        ? 'warning'
                        : 'neutral'
                  }
                >
                  {inventory.write_permission_mode === 'owned_by'
                    ? 'OwnedBy 最小自管已就绪'
                    : inventory.write_permission_mode === 'tenant_wide'
                      ? '应用写权已就绪'
                      : inventory.write_permission_mode === 'missing_owner'
                        ? '已授权 OwnedBy · 待绑定 Owner'
                        : '只读盘点模式（未启用 OwnedBy 自管）'}
                </Badge>
              )}
            </div>
            <p>
              Microsoft Entra 管理中心网页端创建密钥最长仅支持 24 个月。本功能通过 Graph API{' '}
              <code className="font-mono">POST /v1.0/applications/&#123;objectId&#125;/addPassword</code> 或{' '}
              <code className="font-mono">keyCredentials</code> 传入自定义 <code className="font-mono">endDateTime</code>
              （如 <code className="font-mono">2099-12-31T23:59:59Z</code>）；若目标租户受{' '}
              <code className="font-mono">appManagementPolicy</code> 策略约束，系统将自动降级至该租户允许的最长有效期并完成无损热切换。
            </p>
          </div>

          {loading && !inventory ? (
            <DetailSkeleton />
          ) : loadError ? (
            <Notice
              tone="danger"
              action={
                org ? (
                  <Button size="xs" variant="secondary" onClick={() => void loadInventory(org.id, true)}>
                    重试
                  </Button>
                ) : undefined
              }
            >
              {loadError}
            </Notice>
          ) : inventory ? (
            <>
              {!inventory.can_manage_credentials && (
                <div className="rounded-xl border border-amber-200 bg-amber-50/70 p-3.5 text-xs space-y-2.5">
                  <div className="flex flex-wrap items-start justify-between gap-2.5">
                    <div className="space-y-1 text-amber-900 flex-1 min-w-[240px]">
                      <div className="font-semibold flex items-center gap-1.5">
                        <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0" />
                        当前应用尚未开启云端凭证自管写权（仍可实时盘点下方现有密钥与证书）
                      </div>
                      <p className="text-amber-800 leading-relaxed">
                        为保障多全局隔离安全，面板不要求全租户高权 <code className="font-mono">Application.ReadWrite.All</code>，
                        仅需授予最小自管权限 <code className="font-mono">Application.ReadWrite.OwnedBy</code> 并将该企业应用设为自身
                        Owner。点击右侧「在线设备码一键授权」即可在网页弹窗内一次性补齐全部组织权限与自管绑定。
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                      <Button
                        size="xs"
                        variant="primary"
                        icon={<ShieldCheck className="w-3.5 h-3.5" />}
                        onClick={triggerDeviceAuth}
                      >
                        在线设备码一键授权
                      </Button>
                      <Button
                        size="xs"
                        variant="secondary"
                        icon={<Terminal className="w-3.5 h-3.5" />}
                        onClick={() => setShowEnableGuide((v) => !v)}
                      >
                        {showEnableGuide ? '收起命令' : 'PowerShell 命令'}
                      </Button>
                    </div>
                  </div>
                  {showEnableGuide && (
                    <div className="code-terminal rounded-lg p-3 space-y-2">
                      <div className="flex items-center justify-between gap-2 text-[11px] code-terminal-muted">
                        <span>Windows PowerShell（设备码浏览器登录，自动补齐最小权限与 OwnedBy + Owner）</span>
                        <CopyButton
                          value={buildOwnedByBootstrapSnippet(inventory)}
                          label="复制命令"
                          className="text-[#94a3b8] hover:text-white hover:bg-white/10"
                        />
                      </div>
                      <pre className="font-mono text-[11px] leading-relaxed overflow-x-auto whitespace-pre-wrap break-all">
                        {buildOwnedByBootstrapSnippet(inventory)}
                      </pre>
                    </div>
                  )}
                </div>
              )}

              {/* Issuance & Rotation Form */}
              <form
                onSubmit={handleIssue}
                className="rounded-xl border border-slate-200 bg-white p-4 space-y-3.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-sm font-semibold text-slate-900 flex items-center gap-1.5">
                    <KeyRound className="w-4 h-4 text-blue-600" />
                    在线签发长效凭证与热轮换
                  </div>
                  <span className="text-xs text-slate-500 font-mono">
                    当前面板认证：{inventory.current_auth_type === 'certificate' ? 'X.509 证书' : '客户端密钥'}
                  </span>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {(
                    [
                      {
                        key: 'secret',
                        title: '客户端密钥 (Graph addPassword)',
                        sub: 'POST /applications/{id}/addPassword',
                      },
                      {
                        key: 'certificate',
                        title: 'X.509 证书（推荐 · 零明文密钥）',
                        sub: 'RSA-2048 自签名公钥自动上传绑定',
                      },
                    ] as const
                  ).map((opt) => {
                    const active = credType === opt.key
                    return (
                      <button
                        key={opt.key}
                        type="button"
                        disabled={issuing}
                        onClick={() => {
                          setCredType(opt.key)
                          if (opt.key !== 'secret') setRevealSecretOnce(false)
                        }}
                        className={`px-3 py-2 rounded-xl border text-left transition-colors cursor-pointer ${
                          active
                            ? 'border-blue-500 bg-blue-50/60 text-blue-900'
                            : 'border-slate-200 hover:border-slate-300 text-slate-700'
                        }`}
                      >
                        <div className="text-xs font-semibold">{opt.title}</div>
                        <div className="text-[11px] text-slate-500 font-mono">{opt.sub}</div>
                      </button>
                    )
                  })}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <Field label="目标到期时间 (endDateTime)" required>
                    <Select
                      value={lifetimePreset}
                      disabled={issuing}
                      onChange={(e) => setLifetimePreset(e.target.value as CredentialLifetimePreset)}
                    >
                      <option value="2099">2099-12-31T23:59:59Z（超长效 · 推荐）</option>
                      <option value="2299">2299-12-31T23:59:59Z（极长效上限）</option>
                      <option value="10y">10 年有效期</option>
                      <option value="5y">5 年有效期</option>
                      <option value="3y">3 年有效期</option>
                      <option value="2y">2 年 / 729 天（兼容严格策略租户）</option>
                      <option value="1y">1 年有效期</option>
                      <option value="custom">自定义到期日期…</option>
                    </Select>
                  </Field>

                  {lifetimePreset === 'custom' ? (
                    <Field label="自定义到期日 (UTC 23:59:59Z)" required>
                      <Input
                        type="date"
                        disabled={issuing}
                        value={customEndDate}
                        onChange={(e) => setCustomEndDate(e.target.value)}
                        required
                      />
                    </Field>
                  ) : (
                    <Field label="凭证显示名称（选填）">
                      <Input
                        disabled={issuing}
                        value={displayName}
                        maxLength={60}
                        placeholder="留空自动生成，如 O365Mgr-20261230"
                        onChange={(e) => setDisplayName(e.target.value)}
                      />
                    </Field>
                  )}
                </div>

                <div className="space-y-2 pt-0.5">
                  <Checkbox
                    checked={autoApply}
                    disabled={issuing}
                    onChange={(e) => setAutoApply(e.target.checked)}
                    label="签发并实测 OAuth2 令牌连通后，自动加密切换为当前面板活跃凭证（零停机热轮换）"
                  />
                  <Checkbox
                    checked={autoFallbackPolicy}
                    disabled={issuing}
                    onChange={(e) => setAutoFallbackPolicy(e.target.checked)}
                    label="遇租户 appManagementPolicy 寿命上限拦截时，自动降级至该租户允许的最长有效期"
                  />
                  <Checkbox
                    checked={pruneExpired}
                    disabled={issuing}
                    onChange={(e) => setPruneExpired(e.target.checked)}
                    label="同步清理 Entra 云端已过期的历史旧凭证"
                  />
                  {credType === 'secret' && (
                    <Checkbox
                      checked={revealSecretOnce}
                      disabled={issuing}
                      onChange={(e) => setRevealSecretOnce(e.target.checked)}
                      label={`签发后单次显示密钥明文（仅用于外部灾备记录，需验证管理员密码${user?.totp_enabled ? '与 2FA 动态口令' : ''}）`}
                    />
                  )}
                </div>

                {credType === 'secret' && revealSecretOnce && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 rounded-lg bg-amber-50/60 border border-amber-200 p-3">
                    <Field label="当前管理员密码" required>
                      <Input
                        type="password"
                        autoComplete="current-password"
                        disabled={issuing}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder="输入当前管理员密码"
                        required
                      />
                    </Field>
                    {user?.totp_enabled && (
                      <Field label="6 位两步验证动态口令" required>
                        <Input
                          inputMode="numeric"
                          autoComplete="one-time-code"
                          maxLength={6}
                          disabled={issuing}
                          value={totpCode}
                          onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                          placeholder="000000"
                          className="font-mono tracking-[0.2em]"
                          required
                        />
                      </Field>
                    )}
                  </div>
                )}

                <div className="flex items-center justify-end gap-2 pt-1">
                  <Button
                    type="submit"
                    size="sm"
                    variant="primary"
                    loading={issuing}
                    disabled={
                      credType === 'secret' &&
                      revealSecretOnce &&
                      (!password.trim() || Boolean(user?.totp_enabled && totpCode.trim().length < 6))
                    }
                    icon={<KeyRound className="w-3.5 h-3.5" />}
                  >
                    {issuing
                      ? '正在向 Microsoft Graph 签发并验证…'
                      : autoApply
                        ? `一键签发并热切换${credType === 'certificate' ? '长效证书' : '长效密钥'}`
                        : `仅在云端签发${credType === 'certificate' ? '长效证书' : '长效密钥'}`}
                  </Button>
                </div>
              </form>

              {issuedResult && (
                <div className="rounded-xl border border-emerald-200 bg-emerald-50/60 p-3.5 text-xs space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="font-semibold text-emerald-900 flex items-center gap-1.5">
                      <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                      已成功签发「{issuedResult.display_name}」· 实际到期时间：
                      <span className="font-mono">{issuedResult.effective_end_date_time}</span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      {issuedResult.token_verified && <Badge tone="success">STS 令牌实测通过</Badge>}
                      {issuedResult.auto_applied && <Badge tone="primary">已加密切换至本面板</Badge>}
                    </div>
                  </div>
                  {issuedResult.policy_fallback_applied && (
                    <p className="text-amber-800 bg-amber-50 border border-amber-200 rounded-lg px-2.5 py-1.5">
                      提示：该租户启用了 <code className="font-mono">appManagementPolicy</code> 凭证寿命上限（原始请求{' '}
                      <code className="font-mono">{issuedResult.requested_end_date_time}</code> 被策略拦截），系统已自动回退并签发该租户策略允许的最长有效期。
                    </p>
                  )}
                  {issuedResult.secret_text_once && (
                    <div className="bg-white border border-amber-300 rounded-lg p-2.5 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-amber-900">
                          单次明文密钥（关闭弹窗后永不再回显，请妥善加密保管）：
                        </span>
                        <CopyButton value={issuedResult.secret_text_once} label="复制密钥" />
                      </div>
                      <div className="font-mono text-[11.5px] text-slate-900 break-all select-all">
                        {issuedResult.secret_text_once}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Live Entra Credentials Inventory */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="border border-slate-200 rounded-xl overflow-hidden bg-surface">
                  <div className="px-3 py-2 bg-surface-2/60 border-b border-slate-200 flex items-center justify-between text-xs font-semibold text-slate-700">
                    <span>X.509 公钥证书 ({inventory.certificates.length})</span>
                    {org && inventory.current_auth_type === 'certificate' && org.has_certificate && (
                      <button
                        type="button"
                        onClick={() =>
                          api
                            .downloadOrgCertificate(org.id, `${org.name}.cer`)
                            .catch((e) => showToast(e.message || '下载失败', 'error'))
                        }
                        className="text-blue-600 hover:underline font-normal cursor-pointer"
                      >
                        下载当前 .cer
                      </button>
                    )}
                  </div>
                  {inventory.certificates.length === 0 ? (
                    <div className="py-6 text-center text-xs text-slate-400">云端暂无 X.509 公钥证书</div>
                  ) : (
                    <div className="divide-y divide-slate-200/70 text-xs">
                      {inventory.certificates.map((c) => (
                        <div key={c.key_id} className="p-2.5 flex items-start justify-between gap-2">
                          <div className="min-w-0 space-y-0.5">
                            <div className="flex items-center gap-1.5 flex-wrap">
                              <span className="font-medium text-slate-800 truncate">{c.display_name}</span>
                              {c.is_active_in_panel && <Badge tone="primary">当前面板使用中</Badge>}
                              {renderRemainingBadge(c.days_remaining, c.is_expired)}
                            </div>
                            {c.thumbprint && (
                              <div className="font-mono text-[11px] text-slate-500 truncate" title={c.thumbprint}>
                                指纹: {c.thumbprint.slice(0, 16)}…
                              </div>
                            )}
                            <div className="text-[11px] text-slate-400 tabular-nums">
                              到期: {c.end_date_time ? formatDateOnly(c.end_date_time) : '未知'}
                            </div>
                          </div>
                          {inventory.can_manage_credentials && !c.is_active_in_panel && (
                            <IconButton
                              size="sm"
                              variant="danger-soft"
                              disabled={issuing || deleting}
                              label={`从 Entra 移除旧证书 ${c.display_name}`}
                              onClick={() =>
                                setDeletingTarget({
                                  type: 'certificate',
                                  keyId: c.key_id,
                                  label: `证书「${c.display_name}」`,
                                })
                              }
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </IconButton>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="border border-slate-200 rounded-xl overflow-hidden bg-surface">
                  <div className="px-3 py-2 bg-surface-2/60 border-b border-slate-200 flex items-center justify-between text-xs font-semibold text-slate-700">
                    <span>客户端密钥 Client Secrets ({inventory.secrets.length})</span>
                    <span className="text-[11px] font-normal text-slate-400">仅显示掩码前缀</span>
                  </div>
                  {inventory.secrets.length === 0 ? (
                    <div className="py-6 text-center text-xs text-slate-400">云端暂无客户端密钥（纯证书零密钥更安全）</div>
                  ) : (
                    <div className="divide-y divide-slate-200/70 text-xs">
                      {inventory.secrets.map((s) => (
                        <div key={s.key_id} className="p-2.5 flex items-start justify-between gap-2">
                          <div className="min-w-0 space-y-0.5">
                            <div className="flex items-center gap-1.5 flex-wrap">
                              <span className="font-medium text-slate-800 truncate">{s.display_name}</span>
                              {s.is_active_in_panel && <Badge tone="primary">当前面板使用中</Badge>}
                              {renderRemainingBadge(s.days_remaining, s.is_expired)}
                            </div>
                            <div className="font-mono text-[11px] text-slate-500 truncate">
                              掩码: {s.hint ? `${s.hint}••••••••` : '••••••••'} · ID: {s.key_id.slice(0, 8)}
                            </div>
                            <div className="text-[11px] text-slate-400 tabular-nums">
                              到期: {s.end_date_time ? formatDateOnly(s.end_date_time) : '未知'}
                            </div>
                          </div>
                          {inventory.can_manage_credentials && !s.is_active_in_panel && (
                            <IconButton
                              size="sm"
                              variant="danger-soft"
                              disabled={issuing || deleting}
                              label={`从 Entra 移除旧密钥 ${s.display_name}`}
                              onClick={() =>
                                setDeletingTarget({
                                  type: 'secret',
                                  keyId: s.key_id,
                                  label: `密钥「${s.display_name}」`,
                                })
                              }
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </IconButton>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </>
          ) : null}
        </div>
      </Modal>

      <ConfirmDialog
        open={Boolean(deletingTarget)}
        title="移除云端旧凭证"
        message={
          <>
            确定从 Microsoft Entra 应用注册中永久移除 <strong>{deletingTarget?.label}</strong> 吗？请确保没有其他外部程序仍在使用该旧凭证。
          </>
        }
        confirmText="确认移除"
        danger
        loading={deleting}
        onConfirm={handleConfirmDelete}
        onCancel={() => setDeletingTarget(null)}
      />

      {!onOpenDeviceAuth && (
        <OrgDeviceAuthModal
          open={localDeviceAuthOpen}
          initialOrg={org}
          onAuthorized={(res) => {
            if (org && res.org_id === org.id) {
              setInventory(res.inventory)
            }
          }}
          onClose={() => setLocalDeviceAuthOpen(false)}
        />
      )}
    </>
  )
}

