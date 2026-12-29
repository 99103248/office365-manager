import React, { useEffect, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import {
  AlertTriangle,
  BarChart3,
  Building2,
  CheckCircle2,
  Download,
  Edit3,
  Eye,
  EyeOff,
  FileDown,
  KeyRound,
  MoreHorizontal,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
  Upload,
  Users,
  XCircle,
} from 'lucide-react'
import { api, downloadFile } from '../api/client'
import type { Organization, OrgPermissionCheckResult, TenantSummary, TestCredentialsResult } from '../api/types'
import { CollapsibleSection } from '../components/CollapsibleSection'
import { useToast } from '../components/Toast'
import { useAuth } from '../context/AuthContext'
import { useOrg } from '../context/OrgContext'
import { OrgMark } from '../components/OrgMark'
import { invalidate, getQueryData, setQueryData, prefetchQuery, useQuery } from '../lib/query'
import {
  Badge,
  Button,
  Card,
  Checkbox,
  ConfirmDialog,
  CopyButton,
  DetailSkeleton,
  Drawer,
  EmptyState,
  Field,
  IconButton,
  Input,
  Menu,
  Modal,
  Notice,
  PageHeader,
  ProgressBar,
  Select,
  StatusDot,
  Textarea,
  TableSkeleton,
} from '../ui'
import { formatDateOnly, formatRelativeTime, formatSeatSummary, isFreeOrViralSku, isUnlimitedSkuCap } from '../utils/format'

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
  cert_validity_days: number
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
  cert_validity_days: 365,
  secret_expires_at: '',
  notes: '',
}

const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const DOMAIN_RE = /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i

// Gentle concurrent uncached /summary Graph probes (safe for Dev / EDU multi-tenant tables)
const SUMMARY_CONCURRENCY = 2
let activeSummaryLoads = 0
const summaryQueue: Array<() => void> = []

async function runThrottledSummary<T>(fn: () => Promise<T>): Promise<T> {
  if (activeSummaryLoads >= SUMMARY_CONCURRENCY) {
    await new Promise<void>((resolve) => summaryQueue.push(resolve))
  }
  activeSummaryLoads += 1
  try {
    return await fn()
  } finally {
    activeSummaryLoads = Math.max(0, activeSummaryLoads - 1)
    const next = summaryQueue.shift()
    if (next) next()
  }
}

function OrgScaleCell({ org, mode }: { org: Organization; mode: 'full' | 'inline' }) {
  const { data } = useQuery<TenantSummary>(
    `summary:${org.id}`,
    () => runThrottledSummary(() => api.getOrgSummary(org.id, false)),
    { staleTime: 120_000 },
  )
  const totalUsers = data ? data.total_users : (org.cached_total_users ?? null)
  if (!data && (totalUsers === null || totalUsers === undefined)) {
    return <span className="text-xs text-slate-400">—</span>
  }
  const dom = data?.verified_domains?.find((d) => d.is_default)?.id || data?.verified_domains?.[0]?.id
  if (mode === 'inline') {
    return (
      <span className="truncate min-w-0">
        {totalUsers ?? '—'} 用户{dom ? ` · ${dom}` : ''}
      </span>
    )
  }
  return (
    <div className="leading-tight">
      <div className="text-xs font-medium text-slate-800 tabular-nums">
        {totalUsers ?? '—'} 用户
        {data && data.global_admin_count !== null && (
          <span className="text-slate-400 font-normal ml-1.5">· {data.global_admin_count} 管理员</span>
        )}
      </div>
      {dom && <div className="text-[12.5px] font-mono text-slate-500 truncate max-w-[280px] mt-0.5">{dom}</div>}
    </div>
  )
}

function OrgAlertPill({ org }: { org: Organization }) {
  const { data } = useQuery<TenantSummary>(
    `summary:${org.id}`,
    () => runThrottledSummary(() => api.getOrgSummary(org.id, false)),
    { staleTime: 120_000 },
  )
  const count = data ? data.alerts_count : (org.cached_alerts_count ?? 0)
  if (!count) return null
  return (
    <Badge tone="warning">
      <AlertTriangle className="w-3 h-3" />
      {count} 预警
    </Badge>
  )
}

export function OrganizationsPage() {
  const { user } = useAuth()
  const { orgs, loading: orgLoading, setActiveOrgId, refreshOrgs } = useOrg()
  const { showToast } = useToast()
  const navigate = useNavigate()
  const location = useLocation()
  const fileRef = useRef<HTMLInputElement>(null)

  const [testingId, setTestingId] = useState<string | null>(null)
  const [testingAll, setTestingAll] = useState(false)
  const [permMap, setPermMap] = useState<Record<string, OrgPermissionCheckResult>>({})
  const [permModalOpen, setPermModalOpen] = useState(false)
  const [permModalResults, setPermModalResults] = useState<OrgPermissionCheckResult[]>([])
  const [permModalTitle, setPermModalTitle] = useState('连接与权限检测结果')
  const [query, setQuery] = useState('')

  // Add / Edit Modal
  const [modalOpen, setModalOpen] = useState(false)
  const [editingOrg, setEditingOrg] = useState<Organization | null>(null)
  const [form, setForm] = useState<OrgFormState>(EMPTY_FORM)
  const [formErrors, setFormErrors] = useState<Partial<Record<keyof OrgFormState, string>>>({})
  const [saving, setSaving] = useState(false)
  const [testAfter, setTestAfter] = useState(true)
  const [credTesting, setCredTesting] = useState(false)
  const [certGenerating, setCertGenerating] = useState(false)
  const [showManualPem, setShowManualPem] = useState(false)
  const [credResult, setCredResult] = useState<TestCredentialsResult | null>(null)
  const [showSecret, setShowSecret] = useState(false)

  // Import modal
  const [importOpen, setImportOpen] = useState(false)
  const [dragging, setDragging] = useState(false)
  const [importFile, setImportFile] = useState<File | null>(null)
  const [importing, setImporting] = useState(false)
  const [importResult, setImportResult] = useState<{ added: number; errors: string[] } | null>(null)

  // Export modal
  const [exportOpen, setExportOpen] = useState(false)
  const [exportFmt, setExportFmt] = useState<'csv' | 'json'>('csv')
  const [exportIncludeSecrets, setExportIncludeSecrets] = useState(false)
  const [exportPassword, setExportPassword] = useState('')
  const [exportTotp, setExportTotp] = useState('')
  const [exporting, setExporting] = useState(false)

  // Delete confirm
  const [deletingOrg, setDeletingOrg] = useState<Organization | null>(null)
  const [deleting, setDeleting] = useState(false)

  // Summary drawer
  const [summaryOpen, setSummaryOpen] = useState(false)
  const [summaryOrg, setSummaryOrg] = useState<Organization | null>(null)
  const [summaryLoading, setSummaryLoading] = useState(false)
  const [summaryData, setSummaryData] = useState<TenantSummary | null>(null)
  const summarySeq = useRef(0)

  const openExportModal = (fmt: 'csv' | 'json') => {
    setExportFmt(fmt)
    setExportIncludeSecrets(false)
    setExportPassword('')
    setExportTotp('')
    setExportOpen(true)
  }

  const handleExportSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (exporting) return
    if (exportIncludeSecrets && !exportPassword.trim()) {
      showToast('请输入当前管理员密码以导出应用密钥', 'warning')
      return
    }
    setExporting(true)
    try {
      await api.exportOrgs({
        fmt: exportFmt,
        include_secrets: exportIncludeSecrets,
        ...(exportIncludeSecrets
          ? {
              password: exportPassword,
              ...(user?.totp_enabled ? { totp_code: exportTotp.trim() } : {}),
            }
          : {}),
      })
      showToast(
        exportIncludeSecrets ? '已导出含密钥的完整迁移备份，请妥善保管' : '已导出脱敏组织清单',
        'success',
      )
      setExportOpen(false)
      setExportPassword('')
      setExportTotp('')
    } catch (err: any) {
      showToast(err.message || '导出失败', 'error')
    } finally {
      setExporting(false)
    }
  }

  const openAdd = () => {
    setEditingOrg(null)
    setForm(EMPTY_FORM)
    setFormErrors({})
    setCredResult(null)
    setShowSecret(false)
    setShowManualPem(false)
    setModalOpen(true)
  }

  const openEdit = (org: Organization) => {
    setEditingOrg(org)
    setForm({
      name: org.name,
      cloud_env: org.cloud_env,
      tenant_id: org.tenant_id,
      client_id: org.client_id,
      auth_type: org.auth_type === 'certificate' ? 'certificate' : 'secret',
      client_secret: '',
      cert_pem: '',
      cert_private_key: '',
      cert_thumbprint: org.cert_thumbprint || '',
      cert_validity_days: 365,
      secret_expires_at: org.secret_expires_at ? org.secret_expires_at.slice(0, 10) : '',
      notes: org.notes || '',
    })
    setFormErrors({})
    setCredResult(null)
    setShowSecret(false)
    setShowManualPem(false)
    setModalOpen(true)
  }

  useEffect(() => {
    const qs = new URLSearchParams(location.search)
    const sumId = qs.get('summary')
    if (qs.has('add')) openAdd()
    if (qs.has('import')) {
      setImportResult(null)
      setImportOpen(true)
    }
    if (sumId) {
      const target = orgs.find((o) => o.id === sumId)
      if (target) void openSummary(target)
      else return
    }
    if (qs.has('add') || qs.has('import') || sumId) navigate('/orgs', { replace: true })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.search, orgs])

  const handleGenerateCertificate = async () => {
    if (certGenerating || saving || credTesting) return
    setCertGenerating(true)
    setCredResult(null)
    try {
      const cn = form.name.trim() ? `O365Manager-${form.name.trim()}` : 'Office365-Manager'
      const bundle = await api.generateOrgCertificate(cn, form.cert_validity_days || 365)
      setForm((prev) => ({
        ...prev,
        auth_type: 'certificate',
        cert_pem: bundle.cert_pem,
        cert_private_key: bundle.private_key_pem,
        cert_thumbprint: bundle.thumbprint,
        secret_expires_at: bundle.expires_at ? bundle.expires_at.slice(0, 10) : prev.secret_expires_at,
      }))
      setFormErrors((prev) => ({ ...prev, cert_pem: undefined, cert_private_key: undefined }))
      showToast('已生成 RSA-2048 证书，请下载 .cer 公钥并上传至微软 Entra 应用注册', 'success')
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
    setFormErrors(errs)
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
    setSaving(true)
    try {
      if (editingOrg) {
        const body: Record<string, any> = {
          name: form.name.trim(),
          cloud_env: form.cloud_env,
          tenant_id: form.tenant_id.trim(),
          client_id: form.client_id.trim(),
          auth_type: form.auth_type,
          notes: form.notes,
          secret_expires_at: form.secret_expires_at.trim(),
        }
        if (form.auth_type === 'certificate') {
          if (form.cert_pem.trim()) body.cert_pem = form.cert_pem.trim()
          if (form.cert_private_key.trim()) body.cert_private_key = form.cert_private_key.trim()
        } else if (form.client_secret.trim()) {
          body.client_secret = form.client_secret.trim()
        }
        await api.updateOrg(editingOrg.id, body)
        for (const key of ['summary', 'meta', 'users', 'recycle']) invalidate(`${key}:${editingOrg.id}`, true)
        showToast('已更新', 'success')
      } else {
        const created = await api.createOrg({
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
        })
        setActiveOrgId(created.id)
        showToast('已添加组织', 'success')
        if (testAfter) void handleTest(created)
      }
      setModalOpen(false)
      invalidate('dashboard:')
      await refreshOrgs()
    } catch (err: any) {
      showToast(err.message || '保存失败', 'error')
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async () => {
    if (!deletingOrg) return
    setDeleting(true)
    try {
      await api.deleteOrg(deletingOrg.id)
      for (const key of ['summary', 'meta', 'users', 'recycle']) invalidate(`${key}:${deletingOrg.id}`, true)
      invalidate('dashboard:')
      showToast('已移除组织', 'success')
      setDeletingOrg(null)
      await refreshOrgs()
    } catch (err: any) {
      showToast(err.message || '移除失败', 'error')
    } finally {
      setDeleting(false)
    }
  }

  const handleTest = async (org: Organization) => {
    setTestingId(org.id)
    try {
      const updated = await api.testOrg(org.id)
      if (updated.api_status === 'ok') {
        showToast(`${org.name} 正常 (${updated.api_latency_ms}ms)`, 'success')
      } else {
        showToast(`${org.name} 异常：${updated.api_last_error}`, 'error')
      }
      if (org.api_status !== updated.api_status) {
        invalidate('dashboard:')
        invalidate(`summary:${org.id}`)
      } else {
        invalidate('dashboard:', false, true)
      }
      await refreshOrgs()
    } catch (err: any) {
      showToast(err.message || '检测失败', 'error')
    } finally {
      setTestingId(null)
    }
  }

  const handleCheckPermissions = async (org: Organization) => {
    setTestingId(org.id)
    try {
      const res = await api.checkOrgPermissions(org.id)
      setPermMap((prev) => ({ ...prev, [org.id]: res }))
      setPermModalTitle(`${org.name} · 连接与权限检测`)
      setPermModalResults([res])
      setPermModalOpen(true)
      const nextStatus = res.ok ? 'ok' : 'error'
      if (org.api_status !== nextStatus) {
        invalidate('dashboard:')
        invalidate(`summary:${org.id}`)
      } else {
        invalidate('dashboard:', false, true)
      }
      await refreshOrgs()
    } catch (err: any) {
      showToast(err.message || '权限检测失败', 'error')
    } finally {
      setTestingId(null)
    }
  }

  const handleTestAll = async () => {
    setTestingAll(true)
    try {
      const prevStatusById = new Map(orgs.map((o) => [o.id, o.api_status]))
      const res = await api.checkAllOrgsPermissions()
      const nextMap: Record<string, OrgPermissionCheckResult> = {}
      for (const item of res.results) {
        nextMap[item.org_id] = item
        const nextStatus = item.ok ? 'ok' : 'error'
        if (prevStatusById.get(item.org_id) !== nextStatus) {
          invalidate(`summary:${item.org_id}`)
        }
      }
      setPermMap((prev) => ({ ...prev, ...nextMap }))
      const lpSuffix = res.least_privilege ? ` · 最小权限 ${res.least_privilege}` : ''
      setPermModalTitle(`全部组织 · 连接与权限检测（就绪 ${res.full}/${res.total}${lpSuffix}）`)
      setPermModalResults(res.results)
      setPermModalOpen(true)
      showToast(
        `检测完成：就绪 ${res.full}（最小权限 ${res.least_privilege ?? 0}），缺权 ${res.partial}，异常 ${res.error}`,
        res.error > 0 || res.partial > 0 ? 'warning' : 'success',
      )
      invalidate('dashboard:')
      await refreshOrgs()
    } catch (err: any) {
      showToast(err.message || '检测失败', 'error')
    } finally {
      setTestingAll(false)
    }
  }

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
      const res = await api.importOrgs(file)
      setImportResult(res)
      setImportFile(null)
      invalidate('dashboard:')
      await refreshOrgs()
      if (res.added > 0 && res.errors.length === 0) {
        showToast(`已导入 ${res.added} 个组织`, 'success')
      }
    } catch (err: any) {
      showToast(err.message || '导入失败', 'error')
    } finally {
      setImporting(false)
      if (fileRef.current) fileRef.current.value = ''
    }
  }

  const openSummary = async (org: Organization, forceRefresh = false) => {
    const seq = ++summarySeq.current
    setSummaryOrg(org)
    setSummaryOpen(true)
    setSummaryLoading(true)
    const cacheKey = `summary:${org.id}`
    if (!forceRefresh) setSummaryData(getQueryData<TenantSummary>(cacheKey) || null)
    try {
      const res = forceRefresh ? await api.getOrgSummary(org.id, true)
        : await prefetchQuery(cacheKey, () => api.getOrgSummary(org.id), 120_000)
      if (!res) throw new Error('概况读取失败，请检查组织连接后重试。')
      if (seq !== summarySeq.current) return
      setSummaryData(res)
      if (forceRefresh) {
        setQueryData(cacheKey, res)
        showToast('已刷新', 'success')
        void refreshOrgs()
      }
    } catch (err: any) {
      if (seq === summarySeq.current) {
        showToast(err.message || '获取概况失败', 'error')
        if (!forceRefresh) setSummaryOpen(false)
      }
    } finally {
      if (seq === summarySeq.current) setSummaryLoading(false)
    }
  }

  const visibleOrgs = orgs.filter((o) =>
    [o.name, o.tenant_id, o.client_id, o.notes, o.cloud_env_label]
      .join(' ')
      .toLowerCase()
      .includes(query.trim().toLowerCase()),
  )

  return (
    <div className="space-y-5 animate-fade-in">
      <PageHeader
        title="组织管理"
        meta={orgs.length > 0 ? `共 ${orgs.length} 个租户` : undefined}
        actions={
          <>
            <Menu
              size="sm"
              label="导入 / 导出"
              items={[
                {
                  label: '导入 CSV / config.json',
                  hint: '兼容旧版配置与 4/6 列 CSV',
                  icon: <Upload className="w-4 h-4" />,
                  onClick: () => {
                    setImportResult(null)
                    setImportOpen(true)
                  },
                },
                {
                  label: '下载 CSV 模板',
                  icon: <FileDown className="w-4 h-4" />,
                  onClick: () =>
                    downloadFile('/api/orgs/template', 'organizations_template.csv').catch((e) =>
                      showToast(e.message, 'error'),
                    ),
                },
                {
                  label: '导出 CSV 配置 / 备份',
                  hint: '默认脱敏，验证密码后可含完整密钥',
                  icon: <Download className="w-4 h-4" />,
                  divider: true,
                  disabled: orgs.length === 0,
                  onClick: () => openExportModal('csv'),
                },
                {
                  label: '导出 JSON 配置 / 备份',
                  hint: '默认脱敏，验证密码后可含完整密钥',
                  icon: <Download className="w-4 h-4" />,
                  disabled: orgs.length === 0,
                  onClick: () => openExportModal('json'),
                },
              ]}
            />
            {orgs.length > 0 && (
              <Button
                size="sm"
                variant="secondary"
                loading={testingAll}
                icon={<ShieldCheck className="w-3.5 h-3.5" />}
                onClick={handleTestAll}
              >
                检测连接与权限
              </Button>
            )}
            <Button size="sm" variant="primary" icon={<Plus className="w-3.5 h-3.5" />} onClick={openAdd}>
              新增组织
            </Button>
          </>
        }
      />

      {orgs.length > 5 && (
        <div className="relative max-w-xs">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索组织或备注…"
            className="pl-9"
          />
        </div>
      )}

      <Card padding={false} className="overflow-hidden">
        {orgLoading && !orgs.length ? <TableSkeleton rows={4} cols={4} /> : orgs.length === 0 ? (
          <EmptyState
            icon={<Building2 className="w-5 h-5" />}
            title="接入 Microsoft 365 组织"
            description="支持国际版与世纪互联，可手动填写凭证或导入配置。"
            actions={
              <>
                <Button variant="primary" icon={<Plus className="w-4 h-4" />} onClick={openAdd}>
                  新增组织
                </Button>
                <Button
                  variant="secondary"
                  icon={<Upload className="w-4 h-4" />}
                  onClick={() => {
                    setImportResult(null)
                    setImportOpen(true)
                  }}
                >
                  导入配置
                </Button>
              </>
            }
          />
        ) : visibleOrgs.length === 0 ? (
          <EmptyState
            icon={<Search className="w-5 h-5" />}
            title="没有匹配的组织"
            actions={
              <Button size="sm" variant="secondary" onClick={() => setQuery('')}>
                清除搜索
              </Button>
            }
          />
        ) : (
          <>
            {/* Mobile compact 2-line org list */}
            <div className="sm:hidden divide-y divide-slate-100">
              {visibleOrgs.map((org) => (
                <div
                  key={org.id}
                  onClick={() => openSummary(org)}
                  className="px-3 py-2.5 flex items-center gap-2.5 cursor-pointer active:bg-slate-50"
                >
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-1.5 min-w-0 flex-wrap">
                      <StatusDot status={testingId === org.id ? 'running' : org.api_status} />
                      <span className="text-base font-semibold text-slate-900 truncate">{org.name}</span>
                      <Badge tone={org.cloud_env === 'china' ? 'primary' : 'neutral'}>{org.cloud_env_label}</Badge>
                      {org.auth_type === 'certificate' && (
                        <Badge tone="primary">证书认证</Badge>
                      )}
                      <OrgAlertPill org={org} />
                      {(org.secret_expired || org.secret_expiring_soon) && (
                        <Badge tone={org.secret_expired ? 'danger' : 'warning'}>
                          <KeyRound className="w-3 h-3" />
                          {org.secret_expired
                            ? `${org.auth_type === 'certificate' ? '证书' : '密钥'}已过期`
                            : `${org.auth_type === 'certificate' ? '证书' : '密钥'}剩 ${org.secret_days_remaining} 天`}
                        </Badge>
                      )}
                    </div>
                    <div className="text-[12.5px] text-slate-500 mt-0.5 flex items-center gap-1.5 min-w-0">
                      {org.api_status === 'ok' ? (
                        <span className="tabular-nums shrink-0">{org.api_latency_ms ? `${org.api_latency_ms}ms` : '正常'}</span>
                      ) : org.api_status === 'error' ? (
                        <span className="text-rose-600 font-medium shrink-0">连接异常</span>
                      ) : (
                        <span className="shrink-0">未检测</span>
                      )}
                      <span className="shrink-0">·</span>
                      <OrgScaleCell org={org} mode="inline" />
                    </div>
                  </div>
                  <div className="inline-flex items-center gap-1 shrink-0" onClick={(e) => e.stopPropagation()}>
                    <Button
                      size="xs"
                      variant="secondary"
                      onClick={() => {
                        setActiveOrgId(org.id)
                        navigate('/users')
                      }}
                    >
                      用户
                    </Button>
                    <Menu
                      trigger={
                        <IconButton label="更多操作" size="sm">
                          <MoreHorizontal className="w-4 h-4" />
                        </IconButton>
                      }
                      items={[
                        { label: '概况', icon: <BarChart3 className="w-4 h-4" />, onClick: () => openSummary(org) },
                        {
                          label: '权限检测',
                          icon: <ShieldCheck className="w-4 h-4" />,
                          disabled: testingId === org.id,
                          onClick: () => handleCheckPermissions(org),
                        },
                        {
                          label: '检测连接',
                          icon: <RefreshCw className="w-4 h-4" />,
                          disabled: testingId === org.id,
                          onClick: () => handleTest(org),
                        },
                        { label: '编辑', icon: <Edit3 className="w-4 h-4" />, onClick: () => openEdit(org) },
                        {
                          label: '移除',
                          icon: <Trash2 className="w-4 h-4" />,
                          danger: true,
                          divider: true,
                          onClick: () => setDeletingOrg(org),
                        },
                      ]}
                    />
                  </div>
                </div>
              ))}
            </div>

            {/* PC / Tablet dense table */}
            <div className="hidden sm:block tbl-wrap">
              <table className="tbl">
                <thead>
                  <tr>
                    <th>组织</th>
                    <th>环境</th>
                    <th className="hidden md:table-cell">规模 / 默认域名</th>
                    <th>状态</th>
                    <th className="w-[1%] whitespace-nowrap text-right">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleOrgs.map((org) => (
                    <tr
                      key={org.id}
                      className="row-clickable"
                      onClick={() => openSummary(org)}
                    >
                      <td>
                        <div className="flex items-center gap-2 min-w-0 flex-wrap">
                          <OrgMark org={org} small />
                          <button type="button" className="text-base font-semibold text-slate-900 hover:text-blue-600 truncate max-w-[200px]" title={org.name}>{org.name}</button>
                          {org.auth_type === 'certificate' && (
                            <Badge tone="primary" title={org.cert_thumbprint ? `X.509 证书指纹：${org.cert_thumbprint}` : 'X.509 证书认证'}>
                              证书认证
                            </Badge>
                          )}
                          <OrgAlertPill org={org} />
                          {(org.secret_expired || org.secret_expiring_soon) && (
                            <Badge
                              tone={org.secret_expired ? 'danger' : 'warning'}
                              title={org.secret_expires_at ? `凭证到期日：${formatDateOnly(org.secret_expires_at)}` : undefined}
                            >
                              <KeyRound className="w-3 h-3" />
                              {org.secret_expired
                                ? `${org.auth_type === 'certificate' ? '证书' : '密钥'}已过期`
                                : `${org.auth_type === 'certificate' ? '证书' : '密钥'}剩 ${org.secret_days_remaining} 天`}
                            </Badge>
                          )}
                        </div>
                        {org.notes && <div className="text-[12.5px] text-slate-500 truncate max-w-[260px] mt-0.5">{org.notes}</div>}
                      </td>
                      <td className="whitespace-nowrap">
                        <Badge tone={org.cloud_env === 'china' ? 'primary' : 'neutral'}>
                          {org.cloud_env_label}
                        </Badge>
                      </td>
                      <td className="hidden md:table-cell">
                        <OrgScaleCell org={org} mode="full" />
                      </td>
                      <td>
                        <div className="flex flex-col gap-0.5">
                          <div className="inline-flex items-center gap-1.5 text-xs text-slate-700 whitespace-nowrap">
                            <StatusDot status={testingId === org.id ? 'running' : org.api_status} />
                            {org.api_status === 'ok' ? (
                              <span className="tabular-nums">
                                正常
                                {org.api_latency_ms ? ` · ${org.api_latency_ms}ms` : ''}
                                {org.api_checked_at && <span className="block text-xs text-slate-500">{formatRelativeTime(org.api_checked_at)}</span>}
                              </span>
                            ) : org.api_status === 'error' ? (
                              <span className="text-rose-600 font-medium">异常</span>
                            ) : (
                              <span className="text-slate-400">未检测</span>
                            )}
                          </div>
                          {org.api_status === 'error' && org.api_last_error && (
                            <span
                              title={org.api_last_error}
                              className="text-[12.5px] text-rose-600 truncate max-w-[220px]"
                            >
                              {org.api_last_error}
                            </span>
                          )}
                          {permMap[org.id] && permMap[org.id].ok ? (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation()
                                setPermModalTitle(`${org.name} · 连接与权限检测`)
                                setPermModalResults([permMap[org.id]])
                                setPermModalOpen(true)
                              }}
                              className="self-start cursor-pointer mt-0.5"
                            >
                              <Badge tone={permMap[org.id].fully_authorized ? 'success' : 'warning'}>
                                <ShieldCheck className="w-3 h-3" />
                                {permMap[org.id].fully_authorized
                                  ? permMap[org.id].privilege_mode === 'least_privilege'
                                    ? '最小权限就绪'
                                    : '授权完整'
                                  : permMap[org.id].directory_roles_unknown
                                    ? '角色待核实'
                                    : `缺 ${permMap[org.id].missing_required.length} 项必填`}
                              </Badge>
                            </button>
                          ) : (org.perm_status === 'full' || org.perm_status === 'partial') ? (
                            <button
                              type="button"
                              title={
                                org.perm_missing?.length
                                  ? `缺失或待核实：${org.perm_missing.join(', ')}（点击重新检测）`
                                  : '点击重新检测权限'
                              }
                              onClick={(e) => {
                                e.stopPropagation()
                                void handleCheckPermissions(org)
                              }}
                              className="self-start cursor-pointer mt-0.5"
                            >
                              <Badge tone={org.perm_status === 'full' ? 'success' : 'warning'}>
                                <ShieldCheck className="w-3 h-3" />
                                {org.perm_status === 'full'
                                  ? org.privilege_mode === 'least_privilege'
                                    ? '最小权限就绪'
                                    : '授权完整'
                                  : org.perm_missing?.length
                                    ? `缺 ${org.perm_missing.length} 项权限`
                                    : '部分授权'}
                              </Badge>
                            </button>
                          ) : null}
                        </div>
                      </td>
                      <td className="w-[1%] text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                        <div className="inline-flex items-center justify-end gap-1">
                          <Button
                            size="xs"
                            variant="secondary"
                            icon={<BarChart3 className="w-3 h-3" />}
                            onClick={() => openSummary(org)}
                          >
                            概况
                          </Button>
                          <Button
                            size="xs"
                            variant="ghost"
                            icon={<Users className="w-3 h-3" />}
                            onClick={() => {
                              setActiveOrgId(org.id)
                              navigate('/users')
                            }}
                          >
                            用户
                          </Button>
                          <Menu
                            trigger={
                              <IconButton label="更多操作" size="sm">
                                <MoreHorizontal className="w-4 h-4" />
                              </IconButton>
                            }
                            items={[
                              {
                                label: '权限检测',
                                icon: <ShieldCheck className="w-4 h-4" />,
                                disabled: testingId === org.id,
                                onClick: () => handleCheckPermissions(org),
                              },
                              {
                                label: '检测连接',
                                icon: <RefreshCw className="w-4 h-4" />,
                                disabled: testingId === org.id,
                                onClick: () => handleTest(org),
                              },
                              ...(org.auth_type === 'certificate' && org.has_certificate
                                ? [
                                    {
                                      label: '下载公钥证书 (.cer)',
                                      icon: <FileDown className="w-4 h-4" />,
                                      onClick: () =>
                                        api
                                          .downloadOrgCertificate(org.id, `${org.name}.cer`)
                                          .catch((err) => showToast(err.message || '下载失败', 'error')),
                                    },
                                  ]
                                : []),
                              {
                                label: '编辑',
                                icon: <Edit3 className="w-4 h-4" />,
                                onClick: () => openEdit(org),
                              },
                              {
                                label: '移除',
                                icon: <Trash2 className="w-4 h-4" />,
                                danger: true,
                                divider: true,
                                onClick: () => setDeletingOrg(org),
                              },
                            ]}
                          />
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </Card>

      {/* Add / Edit Modal */}
      <Modal
        open={modalOpen}
        title={editingOrg ? '编辑组织' : '新增组织'}
        subtitle="密钥与证书私钥均采用本地对称加密存储，保存后不再回显。"
        busy={saving || credTesting || certGenerating}
        closeOnBackdrop={false}
        onClose={() => setModalOpen(false)}
        size="md"
        footer={
          <div className="w-full flex flex-wrap items-center justify-between gap-2">
            <Button
              variant="secondary"
              size="sm"
              loading={credTesting}
              disabled={saving || certGenerating}
              icon={<RefreshCw className="w-3.5 h-3.5" />}
              onClick={handleTestCredentials}
            >
              {credTesting ? '检测中…' : '测试连接'}
            </Button>
            <div className="flex items-center gap-2">
              <Button
                variant="secondary"
                onClick={() => setModalOpen(false)}
                disabled={saving || credTesting || certGenerating}
              >
                取消
              </Button>
              <Button
                variant="primary"
                loading={saving}
                disabled={credTesting || certGenerating}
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
            ) : (
              <div className="rounded-xl border border-slate-200 bg-slate-50/60 p-3.5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Select
                      value={String(form.cert_validity_days)}
                      onChange={(e) => setForm({ ...form, cert_validity_days: Number(e.target.value) || 365 })}
                      className="w-32 h-8 text-xs"
                    >
                      <option value="365">有效期 1 年</option>
                      <option value="730">有效期 2 年</option>
                      <option value="1095">有效期 3 年</option>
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
                  <div className="bg-white border border-slate-200 rounded-lg px-3 py-2 text-xs space-y-1">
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
                  <span className="inline-flex items-center gap-1.5 font-medium">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    连接测试通过{credResult.latency_ms ? `（延迟 ${credResult.latency_ms}ms）` : ''}
                  </span>
                ) : (
                  <span className="inline-flex items-start gap-1.5 break-words">
                    <XCircle className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>{credResult.error || '连接失败，请核对凭证与云环境'}</span>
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
                  3. 若使用 <strong>X.509 证书认证</strong>：点击上方「一键生成证书」并「下载公钥 (.cer)」，在 Entra 应用注册的「证书和密码 → 证书」中上传该 <code className="font-mono">.cer</code> 文件即可，全程无需创建客户端密钥。仅当您需要在面板内任免管理员角色时，才需额外授予 <code className="font-mono">RoleManagement.ReadWrite.Directory</code>。
                </p>
              </div>
            </CollapsibleSection>
          </fieldset>
        </form>
      </Modal>

      {/* Import Modal */}
      <Modal
        open={importOpen}
        title="导入组织配置"
        subtitle="支持 CSV、旧版 config.json 与组织数组，同名组织自动跳过。"
        onClose={() => { setImportFile(null); setImportOpen(false) }}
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
              <Button onClick={() => { setImportFile(null); setImportOpen(false) }} disabled={importing}>关闭</Button>
              <Button variant="primary" loading={importing} disabled={!importFile} onClick={() => importFile && processImportFile(importFile)}>确认导入</Button>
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
          <button type="button" disabled={importing}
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
              {importing ? '正在导入…' : importFile?.name || '选择文件或拖到这里'}
            </div>
            <div className="text-xs text-slate-500 mt-1">{importFile ? '点击可重新选择' : 'CSV 或 JSON，最大 10 MB'}</div>
          </button>

          {importResult && (
            <div className="space-y-2.5">
              <Notice tone={importResult.errors.length ? 'warning' : 'success'}>
                成功导入 {importResult.added} 个组织
                {importResult.errors.length ? `，${importResult.errors.length} 条异常` : ''}
              </Notice>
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

      {/* Summary Drawer */}
      <Drawer
        open={summaryOpen}
        title={summaryOrg ? summaryOrg.name : '租户概况'}
        subtitle={
          summaryData ? `${summaryData.tenant_display_name} · ${summaryData.country_code}` : summaryOrg?.cloud_env_label
        }
        onClose={() => {
          ++summarySeq.current
          setSummaryOpen(false)
        }}
        size="xl"
        headerExtra={
          summaryOrg && (
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-slate-500">
              <span className="inline-flex items-center gap-1 min-w-0">
                <span className="shrink-0">Tenant ID:</span>
                <code className="font-mono text-slate-700 truncate max-w-[200px] sm:max-w-none">
                  {summaryOrg.tenant_id}
                </code>
                <CopyButton value={summaryOrg.tenant_id} label="复制 Tenant ID" />
              </span>
              <span className="inline-flex items-center gap-1 min-w-0">
                <span className="shrink-0">Client ID:</span>
                <code className="font-mono text-slate-700 truncate max-w-[200px] sm:max-w-none">
                  {summaryOrg.client_id}
                </code>
                <CopyButton value={summaryOrg.client_id} label="复制 Client ID" />
              </span>
            </div>
          )
        }
        footer={
          summaryOrg && (
            <>
              <Button
                size="sm"
                variant="secondary"
                loading={testingId === summaryOrg.id}
                icon={<ShieldCheck className="w-3.5 h-3.5" />}
                onClick={() => handleCheckPermissions(summaryOrg)}
              >
                检测权限
              </Button>
              <Button
                size="sm"
                variant="secondary"
                loading={summaryLoading}
                icon={<RefreshCw className="w-3.5 h-3.5" />}
                onClick={() => openSummary(summaryOrg, true)}
              >
                刷新
              </Button>
              <Button
                size="sm"
                variant="primary"
                icon={<Users className="w-3.5 h-3.5" />}
                onClick={() => {
                  setActiveOrgId(summaryOrg.id)
                  setSummaryOpen(false)
                  navigate('/users')
                }}
              >
                管理用户
              </Button>
            </>
          )
        }
      >
        {summaryLoading && !summaryData ? (
          <DetailSkeleton />
        ) : summaryData ? (
          <div className="space-y-5">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <div className="bg-slate-50 rounded-xl p-3.5 border border-slate-200">
                <div className="text-xs text-slate-500">总用户数</div>
                <div className="text-2xl font-semibold text-slate-900 mt-1 tabular-nums">
                  {summaryData.total_users ?? '—'}
                </div>
              </div>
              <div className="bg-slate-50 rounded-xl p-3.5 border border-slate-200">
                <div className="text-xs text-slate-500">全局管理员</div>
                <div className="text-2xl font-semibold text-rose-600 mt-1 tabular-nums">
                  {summaryData.global_admin_count ?? '—'}
                </div>
              </div>
              <div className="bg-slate-50 rounded-xl p-3.5 border border-slate-200">
                <div className="text-xs text-slate-500">特权管理员</div>
                <div className="text-2xl font-semibold text-amber-600 mt-1 tabular-nums">
                  {summaryData.privileged_admin_count ?? '—'}
                </div>
              </div>
              <div className="bg-slate-50 rounded-xl p-3.5 border border-slate-200">
                <div className="text-xs text-slate-500">地区 / 预警</div>
                <div className="text-2xl font-semibold text-slate-900 mt-1 flex items-center gap-2">
                  <span>{summaryData.country_code}</span>
                  {summaryData.alerts_count > 0 && (
                    <Badge tone="warning">
                      <AlertTriangle className="w-3 h-3" />
                      {summaryData.alerts_count}
                    </Badge>
                  )}
                </div>
              </div>
            </div>

            <div className="space-y-2">
              <h4 className="text-xs font-semibold text-slate-600">已验证域名</h4>
              <div className="flex flex-wrap gap-1.5">
                {summaryData.verified_domains.map((d) => (
                  <Badge key={d.id} tone={d.is_default ? 'primary' : 'neutral'}>
                    {d.id}
                    {d.is_default ? ' (默认)' : ''}
                  </Badge>
                ))}
              </div>
            </div>

            <div className="space-y-2.5">
              <h4 className="text-xs font-semibold text-slate-600">订阅许可证</h4>
              {summaryData.licenses.length === 0 ? (
                <div className="border border-slate-200 rounded-xl py-8 text-center text-xs text-slate-400">
                  无订阅信息
                </div>
              ) : (
                (() => {
                  const coreLics = summaryData.licenses.filter((l) => !isFreeOrViralSku(l) || l.alerts.length > 0)
                  const freeLics = summaryData.licenses.filter((l) => isFreeOrViralSku(l) && l.alerts.length === 0)
                  const renderLicRow = (lic: TenantSummary['licenses'][number]) => {
                    const unlimited = isUnlimitedSkuCap(lic.total)
                    return (
                      <div key={lic.sku_id} className={`p-3.5 space-y-2 ${lic.alerts.length > 0 ? 'bg-amber-50/40' : ''}`}>
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div className="min-w-0">
                            <div className="text-sm font-medium text-slate-900">{lic.product_name}</div>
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
                              </span>
                            )}
                          </div>
                        </div>
                        <div className="flex items-center gap-3">
                          {!unlimited && (
                            <ProgressBar
                              value={lic.usage_percent}
                              tone={lic.is_low_stock ? 'warning' : 'primary'}
                              className="flex-1"
                            />
                          )}
                          <span className="text-xs text-slate-600 tabular-nums shrink-0">
                            {formatSeatSummary(lic.used, lic.available, lic.total)}
                          </span>
                        </div>
                        {(lic.alerts.length > 0 || lic.suspended > 0 || lic.warning > 0) && (
                          <div className="flex flex-wrap gap-1.5">
                            {!!(lic.suspended || lic.warning) && (
                              <Badge tone="warning">
                                暂停 {lic.suspended} · 警告 {lic.warning}
                              </Badge>
                            )}
                            {lic.alerts.map((a, i) => (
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
        ) : null}
      </Drawer>

      <Modal
        open={permModalOpen}
        title={permModalTitle}
        subtitle="校验 Microsoft Graph 连通性、JWT 应用程序权限与 Entra ID 目录角色（支持最小权限安全模式）。"
        size="lg"
        onClose={() => setPermModalOpen(false)}
        footer={
          <Button variant="primary" onClick={() => setPermModalOpen(false)}>
            关闭
          </Button>
        }
      >
        <div className="space-y-4">
          {permModalResults.map((res) => (
            <div key={res.org_id} className="border border-slate-200 rounded-xl p-4 space-y-3 bg-slate-50/40">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <StatusDot status={res.ok ? 'ok' : 'error'} />
                  <span className="font-semibold text-slate-900 truncate">{res.org_name}</span>
                  {res.latency_ms !== null && (
                    <span className="text-xs text-slate-500 tabular-nums">{res.latency_ms} ms</span>
                  )}
                </div>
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

              {!res.ok && res.error && <Notice tone="danger">{res.error}</Notice>}

              {res.ok && (
                <>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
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
                            ) : (
                              <XCircle className="w-4 h-4 text-rose-600 shrink-0" />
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
                          请在 Entra「API 权限」授予上述 6 项最小权限并点击管理员同意，再在「角色和管理员」仅分配 User Administrator。
                        </div>
                      )}
                    </div>
                  </div>

                  {res.privilege_mode === 'full_admin' && (
                    <Notice tone="info">
                      当前应用持有目录角色写入或全目录读写高权（如 <code className="font-mono">RoleManagement.ReadWrite.Directory</code> / <code className="font-mono">Directory.ReadWrite.All</code>）。若用于管理开发版 (E5 Dev) 或教育版全局，建议在 Entra ID 中移除高权收敛为「最小权限安全模式」，从云端彻底隔离全局管理员。
                    </Notice>
                  )}
                </>
              )}
            </div>
          ))}
        </div>
      </Modal>

      <Modal
        open={exportOpen}
        title={`导出组织 (${exportFmt.toUpperCase()})`}
        subtitle="默认仅导出脱敏组织清单；如需导出完整应用密钥或证书私钥用于迁移备份，请验证管理员身份。"
        busy={exporting}
        size="sm"
        onClose={() => !exporting && setExportOpen(false)}
        footer={
          <>
            <Button variant="secondary" disabled={exporting} onClick={() => setExportOpen(false)}>
              取消
            </Button>
            <Button
              variant="primary"
              loading={exporting}
              disabled={
                exportIncludeSecrets &&
                (!exportPassword.trim() || Boolean(user?.totp_enabled && exportTotp.trim().length < 6))
              }
              type="submit"
              form="org-export-form"
              icon={<Download className="w-3.5 h-3.5" />}
            >
              确认导出
            </Button>
          </>
        }
      >
        <form id="org-export-form" onSubmit={handleExportSubmit} className="space-y-4">
          <Checkbox
            checked={exportIncludeSecrets}
            onChange={(e) => setExportIncludeSecrets(e.target.checked)}
            label="包含完整应用凭证（密钥 / X.509 证书私钥，用于迁移备份）"
          />

          {exportIncludeSecrets ? (
            <div className="space-y-3.5 pt-1">
              <Notice tone="warning">
                导出文件将包含明文 Entra 客户端密钥 (Client Secret) 或 X.509 证书私钥，下载后请加密存储并及时清理临时文件。
              </Notice>
              <Field label="当前管理员密码" required>
                <Input
                  type="password"
                  autoComplete="current-password"
                  value={exportPassword}
                  onChange={(e) => setExportPassword(e.target.value)}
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
                    value={exportTotp}
                    onChange={(e) => setExportTotp(e.target.value.replace(/\D/g, '').slice(0, 6))}
                    placeholder="000000"
                    className="font-mono tracking-[0.2em]"
                    required
                  />
                </Field>
              )}
            </div>
          ) : (
            <Notice tone="info">
              脱敏模式下所有客户端密钥与证书私钥字段均不会导出（填充为 <code className="font-mono">********</code>），可安全用于资产盘点。
            </Notice>
          )}
        </form>
      </Modal>

      <ConfirmDialog
        open={!!deletingOrg}
        title="移除组织"
        message={
          <>
            确定移除 <strong>{deletingOrg?.name}</strong> 吗？仅删除本地托管凭证，不影响 Microsoft 365 租户本身的数据。
          </>
        }
        requireText={deletingOrg?.name}
        confirmText="确认移除"
        danger
        loading={deleting}
        onConfirm={handleDelete}
        onCancel={() => setDeletingOrg(null)}
      />
    </div>
  )
}
