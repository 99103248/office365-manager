import React, { useEffect, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import {
  AlertTriangle,
  BarChart3,
  Building2,
  Download,
  Edit3,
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
} from 'lucide-react'
import { api, downloadFile } from '../api/client'
import type { Organization, OrgPermissionCheckResult, TenantSummary } from '../api/types'
import {
  OrgCredentialModal,
  OrgFormModal,
  OrgImportModal,
  OrgPermissionModal,
  OrgSummaryModal,
} from '../components/OrgModals'
import { OrgMark } from '../components/OrgMark'
import { useToast } from '../components/Toast'
import { useAuth } from '../context/AuthContext'
import { useOrg } from '../context/OrgContext'
import { invalidate, useQuery } from '../lib/query'
import {
  Badge,
  Button,
  Card,
  Checkbox,
  ConfirmDialog,
  EmptyState,
  Field,
  IconButton,
  Input,
  Menu,
  Modal,
  Notice,
  PageHeader,
  StatusDot,
  TableSkeleton,
} from '../ui'
import { classifyLicenseAlerts, formatDateOnly, formatRelativeTime } from '../utils/format'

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
  if (!data) return null
  const { seriousCount, renewalCount, soonestRenewalDays } = classifyLicenseAlerts(data.licenses)
  if (seriousCount > 0) {
    return (
      <Badge tone="warning">
        <AlertTriangle className="w-3 h-3" />
        {seriousCount} 预警
      </Badge>
    )
  }
  if (renewalCount > 0) {
    return (
      <span className="inline-flex items-center text-[12px] text-slate-400 bg-slate-100/80 px-2 py-0.5 rounded-full whitespace-nowrap">
        {soonestRenewalDays === 0 ? '今日续期' : soonestRenewalDays !== null ? `${soonestRenewalDays} 天后续期` : '近期续期'}
      </span>
    )
  }
  return null
}

export function OrganizationsPage() {
  const { user } = useAuth()
  const { orgs, loading: orgLoading, setActiveOrgId, mergeOrgStatus, refreshOrgs } = useOrg()
  const { showToast } = useToast()
  const navigate = useNavigate()
  const location = useLocation()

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

  // Import Modal
  const [importOpen, setImportOpen] = useState(false)

  // Authenticated Export Modal (sanitized by default; password + TOTP verified for secret/private-key export)
  const [exportOpen, setExportOpen] = useState(false)
  const [exportFmt, setExportFmt] = useState<'csv' | 'json'>('csv')
  const [exportIncludeSecrets, setExportIncludeSecrets] = useState(false)
  const [exportPassword, setExportPassword] = useState('')
  const [exportTotp, setExportTotp] = useState('')
  const [exporting, setExporting] = useState(false)

  // Delete Confirm
  const [deletingOrg, setDeletingOrg] = useState<Organization | null>(null)
  const [deleting, setDeleting] = useState(false)

  // Summary & Credential Modals
  const [summaryOrg, setSummaryOrg] = useState<Organization | null>(null)
  const [credentialOrg, setCredentialOrg] = useState<Organization | null>(null)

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
    setModalOpen(true)
  }

  const openEdit = (org: Organization) => {
    setEditingOrg(org)
    setModalOpen(true)
  }

  useEffect(() => {
    const qs = new URLSearchParams(location.search)
    const sumId = qs.get('summary')
    const credId = qs.get('credentials')
    if (qs.has('add')) openAdd()
    if (qs.has('import')) setImportOpen(true)
    if (sumId) {
      const target = orgs.find((o) => o.id === sumId)
      if (target) setSummaryOrg(target)
      else return
    }
    if (credId) {
      const target = orgs.find((o) => o.id === credId)
      if (target) setCredentialOrg(target)
      else return
    }
    if (qs.has('add') || qs.has('import') || sumId || credId) navigate('/orgs', { replace: true })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.search, orgs])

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
      mergeOrgStatus(updated)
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
      if (res.organization) mergeOrgStatus(res.organization)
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
        if (item.organization) mergeOrgStatus(item.organization)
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
              label={testingAll ? '检测中…' : '更多操作'}
              icon={testingAll ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : undefined}
              disabled={testingAll}
              items={[
                ...(orgs.length > 0
                  ? [
                      {
                        label: '检测连接与权限',
                        hint: '一键温和错峰校验连通性、活跃订阅与最小权限',
                        icon: <ShieldCheck className="w-4 h-4" />,
                        onClick: handleTestAll,
                      },
                    ]
                  : []),
                {
                  label: '导入 CSV / config.json',
                  hint: '兼容旧版配置、批量脚本 JSON 与 4/6/10 列 CSV',
                  icon: <Upload className="w-4 h-4" />,
                  divider: orgs.length > 0,
                  onClick: () => setImportOpen(true),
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
                  hint: '默认脱敏，验证密码后可含完整凭证',
                  icon: <Download className="w-4 h-4" />,
                  divider: true,
                  disabled: orgs.length === 0,
                  onClick: () => openExportModal('csv'),
                },
                {
                  label: '导出 JSON 配置 / 备份',
                  hint: '默认脱敏，验证密码后可含完整凭证',
                  icon: <Download className="w-4 h-4" />,
                  disabled: orgs.length === 0,
                  onClick: () => openExportModal('json'),
                },
              ]}
            />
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
        {orgLoading && !orgs.length ? (
          <TableSkeleton rows={4} cols={4} />
        ) : orgs.length === 0 ? (
          <EmptyState
            icon={<Building2 className="w-5 h-5" />}
            title="接入 Microsoft 365 组织"
            description="支持国际版与世纪互联，可手动填写凭证或导入配置。"
            actions={
              <>
                <Button variant="primary" icon={<Plus className="w-4 h-4" />} onClick={openAdd}>
                  新增组织
                </Button>
                <Button variant="secondary" icon={<Upload className="w-4 h-4" />} onClick={() => setImportOpen(true)}>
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
                  onClick={() => setSummaryOrg(org)}
                  className="px-3 py-2.5 flex items-center gap-2.5 cursor-pointer active:bg-slate-50"
                >
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-1.5 min-w-0 flex-wrap">
                      <StatusDot status={testingId === org.id ? 'running' : org.api_status} />
                      <span className="text-base font-semibold text-slate-900 truncate">{org.name}</span>
                      <Badge tone={org.cloud_env === 'china' ? 'primary' : 'neutral'}>{org.cloud_env_label}</Badge>
                      {org.auth_type === 'certificate' && <Badge tone="primary">证书认证</Badge>}
                      <OrgAlertPill org={org} />
                      {(org.secret_expired || org.secret_expiring_soon) && (
                        <button
                          type="button"
                          className="cursor-pointer"
                          onClick={(e) => {
                            e.stopPropagation()
                            setCredentialOrg(org)
                          }}
                        >
                          <Badge tone={org.secret_expired ? 'danger' : 'warning'}>
                            <KeyRound className="w-3 h-3" />
                            {org.secret_expired
                              ? `${org.auth_type === 'certificate' ? '证书' : '密钥'}已过期`
                              : `${org.auth_type === 'certificate' ? '证书' : '密钥'}剩 ${org.secret_days_remaining} 天`}
                          </Badge>
                        </button>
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
                        { label: '概况', icon: <BarChart3 className="w-4 h-4" />, onClick: () => setSummaryOrg(org) },
                        {
                          label: '长效凭证与轮换',
                          icon: <KeyRound className="w-4 h-4" />,
                          onClick: () => setCredentialOrg(org),
                        },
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
                    <tr key={org.id} className="row-clickable" onClick={() => setSummaryOrg(org)}>
                      <td>
                        <div className="flex items-center gap-2 min-w-0 flex-wrap">
                          <OrgMark org={org} small />
                          <button
                            type="button"
                            className="text-base font-semibold text-slate-900 hover:text-blue-600 truncate max-w-[200px]"
                            title={org.name}
                          >
                            {org.name}
                          </button>
                          {org.auth_type === 'certificate' && (
                            <Badge
                              tone="primary"
                              title={org.cert_thumbprint ? `X.509 证书指纹：${org.cert_thumbprint}` : 'X.509 证书认证'}
                            >
                              证书认证
                            </Badge>
                          )}
                          <OrgAlertPill org={org} />
                          {(org.secret_expired || org.secret_expiring_soon) && (
                            <button
                              type="button"
                              className="cursor-pointer"
                              onClick={(e) => {
                                e.stopPropagation()
                                setCredentialOrg(org)
                              }}
                            >
                              <Badge
                                tone={org.secret_expired ? 'danger' : 'warning'}
                                title={
                                  org.secret_expires_at
                                    ? `凭证到期日：${formatDateOnly(org.secret_expires_at)}（点击在线轮换）`
                                    : '点击在线签发长效凭证'
                                }
                              >
                                <KeyRound className="w-3 h-3" />
                                {org.secret_expired
                                  ? `${org.auth_type === 'certificate' ? '证书' : '密钥'}已过期`
                                  : `${org.auth_type === 'certificate' ? '证书' : '密钥'}剩 ${org.secret_days_remaining} 天`}
                              </Badge>
                            </button>
                          )}
                        </div>
                        {org.notes && <div className="text-[12.5px] text-slate-500 truncate max-w-[260px] mt-0.5">{org.notes}</div>}
                      </td>
                      <td className="whitespace-nowrap">
                        <Badge tone={org.cloud_env === 'china' ? 'primary' : 'neutral'}>{org.cloud_env_label}</Badge>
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
                                {org.api_checked_at && (
                                  <span className="block text-xs text-slate-500">{formatRelativeTime(org.api_checked_at)}</span>
                                )}
                              </span>
                            ) : org.api_status === 'error' ? (
                              <span className="text-rose-600 font-medium">异常</span>
                            ) : (
                              <span className="text-slate-400">未检测</span>
                            )}
                          </div>
                          {org.api_status === 'error' && org.api_last_error && (
                            <span title={org.api_last_error} className="text-[12.5px] text-rose-600 truncate max-w-[220px]">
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
                          ) : org.perm_status === 'full' || org.perm_status === 'partial' ? (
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
                            onClick={() => setSummaryOrg(org)}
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
                                label: '长效凭证与轮换',
                                hint: '盘点云端凭证 · 一键签发 2099 密钥/证书',
                                icon: <KeyRound className="w-4 h-4" />,
                                onClick: () => setCredentialOrg(org),
                              },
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

      <OrgFormModal
        open={modalOpen}
        editingOrg={editingOrg}
        orgs={orgs}
        onClose={() => setModalOpen(false)}
        onSaved={(saved, { isCreate, testAfter }) => {
          if (isCreate && testAfter) void handleTest(saved)
        }}
      />

      <OrgImportModal open={importOpen} onClose={() => setImportOpen(false)} />

      <OrgSummaryModal
        open={Boolean(summaryOrg)}
        org={summaryOrg}
        checkingPermissions={Boolean(summaryOrg && testingId === summaryOrg.id)}
        onClose={() => setSummaryOrg(null)}
        onCheckPermissions={(target) => void handleCheckPermissions(target)}
        onManageUsers={(target) => {
          setActiveOrgId(target.id)
          setSummaryOrg(null)
          navigate('/users')
        }}
      />

      <OrgCredentialModal
        open={Boolean(credentialOrg)}
        org={credentialOrg}
        onClose={() => setCredentialOrg(null)}
      />

      <OrgPermissionModal
        open={permModalOpen}
        title={permModalTitle}
        results={permModalResults}
        onClose={() => setPermModalOpen(false)}
      />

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
