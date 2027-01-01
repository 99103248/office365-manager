import React, { useEffect, useRef, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import {
  ArrowLeft,
  ChevronLeft,
  ChevronRight,
  Download,
  Edit3,
  Eraser,
  FileSpreadsheet,
  FileText,
  KeyRound,
  MoreHorizontal,
  Pause,
  Play,
  RotateCcw,
  Search,
  ShieldCheck,
  Square,
  Trash2,
} from 'lucide-react'
import { api, downloadFile, requestText } from '../../api/client'
import type { BatchTaskDetail } from '../../api/types'
import { ReviewTask } from '../../components/ReviewDeletion'
import { useToast } from '../../components/Toast'
import { useAuth } from '../../context/AuthContext'
import { useDebouncedValue } from '../../lib/hooks'
import { markOrgSyncing } from '../../lib/optimistic'
import { invalidate, useQuery } from '../../lib/query'
import {
  Badge,
  Button,
  Card,
  Checkbox,
  ConfirmDialog,
  DetailSkeleton,
  Field,
  IconButton,
  InlineProgress,
  Input,
  Menu,
  Modal,
  Notice,
  ProgressBar,
  Segmented,
  Select,
} from '../../ui'
import { copyToClipboard, formatDateTime, formatDuration } from '../../utils/format'

const STATUS_TONE: Record<string, 'neutral' | 'primary' | 'warning' | 'success' | 'danger'> = {
  pending: 'neutral',
  running: 'primary',
  paused: 'warning',
  completed: 'success',
  cancelled: 'neutral',
  failed: 'danger',
}

const SEP_KEY = 'office365.separator'

export function TaskDetailPage() {
  const { taskId } = useParams<{ taskId: string }>()
  const navigate = useNavigate()
  const { showToast } = useToast()
  const { user } = useAuth()
  const id = Number(taskId)

  const [separator, setSeparatorState] = useState(() => {
    try {
      return localStorage.getItem(SEP_KEY) || ' ---- '
    } catch {
      return ' ---- '
    }
  })
  const setSeparator = (val: string) => {
    setSeparatorState(val)
    try {
      localStorage.setItem(SEP_KEY, val)
    } catch {
      // ignore
    }
  }

  const [itemFilter, setItemFilter] = useState<'all' | 'success' | 'failed' | 'review'>('all')
  const [itemSearchInput, setItemSearchInput] = useState('')
  const itemSearch = useDebouncedValue(itemSearchInput.trim(), 280)
  const [itemPage, setItemPage] = useState(1)

  const [confirmDelete, setConfirmDelete] = useState(false)
  const [confirmCancel, setConfirmCancel] = useState(false)
  const [confirmShred, setConfirmShred] = useState(false)
  const [check, setCheck] = useState<'start' | 'resume' | 'retry' | null>(null)
  const [busy, setBusy] = useState(false)

  // Edit name / concurrency / pacing modal (pending / paused)
  const [editOpen, setEditOpen] = useState(false)
  const [editName, setEditName] = useState('')
  const [editConcurrency, setEditConcurrency] = useState(2)
  const [editIntervalMs, setEditIntervalMs] = useState(0)
  const [savingEdit, setSavingEdit] = useState(false)

  // Claim credentials modal
  const [claimOpen, setClaimOpen] = useState(false)
  const [adminPassword, setAdminPassword] = useState('')
  const [claimTotp, setClaimTotp] = useState('')
  const [claimFmt, setClaimFmt] = useState('txt')
  const [claimBurn, setClaimBurn] = useState(false)
  const [claiming, setClaiming] = useState(false)
  const [fallbackCredText, setFallbackCredText] = useState<string | null>(null)
  const [fallbackCredShredded, setFallbackCredShredded] = useState(false)

  const prevStatusRef = useRef<string | null>(null)
  const logPreRef = useRef<HTMLPreElement | null>(null)
  const [logsOpen, setLogsOpen] = useState(true)

  const queryKey =
    Number.isSafeInteger(id) && id > 0 ? `task:${id}:${itemFilter}:${itemSearch}:${itemPage}` : null
  const { data: task, error, loading, fetching, refetch } = useQuery<BatchTaskDetail>(
    queryKey,
    (signal) =>
      api.getTaskDetail(id, signal, itemFilter, {
        item_page: itemPage,
        item_search: itemSearch || undefined,
        item_limit: 100,
      }),
    {
      staleTime: 2_000,
      keepPrevious: false,
      refetchInterval: (t) =>
        t.status === 'running' ? 2_500 : t.status === 'paused' || t.status === 'pending' ? 30_000 : 0,
    },
  )

  // Auto-scroll live log console when running
  useEffect(() => {
    if (!task || !logsOpen) return
    if (task.status === 'running' && logPreRef.current) {
      logPreRef.current.scrollTop = logPreRef.current.scrollHeight
    }
  }, [task?.logs.length, task?.status, logsOpen])

  // Update browser tab title while running and toast on completion
  useEffect(() => {
    if (!task) return
    const prev = prevStatusRef.current
    if (prev === 'running' && task.status === 'completed') {
      showToast(`成功 ${task.success_count} · 失败 ${task.fail_count - task.pending_review} · 待核实 ${task.pending_review}`, task.fail_count ? 'warning' : 'success')
    } else if (prev === 'running' && task.status === 'failed') {
      showToast(`任务失败：${task.name}`, 'error')
    }
    if (prev && prev !== task.status) {
      invalidate('tasks:')
      invalidate('dashboard:')
      if (task.org_id && task.status !== 'running') {
        if (prev === 'running' && task.status === 'completed') {
          markOrgSyncing(task.org_id, '批量任务已完成，微软目录索引同步中（约 5–30 秒）')
        }
        for (const key of ['users', 'summary', 'meta', 'recycle']) invalidate(`${key}:${task.org_id}`)
      }
    }
    prevStatusRef.current = task.status

    if (task.status === 'running') {
      document.title = `(${Math.round(task.progress_percent)}%) ${task.name}`
    } else {
      document.title = `${task.name} · Office365 Manager`
    }
  }, [task, showToast])

  useEffect(() => {
    return () => {
      document.title = 'Office365 Manager'
    }
  }, [])

  const openClaimModal = () => {
    setAdminPassword('')
    setClaimTotp('')
    setClaimBurn(Boolean(task?.config?.burn_after_reading))
    setClaimOpen(true)
  }

  const closeClaim = () => {
    setClaimOpen(false)
    setAdminPassword('')
    setClaimTotp('')
    setFallbackCredText(null)
    setFallbackCredShredded(false)
  }

  const downloadLocalCredentialsTxt = (text: string) => {
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `task_${id}_credentials.txt`
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  }

  const openEditModal = () => {
    if (!task) return
    setEditName(task.name)
    setEditConcurrency(task.concurrency)
    setEditIntervalMs(Number(task.config?.request_interval_ms) || 0)
    setEditOpen(true)
  }

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!task || savingEdit) return
    setSavingEdit(true)
    try {
      await api.updateTask(id, {
        name: editName.trim() || task.name,
        concurrency: Math.max(1, Math.min(20, Number(editConcurrency) || task.concurrency)),
        request_interval_ms: Math.max(0, Math.min(15000, Number(editIntervalMs) || 0)),
      })
      invalidate('tasks:')
      showToast('任务配置已更新', 'success')
      setEditOpen(false)
      await refetch(true)
    } catch (err: any) {
      showToast(err.message || '保存失败', 'error')
    } finally {
      setSavingEdit(false)
    }
  }

  const handleShredCredentials = async () => {
    setBusy(true)
    try {
      const res = await api.shredTaskCredentials(id)
      showToast(`已从服务器永久擦除 ${res.shredded} 条加密密码`, 'success')
      setConfirmShred(false)
      await refetch(true)
    } catch (err: any) {
      showToast(err.message || '擦除失败', 'error')
    } finally {
      setBusy(false)
    }
  }

  const finalizeDeferredBurnIfNeeded = async (): Promise<boolean> => {
    const terminal = ['completed', 'cancelled', 'failed'].includes(task?.status || '')
    if (!claimBurn || fallbackCredShredded || !terminal) return false
    try {
      await api.shredTaskCredentials(id, true)
      setFallbackCredShredded(true)
      return true
    } catch {
      showToast('账密已导出，但自动销毁未完成，可稍后手动点击擦除密码', 'warning')
      return false
    }
  }

  const collectCredentials = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!adminPassword || claiming) return
    if (user?.totp_enabled && claimTotp.trim().length < 6) {
      showToast('请输入 6 位两步验证动态口令', 'warning')
      return
    }
    setClaiming(true)
    const pw = adminPassword
    const totp = claimTotp.trim()
    const path = `/api/tasks/${id}/credentials`
    const terminal = ['completed', 'cancelled', 'failed'].includes(task?.status || '')
    const serverPreConfiguredBurn = Boolean(task?.config?.burn_after_reading) && terminal
    const deferBurnAfterCopy = claimFmt === 'copy' && claimBurn && terminal && !serverPreConfiguredBurn
    const bodyObj = {
      password: pw,
      ...(user?.totp_enabled ? { totp_code: totp } : {}),
      fmt: claimFmt === 'copy' ? 'txt' : claimFmt,
      separator,
      burn_after_reading: deferBurnAfterCopy ? false : claimBurn,
    }
    setAdminPassword('')
    setClaimTotp('')
    try {
      if (claimFmt === 'copy') {
        const text = await requestText(path, {
          method: 'POST',
          body: JSON.stringify(bodyObj),
        })
        if (!text.trim()) throw new Error('没有可领取的账号')
        const copied = await copyToClipboard(text)
        if (!copied) {
          setFallbackCredText(text)
          setFallbackCredShredded(serverPreConfiguredBurn)
          showToast('浏览器拦截了自动写入剪贴板，请在弹窗内一键复制或保存 TXT', 'warning')
          await refetch(true)
          return
        }
        let burned = serverPreConfiguredBurn
        if (deferBurnAfterCopy) {
          try {
            await api.shredTaskCredentials(id, true)
            burned = true
          } catch {
            showToast('已复制全部账密，但自动销毁未完成，请手动擦除已保存密码', 'warning')
            closeClaim()
            await refetch(true)
            return
          }
        }
        showToast(
          burned || claimBurn ? '已复制账密并从服务器销毁密码，请及时清空剪贴板' : '已复制全部账密，请及时清空剪贴板',
          'success',
        )
      } else {
        await api.claimTaskCredentials(id, bodyObj)
        showToast(claimBurn || serverPreConfiguredBurn ? '已开始下载并从服务器销毁密码' : '已开始下载', 'success')
      }
      closeClaim()
      await refetch(true)
    } catch (err: any) {
      showToast(err.message || '领取失败', 'error')
    } finally {
      setClaiming(false)
    }
  }

  const runAction = async (action: 'start' | 'pause' | 'resume' | 'cancel' | 'retry') => {
    setBusy(true)
    try {
      if (action === 'start') await api.startTask(id)
      else if (action === 'pause') await api.pauseTask(id)
      else if (action === 'resume') await api.resumeTask(id)
      else if (action === 'retry') {
        const res = await api.retryFailedTask(id)
        showToast(`已重置 ${res.retried} 条失败记录并开始重试`, 'success')
      } else await api.cancelTask(id)
      if (action !== 'retry') showToast('已提交', 'success')
      setConfirmCancel(false)
      setCheck(null)
      await refetch(true)
    } catch (err: any) {
      showToast(err.message || '操作失败', 'error')
    } finally {
      setBusy(false)
    }
  }

  const handleDelete = async () => {
    setBusy(true)
    try {
      await api.deleteTask(id)
      invalidate('tasks:')
      invalidate('dashboard:')
      showToast('已删除任务', 'success')
      navigate('/tasks')
    } catch (err: any) {
      showToast(err.message || '删除失败', 'error')
    } finally {
      setBusy(false)
    }
  }

  const handleExport = (fmt: 'txt' | 'csv' | 'xlsx') => {
    const qs = new URLSearchParams({ fmt, separator })
    downloadFile(`/api/tasks/${id}/export?${qs}`, `task_${id}.${fmt}`).catch((e) =>
      showToast(e.message, 'error'),
    )
  }

  if (!Number.isSafeInteger(id) || id < 1) {
    return (
      <Notice
        tone="danger"
        action={
          <Button size="sm" variant="secondary" onClick={() => navigate('/tasks')}>
            返回任务列表
          </Button>
        }
      >
        任务编号无效
      </Notice>
    )
  }

  if (loading && !task) {
    return (
      <Card>
        <DetailSkeleton />
      </Card>
    )
  }

  if (!task) {
    return (
      <Notice
        tone="danger"
        action={
          <>
            <Button size="sm" variant="secondary" onClick={() => refetch(true)}>
              重试
            </Button>
            <Button size="sm" variant="secondary" onClick={() => navigate('/tasks')}>
              任务列表
            </Button>
          </>
        }
      >
        {error || '未找到任务'}
      </Notice>
    )
  }

  const isCredentialTask =
    task.processed_count > 0 &&
    (task.task_type.startsWith('batch_create') || task.task_type === 'batch_reset_password')
  const passwordsStored = task.has_stored_passwords !== false
  const hasCredentials = isCredentialTask && passwordsStored
  const retryable = Math.max(0, task.fail_count - task.pending_review)
  const showCredBanner = hasCredentials && ['completed', 'cancelled', 'failed'].includes(task.status)
  const canEditTask = task.status === 'pending' || task.status === 'paused'

  const itemsTotal = task.items_total ?? task.recent_items.length
  const itemsPage = task.items_page ?? 1
  const itemsTotalPages = task.items_total_pages ?? 1

  return (
    <div className="space-y-5 animate-fade-in">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <IconButton label="返回任务列表" variant="secondary" onClick={() => navigate('/tasks')}>
            <ArrowLeft className="w-4 h-4" />
          </IconButton>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center justify-end gap-2 w-full sm:w-auto">
              <h1 className="text-xl font-semibold text-slate-900 line-clamp-2 sm:truncate">
                <span className="text-slate-400 font-mono text-base mr-1.5">#{task.id}</span>
                {task.name}
              </h1>
              <Badge tone={task.fail_count ? 'warning' : STATUS_TONE[task.status] || 'neutral'}>
                {task.status_label}
              </Badge>
              {isCredentialTask && !passwordsStored && (
                <Badge tone="success">
                  <ShieldCheck className="w-3 h-3" />
                  密码已擦除
                </Badge>
              )}
            </div>
            <p className="text-xs text-slate-500 mt-0.5 tabular-nums">
              {task.org_name} · {task.task_type_label} · 并发 {task.concurrency} · {formatDateTime(task.created_at)}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-end gap-2 w-full sm:w-auto">
          {canEditTask && (
            <Button variant="secondary" size="sm" icon={<Edit3 className="w-3.5 h-3.5" />} onClick={openEditModal}>
              调整并发
            </Button>
          )}
          {task.status === 'pending' && (
            <Button
              variant="primary"
              loading={busy}
              icon={<Play className="w-4 h-4" />}
              onClick={() => setCheck('start')}
            >
              启动
            </Button>
          )}
          {task.status === 'running' && (
            <>
              <Button variant="secondary" loading={busy} icon={<Pause className="w-4 h-4" />} onClick={() => runAction('pause')}>
                暂停
              </Button>
              <Button variant="danger-soft" icon={<Square className="w-4 h-4" />} onClick={() => setConfirmCancel(true)}>
                终止
              </Button>
            </>
          )}
          {task.status === 'paused' && (
            <>
              <Button
                variant="primary"
                loading={busy}
                icon={<Play className="w-4 h-4" />}
                onClick={() => setCheck('resume')}
              >
                继续
              </Button>
              <Button variant="danger-soft" icon={<Square className="w-4 h-4" />} onClick={() => setConfirmCancel(true)}>
                终止
              </Button>
            </>
          )}
          {['completed', 'failed', 'cancelled'].includes(task.status) && retryable > 0 && (
            <Button
              variant="primary"
              loading={busy}
              icon={<RotateCcw className="w-4 h-4" />}
              onClick={() => setCheck('retry')}
            >
              重试失败项 ({retryable})
            </Button>
          )}
          {task.status !== 'running' && (
            <Menu
              trigger={
                <IconButton label="更多操作" variant="secondary">
                  <MoreHorizontal className="w-4 h-4" />
                </IconButton>
              }
              items={[
                ...(canEditTask
                  ? [
                      {
                        label: '修改名称与并发',
                        icon: <Edit3 className="w-4 h-4" />,
                        onClick: openEditModal,
                      },
                    ]
                  : []),
                ...(hasCredentials
                  ? [
                      {
                        label: '下载账号密码',
                        icon: <KeyRound className="w-4 h-4" />,
                        onClick: openClaimModal,
                      },
                      {
                        label: '擦除已存密码',
                        icon: <Eraser className="w-4 h-4" />,
                        danger: true,
                        onClick: () => setConfirmShred(true),
                      },
                    ]
                  : []),
                { label: '导出 Excel', icon: <FileSpreadsheet className="w-4 h-4" />, onClick: () => handleExport('xlsx') },
                { label: '导出 CSV', icon: <FileText className="w-4 h-4" />, onClick: () => handleExport('csv') },
                { label: '导出 TXT', icon: <FileText className="w-4 h-4" />, onClick: () => handleExport('txt') },
                {
                  label: '删除任务',
                  icon: <Trash2 className="w-4 h-4" />,
                  danger: true,
                  divider: true,
                  onClick: () => setConfirmDelete(true),
                },
              ]}
            />
          )}
        </div>
      </div>

      {error && (
        <Notice
          tone="warning"
          action={
            <Button size="sm" variant="secondary" onClick={() => refetch(true)}>
              重试
            </Button>
          }
        >
          刷新失败，当前显示上次结果。
        </Notice>
      )}

      {task.pending_review > 0 && <Notice tone="warning" action={<Button size="sm" onClick={() => setItemFilter('review')}>查看记录</Button>}>
        {task.pending_review} 条写入结果待核实，重试会自动跳过。请核对账号状态，密码重置需人工确认。
      </Notice>}
      {showCredBanner && (
        <Notice
          tone={task.fail_count > 0 ? 'warning' : 'success'}
          action={
            <Button variant="primary" size="sm" icon={<KeyRound className="w-3.5 h-3.5" />} onClick={openClaimModal}>
              下载账号密码
            </Button>
          }
        >
          {task.status_label} · 成功 {task.success_count} · 失败 {retryable} · 待核实 {task.pending_review}
        </Notice>
      )}

      {task.last_error && <Notice tone="warning">{task.last_error}</Notice>}

      {/* Metrics & Progress */}
      <Card className="relative overflow-hidden space-y-4">
        <InlineProgress active={fetching} />
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          <div className="bg-slate-50/70 border border-slate-200/70 rounded-xl p-3">
            <div className="text-xs text-slate-500">总数量</div>
            <div className="text-2xl font-semibold text-slate-900 tabular-nums mt-0.5">{task.total_count}</div>
          </div>
          <div className="bg-slate-50/70 border border-slate-200/70 rounded-xl p-3">
            <div className="text-xs text-slate-500">已处理</div>
            <div className="text-2xl font-semibold text-blue-600 tabular-nums mt-0.5">{task.processed_count}</div>
          </div>
          <div className="bg-slate-50/70 border border-slate-200/70 rounded-xl p-3">
            <div className="text-xs text-slate-500">成功</div>
            <div className="text-2xl font-semibold text-emerald-600 tabular-nums mt-0.5">{task.success_count}</div>
          </div>
          <div className="bg-slate-50/70 border border-slate-200/70 rounded-xl p-3">
            <div className="text-xs text-slate-500">失败</div>
            <div className="text-2xl font-semibold text-rose-600 tabular-nums mt-0.5">{retryable}</div>
          </div>
          <div className="col-span-2 sm:col-span-1 bg-slate-50/70 border border-slate-200/70 rounded-xl p-3">
            <div className="text-xs text-slate-500">速率 / 剩余</div>
            <div className="text-sm font-semibold text-slate-800 mt-1 tabular-nums">
              {task.rate_per_min ? `${task.rate_per_min}/分` : '—'}
              <div className="text-xs font-normal text-slate-500">{formatDuration(task.eta_seconds)}</div>
            </div>
          </div>
        </div>

        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>
              总体进度
              {!!task.skipped_count && <span className="text-amber-700 ml-1.5">· {task.skipped_count} 人未执行</span>}
            </span>
            <span className="tabular-nums font-medium">{task.progress_percent}%</span>
          </div>
          <ProgressBar
            value={task.progress_percent}
            tone={task.fail_count ? 'warning' : task.status === 'completed' ? 'success' : 'primary'}
          />
        </div>

        <div className="flex flex-wrap items-center justify-end gap-2 pt-3 border-t border-slate-100">
          {hasCredentials && !showCredBanner && (
            <Button size="sm" variant="primary" icon={<KeyRound className="w-3.5 h-3.5" />} onClick={openClaimModal}>
              下载账号密码
            </Button>
          )}
          <Menu
            size="sm"
            label="导出结果"
            icon={<Download className="w-3.5 h-3.5 text-slate-500" />}
            items={[
              { label: 'Excel (.xlsx)', icon: <FileSpreadsheet className="w-4 h-4" />, onClick: () => handleExport('xlsx') },
              { label: 'CSV (.csv)', icon: <FileText className="w-4 h-4" />, onClick: () => handleExport('csv') },
              { label: 'TXT (.txt)', icon: <FileText className="w-4 h-4" />, onClick: () => handleExport('txt') },
            ]}
          />
        </div>
      </Card>

      {/* Failure aggregation */}
      {task.failures.length > 0 && (
        <Card className="border-rose-200 space-y-2.5">
          <h2 className="text-sm font-semibold text-rose-800">待处理原因</h2>
          <div className="space-y-1.5">
            {task.failures.map((f, idx) => (
              <div
                key={idx}
                className="flex items-start justify-between gap-3 text-xs bg-rose-50 px-3 py-2 rounded-lg"
              >
                <span className="text-rose-900 break-all">{f.reason}</span>
                <Badge tone="danger" className="shrink-0">
                  {f.count} 次
                </Badge>
              </div>
            ))}
          </div>
        </Card>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Execution items with search & pagination */}
        <Card padding={false} className="overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-slate-100 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-sm font-semibold text-slate-800">
                执行记录 ({itemsTotal})
              </span>
              <div className="w-full sm:w-auto overflow-x-auto no-scrollbar">
                <Segmented
                  size="sm"
                  options={[
                    { value: 'all', label: '全部' },
                    { value: 'success', label: '成功' },
                    { value: 'failed', label: '失败' },
                    ...(task.pending_review || itemFilter === 'review' ? [{ value: 'review', label: '待核实' }] : []),
                  ]}
                  value={itemFilter}
                  onChange={(v) => {
                    setItemFilter(v as 'all' | 'success' | 'failed' | 'review')
                    setItemPage(1)
                  }}
                />
              </div>
            </div>
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <Input
                value={itemSearchInput}
                onChange={(e) => {
                  setItemSearchInput(e.target.value)
                  setItemPage(1)
                }}
                placeholder="搜索账号 UPN 或错误详情…"
                className="pl-8 h-8 text-xs"
              />
            </div>
          </div>
          <div className="sm:hidden divide-y divide-slate-100 max-h-[60dvh] overflow-y-auto scrollbar-thin">
            {task.recent_items.length === 0 ? (
              <div className="py-10 text-center text-xs text-slate-400">暂无匹配记录</div>
            ) : (
              task.recent_items.map((it) => (
                <div key={it.id} className="px-3.5 py-2.5 space-y-1 text-xs">
                  <div className="flex items-start justify-between gap-2">
                    <span className="font-mono text-slate-700 break-all min-w-0 flex-1">{it.target_upn}</span>
                    <Badge
                      className="shrink-0"
                      tone={
                        it.pending_review
                          ? 'warning'
                          : it.status === 'success'
                            ? 'success'
                            : it.status === 'skipped'
                              ? 'warning'
                              : 'danger'
                      }
                    >
                      {it.pending_review
                        ? '待核实'
                        : it.status === 'success'
                          ? '成功'
                          : it.status === 'skipped'
                            ? '已跳过'
                            : '失败'}
                    </Badge>
                  </div>
                  {it.message && <div className="text-slate-500 break-all leading-relaxed">{it.message}</div>}
                </div>
              ))
            )}
          </div>
          <div className="hidden sm:block max-h-96 overflow-auto scrollbar-thin flex-1">
            <table className="tbl text-xs">
              <thead>
                <tr>
                  <th>账号</th>
                  <th>状态</th>
                  <th>详情</th>
                </tr>
              </thead>
              <tbody>
                {task.recent_items.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="py-10 text-center text-slate-400">
                      暂无匹配记录
                    </td>
                  </tr>
                ) : (
                  task.recent_items.map((it) => (
                    <tr key={it.id}>
                      <td className="font-mono text-slate-700 break-all">{it.target_upn}</td>
                      <td className="whitespace-nowrap">
                        <Badge
                          tone={
                            it.pending_review
                              ? 'warning'
                              : it.status === 'success'
                                ? 'success'
                                : it.status === 'skipped'
                                  ? 'warning'
                                  : 'danger'
                          }
                        >
                          {it.pending_review
                            ? '待核实'
                            : it.status === 'success'
                              ? '成功'
                              : it.status === 'skipped'
                                ? '已跳过'
                                : '失败'}
                        </Badge>
                      </td>
                      <td className="text-slate-600 break-all">{it.message || '—'}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
          {itemsTotalPages > 1 && (
            <div className="px-3.5 py-2 border-t border-slate-100 flex items-center justify-between text-xs text-slate-500">
              <span className="tabular-nums">
                第 {itemsPage}/{itemsTotalPages} 页 · 共 {itemsTotal} 条
              </span>
              <div className="flex items-center gap-1.5">
                <IconButton
                  label="上一页"
                  size="sm"
                  variant="secondary"
                  disabled={itemsPage <= 1}
                  onClick={() => setItemPage((p) => Math.max(1, p - 1))}
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                </IconButton>
                <IconButton
                  label="下一页"
                  size="sm"
                  variant="secondary"
                  disabled={itemsPage >= itemsTotalPages}
                  onClick={() => setItemPage((p) => Math.min(itemsTotalPages, p + 1))}
                >
                  <ChevronRight className="w-3.5 h-3.5" />
                </IconButton>
              </div>
            </div>
          )}
        </Card>

        {/* Logs — use explicit hex classes so dark-mode .bg-slate-* theme inversion never turns the terminal white */}
        <details
          open={logsOpen}
          onToggle={(e) => setLogsOpen((e.currentTarget as HTMLDetailsElement).open)}
          className="bg-[#0b101b] rounded-xl border border-[#1e293b] text-[#e2e8f0] self-start w-full overflow-hidden shadow-xs"
        >
          <summary className="px-4 py-3 cursor-pointer text-sm font-medium select-none flex items-center justify-between">
            <span>运行日志 · 最近 120 行</span>
            {task.log_truncated && <span className="text-[11px] text-[#94a3b8]">已截断早期日志</span>}
          </summary>
          <pre
            ref={logPreRef}
            className="px-4 pb-4 text-xs text-[#6ee7b7] font-mono overflow-auto max-h-96 whitespace-pre-wrap break-all scrollbar-thin"
          >
            {task.logs.length > 0 ? task.logs.join('\n') : '暂无日志'}
          </pre>
        </details>
      </div>

      {check && (
        <ReviewTask
          task={task}
          action={check}
          onCancel={() => setCheck(null)}
          onConfirm={() => (check === 'retry' ? runAction('retry') : runAction(check))}
        />
      )}

      {/* Edit task modal */}
      <Modal
        open={editOpen}
        title="调整任务参数"
        subtitle={
          task.status === 'paused'
            ? '任务已暂停，调整并发数后点击「继续」将按新并发度执行剩余项。'
            : '任务尚未启动，可调整任务名称与执行并发数。'
        }
        busy={savingEdit}
        size="sm"
        onClose={() => !savingEdit && setEditOpen(false)}
        footer={
          <>
            <Button variant="secondary" disabled={savingEdit} onClick={() => setEditOpen(false)}>
              取消
            </Button>
            <Button variant="primary" loading={savingEdit} type="submit" form="edit-task-form">
              保存
            </Button>
          </>
        }
      >
        <form id="edit-task-form" onSubmit={handleSaveEdit} className="space-y-4">
          <Field label="任务名称" required>
            <Input
              required
              value={editName}
              onChange={(e) => setEditName(e.target.value)}
            />
          </Field>
          <Field label="并发数 (1-20)" hint="开发版/教育版建议保持 1-3 的温和并发" required>
            <Input
              type="number"
              min={1}
              max={20}
              required
              value={editConcurrency}
              onChange={(e) => setEditConcurrency(Number(e.target.value))}
            />
          </Field>
          <Field label="单次操作间隔（毫秒，0-15000）" hint="附带 ±30% 随机抖动延时，0 为无间隔全速，开发版/教育版推荐 500-1500ms">
            <Input
              type="number"
              min={0}
              max={15000}
              step={100}
              value={editIntervalMs}
              onChange={(e) => setEditIntervalMs(Math.max(0, Math.min(15000, Number(e.target.value) || 0)))}
            />
          </Field>
        </form>
      </Modal>

      {/* Claim credentials modal */}
      <Modal
        open={claimOpen}
        title={fallbackCredText !== null ? '请立即妥善保存账密' : '下载账号密码'}
        subtitle={`${task.org_name} · ${task.name}`}
        busy={claiming}
        closeOnBackdrop={fallbackCredText === null}
        onClose={() => {
          if (fallbackCredText !== null) return
          closeClaim()
        }}
        size={fallbackCredText !== null ? 'md' : 'sm'}
        footer={
          fallbackCredText !== null ? (
            <>
              <Button
                variant="secondary"
                disabled={claiming}
                onClick={() => {
                  downloadLocalCredentialsTxt(fallbackCredText)
                  void (async () => {
                    const burned = await finalizeDeferredBurnIfNeeded()
                    showToast(
                      burned || fallbackCredShredded ? '已下载 TXT 并销毁服务端保存的密码' : '已下载本地 TXT 文件',
                      'success',
                    )
                    await refetch(true)
                  })()
                }}
              >
                保存为 TXT
              </Button>
              <Button
                variant="secondary"
                disabled={claiming}
                onClick={() => {
                  void (async () => {
                    const ok = await copyToClipboard(fallbackCredText)
                    if (ok) {
                      const burned = await finalizeDeferredBurnIfNeeded()
                      showToast(
                        burned || fallbackCredShredded
                          ? '已复制账密并销毁服务端密码，请及时清空剪贴板'
                          : '已复制全部账密，请及时清空剪贴板',
                        'success',
                      )
                      closeClaim()
                      await refetch(true)
                    } else {
                      showToast('剪贴板仍被浏览器拦截，请点击「保存为 TXT」或手动全选复制', 'warning')
                    }
                  })()
                }}
              >
                一键重试复制
              </Button>
              <Button
                variant="primary"
                disabled={claiming}
                onClick={() => {
                  void (async () => {
                    await finalizeDeferredBurnIfNeeded()
                    closeClaim()
                    await refetch(true)
                  })()
                }}
              >
                我已保存，关闭
              </Button>
            </>
          ) : (
            <>
              <Button variant="secondary" disabled={claiming} onClick={closeClaim}>
                取消
              </Button>
              <Button
                variant="primary"
                loading={claiming}
                disabled={!adminPassword || Boolean(user?.totp_enabled && claimTotp.trim().length < 6)}
                type="submit"
                form="claim-cred-form"
              >
                验证并领取
              </Button>
            </>
          )
        }
      >
        {fallbackCredText !== null ? (
          <div className="space-y-3">
            <Notice tone={fallbackCredShredded || claimBurn ? 'warning' : 'info'}>
              {fallbackCredShredded
                ? '服务端已执行阅后即焚擦除加密密码！由于当前浏览器限制自动写入剪贴板，关闭窗口前请务必点击「保存为 TXT」或手动全选复制下方账密。'
                : '当前浏览器限制了异步写入剪贴板，请点击下方「一键重试复制」、「保存为 TXT」或手动全选复制。'}
            </Notice>
            <textarea
              readOnly
              rows={8}
              value={fallbackCredText}
              onFocus={(e) => e.currentTarget.select()}
              aria-label="已领取的明文账号密码"
              className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-mono text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-500/30 scrollbar-thin"
            />
          </div>
        ) : (
          <form id="claim-cred-form" onSubmit={collectCredentials} className="space-y-4">
            <Notice tone="info">
              包含所有成功创建或改密的账号，操作会记录到审计日志。
            </Notice>
            <Field label="领取方式">
              <Select value={claimFmt} onChange={(e) => setClaimFmt(e.target.value)}>
                <option value="txt">下载 TXT</option>
                <option value="xlsx">下载 Excel</option>
                <option value="csv">下载 CSV</option>
                <option value="copy">复制到剪贴板</option>
              </Select>
            </Field>
            {(claimFmt === 'txt' || claimFmt === 'copy') && (
              <Field label="TXT 分隔符">
                <Input
                  value={separator}
                  onChange={(e) => setSeparator(e.target.value)}
                  className="font-mono"
                />
              </Field>
            )}
            <Field label="当前管理员密码" required>
              <Input
                autoComplete="current-password"
                required
                type="password"
                value={adminPassword}
                onChange={(e) => setAdminPassword(e.target.value)}
              />
            </Field>
            {user?.totp_enabled && (
              <Field label="6 位两步验证动态口令" required>
                <Input
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={6}
                  required
                  value={claimTotp}
                  onChange={(e) => setClaimTotp(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="000000"
                  className="font-mono tracking-[0.2em]"
                />
              </Field>
            )}
            {['completed', 'cancelled', 'failed'].includes(task.status) && (
              <Checkbox
                checked={claimBurn}
                onChange={(e) => setClaimBurn(e.target.checked)}
                label="领取后立即从服务器销毁密码（阅后即焚）"
              />
            )}
          </form>
        )}
      </Modal>

      <ConfirmDialog
        open={confirmShred}
        title="擦除已保存密码"
        message="确定从服务器数据库中永久清除此任务保存的所有加密密码吗？任务历史记录保留，但此后将无法再次下载明文密码。"
        confirmText="永久擦除密码"
        danger
        loading={busy}
        onConfirm={handleShredCredentials}
        onCancel={() => setConfirmShred(false)}
      />

      <ConfirmDialog
        open={confirmCancel}
        title="终止任务"
        message="确定终止该任务吗？未处理的项目将不再执行。"
        confirmText="确认终止"
        danger
        loading={busy}
        onConfirm={() => runAction('cancel')}
        onCancel={() => setConfirmCancel(false)}
      />

      <ConfirmDialog
        open={confirmDelete}
        title="删除任务"
        message="确定删除此任务及其所有日志和导出文件吗？"
        confirmText="确认删除"
        danger
        loading={busy}
        onConfirm={handleDelete}
        onCancel={() => setConfirmDelete(false)}
      />
    </div>
  )
}
