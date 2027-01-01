import React, { useCallback, useEffect, useRef, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Globe,
  HardDrive,
  Laptop,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react'
import { api } from '../../api/client'
import type { UserDetail, UserOneDriveResponse, UserSignInEventItem, UserSignInsResponse } from '../../api/types'
import { Badge, Button, CopyButton, DetailSkeleton, Notice, ProgressBar } from '../../ui'
import { formatDateTime, safeHttpsUrl } from '../../utils/format'

function formatStorageBytes(bytes: number | null | undefined): string {
  if (bytes == null || Number.isNaN(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  let val = bytes
  let idx = 0
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx += 1
  }
  return `${val >= 100 || idx === 0 ? Math.round(val) : val.toFixed(val >= 10 ? 1 : 2)} ${units[idx]}`
}

function riskBadgeTone(level: string, state: string): 'neutral' | 'success' | 'warning' | 'danger' {
  const l = (level || '').toLowerCase()
  const s = (state || '').toLowerCase()
  if (l === 'high' || s === 'confirmedcompromised') return 'danger'
  if (l === 'medium' || l === 'low' || s === 'atrisk') return 'warning'
  return 'neutral'
}

export function UserHandoverAuditTab({
  orgId,
  user,
  refreshNonce = 0,
  onRequestEnableAuditAndDrive,
}: {
  orgId: string
  user: UserDetail
  refreshNonce?: number
  onRequestEnableAuditAndDrive?: (opts: { oneDrive?: boolean; audit?: boolean }) => void
}) {
  const [drive, setDrive] = useState<UserOneDriveResponse | null>(null)
  const [driveLoading, setDriveLoading] = useState(true)
  const [driveError, setDriveError] = useState('')

  const [signIns, setSignIns] = useState<UserSignInsResponse | null>(null)
  const [signInsLoading, setSignInsLoading] = useState(true)
  const [signInsError, setSignInsError] = useState('')

  const seqRef = useRef(0)
  const lastNonceRef = useRef(refreshNonce)

  const loadAll = useCallback(async () => {
    const seq = ++seqRef.current
    setDriveLoading(true)
    setSignInsLoading(true)
    setDriveError('')
    setSignInsError('')

    const driveTask = api
      .getUserOneDrive(orgId, user.id)
      .then((res) => {
        if (seq === reqSeq()) setDrive(res)
      })
      .catch((err: any) => {
        if (seq === reqSeq()) setDriveError(err.message || '读取 OneDrive 网盘信息失败')
      })
      .finally(() => {
        if (seq === reqSeq()) setDriveLoading(false)
      })

    const signInTask = api
      .getUserSignIns(orgId, user.id, 15)
      .then((res) => {
        if (seq === reqSeq()) setSignIns(res)
      })
      .catch((err: any) => {
        if (seq === reqSeq()) setSignInsError(err.message || '读取登录活动日志失败')
      })
      .finally(() => {
        if (seq === reqSeq()) setSignInsLoading(false)
      })

    function reqSeq() {
      return seqRef.current
    }

    await Promise.allSettled([driveTask, signInTask])
  }, [orgId, user.id])

  useEffect(() => {
    void loadAll()
    return () => {
      ++seqRef.current
    }
  }, [loadAll])

  useEffect(() => {
    if (refreshNonce === lastNonceRef.current) return
    lastNonceRef.current = refreshNonce
    void loadAll()
  }, [refreshNonce, loadAll])

  const bothPermMissing = Boolean(drive?.permission_missing && signIns?.permission_missing)
  const safeDriveUrl = safeHttpsUrl(drive?.web_url)

  return (
    <div className="space-y-4">
      {bothPermMissing && onRequestEnableAuditAndDrive && (
        <div className="rounded-xl border border-amber-200 bg-amber-50/75 p-3.5 text-xs space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-amber-900 leading-relaxed flex-1 min-w-[220px]">
              <strong>可一键开启网盘交接与登录安全审计只读权限：</strong>当前组织尚未授予{' '}
              <code className="font-mono">Files.Read.All</code> 与 <code className="font-mono">AuditLog.Read.All</code>。
            </div>
            <Button
              size="xs"
              variant="primary"
              icon={<ShieldCheck className="w-3.5 h-3.5" />}
              onClick={() => onRequestEnableAuditAndDrive({ oneDrive: true, audit: true })}
            >
              在线设备码一键开启两项只读权限
            </Button>
          </div>
        </div>
      )}

      {/* Section 1: OneDrive Site & Storage Quota */}
      <div className="rounded-xl border border-slate-200 bg-surface p-3.5 sm:p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <HardDrive className="w-4 h-4 text-blue-600 shrink-0" />
            <span className="text-sm font-semibold text-slate-900">OneDrive 个人网盘站点与容量（离职数据交接）</span>
            {drive && !drive.permission_missing && (
              <Badge tone={drive.provisioned ? 'success' : 'neutral'}>
                {drive.provisioned ? '已开通' : '未初始化'}
              </Badge>
            )}
          </div>
          <Button
            size="xs"
            variant="secondary"
            disabled={driveLoading || signInsLoading}
            icon={<RefreshCw className={`w-3.5 h-3.5 ${driveLoading || signInsLoading ? 'animate-spin' : ''}`} />}
            onClick={() => void loadAll()}
          >
            刷新
          </Button>
        </div>

        {driveLoading && !drive ? (
          <DetailSkeleton />
        ) : driveError ? (
          <Notice
            tone="danger"
            action={
              <Button size="xs" variant="secondary" onClick={() => void loadAll()}>
                重试
              </Button>
            }
          >
            {driveError}
          </Notice>
        ) : drive?.permission_missing ? (
          <div className="rounded-xl border border-amber-200 bg-amber-50/70 p-3 text-xs flex flex-wrap items-center justify-between gap-2">
            <span className="text-amber-900">
              尚未授予 <code className="font-mono">Files.Read.All</code> 只读权限，无法读取用户 OneDrive 站点与已用容量。
            </span>
            {onRequestEnableAuditAndDrive && (
              <Button
                size="xs"
                variant="primary"
                icon={<ShieldCheck className="w-3.5 h-3.5" />}
                onClick={() => onRequestEnableAuditAndDrive({ oneDrive: true })}
              >
                在线设备码开启网盘只读权限
              </Button>
            )}
          </div>
        ) : drive?.error ? (
          <Notice tone="warning">{drive.error}</Notice>
        ) : !drive?.provisioned ? (
          <div className="rounded-xl border border-dashed border-slate-200 bg-surface-2/40 px-3.5 py-5 text-center text-xs text-slate-500">
            {drive?.message || '该用户尚未开通或初始化 OneDrive 个人网盘'}
          </div>
        ) : (
          <div className="space-y-3 text-xs">
            {drive.quota && (
              <div className="rounded-xl border border-slate-200 bg-surface-2/55 p-3 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-slate-600">
                    已用 <strong className="text-slate-900 tabular-nums">{formatStorageBytes(drive.quota.used)}</strong>
                    {drive.quota.total > 0 && (
                      <>
                        {' '}
                        / 总配额 <span className="tabular-nums">{formatStorageBytes(drive.quota.total)}</span>（
                        {drive.quota.usage_percent}%）
                      </>
                    )}
                  </span>
                  <Badge
                    tone={
                      drive.quota.state === 'exceeded' || drive.quota.state === 'critical'
                        ? 'danger'
                        : drive.quota.state === 'nearing'
                          ? 'warning'
                          : 'success'
                    }
                  >
                    配额状态：{drive.quota.state_label}
                  </Badge>
                </div>
                <ProgressBar
                  value={drive.quota.usage_percent}
                  tone={
                    drive.quota.usage_percent >= 90
                      ? 'danger'
                      : drive.quota.usage_percent >= 75
                        ? 'warning'
                        : 'primary'
                  }
                />
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1">
                  <div className="rounded-lg border border-slate-200/80 bg-surface px-2.5 py-1.5">
                    <div className="text-[11px] text-slate-400">有效占用</div>
                    <div className="font-semibold text-slate-800 tabular-nums">{formatStorageBytes(drive.quota.used)}</div>
                  </div>
                  <div className="rounded-lg border border-slate-200/80 bg-surface px-2.5 py-1.5">
                    <div className="text-[11px] text-slate-400">剩余可用</div>
                    <div className="font-semibold text-slate-800 tabular-nums">{formatStorageBytes(drive.quota.remaining)}</div>
                  </div>
                  <div className="rounded-lg border border-slate-200/80 bg-surface px-2.5 py-1.5">
                    <div className="text-[11px] text-slate-400">回收站暂存</div>
                    <div className="font-semibold text-slate-800 tabular-nums">{formatStorageBytes(drive.quota.deleted)}</div>
                  </div>
                  <div className="rounded-lg border border-slate-200/80 bg-surface px-2.5 py-1.5">
                    <div className="text-[11px] text-slate-400">最近内容变动</div>
                    <div className="font-medium text-slate-700 tabular-nums truncate">
                      {formatDateTime(drive.last_modified_at)}
                    </div>
                  </div>
                </div>
              </div>
            )}

            {safeDriveUrl && (
              <div className="rounded-xl border border-slate-200 bg-surface px-3 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-[11px] text-slate-400">OneDrive 站点直达地址（离职交接可在 M365 管理中心授权接管访问）</div>
                  <div className="font-mono text-slate-700 truncate">{safeDriveUrl}</div>
                </div>
                <div className="flex items-center gap-1.5 shrink-0 self-end sm:self-auto">
                  <CopyButton value={safeDriveUrl} label="复制网盘地址" />
                  <a
                    href={safeDriveUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-200 hover:bg-surface-2 text-blue-600 font-medium transition-colors"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                    打开站点
                  </a>
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Section 2: Sign-In Activity, IP/Country, Failure Reason & Risk Status */}
      <div className="rounded-xl border border-slate-200 bg-surface p-3.5 sm:p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-indigo-600 shrink-0" />
            <span className="text-sm font-semibold text-slate-900">最近登录时间、IP / 国家、失败原因与风险状态</span>
          </div>
          {signIns && signIns.items.length > 0 && (
            <span className="text-xs text-slate-400 tabular-nums">最近 {signIns.items.length} 条记录</span>
          )}
        </div>

        {signInsLoading && !signIns ? (
          <DetailSkeleton />
        ) : signInsError ? (
          <Notice
            tone="danger"
            action={
              <Button size="xs" variant="secondary" onClick={() => void loadAll()}>
                重试
              </Button>
            }
          >
            {signInsError}
          </Notice>
        ) : (
          <>
            {signIns?.permission_missing && (
              <div className="rounded-xl border border-amber-200 bg-amber-50/70 p-3 text-xs flex flex-wrap items-center justify-between gap-2">
                <span className="text-amber-900">
                  尚未授予 <code className="font-mono">AuditLog.Read.All</code> 只读权限，无法读取用户最近登录时间、IP 属地与失败风险详情。
                </span>
                {onRequestEnableAuditAndDrive && (
                  <Button
                    size="xs"
                    variant="primary"
                    icon={<ShieldCheck className="w-3.5 h-3.5" />}
                    onClick={() => onRequestEnableAuditAndDrive({ audit: true })}
                  >
                    在线设备码开启登录审计权限
                  </Button>
                )}
              </div>
            )}

            {signIns?.license_unsupported && (
              <Notice tone="warning">{signIns.error}</Notice>
            )}

            {!signIns?.permission_missing && !signIns?.license_unsupported && signIns?.error && (
              <Notice tone="warning">{signIns.error}</Notice>
            )}

            {/* Summary Timestamps */}
            {signIns && !signIns.permission_missing && (
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
                <div className="rounded-xl border border-slate-200 bg-surface-2/55 p-2.5">
                  <div className="text-[11px] text-slate-500">最近交互式登录</div>
                  <div className="font-semibold text-slate-900 mt-0.5 tabular-nums">
                    {formatDateTime(signIns.summary.last_sign_in_at)}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-200 bg-surface-2/55 p-2.5">
                  <div className="text-[11px] text-slate-500">最近成功登录</div>
                  <div className="font-semibold text-emerald-700 mt-0.5 tabular-nums">
                    {formatDateTime(signIns.summary.last_successful_sign_in_at)}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-200 bg-surface-2/55 p-2.5">
                  <div className="text-[11px] text-slate-500">最近客户端后台刷新 (非交互)</div>
                  <div className="font-semibold text-slate-800 mt-0.5 tabular-nums">
                    {formatDateTime(signIns.summary.last_non_interactive_sign_in_at)}
                  </div>
                </div>
              </div>
            )}

            {/* Recent Sign-In Events List */}
            {signIns && !signIns.permission_missing && !signIns.license_unsupported && (
              signIns.items.length === 0 ? (
                <div className="rounded-xl border border-dashed border-slate-200 py-7 text-center text-xs text-slate-400">
                  最近 30 天内暂无该用户的登录审计记录
                </div>
              ) : (
                <div className="border border-slate-200 rounded-xl divide-y divide-slate-200/70 overflow-hidden max-h-[46vh] overflow-y-auto scrollbar-thin">
                  {signIns.items.map((ev: UserSignInEventItem, idx: number) => {
                    const riskTone = riskBadgeTone(ev.risk_level, ev.risk_state)
                    const hasRisk = riskTone !== 'neutral'
                    const devParts = [ev.app_display_name, ev.os, ev.browser].filter(Boolean)
                    return (
                      <div
                        key={ev.id || idx}
                        className={`p-3 text-xs space-y-1.5 ${
                          !ev.status_ok ? 'bg-rose-50/35' : hasRisk ? 'bg-amber-50/35' : 'hover:bg-surface-2/60'
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {ev.status_ok ? (
                              <Badge tone="success">
                                <CheckCircle2 className="w-3 h-3" />
                                登录成功
                              </Badge>
                            ) : (
                              <Badge tone="danger">
                                <XCircle className="w-3 h-3" />
                                失败 (AADSTS{ev.error_code})
                              </Badge>
                            )}
                            <Badge tone={riskTone}>
                              {hasRisk ? <ShieldAlert className="w-3 h-3" /> : null}
                              风险: {ev.risk_level_label}
                              {ev.risk_state && ev.risk_state !== 'none' ? ` · ${ev.risk_state_label}` : ''}
                            </Badge>
                            {ev.conditional_access_status === 'failure' && (
                              <Badge tone="danger">
                                <AlertTriangle className="w-3 h-3" />
                                {ev.conditional_access_label}
                              </Badge>
                            )}
                            <span className="text-[11px] text-slate-400">
                              {ev.is_interactive ? '交互式登录' : '后台令牌'}
                            </span>
                          </div>
                          <span className="text-slate-500 tabular-nums">{formatDateTime(ev.created_at)}</span>
                        </div>

                        <div className="flex flex-wrap items-center justify-between gap-2 text-slate-700">
                          <div className="inline-flex items-center gap-1.5 flex-wrap">
                            <Globe className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                            <span className="font-mono">{ev.ip_address || '未知 IP'}</span>
                            {ev.ip_address && <CopyButton value={ev.ip_address} label="复制登录 IP" />}
                            <span className="text-slate-500">({ev.location_label})</span>
                          </div>
                          {devParts.length > 0 && (
                            <div className="inline-flex items-center gap-1 text-slate-500 min-w-0">
                              <Laptop className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                              <span className="truncate max-w-[220px] sm:max-w-[280px]">{devParts.join(' · ')}</span>
                            </div>
                          )}
                        </div>

                        {!ev.status_ok && ev.failure_reason && (
                          <div className="rounded-lg border border-rose-200/80 bg-rose-50/70 px-2.5 py-1.5 text-rose-900 leading-relaxed">
                            失败原因：{ev.failure_reason}
                            {ev.additional_details ? ` — ${ev.additional_details}` : ''}
                          </div>
                        )}
                      </div>
                    )
                  })}
                </div>
              )
            )}
          </>
        )}
      </div>
    </div>
  )
}
