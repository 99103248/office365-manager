import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  ChevronDown,
  ChevronRight,
  KeyRound,
  LogOut,
  Plus,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  UserCheck,
  UserX,
  X,
} from 'lucide-react'
import { useUnsaved } from '../../context/LeaveGuard'
import { useOrg } from '../../context/OrgContext'
import { api, uncertainWrite } from '../../api/client'
import type { DomainInfo, RoleSummary, SkuInfo, UserDetail, UserRow } from '../../api/types'
import { CollapsibleSection } from '../../components/CollapsibleSection'
import { UsageLocationSelect } from '../../components/UsageLocationSelect'
import { useToast } from '../../components/Toast'
import { markUsersDeleted, markUsersPatched } from '../../lib/optimistic'
import {
  Badge,
  Button,
  Checkbox,
  ConfirmDialog,
  CopyButton,
  DetailSkeleton,
  Drawer,
  Field,
  InlineProgress,
  Input,
  Notice,
  Select,
  Tabs,
  UserAvatar,
} from '../../ui'
import { formatDateTime, formatSeatSummary, isFreeOrViralSku } from '../../utils/format'
import {
  Tier0RoleAuthModal,
  formatRoleBilingual,
  getRoleZhName,
  isTier0PrivilegedRole,
  matchesRoleQuery,
} from './Tier0RoleAuthModal'
import { UserHandoverAuditTab } from './UserHandoverAuditTab'
import { UserMfaTapTab } from './UserMfaTapTab'

export type UserDrawerTabKey = 'overview' | 'licenses' | 'roles' | 'mfa' | 'audit'
type TabKey = UserDrawerTabKey

const EMAIL_ALIAS_REGEX = /^[A-Za-z0-9_!#%^+~.'-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/

function splitUpnParts(upn: string): { local: string; domain: string } {
  const clean = (upn || '').trim()
  const atIdx = clean.indexOf('@')
  if (atIdx < 0) return { local: clean, domain: '' }
  return { local: clean.slice(0, atIdx), domain: clean.slice(atIdx + 1) }
}

function sameSet(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false
  const s = new Set(a)
  return b.every((x) => s.has(x))
}

function sameCaseInsensitiveSet(a: string[], b: string[]): boolean {
  const normA = Array.from(new Set(a.map((x) => x.trim().toLowerCase()).filter(Boolean)))
  const normB = Array.from(new Set(b.map((x) => x.trim().toLowerCase()).filter(Boolean)))
  return sameSet(normA, normB)
}

function extractDisabledPlansMap(licenses: UserDetail['licenses'] | undefined): Record<string, string[]> {
  const out: Record<string, string[]> = {}
  for (const lic of licenses || []) {
    if (!lic.sku_id) continue
    out[lic.sku_id] = Array.from(new Set((lic.disabled_plans || []).map((p) => p.trim().toLowerCase()).filter(Boolean)))
  }
  return out
}

export function UserDrawer({
  open,
  orgId,
  userId,
  initialUser,
  initialTab = 'overview',
  skus,
  verifiedDomains = [],
  allRoles,
  canManageRoles = true,
  ensureAllRoles,
  onRequestEnableRoleManagement,
  onRequestDevicePermissions,
  onClose,
  onChanged,
  onResetPassword,
  refreshNonce,
}: {
  open: boolean
  orgId: string
  userId: string | null
  initialUser?: UserRow | null
  initialTab?: TabKey
  skus: SkuInfo[]
  verifiedDomains?: DomainInfo[]
  allRoles: RoleSummary[]
  canManageRoles?: boolean
  ensureAllRoles: () => void
  onRequestEnableRoleManagement?: () => void
  onRequestDevicePermissions?: (preset: {
    roleWrite?: boolean
    authMethods?: boolean
    oneDriveRead?: boolean
    auditRead?: boolean
  }) => void
  onClose: () => void
  onChanged: (kind: 'profile' | 'roles' | 'licenses' | 'delete') => void
  onResetPassword: (user: UserDetail) => void
  refreshNonce?: number
}) {
  const { showToast } = useToast()
  const seqRef = useRef(0)
  const onCloseRef = useRef(onClose)
  onCloseRef.current = onClose
  const showToastRef = useRef(showToast)
  showToastRef.current = showToast
  const ensureAllRolesRef = useRef(ensureAllRoles)
  ensureAllRolesRef.current = ensureAllRoles

  const { activeOrg } = useOrg()
  const [conflict, setConflict] = useState('')
  const [changeReview, setChangeReview] = useState(false)
  const [tier0AuthMode, setTier0AuthMode] = useState<null | 'roles' | 'upn'>(null)
  const [tier0AuthError, setTier0AuthError] = useState('')
  const [tab, setTab] = useState<TabKey>(initialTab)
  const [loading, setLoading] = useState(false)
  const [detail, setDetail] = useState<UserDetail | null>(null)
  const [saving, setSaving] = useState(false)

  const [profile, setProfile] = useState({
    display_name: '',
    given_name: '',
    surname: '',
    usage_location: '',
    department: '',
    job_title: '',
    office_location: '',
    mobile_phone: '',
    password_never_expires: false,
  })
  const [upnLocal, setUpnLocal] = useState('')
  const [upnDomain, setUpnDomain] = useState('')
  const [allowPrivilegedUpn, setAllowPrivilegedUpn] = useState(false)
  const [otherMails, setOtherMails] = useState<string[]>([])
  const [aliasInput, setAliasInput] = useState('')
  const [aliasError, setAliasError] = useState('')

  const [selectedSkuIds, setSelectedSkuIds] = useState<string[]>([])
  const [disabledPlansBySku, setDisabledPlansBySku] = useState<Record<string, string[]>>({})
  const [expandedPlanSkus, setExpandedPlanSkus] = useState<Record<string, boolean>>({})
  const [selectedRoleIds, setSelectedRoleIds] = useState<string[]>([])
  const [licSearch, setLicSearch] = useState('')
  const [roleSearch, setRoleSearch] = useState('')

  // Confirmations
  const [pendingAction, setPendingAction] = useState<null | { type: 'close' } | { type: 'tab'; next: TabKey }>(null)
  const [revokeOpen, setRevokeOpen] = useState(false)
  const [enableOpen, setEnableOpen] = useState(false)
  const [disableOpen, setDisableOpen] = useState(false)
  const [disableRevoke, setDisableRevoke] = useState(true)
  const [allowPrivilegedDisable, setAllowPrivilegedDisable] = useState(false)
  const [deleteOpen, setDeleteOpen] = useState(false)

  const loadDetail = useCallback(
    async (
      uid: string,
      keepTab = false,
      seed?: UserRow | null,
      targetTab: TabKey = 'overview',
      acknowledgedPatch?: Partial<UserDetail>,
    ) => {
      const seq = ++seqRef.current
      if (!keepTab) {
        setTab(targetTab)
        if (targetTab === 'roles') ensureAllRolesRef.current()
        setLicSearch('')
        setRoleSearch('')
        setExpandedPlanSkus({})
        setTier0AuthMode(null)
        setTier0AuthError('')
        setAliasInput('')
        setAliasError('')
        setAllowPrivilegedUpn(false)
        if (seed && seed.id === uid) {
          const seedParts = splitUpnParts(seed.user_principal_name)
          setDetail({
            ...seed,
            user_type: 'Member',
            other_mails: [],
            last_password_change_at: null,
            licenses: seed.licenses.map((l) => ({ ...l, sku_part_number: l.sku_id, disabled_plans: [] })),
          })
          setProfile({
            display_name: seed.display_name || '',
            given_name: seed.given_name || '',
            surname: seed.surname || '',
            usage_location: seed.usage_location || '',
            department: seed.department || '',
            job_title: seed.job_title || '',
            office_location: '',
            mobile_phone: '',
            password_never_expires: Boolean(seed.password_never_expires),
          })
          setUpnLocal(seedParts.local)
          setUpnDomain(seedParts.domain)
          setOtherMails([])
          setSelectedSkuIds(seed.licenses.map((l) => l.sku_id))
          setDisabledPlansBySku({})
          setSelectedRoleIds(seed.roles.map((r) => r.id))
        } else {
          setDetail(null)
        }
      }
      setLoading(true)
      setConflict('')
      try {
        const fetched = await api.getUserDetail(orgId, uid)
        if (seq !== seqRef.current) return
        const d: UserDetail = acknowledgedPatch ? { ...fetched, ...acknowledgedPatch } : fetched
        const parts = splitUpnParts(d.user_principal_name)
        setDetail(d)
        setProfile({
          display_name: d.display_name || '',
          given_name: d.given_name || '',
          surname: d.surname || '',
          usage_location: d.usage_location || '',
          department: d.department || '',
          job_title: d.job_title || '',
          office_location: d.office_location || '',
          mobile_phone: d.mobile_phone || '',
          password_never_expires: Boolean(d.password_never_expires),
        })
        setUpnLocal(parts.local)
        setUpnDomain(parts.domain)
        setAllowPrivilegedUpn(false)
        setOtherMails(d.other_mails || [])
        setAliasInput('')
        setAliasError('')
        setSelectedSkuIds(d.licenses.map((l) => l.sku_id))
        setDisabledPlansBySku(extractDisabledPlansMap(d.licenses))
        setSelectedRoleIds(d.roles.map((r) => r.id))
      } catch (err: any) {
        if (seq !== seqRef.current) return
        showToastRef.current(err.message || '加载用户失败', 'error')
        onCloseRef.current()
      } finally {
        if (seq === seqRef.current) setLoading(false)
      }
    },
    [orgId],
  )

  useEffect(() => {
    if (open && userId) void loadDetail(userId, false, initialUser, initialTab)
    return () => {
      ++seqRef.current
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, userId, loadDetail])

  useEffect(() => {
    if (open && tab === 'roles' && canManageRoles) {
      ensureAllRolesRef.current()
    }
  }, [open, tab, canManageRoles])

  useEffect(() => {
    if (refreshNonce && open && userId) void loadDetail(userId, true)
  }, [refreshNonce, open, userId, loadDetail])

  const initialSkuIds = useMemo(() => detail?.licenses.map((l) => l.sku_id) || [], [detail])
  const initialDisabledPlansBySku = useMemo(() => extractDisabledPlansMap(detail?.licenses), [detail])
  const initialRoleIds = useMemo(() => detail?.roles.map((r) => r.id) || [], [detail])
  const origUpnParts = useMemo(() => splitUpnParts(detail?.user_principal_name || ''), [detail?.user_principal_name])

  const composedUpn = useMemo(() => {
    const l = upnLocal.trim()
    const d = upnDomain.trim()
    return l && d ? `${l}@${d}` : ''
  }, [upnLocal, upnDomain])

  const upnChanged = Boolean(
    detail &&
      !detail.on_premises_sync_enabled &&
      (upnLocal.trim().toLowerCase() !== origUpnParts.local.toLowerCase() ||
        upnDomain.trim().toLowerCase() !== origUpnParts.domain.toLowerCase()),
  )
  const otherMailsChanged = Boolean(
    detail && (aliasInput.trim().length > 0 || !sameCaseInsensitiveSet(otherMails, detail.other_mails || [])),
  )

  const changedPlanSkuCount = useMemo(() => {
    if (!detail) return 0
    let count = 0
    for (const sid of selectedSkuIds) {
      const curDp = disabledPlansBySku[sid] || []
      const origDp = initialDisabledPlansBySku[sid] || []
      if (!sameCaseInsensitiveSet(curDp, origDp)) count += 1
    }
    return count
  }, [detail, selectedSkuIds, disabledPlansBySku, initialDisabledPlansBySku])

  const dirtyOverview = Boolean(
    detail &&
      (upnChanged ||
        otherMailsChanged ||
        profile.display_name !== (detail.display_name || '') ||
        profile.given_name !== (detail.given_name || '') ||
        profile.surname !== (detail.surname || '') ||
        profile.usage_location !== (detail.usage_location || '') ||
        profile.department !== (detail.department || '') ||
        profile.job_title !== (detail.job_title || '') ||
        profile.office_location !== (detail.office_location || '') ||
        profile.mobile_phone !== (detail.mobile_phone || '') ||
        profile.password_never_expires !== Boolean(detail.password_never_expires)),
  )
  const dirtyLicenses = Boolean(
    detail && (!sameSet(selectedSkuIds, initialSkuIds) || changedPlanSkuCount > 0),
  )
  const dirtyRoles = Boolean(detail && !sameSet(selectedRoleIds, initialRoleIds))
  const isDirty =
    tab === 'overview'
      ? dirtyOverview
      : tab === 'licenses'
        ? dirtyLicenses
        : tab === 'roles'
          ? dirtyRoles
          : false

  useUnsaved(open && isDirty)

  const roleName = (id: string) => {
    const found = allRoles.find((r) => r.id === id) || detail?.roles.find((r) => r.id === id)
    return found ? formatRoleBilingual(found) : id
  }
  const skuName = (id: string) =>
    skus.find((s) => s.sku_id === id)?.product_name ||
    detail?.licenses.find((l) => l.sku_id === id)?.product_name ||
    id
  const roleChange = tab === 'roles'
  const currentIds = roleChange ? initialRoleIds : initialSkuIds
  const wanted = roleChange ? selectedRoleIds : selectedSkuIds
  const nameOf = roleChange ? roleName : skuName
  const adding = wanted.filter((id) => !currentIds.includes(id)).map(nameOf)
  const removing = currentIds.filter((id) => !wanted.includes(id)).map(nameOf)

  const { planChangeSummaries, newlyDisabledPlanCount } = useMemo(() => {
    if (!detail) return { planChangeSummaries: [] as string[], newlyDisabledPlanCount: 0 }
    const summaries: string[] = []
    let disabledTotal = 0
    for (const sid of selectedSkuIds) {
      const curSet = new Set((disabledPlansBySku[sid] || []).map((p) => p.toLowerCase()))
      const origSet = new Set((initialDisabledPlansBySku[sid] || []).map((p) => p.toLowerCase()))
      let newlyDisabled = 0
      let newlyEnabled = 0
      for (const p of curSet) if (!origSet.has(p)) newlyDisabled += 1
      for (const p of origSet) if (!curSet.has(p)) newlyEnabled += 1
      if (newlyDisabled > 0 || newlyEnabled > 0) {
        disabledTotal += newlyDisabled
        const parts: string[] = []
        if (newlyEnabled > 0) parts.push(`新启用 ${newlyEnabled} 项`)
        if (newlyDisabled > 0) parts.push(`新停用 ${newlyDisabled} 项`)
        const pName =
          skus.find((s) => s.sku_id === sid)?.product_name ||
          detail.licenses.find((l) => l.sku_id === sid)?.product_name ||
          sid
        summaries.push(`${pName}（${parts.join('，')}）`)
      }
    }
    return { planChangeSummaries: summaries, newlyDisabledPlanCount: disabledTotal }
  }, [detail, selectedSkuIds, disabledPlansBySku, initialDisabledPlansBySku, skus])

  const tier0ChangedLabels = useMemo(() => {
    if (!detail) return []
    const changedIds = [
      ...selectedRoleIds.filter((id) => !initialRoleIds.includes(id)),
      ...initialRoleIds.filter((id) => !selectedRoleIds.includes(id)),
    ]
    const labels: string[] = []
    for (const id of changedIds) {
      const found = allRoles.find((r) => r.id === id) || detail.roles.find((r) => r.id === id)
      if (found && isTier0PrivilegedRole(found)) {
        const lbl = formatRoleBilingual(found)
        if (!labels.includes(lbl)) labels.push(lbl)
      } else if (isTier0PrivilegedRole({ id })) {
        if (!labels.includes(id)) labels.push(id)
      }
    }
    return labels
  }, [detail, selectedRoleIds, initialRoleIds, allRoles])

  const targetTier0RoleLabels = useMemo(() => {
    if (!detail) return []
    return (detail.roles || [])
      .filter((r) => isTier0PrivilegedRole(r))
      .map((r) => formatRoleBilingual(r))
  }, [detail])

  const licDiff = useMemo(() => {
    const added = selectedSkuIds.filter((id) => !initialSkuIds.includes(id)).length
    const removed = initialSkuIds.filter((id) => !selectedSkuIds.includes(id)).length
    return { added, removed, plansChanged: changedPlanSkuCount }
  }, [selectedSkuIds, initialSkuIds, changedPlanSkuCount])

  const discardCurrent = () => {
    if (!detail) return
    if (tab === 'overview') {
      const parts = splitUpnParts(detail.user_principal_name)
      setProfile({
        display_name: detail.display_name || '',
        given_name: detail.given_name || '',
        surname: detail.surname || '',
        usage_location: detail.usage_location || '',
        department: detail.department || '',
        job_title: detail.job_title || '',
        office_location: detail.office_location || '',
        mobile_phone: detail.mobile_phone || '',
        password_never_expires: Boolean(detail.password_never_expires),
      })
      setUpnLocal(parts.local)
      setUpnDomain(parts.domain)
      setAllowPrivilegedUpn(false)
      setOtherMails(detail.other_mails || [])
      setAliasInput('')
      setAliasError('')
    } else if (tab === 'licenses') {
      setSelectedSkuIds(initialSkuIds)
      setDisabledPlansBySku(initialDisabledPlansBySku)
    } else if (tab === 'roles') {
      setSelectedRoleIds(initialRoleIds)
    }
  }

  const resolveAliasesWithInput = (rawText?: string): string[] | null => {
    const raw = (rawText !== undefined ? rawText : aliasInput).trim()
    if (!raw) return otherMails
    const tokens = raw
      .split(/[,;\s]+/)
      .map((t) => t.trim())
      .filter(Boolean)
    const next = [...otherMails]
    const seen = new Set(next.map((x) => x.toLowerCase()))
    for (const tok of tokens) {
      if (tok.length > 254 || !EMAIL_ALIAS_REGEX.test(tok)) {
        setAliasError(`邮箱格式无效：${tok}`)
        return null
      }
      const low = tok.toLowerCase()
      if (!seen.has(low)) {
        seen.add(low)
        next.push(tok)
      }
    }
    if (next.length > 25) {
      setAliasError('单个用户最多支持添加 25 个备用邮箱')
      return null
    }
    setOtherMails(next)
    setAliasInput('')
    setAliasError('')
    return next
  }

  const reportConflict = async (err: any) => {
    if (!detail) return
    setConflict(err.message)
    if (err.status !== 409) return
    try {
      const latest = await api.getUserDetail(orgId, detail.id)
      const changes: string[] = []
      if (tab === 'overview') {
        const names = {
          user_principal_name: '登录名 (UPN)',
          display_name: '显示名称',
          given_name: '名',
          surname: '姓',
          usage_location: '地区',
          department: '部门',
          job_title: '职位',
          office_location: '办公地点',
          mobile_phone: '联系电话',
          password_never_expires: '密码永不过期',
          account_enabled: '启用状态',
        }
        for (const key of Object.keys(names) as (keyof typeof names)[]) {
          if ((latest[key] ?? '') !== (detail[key] ?? '')) {
            const show = (v: string | boolean | null | undefined) =>
              v == null
                ? '未核实'
                : typeof v === 'boolean'
                  ? key === 'password_never_expires'
                    ? v
                      ? '永不过期'
                      : '默认过期'
                    : v
                      ? '启用'
                      : '禁用'
                  : v || '空'
            changes.push(names[key] + ' ' + show(detail[key]) + ' → ' + show(latest[key]))
          }
        }
        if (!sameCaseInsensitiveSet(latest.other_mails || [], detail.other_mails || [])) {
          changes.push(
            '备用邮箱 ' +
              ((detail.other_mails || []).join(', ') || '空') +
              ' → ' +
              ((latest.other_mails || []).join(', ') || '空'),
          )
        }
      } else if (!(roleChange ? latest.roles_unknown : latest.licenses_unknown)) {
        const fresh = roleChange ? latest.roles.map((r) => r.id) : latest.licenses.map((l) => l.sku_id)
        for (const id of fresh) if (!currentIds.includes(id)) changes.push('已新增 ' + nameOf(id))
        for (const id of currentIds) if (!fresh.includes(id)) changes.push('已移除 ' + nameOf(id))
        if (!roleChange) {
          const freshPlans = extractDisabledPlansMap(latest.licenses)
          for (const sid of fresh) {
            if (
              currentIds.includes(sid) &&
              !sameCaseInsensitiveSet(freshPlans[sid] || [], initialDisabledPlansBySku[sid] || [])
            ) {
              changes.push(`子服务状态已变更 (${skuName(sid)})`)
            }
          }
        }
      }
      setConflict([err.message, ...changes].join(' · '))
    } catch {
      /* Retain the server conflict when the second read is unavailable. */
    }
  }

  const handleSave = async (stepUpCreds?: { admin_password: string; totp_code: string }) => {
    if (!detail || loading || saving) return
    let resolvedOtherMails = otherMails
    if (tab === 'overview' && aliasInput.trim()) {
      const parsed = resolveAliasesWithInput()
      if (!parsed) return
      resolvedOtherMails = parsed
    }
    setSaving(true)
    if (stepUpCreds) setTier0AuthError('')
    let acknowledgedPatch: Partial<UserDetail> | undefined
    try {
      if (tab === 'overview') {
        const stringNames = {
          display_name: 'displayName',
          given_name: 'givenName',
          surname: 'surname',
          usage_location: 'usageLocation',
          department: 'department',
          job_title: 'jobTitle',
          office_location: 'officeLocation',
          mobile_phone: 'mobilePhone',
        } as const
        const patch: Record<string, any> = {}
        const original: Record<string, any> = {}
        for (const key of Object.keys(stringNames) as (keyof typeof stringNames)[]) {
          const curVal = detail[key] || ''
          if (profile[key] === curVal) continue
          patch[key] = profile[key].trim()
          original[stringNames[key]] = curVal
        }
        if (upnChanged) {
          if (!upnLocal.trim() || !upnDomain.trim()) {
            showToast('登录名用户名和主域名均不能为空', 'warning')
            setSaving(false)
            return
          }
          patch.user_principal_name = composedUpn
          original.userPrincipalName = detail.user_principal_name
          if (hasAdminRoles || allowPrivilegedUpn) {
            patch.allow_privileged = allowPrivilegedUpn
          }
        }
        if (!sameCaseInsensitiveSet(resolvedOtherMails, detail.other_mails || [])) {
          patch.other_mails = resolvedOtherMails
          original.otherMails = detail.other_mails || []
        }
        const origPwNever = Boolean(detail.password_never_expires)
        if (profile.password_never_expires !== origPwNever) {
          patch.password_never_expires = profile.password_never_expires
          original.passwordPolicies = detail.password_policies ?? (origPwNever ? 'DisablePasswordExpiration' : '')
          original.passwordNeverExpires = origPwNever
          original.password_never_expires = origPwNever
        }
        const res = await api.updateUser(orgId, detail.id, {
          ...patch,
          target_upn: detail.user_principal_name,
          original,
          ...(stepUpCreds || {}),
        })
        const listPatch: {
          user_principal_name?: string
          display_name?: string
          given_name?: string
          surname?: string
          usage_location?: string
          department?: string
          job_title?: string
          password_never_expires?: boolean
        } = {}
        if (typeof res.user_principal_name === 'string') listPatch.user_principal_name = res.user_principal_name
        else if (typeof patch.user_principal_name === 'string') listPatch.user_principal_name = patch.user_principal_name
        if (typeof patch.display_name === 'string') listPatch.display_name = patch.display_name
        if (typeof patch.given_name === 'string') listPatch.given_name = patch.given_name
        if (typeof patch.surname === 'string') listPatch.surname = patch.surname
        if (typeof patch.usage_location === 'string') listPatch.usage_location = patch.usage_location
        if (typeof patch.department === 'string') listPatch.department = patch.department
        if (typeof patch.job_title === 'string') listPatch.job_title = patch.job_title
        if (typeof patch.password_never_expires === 'boolean') listPatch.password_never_expires = patch.password_never_expires
        if (Object.keys(listPatch).length > 0) {
          markUsersPatched(orgId, [detail.id], listPatch)
        }
        acknowledgedPatch = {
          ...listPatch,
          ...(typeof patch.office_location === 'string' ? { office_location: patch.office_location } : {}),
          ...(typeof patch.mobile_phone === 'string' ? { mobile_phone: patch.mobile_phone } : {}),
          ...(patch.other_mails !== undefined ? { other_mails: patch.other_mails } : {}),
        }
        setTier0AuthMode(null)
        setTier0AuthError('')
        showToast(patch.user_principal_name ? '已更新登录名 (UPN) 与资料' : '已保存资料', 'success')
      } else if (tab === 'licenses') {
        const activeDpPayload: Record<string, string[]> = {}
        for (const sid of selectedSkuIds) {
          if (disabledPlansBySku[sid] !== undefined || initialDisabledPlansBySku[sid] !== undefined) {
            activeDpPayload[sid] = disabledPlansBySku[sid] || []
          }
        }
        await api.updateUserLicenses(orgId, detail.id, selectedSkuIds, initialSkuIds, {
          disabled_plans_by_sku: activeDpPayload,
          original_disabled_plans_by_sku: initialDisabledPlansBySku,
        })
        const addLicenses = selectedSkuIds
          .filter((id) => !initialSkuIds.includes(id))
          .map((id) => ({
            sku_id: id,
            product_name: skus.find((s) => s.sku_id === id)?.product_name || id,
          }))
        const removeLicenseIds = initialSkuIds.filter((id) => !selectedSkuIds.includes(id))
        if (addLicenses.length > 0 || removeLicenseIds.length > 0) {
          markUsersPatched(orgId, [detail.id], { addLicenses, removeLicenseIds })
        }
        const ackLicenses: UserDetail['licenses'] = selectedSkuIds.map((sid) => {
          const existing = detail.licenses.find((l) => l.sku_id === sid)
          const skuMeta = skus.find((s) => s.sku_id === sid)
          const dpList = (activeDpPayload[sid] || []).map((p) => p.trim().toLowerCase()).filter(Boolean)
          return {
            sku_id: sid,
            sku_part_number: existing?.sku_part_number || skuMeta?.sku_part_number || sid,
            product_name: existing?.product_name || skuMeta?.product_name || sid,
            inherited: existing?.inherited,
            source_unknown: existing?.source_unknown,
            assigned_by_group_id: existing?.assigned_by_group_id,
            assigned_by_group_name: existing?.assigned_by_group_name,
            disabled_plans: dpList,
            disabled_plans_count: dpList.length,
          }
        })
        acknowledgedPatch = { licenses: ackLicenses }
        showToast(changedPlanSkuCount > 0 ? '已更新许可证与子服务开关' : '已更新许可', 'success')
      } else if (tab === 'roles') {
        await api.updateUserRoles(orgId, detail.id, selectedRoleIds, initialRoleIds, {
          target_upn: detail.user_principal_name,
          ...(stepUpCreds || {}),
        })
        setTier0AuthMode(null)
        setTier0AuthError('')
        showToast(
          tier0ChangedLabels.length > 0 ? '已通过双重验证并完成最高特权角色更新' : '已更新目录角色',
          'success',
        )
      }
      onChanged(tab === 'roles' || tab === 'licenses' ? tab : 'profile')
      await loadDetail(detail.id, true, undefined, 'overview', acknowledgedPatch)
    } catch (err: any) {
      const errMsg = String(err?.message || '')
      if (
        !stepUpCreds &&
        tab === 'overview' &&
        upnChanged &&
        (err?.status === 400 || err?.status === 403) &&
        (errMsg.includes('2FA') || errMsg.includes('二次验证码'))
      ) {
        setTier0AuthError('')
        setTier0AuthMode('upn')
        return
      }
      if (stepUpCreds && err?.status !== 409 && !uncertainWrite(err)) {
        setTier0AuthError(err?.message || '双重安全验证未通过，请重试')
        return
      }
      setTier0AuthMode(null)
      if (err.status === 409 || uncertainWrite(err) || roleChange) await reportConflict(err)
      else showToast(err.message || '保存失败', 'error')
    } finally {
      setChangeReview(false)
      setSaving(false)
    }
  }

  const handleToggleEnabled = async (enable: boolean, forceAllowPrivileged = false) => {
    if (!detail || detail.account_enabled == null || loading || saving) return
    setSaving(true)
    try {
      const res = await api.updateUser(orgId, detail.id, {
        account_enabled: enable,
        revoke_sessions: !enable && disableRevoke,
        allow_privileged: !enable && (forceAllowPrivileged || allowPrivilegedDisable),
        target_upn: detail.user_principal_name,
        original: { accountEnabled: detail.account_enabled },
      })
      markUsersPatched(orgId, [detail.id], { account_enabled: enable })
      setEnableOpen(false)
      if (!enable && disableRevoke) {
        if (res.sessions_revoked === true) {
          showToast('已禁用账号并撤销会话', 'success')
        } else if (res.sessions_revoked === false) {
          showToast(res.revoke_warning || '账号已禁用，但会话未能撤销。请单独重试撤销会话。', 'warning')
        } else {
          try {
            await api.revokeUserSessions(orgId, detail.id)
            showToast('已禁用账号并撤销会话', 'success')
          } catch (err) {
            showToast(uncertainWrite(err) ? '账号已禁用，会话撤销待核实。' : '账号已禁用，会话撤销失败。', 'warning')
          }
        }
      } else {
        showToast(enable ? '已启用' : '已禁用', 'success')
      }
      setDisableOpen(false)
      setAllowPrivilegedDisable(false)
      onChanged('profile')
      await loadDetail(detail.id, true)
    } catch (err: any) {
      if (!enable && (String(err?.message || '').includes('特权角色') || String(err?.message || '').includes('管理员'))) {
        setAllowPrivilegedDisable(true)
        showToast(err.message || '操作失败', 'error')
        return
      }
      setEnableOpen(false)
      setDisableOpen(false)
      if (err.status === 409 || uncertainWrite(err)) await reportConflict(err)
      else showToast(err.message || '操作失败', 'error')
    } finally {
      setSaving(false)
    }
  }

  const handleRevoke = async () => {
    if (!detail || loading || saving) return
    setSaving(true)
    try {
      await api.revokeUserSessions(orgId, detail.id)
      showToast('已撤销登录会话', 'success')
      setRevokeOpen(false)
    } catch (err: any) {
      setRevokeOpen(false)
      if (uncertainWrite(err)) setConflict(err.message)
      else showToast(err.message || '撤销失败', 'error')
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async () => {
    if (!detail || loading || saving) return
    setSaving(true)
    try {
      await api.deleteUser(orgId, detail.id)
      markUsersDeleted(orgId, [detail.id])
      showToast('已移入回收站', 'success')
      setDeleteOpen(false)
      onChanged('delete')
      onClose()
    } catch (err: any) {
      setDeleteOpen(false)
      if (uncertainWrite(err)) setConflict(err.message)
      else showToast(err.message || '删除失败', 'error')
    } finally {
      setSaving(false)
    }
  }

  const sortedSkus = useMemo(() => {
    const q = licSearch.trim().toLowerCase()
    return [...skus]
      .filter((s) => !q || s.product_name.toLowerCase().includes(q) || s.sku_part_number.toLowerCase().includes(q))
      .sort((a, b) => Number(selectedSkuIds.includes(b.sku_id)) - Number(selectedSkuIds.includes(a.sku_id)))
  }, [skus, licSearch, selectedSkuIds])

  const sortedRoles = useMemo(() => {
    return [...allRoles]
      .filter((r) => matchesRoleQuery(r, roleSearch))
      .sort((a, b) => {
        const selDiff = Number(selectedRoleIds.includes(b.id)) - Number(selectedRoleIds.includes(a.id))
        if (selDiff !== 0) return selDiff
        return 0
      })
  }, [allRoles, roleSearch, selectedRoleIds])

  const protectedDelete = Boolean(detail && (detail.roles_unknown || detail.roles.length > 0))
  const hasAdminRoles = Boolean(detail && (detail.roles_unknown || detail.roles.length > 0))
  const needsTier0StepUp = Boolean(
    (tab === 'roles' && tier0ChangedLabels.length > 0) ||
      (tab === 'overview' && upnChanged && targetTier0RoleLabels.length > 0),
  )

  return (
    <>
      <Drawer
        open={open}
        size="xl"
        busy={saving}
        closeOnBackdrop={!isDirty}
        title={
          detail ? (
            <span className="inline-flex items-center gap-2.5 min-w-0 flex-wrap">
              <UserAvatar name={detail.display_name} upn={detail.user_principal_name} size="md" />
              <span className="truncate">{detail.display_name}</span>
              <Badge tone={detail.account_enabled == null ? 'warning' : detail.account_enabled ? 'success' : 'danger'}>
                {detail.account_enabled == null ? '状态未核实' : detail.account_enabled ? '启用' : '禁用'}
              </Badge>
              {detail.on_premises_sync_enabled && <Badge tone="neutral">AD 同步</Badge>}
            </span>
          ) : (
            '用户详情'
          )
        }
        subtitle={
          detail && (
            <span className="inline-flex items-center gap-1 font-mono">
              {detail.user_principal_name}
              <CopyButton value={detail.user_principal_name} label="复制登录名" />
            </span>
          )
        }
        headerExtra={
          detail && !loading && !isDirty && !conflict && (
            <div className="grid grid-cols-3 sm:flex sm:flex-wrap sm:items-center gap-1.5 sm:gap-2">
              <Button
                size="sm"
                variant="secondary"
                className="px-2 sm:px-3"
                icon={<KeyRound className="w-3.5 h-3.5" />}
                onClick={() => onResetPassword(detail)}
              >
                重置密码
              </Button>
              {detail.account_enabled == null ? null : detail.account_enabled ? (
                <Button
                  size="sm"
                  variant="secondary"
                  className="px-2 sm:px-3"
                  disabled={saving}
                  icon={<UserX className="w-3.5 h-3.5" />}
                  onClick={() => {
                    setDisableRevoke(true)
                    setAllowPrivilegedDisable(false)
                    setDisableOpen(true)
                  }}
                >
                  禁用
                </Button>
              ) : (
                <Button
                  size="sm"
                  variant="secondary"
                  className="px-2 sm:px-3"
                  loading={saving}
                  icon={<UserCheck className="w-3.5 h-3.5" />}
                  onClick={() => setEnableOpen(true)}
                >
                  启用
                </Button>
              )}
              <Button
                size="sm"
                variant="ghost"
                className="px-2 sm:px-3"
                disabled={saving}
                icon={<LogOut className="w-3.5 h-3.5" />}
                onClick={() => setRevokeOpen(true)}
              >
                撤销会话
              </Button>
            </div>
          )
        }
        onClose={() => {
          ++seqRef.current
          onClose()
        }}
        onRequestClose={() => {
          if (isDirty) setPendingAction({ type: 'close' })
          else onClose()
        }}
        footer={
          isDirty && (
            <>
              <span className="text-xs font-medium text-amber-700">
                有未保存的修改
                {needsTier0StepUp && (
                  <span className="ml-2 text-rose-600 font-semibold">
                    （涉及最高特权账号/角色，保存时需验证管理员密码+2FA）
                  </span>
                )}
                {tab === 'licenses' && (licDiff.added > 0 || licDiff.removed > 0 || licDiff.plansChanged > 0) && (
                  <span className="ml-2 font-mono">
                    {licDiff.added > 0 && <span className="text-emerald-600">+{licDiff.added}</span>}
                    {licDiff.added > 0 && licDiff.removed > 0 && ' '}
                    {licDiff.removed > 0 && <span className="text-rose-600">−{licDiff.removed}</span>}
                    {licDiff.plansChanged > 0 && (
                      <span className="text-blue-600 ml-1">子服务调整 {licDiff.plansChanged}</span>
                    )}
                  </span>
                )}
              </span>
              <div className="flex items-center gap-2">
                <Button size="sm" variant="secondary" disabled={saving} onClick={discardCurrent}>
                  放弃
                </Button>
                <Button
                  size="sm"
                  variant={needsTier0StepUp ? 'danger' : 'primary'}
                  loading={saving}
                  disabled={
                    loading ||
                    !!conflict ||
                    (tab === 'overview' && upnChanged && (!upnLocal.trim() || !upnDomain.trim() || (hasAdminRoles && !allowPrivilegedUpn))) ||
                    (tab === 'licenses' && detail?.licenses_unknown) ||
                    (tab === 'roles' && (!canManageRoles || detail?.roles_unknown || !allRoles.length))
                  }
                  onClick={() => {
                    if (roleChange && tier0ChangedLabels.length > 0) {
                      setTier0AuthError('')
                      setTier0AuthMode('roles')
                      return
                    }
                    if (tab === 'overview' && upnChanged && targetTier0RoleLabels.length > 0) {
                      setTier0AuthError('')
                      setTier0AuthMode('upn')
                      return
                    }
                    if (roleChange || (tab === 'licenses' && (removing.length > 0 || newlyDisabledPlanCount > 0))) {
                      setChangeReview(true)
                      return
                    }
                    void handleSave()
                  }}
                >
                  {needsTier0StepUp ? '安全验证并保存' : '保存'}
                </Button>
              </div>
            </>
          )
        }
      >
        {loading && !detail ? (
          <DetailSkeleton />
        ) : detail ? (
          <div className="relative space-y-4 min-w-0">
            {conflict && (
              <Notice
                tone="warning"
                action={
                  <Button size="sm" onClick={() => void loadDetail(detail.id, true)}>
                    放弃草稿并刷新
                  </Button>
                }
              >
                <div className="break-all">{conflict}</div>
              </Notice>
            )}
            <InlineProgress active={loading} />
            <Tabs
              idPrefix="user-drawer"
              value={tab}
              onChange={(next) => {
                if (next === tab) return
                if (next === 'roles' && canManageRoles) ensureAllRolesRef.current()
                if (isDirty) setPendingAction({ type: 'tab', next })
                else setTab(next)
              }}
              items={[
                { key: 'overview', label: '概览' },
                { key: 'licenses', label: '许可', count: selectedSkuIds.length },
                { key: 'roles', label: '角色', count: selectedRoleIds.length },
                { key: 'mfa', label: 'MFA 与通行证' },
                { key: 'audit', label: '网盘与登录' },
              ]}
            />

            {(tab === 'overview' || tab === 'licenses' || tab === 'roles') && (
              <div
                role="tabpanel"
                id={`user-drawer-panel-${tab}`}
                aria-labelledby={`user-drawer-tab-${tab}`}
                className="min-w-0"
              >
                <fieldset disabled={loading || saving || !!conflict} aria-busy={loading} className="space-y-4 min-w-0">
                  {tab === 'overview' && (
                    <div className="space-y-4">
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs bg-surface-2/60 border border-slate-200 rounded-xl p-3">
                        <div>
                          <span className="text-slate-500">创建时间：</span>
                          <span className="tabular-nums text-slate-800">{formatDateTime(detail.created_at)}</span>
                        </div>
                        <div>
                          <span className="text-slate-500">上次改密：</span>
                          <span className="tabular-nums text-slate-800">
                            {formatDateTime(detail.last_password_change_at)}
                          </span>
                        </div>
                      </div>

                      {/* UPN (User Principal Name & Domain Switcher) */}
                      <div className="rounded-xl border border-slate-200 bg-surface-2/45 p-3.5 space-y-2.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-slate-800">
                            登录名 (UPN) 与主域名后缀
                          </span>
                          {detail.mail && (
                            <span className="text-[11.5px] text-slate-500 font-mono truncate max-w-full">
                              主邮箱：{detail.mail}
                            </span>
                          )}
                        </div>
                        {(() => {
                          const curDom = splitUpnParts(detail.user_principal_name).domain
                          const domainChoices = [...verifiedDomains]
                          if (
                            curDom &&
                            !domainChoices.some((d) => d.id.toLowerCase() === curDom.toLowerCase())
                          ) {
                            domainChoices.unshift({
                              id: curDom,
                              is_default: false,
                              is_initial: false,
                              is_verified: true,
                            })
                          }
                          return (
                            <div className="flex flex-col sm:flex-row sm:items-center gap-2">
                              <Input
                                aria-label="登录名用户名部分"
                                value={upnLocal}
                                disabled={Boolean(detail.on_premises_sync_enabled)}
                                onChange={(e) => setUpnLocal(e.target.value.replace(/@/g, ''))}
                                placeholder="用户名（不含 @）"
                                className="font-mono text-xs sm:flex-1"
                              />
                              <div className="flex items-center gap-1.5 sm:max-w-[56%]">
                                <span className="text-slate-400 font-mono text-sm select-none">@</span>
                                {domainChoices.length > 0 ? (
                                  <Select
                                    aria-label="登录名主域名后缀"
                                    value={upnDomain}
                                    disabled={Boolean(detail.on_premises_sync_enabled)}
                                    onChange={(e) => setUpnDomain(e.target.value)}
                                    className="font-mono text-xs flex-1"
                                  >
                                    {domainChoices.map((d) => (
                                      <option key={d.id} value={d.id}>
                                        {d.id}
                                        {d.is_default ? ' (默认)' : ''}
                                      </option>
                                    ))}
                                  </Select>
                                ) : (
                                  <Input
                                    aria-label="登录名主域名后缀"
                                    value={upnDomain}
                                    disabled={Boolean(detail.on_premises_sync_enabled)}
                                    onChange={(e) => setUpnDomain(e.target.value.replace(/^@+/, ''))}
                                    className="font-mono text-xs flex-1"
                                  />
                                )}
                              </div>
                            </div>
                          )
                        })()}
                        {detail.on_premises_sync_enabled ? (
                          <div className="text-[11.5px] text-slate-500">
                            该账号由本地 Active Directory 同步管理 (AD 同步)，无法在云端直接修改登录名 (UPN)。
                          </div>
                        ) : upnChanged ? (
                          <div className="space-y-2 pt-0.5 text-xs">
                            {!upnLocal.trim() || !upnDomain.trim() ? (
                              <div className="text-amber-700">登录名用户名和主域名均不能为空</div>
                            ) : (
                              <div className="text-blue-700">
                                保存后登录名将变更为：<strong className="font-mono break-all">{composedUpn}</strong>
                              </div>
                            )}
                            {hasAdminRoles && (
                              <Checkbox
                                checked={allowPrivilegedUpn}
                                onChange={(e) => setAllowPrivilegedUpn(e.target.checked)}
                                label={
                                  detail.roles_unknown
                                    ? '当前目录角色状态未核实，我已确认风险并修改其登录名 (UPN)'
                                    : '我已核实该账号拥有目录管理员角色，确认修改其登录名 (UPN)'
                                }
                              />
                            )}
                          </div>
                        ) : null}

                        {/* Email Aliases / Alternate Emails (otherMails) */}
                        <div className="pt-2 border-t border-slate-200/75 space-y-2">
                          <div className="flex flex-wrap items-center justify-between gap-1 text-xs">
                            <span className="font-medium text-slate-700">
                              备用邮箱与联系别名 (<code className="font-mono">otherMails</code>
                              {otherMails.length > 0 ? ` · ${otherMails.length}` : ''})
                            </span>
                            <span className="text-[11px] text-slate-400">支持自助密码重置通知与多邮箱检索</span>
                          </div>
                          {otherMails.length > 0 && (
                            <div className="flex flex-wrap gap-1.5">
                              {otherMails.map((addr) => (
                                <span
                                  key={addr}
                                  className="inline-flex items-center gap-1 pl-2.5 pr-1 py-0.5 rounded-lg border border-slate-200 bg-surface text-xs font-mono text-slate-800 max-w-full"
                                >
                                  <span className="truncate max-w-[240px]">{addr}</span>
                                  <button
                                    type="button"
                                    aria-label={`移除备用邮箱 ${addr}`}
                                    onClick={() =>
                                      setOtherMails((prev) =>
                                        prev.filter((m) => m.toLowerCase() !== addr.toLowerCase()),
                                      )
                                    }
                                    className="w-6 h-6 -mr-0.5 rounded inline-flex items-center justify-center text-slate-400 hover:text-rose-600 hover:bg-rose-50 cursor-pointer shrink-0"
                                  >
                                    <X className="w-3.5 h-3.5" />
                                  </button>
                                </span>
                              ))}
                            </div>
                          )}
                          <div className="flex items-center gap-2">
                            <Input
                              aria-label="添加备用邮箱地址"
                              value={aliasInput}
                              onChange={(e) => {
                                setAliasInput(e.target.value)
                                if (aliasError) setAliasError('')
                              }}
                              onKeyDown={(e) => {
                                if (e.nativeEvent.isComposing) return
                                if (e.key === 'Enter') {
                                  e.preventDefault()
                                  resolveAliasesWithInput()
                                }
                              }}
                              placeholder="输入备用邮箱地址，按回车或点击添加…"
                              className="text-xs font-mono"
                            />
                            <Button
                              size="xs"
                              variant="secondary"
                              className="shrink-0"
                              disabled={!aliasInput.trim()}
                              icon={<Plus className="w-3.5 h-3.5" />}
                              onClick={() => {
                                resolveAliasesWithInput()
                              }}
                            >
                              添加
                            </Button>
                          </div>
                          {aliasError && <div className="text-xs text-rose-600">{aliasError}</div>}
                        </div>
                      </div>

                      <Field label="显示名称">
                        <Input
                          value={profile.display_name}
                          onChange={(e) => setProfile({ ...profile, display_name: e.target.value })}
                        />
                      </Field>

                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                        <Field label="姓">
                          <Input
                            value={profile.surname}
                            onChange={(e) => setProfile({ ...profile, surname: e.target.value })}
                          />
                        </Field>
                        <Field label="名">
                          <Input
                            value={profile.given_name}
                            onChange={(e) => setProfile({ ...profile, given_name: e.target.value })}
                          />
                        </Field>
                        <Field label="地区代码">
                          <UsageLocationSelect
                            value={profile.usage_location}
                            onChange={(val) => setProfile({ ...profile, usage_location: val })}
                            allowEmpty={false}
                            emptyLabel="未设置"
                          />
                        </Field>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <Field label="部门">
                          <Input
                            placeholder="例如：研发部 / IT"
                            value={profile.department}
                            onChange={(e) => setProfile({ ...profile, department: e.target.value })}
                          />
                        </Field>
                        <Field label="职位">
                          <Input
                            placeholder="例如：系统架构师"
                            value={profile.job_title}
                            onChange={(e) => setProfile({ ...profile, job_title: e.target.value })}
                          />
                        </Field>
                        <Field label="办公地点">
                          <Input
                            placeholder="例如：总部 A 座 8F"
                            value={profile.office_location}
                            onChange={(e) => setProfile({ ...profile, office_location: e.target.value })}
                          />
                        </Field>
                        <Field label="联系电话">
                          <Input
                            placeholder="例如：+86 13800138000"
                            value={profile.mobile_phone}
                            onChange={(e) => setProfile({ ...profile, mobile_phone: e.target.value })}
                          />
                        </Field>
                      </div>

                      <label className="flex items-start gap-3 rounded-xl border border-slate-200 bg-surface-2/55 p-3.5 cursor-pointer hover:border-slate-300 transition-colors">
                        <Checkbox
                          className="mt-0.5"
                          checked={profile.password_never_expires}
                          onChange={(e) => setProfile({ ...profile, password_never_expires: e.target.checked })}
                        />
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-medium text-slate-900">
                              密码永不过期 (DisablePasswordExpiration)
                            </span>
                            {profile.password_never_expires && <Badge tone="primary">永不过期</Badge>}
                          </div>
                          <div className="text-xs text-slate-500">
                            上次密码变更时间：
                            <span className="tabular-nums text-slate-700">
                              {formatDateTime(detail.last_password_change_at)}
                            </span>
                          </div>
                          <div className="text-xs text-slate-500 leading-relaxed">
                            开启后为该账号写入云端 <code className="font-mono">DisablePasswordExpiration</code> 策略，防止 90 天云端密码过期导致客户端或自动化登录被锁定。
                          </div>
                        </div>
                      </label>

                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-medium text-slate-700">
                            所属目录群组{detail.groups?.length ? ` (${detail.groups.length})` : ''}
                          </span>
                        </div>
                        {detail.groups_unknown ? (
                          <div className="rounded-xl border border-amber-200 bg-amber-50/60 px-3 py-2 text-xs text-amber-800">
                            群组未核实
                          </div>
                        ) : detail.groups && detail.groups.length > 0 ? (
                          <div className="rounded-xl border border-slate-200 bg-surface-2/40 p-2.5 flex flex-wrap gap-1.5">
                            {detail.groups.map((g) => (
                              <span
                                key={g.id}
                                title={[g.display_name, g.group_type_label, g.mail].filter(Boolean).join(' · ')}
                                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-slate-200 bg-surface text-xs text-slate-800 max-w-full"
                              >
                                <span className="font-medium truncate max-w-[210px]">{g.display_name}</span>
                                {g.group_type_label && (
                                  <span className="text-[11px] text-slate-500 shrink-0">{g.group_type_label}</span>
                                )}
                                {g.is_dynamic && (
                                  <Badge tone="primary" className="px-1.5 py-0 text-[11px]">
                                    动态
                                  </Badge>
                                )}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <div className="rounded-xl border border-slate-200 bg-surface-2/35 px-3 py-2.5 text-xs text-slate-400">
                            暂未加入任何目录群组
                          </div>
                        )}
                      </div>

                      <CollapsibleSection title="危险操作" tone="danger">
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <div className="text-slate-600">
                            {protectedDelete
                              ? '该用户拥有目录角色或角色未核实，无法直接删除。'
                              : '将用户移入回收站，30 天内可恢复。'}
                          </div>
                          <Button
                            size="sm"
                            variant="danger-soft"
                            disabled={isDirty || saving || protectedDelete}
                            icon={<Trash2 className="w-3.5 h-3.5" />}
                            onClick={() => setDeleteOpen(true)}
                          >
                            删除用户
                          </Button>
                        </div>
                      </CollapsibleSection>
                    </div>
                  )}

                  {tab === 'licenses' && (
                    <div className="space-y-3">
                      {detail.licenses_unknown && <Notice tone="warning">许可未核实，已暂停修改。</Notice>}
                      <div className="relative">
                        <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                        <Input
                          aria-label="搜索许可"
                          value={licSearch}
                          onChange={(e) => setLicSearch(e.target.value)}
                          placeholder="搜索许可证或展开「子服务」精细开关 Exchange / Teams / Copilot…"
                          className="pl-8 sm:h-8 text-xs"
                        />
                      </div>
                      {(() => {
                        const searching = Boolean(licSearch.trim())
                        const primaryList = searching
                          ? sortedSkus
                          : sortedSkus.filter((s) => selectedSkuIds.includes(s.sku_id) || !isFreeOrViralSku(s))
                        const foldedFreeList = searching
                          ? []
                          : sortedSkus.filter((s) => !selectedSkuIds.includes(s.sku_id) && isFreeOrViralSku(s))
                        const renderItem = (s: SkuInfo) => {
                          const checked = selectedSkuIds.includes(s.sku_id)
                          const source = detail.licenses.find((l) => l.sku_id === s.sku_id)
                          const disabled = Boolean(
                            detail.licenses_unknown ||
                              source?.inherited ||
                              source?.source_unknown ||
                              (!checked && s.available === 0),
                          )
                          const plans = s.service_plans || []
                          const curDisabledList = disabledPlansBySku[s.sku_id] || []
                          const curDisabledSet = new Set(curDisabledList.map((p) => p.toLowerCase()))
                          const toggleablePlans = plans.filter((p) => Boolean(p.id) && p.can_toggle !== false)
                          const disabledCount = checked
                            ? plans.length > 0
                              ? plans.filter((p) => p.id && curDisabledSet.has(p.id.toLowerCase())).length
                              : curDisabledSet.size || source?.disabled_plans_count || 0
                            : 0
                          const enabledCount = Math.max(0, plans.length - disabledCount)
                          const isExpanded = Boolean(expandedPlanSkus[s.sku_id])

                          const togglePlan = (planId: string, enablePlan: boolean) => {
                            const low = planId.trim().toLowerCase()
                            if (!low) return
                            setDisabledPlansBySku((prev) => {
                              const cur = new Set((prev[s.sku_id] || []).map((x) => x.toLowerCase()))
                              if (enablePlan) cur.delete(low)
                              else cur.add(low)
                              return { ...prev, [s.sku_id]: Array.from(cur) }
                            })
                          }

                          return (
                            <div
                              key={s.sku_id}
                              className={
                                disabled && !plans.length
                                  ? 'opacity-55'
                                  : checked
                                    ? 'bg-blue-50/45'
                                    : 'hover:bg-surface-2/60'
                              }
                            >
                              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between px-3 py-2.5 text-sm gap-1.5 sm:gap-2">
                                <label
                                  className={`flex items-center gap-2.5 min-w-0 flex-1 ${
                                    disabled ? 'opacity-65 cursor-not-allowed' : 'cursor-pointer'
                                  }`}
                                >
                                  <Checkbox
                                    checked={checked}
                                    disabled={disabled}
                                    onChange={(e) =>
                                      setSelectedSkuIds((prev) =>
                                        e.target.checked ? [...prev, s.sku_id] : prev.filter((id) => id !== s.sku_id),
                                      )
                                    }
                                  />
                                  <div className="min-w-0">
                                    <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 min-w-0">
                                      <span className="text-sm font-medium text-slate-800 truncate">
                                        {s.product_name}
                                      </span>
                                      {source?.inherited && (
                                        <span className="text-xs text-slate-500 shrink-0">
                                          ·{' '}
                                          {source.assigned_by_group_name
                                            ? `组继承 · ${source.assigned_by_group_name}`
                                            : '组继承'}
                                        </span>
                                      )}
                                      {source?.source_unknown && (
                                        <span className="text-xs text-slate-500 shrink-0">· 来源未核实</span>
                                      )}
                                      {disabledCount > 0 && (
                                        <span className="text-xs text-amber-700 shrink-0">
                                          (已停用 {disabledCount} 项子服务)
                                        </span>
                                      )}
                                    </div>
                                    <div className="text-[12.5px] font-mono text-slate-400 truncate">
                                      {s.sku_part_number}
                                    </div>
                                  </div>
                                </label>

                                <div className="flex items-center justify-end gap-2 shrink-0">
                                  {plans.length > 0 && (
                                    <button
                                      type="button"
                                      aria-expanded={isExpanded}
                                      onClick={() =>
                                        setExpandedPlanSkus((prev) => ({
                                          ...prev,
                                          [s.sku_id]: !prev[s.sku_id],
                                        }))
                                      }
                                      className="inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-slate-200 bg-surface text-xs text-slate-700 hover:border-blue-300 hover:text-blue-700 transition-colors cursor-pointer"
                                    >
                                      <SlidersHorizontal className="w-3 h-3" />
                                      <span>
                                        子服务 {checked ? `${enabledCount}/${plans.length}` : plans.length}
                                      </span>
                                      {isExpanded ? (
                                        <ChevronDown className="w-3.5 h-3.5" />
                                      ) : (
                                        <ChevronRight className="w-3.5 h-3.5" />
                                      )}
                                    </button>
                                  )}
                                  <Badge tone={s.available > 0 ? 'success' : 'neutral'}>
                                    {formatSeatSummary(s.used, s.available, s.total)}
                                  </Badge>
                                </div>
                              </div>

                              {plans.length > 0 && isExpanded && (
                                <div className="mx-3 mb-2.5 rounded-xl border border-slate-200 bg-surface p-2.5 space-y-2 text-xs">
                                  <div className="flex flex-wrap items-center justify-between gap-2 pb-1.5 border-b border-slate-200/70">
                                    <span className="text-slate-500">
                                      {!checked
                                        ? '请先勾选此许可证，再按需启用或停用子服务组件'
                                        : source?.inherited
                                          ? '组继承许可证的子服务由所属群组统一控制（此处仅供查看）'
                                          : `精细开关子服务（共 ${plans.length} 项，${toggleablePlans.length} 项支持单用户独立开关）`}
                                    </span>
                                    {checked && !disabled && toggleablePlans.length > 0 && (
                                      <div className="flex items-center gap-2">
                                        <button
                                          type="button"
                                          onClick={() =>
                                            setDisabledPlansBySku((prev) => ({ ...prev, [s.sku_id]: [] }))
                                          }
                                          className="text-blue-600 hover:underline cursor-pointer"
                                        >
                                          全部启用
                                        </button>
                                        {!sameCaseInsensitiveSet(
                                          disabledPlansBySku[s.sku_id] || [],
                                          initialDisabledPlansBySku[s.sku_id] || [],
                                        ) && (
                                          <button
                                            type="button"
                                            onClick={() =>
                                              setDisabledPlansBySku((prev) => ({
                                                ...prev,
                                                [s.sku_id]: initialDisabledPlansBySku[s.sku_id] || [],
                                              }))
                                            }
                                            className="text-slate-500 hover:underline cursor-pointer"
                                          >
                                            还原已保存状态
                                          </button>
                                        )}
                                      </div>
                                    )}
                                  </div>

                                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                                    {plans.map((p) => {
                                      const pidLow = (p.id || '').toLowerCase()
                                      const isCompanyLevel = !pidLow || p.can_toggle === false
                                      const planEnabled = isCompanyLevel || !curDisabledSet.has(pidLow)
                                      const planDisabled = !checked || disabled || isCompanyLevel
                                      return (
                                        <label
                                          key={p.id || p.name}
                                          title={
                                            isCompanyLevel
                                              ? `${p.name}（租户级全局子服务，不支持按单用户单独停用）`
                                              : `${p.label} (${p.name})`
                                          }
                                          className={`flex items-start justify-between gap-2 px-2.5 py-1.5 rounded-lg border transition-colors ${
                                            planDisabled
                                              ? 'border-slate-200/70 bg-surface-2/55 opacity-70 cursor-not-allowed'
                                              : planEnabled
                                                ? 'border-blue-200/80 bg-blue-50/35 cursor-pointer hover:border-blue-300'
                                                : 'border-slate-200 bg-surface cursor-pointer hover:bg-surface-2/60 text-slate-500'
                                          }`}
                                        >
                                          <div className="flex items-start gap-2 min-w-0">
                                            <Checkbox
                                              className="mt-0.5"
                                              checked={checked ? planEnabled : false}
                                              disabled={planDisabled}
                                              onChange={(e) => p.id && togglePlan(p.id, e.target.checked)}
                                            />
                                            <div className="min-w-0 leading-snug">
                                              <div className="font-medium text-slate-800 truncate">
                                                {p.label || p.name}
                                              </div>
                                              <div className="text-[10.5px] font-mono text-slate-400 truncate">
                                                {p.name}
                                              </div>
                                            </div>
                                          </div>
                                          {isCompanyLevel && (
                                            <span className="text-[10px] text-slate-500 bg-surface-2 px-1.5 py-0.5 rounded shrink-0">
                                              租户级
                                            </span>
                                          )}
                                        </label>
                                      )
                                    })}
                                  </div>
                                </div>
                              )}
                            </div>
                          )
                        }
                        return (
                          <div className="space-y-3 max-h-[58vh] overflow-y-auto scrollbar-thin pr-0.5">
                            {primaryList.length > 0 && (
                              <div className="border border-slate-200 rounded-xl divide-y divide-slate-200/70 overflow-hidden">
                                {primaryList.map(renderItem)}
                              </div>
                            )}
                            {foldedFreeList.length > 0 && (
                              <CollapsibleSection
                                title={`展开其他免费/自助试用订阅 (${foldedFreeList.length})`}
                                defaultOpen={primaryList.length === 0}
                              >
                                <div className="-mx-3.5 -my-3 divide-y divide-slate-200/70">
                                  {foldedFreeList.map(renderItem)}
                                </div>
                              </CollapsibleSection>
                            )}
                          </div>
                        )
                      })()}
                    </div>
                  )}

                  {tab === 'roles' && (
                    <div className="space-y-3">
                      {!canManageRoles && (
                        <div className="text-xs text-emerald-900 bg-emerald-50 border border-emerald-200 rounded-xl p-3.5 space-y-2.5">
                          <div className="leading-relaxed">
                            当前组织处于<strong>最小权限安全模式</strong>（未授予{' '}
                            <code className="font-mono">RoleManagement.ReadWrite.Directory</code>
                            ），默认仅展示只读角色，从云端隔离目录角色写权。
                          </div>
                          {(onRequestDevicePermissions || onRequestEnableRoleManagement) && (
                            <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-emerald-200/80">
                              <span className="text-emerald-800">
                                如需在面板直接为用户设置角色（含<strong>全局管理员</strong>，受密码+2FA双重验证保护）：
                              </span>
                              <Button
                                size="xs"
                                variant="primary"
                                icon={<ShieldCheck className="w-3.5 h-3.5" />}
                                onClick={() =>
                                  onRequestDevicePermissions
                                    ? onRequestDevicePermissions({ roleWrite: true })
                                    : onRequestEnableRoleManagement?.()
                                }
                              >
                                在线设备码开启角色管理权限
                              </Button>
                            </div>
                          )}
                        </div>
                      )}
                      {detail.roles_unknown && (
                        <div className="text-xs text-amber-700 bg-amber-50 border border-amber-200 rounded-lg px-3 py-2">
                          当前角色信息未核实，已暂停修改。
                        </div>
                      )}
                      {!canManageRoles ? (
                        detail.roles.length === 0 ? (
                          <div className="border border-slate-200 rounded-xl py-8 text-center text-xs text-slate-400">
                            该用户为普通成员，未分配任何管理员目录角色
                          </div>
                        ) : (
                          <div className="border border-slate-200 rounded-xl p-3 flex flex-wrap gap-1.5 bg-surface-2/45">
                            {detail.roles.map((r) => (
                              <Badge key={r.id} tone={isTier0PrivilegedRole(r) ? 'danger' : 'primary'}>
                                {formatRoleBilingual(r)}
                              </Badge>
                            ))}
                          </div>
                        )
                      ) : (
                        <>
                          <div className="rounded-xl border border-slate-200 bg-surface-2/60 px-3 py-2 text-xs text-slate-600 flex flex-wrap items-center justify-between gap-2">
                            <span>
                              勾选或取消下方 Entra ID 内置目录角色后点击右下角「保存」生效；涉及<strong>全局管理员</strong>等最高特权角色时强制校验<strong>网站管理员密码 + 2FA 二次验证码</strong>。
                            </span>
                          </div>
                          <div className="relative">
                            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                            <Input
                              aria-label="搜索目录角色"
                              value={roleSearch}
                              onChange={(e) => setRoleSearch(e.target.value)}
                              placeholder="搜索目录角色（支持中英文，如：全局管理员 / Global / 用户 / 密码）…"
                              className="pl-8 sm:h-8 text-xs"
                            />
                          </div>
                          {allRoles.length === 0 ? (
                            <div className="border border-dashed border-slate-200 rounded-xl py-8 text-center text-xs text-slate-400">
                              正在读取目录角色定义…
                            </div>
                          ) : (
                            <div className="border border-slate-200 rounded-xl grid grid-cols-1 sm:grid-cols-2 gap-1.5 p-2 max-h-[58vh] overflow-y-auto scrollbar-thin">
                              {sortedRoles.map((r) => {
                                const checked = selectedRoleIds.includes(r.id)
                                const isTier0 = isTier0PrivilegedRole(r)
                                const zh = getRoleZhName(r)
                                return (
                                  <label
                                    key={r.id}
                                    title={r.description || r.display_name}
                                    className={`flex items-start justify-between gap-2 px-2.5 py-2 text-xs rounded-lg border cursor-pointer transition-colors ${
                                      checked
                                        ? isTier0
                                          ? 'border-rose-300 bg-rose-50/75 text-rose-950'
                                          : 'border-blue-200 bg-blue-50/80 text-blue-900'
                                        : isTier0
                                          ? 'border-rose-100 bg-rose-50/25 hover:bg-rose-50/50 text-slate-800'
                                          : 'border-transparent hover:bg-surface-2/60 text-slate-700'
                                    }`}
                                  >
                                    <div className="flex items-start gap-2 min-w-0">
                                      <Checkbox
                                        className="mt-0.5"
                                        checked={checked}
                                        disabled={detail.roles_unknown || !canManageRoles}
                                        onChange={(e) =>
                                          setSelectedRoleIds((prev) =>
                                            e.target.checked ? [...prev, r.id] : prev.filter((id) => id !== r.id),
                                          )
                                        }
                                      />
                                      <div className="min-w-0 leading-snug">
                                        <div className="font-medium truncate">{zh || r.display_name}</div>
                                        {zh && (
                                          <div className="text-[11px] text-slate-500 truncate">{r.display_name}</div>
                                        )}
                                      </div>
                                    </div>
                                    {isTier0 && (
                                      <Badge tone="danger" className="shrink-0 text-[10.5px] px-1.5 py-0">
                                        需密码+2FA
                                      </Badge>
                                    )}
                                  </label>
                                )
                              })}
                            </div>
                          )}
                        </>
                      )}
                    </div>
                  )}
                </fieldset>
              </div>
            )}

            {tab === 'mfa' && (
              <div
                role="tabpanel"
                id="user-drawer-panel-mfa"
                aria-labelledby="user-drawer-tab-mfa"
                className="min-w-0"
              >
                <UserMfaTapTab
                  key={detail.id}
                  refreshNonce={refreshNonce}
                  orgId={orgId}
                  orgName={activeOrg?.name || ''}
                  cloudEnv={activeOrg?.cloud_env || 'global'}
                  user={detail}
                  onRequestEnableAuthMethods={
                    onRequestDevicePermissions
                      ? () => onRequestDevicePermissions({ authMethods: true })
                      : undefined
                  }
                />
              </div>
            )}

            {tab === 'audit' && (
              <div
                role="tabpanel"
                id="user-drawer-panel-audit"
                aria-labelledby="user-drawer-tab-audit"
                className="min-w-0"
              >
                <UserHandoverAuditTab
                  key={detail.id}
                  refreshNonce={refreshNonce}
                  orgId={orgId}
                  user={detail}
                  onRequestEnableAuditAndDrive={
                    onRequestDevicePermissions
                      ? (opts) =>
                          onRequestDevicePermissions({
                            oneDriveRead: Boolean(opts.oneDrive),
                            auditRead: Boolean(opts.audit),
                          })
                      : undefined
                  }
                />
              </div>
            )}
          </div>
        ) : null}
      </Drawer>

      <ConfirmDialog
        open={changeReview}
        title={roleChange ? '核对角色变更' : '核对许可与子服务变更'}
        danger={!!removing.length || newlyDisabledPlanCount > 0 || roleChange}
        message={
          <div className="space-y-2 break-all">
            <strong>
              {activeOrg?.name} · {detail?.user_principal_name}
            </strong>
            {adding.length > 0 && <div>新增：{adding.join('、')}</div>}
            {removing.length > 0 && <div>移除：{removing.join('、')}</div>}
            {!roleChange && planChangeSummaries.length > 0 && (
              <div>子服务调整：{planChangeSummaries.join('；')}</div>
            )}
          </div>
        }
        confirmText="确认保存"
        loading={saving}
        onConfirm={() => void handleSave()}
        onCancel={() => setChangeReview(false)}
      />

      <Tier0RoleAuthModal
        open={Boolean(tier0AuthMode)}
        orgName={activeOrg?.name || ''}
        targetUpn={detail?.user_principal_name || ''}
        addingRoles={tier0AuthMode === 'roles' ? adding : []}
        removingRoles={tier0AuthMode === 'roles' ? removing : []}
        tier0RoleLabels={
          tier0AuthMode === 'upn'
            ? targetTier0RoleLabels.length > 0
              ? targetTier0RoleLabels
              : ['最高特权角色（含群组继承或 PIM 激活）']
            : tier0ChangedLabels
        }
        customTitle={tier0AuthMode === 'upn' ? '修改最高特权账号登录名 (UPN) 双重安全验证' : undefined}
        customActionSummary={
          tier0AuthMode === 'upn'
            ? `将最高特权账号主登录名由 ${detail?.user_principal_name || ''} 修改为 ${composedUpn}`
            : undefined
        }
        customConfirmText={tier0AuthMode === 'upn' ? '验证并修改登录名' : undefined}
        loading={saving}
        error={tier0AuthError}
        onConfirm={(creds) => void handleSave(creds)}
        onCancel={() => {
          if (saving) return
          setTier0AuthMode(null)
          setTier0AuthError('')
        }}
      />

      <ConfirmDialog
        open={Boolean(pendingAction)}
        title="放弃未保存的修改？"
        message="当前标签页的修改尚未保存，离开后会丢失。"
        confirmText="放弃修改"
        danger
        onCancel={() => setPendingAction(null)}
        onConfirm={() => {
          const action = pendingAction
          setPendingAction(null)
          discardCurrent()
          if (action?.type === 'close') onClose()
          else if (action?.type === 'tab') setTab(action.next)
        }}
      />

      <ConfirmDialog
        open={enableOpen}
        title="启用账号"
        message={`${activeOrg?.name} · 允许 ${detail?.user_principal_name} 重新登录？`}
        onCancel={() => setEnableOpen(false)}
        onConfirm={() => void handleToggleEnabled(true)}
        loading={saving}
        confirmText="确认启用"
      />
      <ConfirmDialog
        open={disableOpen}
        title="禁用用户"
        message={
          <>
            {activeOrg?.name} · 确定禁用 <strong>{detail?.user_principal_name}</strong> 吗？
          </>
        }
        requireCheckLabel={
          hasAdminRoles || allowPrivilegedDisable ? '我已核实该账号拥有目录管理员角色，确认禁用' : undefined
        }
        extra={
          <Checkbox
            checked={disableRevoke}
            onChange={(e) => setDisableRevoke(e.target.checked)}
            label="同时撤销登录会话"
          />
        }
        confirmText="确认禁用"
        danger
        loading={saving}
        onCancel={() => {
          setDisableOpen(false)
          setAllowPrivilegedDisable(false)
        }}
        onConfirm={() => {
          if (hasAdminRoles) setAllowPrivilegedDisable(true)
          void handleToggleEnabled(false, hasAdminRoles || allowPrivilegedDisable)
        }}
      />

      <ConfirmDialog
        open={revokeOpen}
        title="撤销登录会话"
        message={
          <>
            {activeOrg?.name} · 确定撤销 <strong>{detail?.user_principal_name}</strong> 的所有登录会话吗？对方将被强制下线。
          </>
        }
        confirmText="确认撤销"
        loading={saving}
        onCancel={() => setRevokeOpen(false)}
        onConfirm={handleRevoke}
      />

      <ConfirmDialog
        open={deleteOpen}
        title="删除用户"
        message={
          <>
            {activeOrg?.name} · 确定将 <strong>{detail?.user_principal_name}</strong> 移入回收站吗？（30 天内可恢复）
          </>
        }
        confirmText="确认删除"
        danger
        loading={saving}
        onCancel={() => setDeleteOpen(false)}
        onConfirm={handleDelete}
      />
    </>
  )
}
