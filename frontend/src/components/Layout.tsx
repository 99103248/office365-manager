import React, { useEffect, useRef, useState } from 'react'
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import {
  Building2,
  KeyRound,
  LayoutGrid,
  ListChecks,
  Loader2,
  LogOut,
  Menu as MenuIcon,
  PanelLeft,
  Search,
  Settings2,
  UserPlus,
  Users,
  X,
} from 'lucide-react'
import { api } from '../api/client'
import type { GlobalUserSearchHit } from '../api/types'
import { useAuth } from '../context/AuthContext'
import { useLeaveGuard } from '../context/LeaveGuard'
import { useOrg } from '../context/OrgContext'
import { useDebouncedValue } from '../lib/hooks'
import { prefetchRoute } from '../lib/routes'
import { Badge, Button, cn, IconButton, Input, Menu, Modal, Notice, StatusDot, TopProgress } from '../ui'
import { Appearance, Brand } from './Appearance'
import { OrgMark } from './OrgMark'
import { OrgSwitcher } from './OrgSwitcher'

const MAIN_NAV = [
  { to: '/dashboard', name: '工作台', icon: LayoutGrid },
  { to: '/users', name: '用户管理', icon: Users },
  { to: '/tasks', name: '批量任务', icon: ListChecks },
  { to: '/self-register', name: '自助注册', icon: UserPlus },
  { to: '/orgs', name: '组织管理', icon: Building2 },
]

const IS_MAC =
  typeof navigator !== 'undefined' && /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || '')
const SEARCH_SHORTCUT_LABEL = IS_MAC ? '⌘K' : 'Ctrl+K'

function GlobalUserSearchModal({
  open,
  onClose,
}: {
  open: boolean
  onClose: () => void
}) {
  const { setActiveOrgId } = useOrg()
  const leave = useLeaveGuard()
  const navigate = useNavigate()
  const [query, setQuery] = useState('')
  const debounced = useDebouncedValue(query.trim(), 280)
  const [hits, setHits] = useState<GlobalUserSearchHit[]>([])
  const [activeIndex, setActiveIndex] = useState(0)
  const [loading, setLoading] = useState(false)
  const [err, setErr] = useState('')
  const listRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) {
      setQuery('')
      setHits([])
      setActiveIndex(0)
      setErr('')
      setLoading(false)
    }
  }, [open])

  useEffect(() => {
    setActiveIndex(0)
  }, [hits])

  useEffect(() => {
    if (!open || !hits.length) return
    listRef.current?.querySelector<HTMLElement>('[data-active="true"]')?.scrollIntoView({ block: 'nearest' })
  }, [open, activeIndex, hits.length])

  useEffect(() => {
    if (!open) return
    if (debounced.length < 2) {
      setHits([])
      setErr('')
      setLoading(false)
      return
    }
    const ctrl = new AbortController()
    setLoading(true)
    setErr('')
    api
      .globalSearchUsers(debounced, ctrl.signal)
      .then((res) => {
        if (!ctrl.signal.aborted) setHits(res)
      })
      .catch((e: any) => {
        if (e?.name !== 'AbortError' && !ctrl.signal.aborted) {
          setErr(e?.message || '搜索失败')
        }
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false)
      })
    return () => ctrl.abort()
  }, [open, debounced])

  const handlePick = (hit: GlobalUserSearchHit) => {
    onClose()
    leave(() => {
      setActiveOrgId(hit.org_id)
      navigate(`/users?org=${encodeURIComponent(hit.org_id)}&user=${encodeURIComponent(hit.id)}`)
    })
  }

  return (
    <Modal
      open={open}
      title="跨组织搜索用户"
      subtitle="并发检索所有已接入租户中的显示名称、登录名 (UPN) 或邮箱。"
      size="md"
      onClose={onClose}
      footer={
        <Button variant="secondary" onClick={onClose}>
          关闭
        </Button>
      }
    >
      <div className="space-y-3.5">
        <div className="relative">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <Input
            autoFocus
            role="combobox"
            aria-expanded={hits.length > 0}
            aria-controls="global-user-search-results"
            aria-activedescendant={hits[activeIndex] ? `global-hit-${activeIndex}` : undefined}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.nativeEvent.isComposing || !hits.length) return
              if (e.key === 'ArrowDown') {
                e.preventDefault()
                setActiveIndex((prev) => (prev + 1) % hits.length)
              } else if (e.key === 'ArrowUp') {
                e.preventDefault()
                setActiveIndex((prev) => (prev - 1 + hits.length) % hits.length)
              } else if (e.key === 'Enter' && hits[activeIndex]) {
                e.preventDefault()
                handlePick(hits[activeIndex])
              }
            }}
            placeholder="输入至少 2 个字符，如姓名、邮箱前缀…"
            className="pl-9 pr-9"
          />
          {loading && (
            <Loader2 className="w-4 h-4 text-blue-600 animate-spin absolute right-3 top-1/2 -translate-y-1/2" />
          )}
        </div>

        {err && <Notice tone="danger">{err}</Notice>}

        <div
          ref={listRef}
          id="global-user-search-results"
          role="listbox"
          className="max-h-80 overflow-y-auto divide-y divide-slate-100 border border-slate-200 rounded-xl bg-slate-50/40 scrollbar-thin"
        >
          {debounced.length < 2 ? (
            <div className="py-10 text-center text-xs text-slate-400">
              请输入至少 2 个字符开始跨租户检索（快捷键 {SEARCH_SHORTCUT_LABEL}）
            </div>
          ) : !loading && hits.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-400">未在已接入的组织中找到匹配用户</div>
          ) : (
            hits.map((hit, idx) => {
              const isActive = idx === activeIndex
              return (
                <button
                  key={`${hit.org_id}:${hit.id}`}
                  id={`global-hit-${idx}`}
                  role="option"
                  aria-selected={isActive}
                  data-active={isActive}
                  type="button"
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => handlePick(hit)}
                  className={cn(
                    'w-full px-3.5 py-2.5 text-left transition-colors flex items-center justify-between gap-3 cursor-pointer',
                    isActive ? 'bg-blue-50 text-blue-900' : 'bg-white hover:bg-blue-50/60',
                  )}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="text-sm font-medium text-slate-900 truncate">
                        {hit.display_name || hit.user_principal_name}
                      </span>
                      {hit.account_enabled === false && <Badge tone="neutral">已禁用</Badge>}
                    </div>
                    <div className="text-xs font-mono text-slate-500 truncate">{hit.user_principal_name}</div>
                  </div>
                  <div className="shrink-0 text-right">
                    <Badge tone={hit.cloud_env === 'china' ? 'primary' : 'neutral'}>{hit.org_name}</Badge>
                  </div>
                </button>
              )
            })
          )}
        </div>
      </div>
    </Modal>
  )
}

export function Layout() {
  const { user, logout } = useAuth()
  const leave = useLeaveGuard()
  const { orgs, activeOrgId, setActiveOrgId, error, refreshOrgs } = useOrg()
  const navigate = useNavigate()
  const { pathname, search } = useLocation()
  useEffect(() => { window.scrollTo(0, 0) }, [pathname])
  const drawerRef = useRef<HTMLDialogElement>(null)
  const [globalSearchOpen, setGlobalSearchOpen] = useState(false)

  const [folded, setFolded] = useState(() => {
    try {
      return localStorage.getItem('office365.folded') === '1'
    } catch {
      return false
    }
  })

  // Global "/" shortcut to focus the page's visible search input, and Cmd/Ctrl+K for cross-tenant search
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        if (orgs.length > 0) {
          e.preventDefault()
          setGlobalSearchOpen((v) => !v)
        }
        return
      }
      if (e.key !== '/' || e.metaKey || e.ctrlKey || e.altKey) return
      const target = e.target as HTMLElement | null
      const tag = target?.tagName
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target?.isContentEditable) return
      if (document.querySelector('dialog[open]')) return
      const input = [...document.querySelectorAll<HTMLInputElement>(
        'main input[data-search-input="true"], main input[placeholder*="搜索"], main input[placeholder*="筛选"]',
      )].find(el => el.offsetParent !== null)
      if (input) {
        e.preventDefault()
        input.focus()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [orgs.length])

  useEffect(() => {
    const mq = window.matchMedia('(min-width: 1024px)')
    const onChange = () => drawerRef.current?.close()
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [])

  const toggleFold = () => {
    setFolded((prev) => {
      const next = !prev
      try {
        localStorage.setItem('office365.folded', next ? '1' : '0')
      } catch {
        // ignore
      }
      return next
    })
  }

  const closeMobile = () => drawerRef.current?.close()

  const signOut = async () => {
    closeMobile()
    try {
      await logout()
    } finally {
      navigate('/login', { replace: true })
    }
  }

  const onSecurityTab = pathname === '/settings' && new URLSearchParams(search).get('tab') === 'security'

  const renderSidebar = (mobile = false) => {
    const compact = !mobile && folded
    return (
      <div className="flex flex-col h-full bg-white">
        <div
          className={cn(
            'h-[var(--topbar-h)] flex items-center shrink-0 border-b border-slate-100',
            compact ? 'justify-center px-2' : 'justify-between px-5',
          )}
        >
          <Link to="/dashboard" onClick={closeMobile} aria-label="Office365 工作台">
            <Brand compact={compact} />
          </Link>
          {mobile && (
            <IconButton label="关闭导航" size="sm" onClick={closeMobile}>
              <X className="w-4 h-4" />
            </IconButton>
          )}
        </div>

        <nav aria-label="主导航" className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
          {MAIN_NAV.map(({ to, name, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              aria-label={name}
              title={compact ? name : undefined}
              onClick={closeMobile}
              onMouseEnter={() => prefetchRoute(to)}
              className={({ isActive }) =>
                cn(
                  'flex items-center nav-link gap-3 h-10 rounded-lg text-sm font-medium transition-colors',
                  compact ? 'justify-center px-0' : 'px-3.5',
                  isActive
                    ? 'nav-active'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900',
                )
              }
            >
              <Icon className="w-[18px] h-[18px] shrink-0" />
              {!compact && <span className="truncate">{name}</span>}
            </NavLink>
          ))}
          {!compact && orgs.length > 0 && (
            <section className="pt-3.5" aria-label="组织快捷入口">
              <div className="mx-2 border-t border-slate-100 pt-3.5 pb-2 px-1 flex items-center justify-between gap-2 text-xs font-medium text-slate-500">
                <span>组织快捷入口</span>
                <span className="text-[11.5px] tabular-nums text-slate-400">{orgs.length}</span>
              </div>
              <div className="max-h-[42vh] overflow-y-auto scrollbar-thin space-y-0.5 pr-0.5">
                {orgs.slice(0, 12).map((org) => (
                  <button
                    type="button"
                    key={org.id}
                    title={org.name}
                    onClick={() => {
                      closeMobile()
                      leave(() => {
                        setActiveOrgId(org.id)
                        if (pathname !== '/users') navigate('/users')
                      })
                    }}
                    className={cn(
                      'flex items-center gap-2 w-full text-left rounded-lg px-2 py-1.5 text-xs transition-colors cursor-pointer',
                      activeOrgId === org.id
                        ? 'bg-blue-50/80 text-blue-700 font-semibold'
                        : 'text-slate-600 hover:bg-slate-100/80 hover:text-slate-900',
                    )}
                  >
                    <OrgMark org={org} small />
                    <span className="truncate flex-1">{org.name}</span>
                    <StatusDot status={org.api_status} />
                  </button>
                ))}
                {orgs.length > 12 && (
                  <Link
                    to="/orgs"
                    onClick={closeMobile}
                    className="block rounded-lg px-2 py-1.5 text-xs text-blue-600 hover:bg-blue-50/70 transition-colors"
                  >
                    查看全部组织 →
                  </Link>
                )}
              </div>
            </section>
          )}
        </nav>

        <div className={cn('shrink-0 border-t border-slate-100 px-3 py-3 space-y-1.5', mobile && 'pb-[calc(0.75rem+env(safe-area-inset-bottom,0px))]')}>
          {mobile && <div className="flex items-center justify-between px-3 sm:hidden text-sm text-slate-600">外观 <Appearance /></div>}
          <NavLink
            to="/settings"
            aria-label="设置"
            title={compact ? '设置' : undefined}
            onClick={closeMobile}
            onMouseEnter={() => prefetchRoute('/settings')}
            className={({ isActive }) =>
              cn(
                'flex items-center nav-link gap-3 h-10 rounded-lg text-sm font-medium transition-colors',
                compact ? 'justify-center px-0' : 'px-3.5',
                isActive
                  ? 'nav-active'
                  : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900',
              )
            }
          >
            <Settings2 className="w-[18px] h-[18px] shrink-0" />
            {!compact && <span className="truncate">设置</span>}
          </NavLink>

          <Menu
            ariaLabel="管理员菜单"
            align="left"
            className={cn(
              'w-full flex items-center gap-2.5 p-1.5 rounded-lg hover:bg-slate-100 transition-colors',
              compact && 'justify-center',
            )}
            trigger={
              <span className={cn('w-full flex items-center gap-2.5 min-w-0', compact && 'justify-center')}>
                <span className="relative w-8 h-8 rounded-full bg-[var(--primary)] text-white text-xs font-semibold flex items-center justify-center shrink-0">
                  {(user?.username || 'A').slice(0, 1).toUpperCase()}
                  {user?.is_default_password && (
                    <span
                      title="仍在使用默认密码"
                      className="absolute -top-0.5 -right-0.5 w-2.5 h-2.5 rounded-full bg-amber-400 ring-2 ring-[rgb(var(--surface-rgb))]"
                    />
                  )}
                </span>
                {!compact && (
                  <span className="flex flex-col text-left min-w-0 flex-1 leading-tight">
                    <span className="text-sm font-semibold text-slate-900 truncate">{user?.username}</span>
                    <span className="text-[12.5px] text-slate-400">
                      {user?.is_default_password ? '待改密 · 管理员' : user?.totp_enabled ? '2FA 已启用 · 管理员' : '管理员'}
                    </span>
                  </span>
                )}
              </span>
            }
            items={[
              {
                label: '安全与两步验证',
                icon: <KeyRound className="w-4 h-4" />,
                onClick: () => {
                  closeMobile()
                  navigate('/settings?tab=security')
                },
              },
              {
                label: `版本 v${user?.version || '2.10.0'}`,
                disabled: true,
                divider: true,
              },
              {
                label: '退出登录',
                icon: <LogOut className="w-4 h-4" />,
                danger: true,
                divider: true,
                onClick: () => leave(signOut),
              },
            ]}
          />
        </div>
      </div>
    )
  }

  return (
    <div className="min-h-screen flex bg-canvas">
      <TopProgress />

      {/* Desktop Sidebar */}
      <aside
        className={cn(
          'hidden lg:flex flex-col fixed inset-y-0 left-0 z-30 border-r border-slate-200 bg-white transition-[width] duration-150',
          folded ? 'w-[var(--sidebar-collapsed-w)]' : 'w-[var(--sidebar-w)]',
        )}
      >
        {renderSidebar(false)}
      </aside>

      {/* Mobile Drawer */}
      <dialog
        ref={drawerRef}
        className="mobile-nav-dialog"
        aria-label="导航"
        onClick={(e) => {
          if (e.target === e.currentTarget) closeMobile()
        }}
      >
        {renderSidebar(true)}
      </dialog>

      {/* Workspace */}
      <div
        className={cn(
          'flex-1 flex flex-col min-w-0 overflow-x-clip transition-[padding] duration-150',
          folded ? 'lg:pl-[var(--sidebar-collapsed-w)]' : 'lg:pl-[var(--sidebar-w)]',
        )}
      >
        <header className="sticky top-0 z-20 pt-[env(safe-area-inset-top,0px)] min-h-[calc(var(--topbar-h)+env(safe-area-inset-top,0px))] bg-white/95 backdrop-blur border-b border-slate-200 px-3 sm:px-6 flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 min-w-0 flex-1">
            <IconButton
              label={folded ? '展开侧栏' : '收起侧栏'}
              size="sm"
              className="hidden lg:inline-flex"
              onClick={toggleFold}
            >
              <PanelLeft className="w-5 h-5" />
            </IconButton>
            <IconButton
              label="打开导航"
              size="sm"
              className="lg:hidden"
              onClick={() => drawerRef.current?.showModal()}
            >
              <MenuIcon className="w-[18px] h-[18px]" />
            </IconButton>
            <div className="h-6 w-px bg-slate-200 mx-3 hidden sm:block" />
            <span className="hidden md:block text-xs text-slate-500 mr-1 shrink-0">当前组织</span>
            <OrgSwitcher />
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {orgs.length > 0 && (
              <button
                type="button"
                onClick={() => setGlobalSearchOpen(true)}
                title={`跨组织搜索用户 (${SEARCH_SHORTCUT_LABEL})`}
                className="inline-flex items-center gap-2 h-9 px-2.5 sm:px-3 rounded-lg border border-slate-200 bg-slate-50/70 hover:bg-slate-100 text-xs text-slate-600 transition-colors cursor-pointer"
              >
                <Search className="w-3.5 h-3.5 text-slate-400" />
                <span className="hidden sm:inline">跨组织搜用户</span>
                <kbd className="hidden md:inline-block px-1.5 py-0.5 text-[10.5px] font-mono bg-white border border-slate-200 rounded text-slate-400">
                  {SEARCH_SHORTCUT_LABEL}
                </kbd>
              </button>
            )}
            <div className="hidden sm:flex"><Appearance /></div>
          </div>
        </header>

        <main className="flex-1 w-full max-w-[2000px] mx-auto px-3 sm:px-5 xl:px-7 py-3.5 sm:py-5 pb-[calc(1.25rem+env(safe-area-inset-bottom,0px))] space-y-4">
          {user?.is_default_password && !onSecurityTab && (
            <Notice
              tone="warning"
              action={
                <Button size="sm" variant="primary" onClick={() => navigate('/settings?tab=security')}>
                  立即修改密码
                </Button>
              }
            >
              安全提醒：当前管理员仍在使用初始默认密码，存在未授权接管风险，请立即修改密码并开启两步验证。
            </Notice>
          )}
          {error && (
            <Notice
              tone="danger"
              action={
                <Button size="sm" variant="secondary" onClick={() => refreshOrgs()}>
                  重新加载
                </Button>
              }
            >
              组织加载失败：{error}
            </Notice>
          )}

          <Outlet />
        </main>
      </div>

      <GlobalUserSearchModal open={globalSearchOpen} onClose={() => setGlobalSearchOpen(false)} />
    </div>
  )
}
