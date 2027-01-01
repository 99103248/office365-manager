import React, { useEffect, useId, useRef, useState } from 'react'
import { cn } from './cn'

export interface TabItem<T extends string = string> {
  key: T
  label: React.ReactNode
  count?: number
  icon?: React.ReactNode
  panelId?: string
}

export function Tabs<T extends string>({
  items,
  value,
  onChange,
  className,
  idPrefix,
}: {
  items: TabItem<T>[]
  value: T
  onChange: (key: T) => void
  className?: string
  idPrefix?: string
}) {
  const autoId = useId()
  const prefix = idPrefix || autoId
  const listRef = useRef<HTMLDivElement>(null)
  const [canScrollRight, setCanScrollRight] = useState(false)

  const syncOverflow = () => {
    const el = listRef.current
    if (!el) return
    setCanScrollRight(el.scrollWidth - el.clientWidth - el.scrollLeft > 6)
  }

  useEffect(() => {
    const el = listRef.current
    if (!el) return
    const activeEl = el.querySelector<HTMLElement>('[aria-selected="true"]')
    activeEl?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
    syncOverflow()
  }, [value, items.length])

  return (
    <div className={cn('relative min-w-0', className)}>
      <div
        ref={listRef}
        onScroll={syncOverflow}
        className="flex items-center gap-0.5 sm:gap-1 border-b border-slate-200 overflow-x-auto overflow-y-hidden no-scrollbar"
        role="tablist"
        onKeyDown={event => {
          if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return
          const tabs = Array.from(event.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]'))
          const index = tabs.indexOf(event.target as HTMLButtonElement)
          if (index < 0) return
          event.preventDefault()
          const target = event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 :
            (index + tabs.length + (event.key === 'ArrowLeft' ? -1 : 1)) % tabs.length
          tabs[target]?.focus()
          tabs[target]?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
        }}
      >
        {items.map((item) => {
          const active = item.key === value
          const tabId = `${prefix}-tab-${item.key}`
          const panelId = item.panelId || (idPrefix ? `${prefix}-panel-${item.key}` : undefined)
          return (
            <button
              key={item.key}
              id={tabId}
              type="button"
              role="tab"
              tabIndex={active ? 0 : -1}
              aria-selected={active}
              aria-controls={panelId}
              onClick={() => onChange(item.key)}
              className={cn(
                'relative inline-flex items-center gap-1.5 px-2.5 sm:px-4 py-2.5 text-[13px] sm:text-sm font-medium whitespace-nowrap transition-colors cursor-pointer shrink-0',
                active ? 'text-blue-600' : 'text-slate-500 hover:text-slate-800',
              )}
            >
              {item.icon}
              <span>{item.label}</span>
              {item.count !== undefined && (
                <span
                  className={cn(
                    'inline-flex items-center justify-center min-w-[20px] h-[20px] px-1.5 text-[12px] font-medium rounded-full tabular-nums',
                    active ? 'bg-blue-50 text-blue-700' : 'bg-slate-100 text-slate-600',
                  )}
                >
                  {item.count}
                </span>
              )}
              {active && (
                <span
                  aria-hidden="true"
                  className="absolute left-2 right-2 bottom-0 h-[3px] rounded-t-full bg-[var(--primary)]"
                />
              )}
            </button>
          )
        })}
      </div>
      {canScrollRight && (
        <div
          aria-hidden="true"
          className="pointer-events-none absolute right-0 top-0 bottom-[1px] w-6 bg-gradient-to-l from-surface to-transparent"
        />
      )}
    </div>
  )
}

export function Segmented<T extends string>({
  options,
  value,
  onChange,
  size = 'md',
  className,
}: {
  options: { value: T; label: React.ReactNode }[]
  value: T
  onChange: (val: T) => void
  size?: 'sm' | 'md'
  className?: string
}) {
  return (
    <div
      className={cn(
        'inline-flex p-0.5 bg-surface-2 border border-slate-200/70 rounded-lg shrink-0',
        className,
      )}
      role="group"
    >
      {options.map((opt) => {
        const active = opt.value === value
        return (
          <button
            key={opt.value}
            type="button"
            aria-pressed={active}
            onClick={() => onChange(opt.value)}
            className={cn(
              'font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer',
              size === 'sm' ? 'px-2.5 py-1 text-xs' : 'px-3.5 py-1.5 text-sm',
              active
                ? 'bg-surface text-slate-900 shadow-xs ring-1 ring-slate-200/80'
                : 'text-slate-500 hover:text-slate-800',
            )}
          >
            {opt.label}
          </button>
        )
      })}
    </div>
  )
}
