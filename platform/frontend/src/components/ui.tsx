import {
  cloneElement,
  Component,
  createContext,
  isValidElement,
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react'
import type { ReactElement, ReactNode } from 'react'
import { AlertTriangle, CheckCircle2, Info, Loader2, X } from 'lucide-react'
import { LOAD_FAILED } from '../lib/api'
import { cx, tone, label } from '../lib/format'

/* -------------------------------------------------------------- primitives */

export function Badge({
  value,
  children,
  className,
}: {
  value?: string | null
  children?: ReactNode
  className?: string
}) {
  return (
    <span className={cx('chip', tone(value), className)}>{children ?? label(value)}</span>
  )
}

export function Card({
  title,
  subtitle,
  action,
  children,
  className,
  bodyClassName,
}: {
  title?: ReactNode
  subtitle?: ReactNode
  action?: ReactNode
  children: ReactNode
  className?: string
  bodyClassName?: string
}) {
  return (
    <section className={cx('card overflow-hidden', className)}>
      {(title || action) && (
        <header className="flex items-start justify-between gap-4 border-b px-5 py-3.5">
          <div className="min-w-0">
            {title && <h2 className="text-sm font-semibold text-ink">{title}</h2>}
            {subtitle && <p className="mt-0.5 text-xs text-ink-muted">{subtitle}</p>}
          </div>
          {action && <div className="shrink-0">{action}</div>}
        </header>
      )}
      <div className={cx('px-5 py-4', bodyClassName)}>{children}</div>
    </section>
  )
}

export function Stat({
  label: text,
  value,
  hint,
  tone: t,
}: {
  label: string
  value: ReactNode
  hint?: ReactNode
  tone?: 'default' | 'warn' | 'bad' | 'good'
}) {
  const colour =
    t === 'bad'
      ? 'text-rose-600 dark:text-rose-400'
      : t === 'warn'
        ? 'text-amber-600 dark:text-amber-400'
        : t === 'good'
          ? 'text-emerald-600 dark:text-emerald-400'
          : 'text-ink'
  return (
    <div className="min-w-0">
      <div className="text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
        {text}
      </div>
      <div className={cx('mt-1 text-2xl font-semibold tabular-nums', colour)}>{value}</div>
      {hint && <div className="mt-0.5 truncate text-xs text-ink-faint">{hint}</div>}
    </div>
  )
}

export function Field({
  label: text,
  hint,
  children,
  className,
}: {
  label: string
  hint?: ReactNode
  children: ReactNode
  className?: string
}) {
  // The label names the control. It used to sit beside it with nothing joining
  // the two, so a screen reader announced nearly every input in the product
  // as an unnamed "edit text". A single input, select or textarea is given an
  // id and the label points at it; a group of controls is named as a group.
  const id = useId()
  const hintId = hint ? id + '-hint' : undefined
  const single =
    isValidElement(children) &&
    typeof children.type === 'string' &&
    ['input', 'select', 'textarea'].includes(children.type)
  const child = children as ReactElement<{ id?: string; 'aria-describedby'?: string }>
  const controlId = single ? (child.props.id ?? id) : undefined
  return (
    <div className={className} role={single ? undefined : 'group'} aria-labelledby={single ? undefined : id + '-label'}>
      <label className="label" id={id + '-label'} htmlFor={controlId}>
        {text}
      </label>
      {single ? cloneElement(child, { id: controlId, 'aria-describedby': hintId }) : children}
      {hint && (
        <p id={hintId} className="mt-1 text-xs text-ink-faint">
          {hint}
        </p>
      )}
    </div>
  )
}

export function Detail({ label: text, children }: { label: string; children: ReactNode }) {
  return (
    <div className="py-2">
      <dt className="text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
        {text}
      </dt>
      <dd className="mt-1 text-sm text-ink">{children ?? '—'}</dd>
    </div>
  )
}

export function Empty({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="flex flex-col items-center justify-center gap-1 px-4 py-10 text-center">
      <p className="text-sm font-medium text-ink-muted">{title}</p>
      {hint && <p className="max-w-md text-xs text-ink-faint">{hint}</p>}
    </div>
  )
}

export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={cx('h-4 w-4 animate-spin', className)} />
}

/** Shown while a page waits for its first data. If a read fails while it is
 *  showing, it says what happened and offers to try again. Every page used to
 *  swallow the failure and leave this spinning: a mistyped address, a deleted
 *  record and an unreachable API all looked like "still loading". */
export function PageLoader() {
  const [failure, setFailure] = useState<{ status: number; message: string } | null>(null)
  useEffect(() => {
    const onFail = (e: Event) => setFailure((e as CustomEvent).detail)
    window.addEventListener(LOAD_FAILED, onFail)
    return () => window.removeEventListener(LOAD_FAILED, onFail)
  }, [])
  if (failure) {
    return (
      <div role="alert" className="mx-auto mt-10 max-w-md rounded-xl border px-5 py-4 text-center">
        <p className="text-sm font-medium text-ink">
          {failure.status === 404 ? 'That record was not found' : 'This page could not be loaded'}
        </p>
        <p className="mt-1 text-xs text-ink-muted">{failure.message}</p>
        <div className="mt-3 flex justify-center gap-2">
          <button className="btn-ghost btn-sm" onClick={() => window.history.back()}>
            Go back
          </button>
          <button className="btn-primary btn-sm" onClick={() => window.location.reload()}>
            Try again
          </button>
        </div>
      </div>
    )
  }
  return (
    <div className="flex h-64 items-center justify-center text-ink-faint" role="status" aria-label="Loading">
      <Spinner className="h-6 w-6" />
    </div>
  )
}

/** One failing component should not blank the whole application. */
export class ErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null }
  static getDerivedStateFromError(error: Error) {
    return { error }
  }
  render() {
    if (!this.state.error) return this.props.children
    return (
      <div role="alert" className="mx-auto mt-16 max-w-md rounded-xl border px-5 py-4 text-center">
        <p className="text-sm font-medium text-ink">Something on this page failed to display</p>
        <p className="mt-1 text-xs text-ink-muted">{String(this.state.error.message)}</p>
        <button className="btn-primary btn-sm mt-3" onClick={() => window.location.reload()}>
          Reload
        </button>
      </div>
    )
  }
}

export function Modal({
  open,
  onClose,
  title,
  description,
  children,
  wide,
}: {
  open: boolean
  onClose: () => void
  title: string
  description?: string
  children: ReactNode
  wide?: boolean
}) {
  const titleId = useId()
  const panel = useRef<HTMLDivElement>(null)
  // The latest onClose without re-running the effect below, which would move
  // the focus back to the first field every time the parent re-rendered.
  const close = useRef(onClose)
  close.current = onClose

  useEffect(() => {
    if (!open) return
    // A dialog: focus moves into it, Tab stays inside it, Escape closes it,
    // and focus returns to whatever opened it. It was a styled div, so a
    // keyboard or screen-reader user was left on the page behind.
    const opener = document.activeElement as HTMLElement | null
    const focusable = () =>
      Array.from(
        panel.current?.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ) ?? [],
      )
    const fields = focusable()
    ;(fields.find((el) => !el.hasAttribute('data-modal-close')) ?? fields[0])?.focus()
    const handler = (e: KeyboardEvent) => {
      if (e.key === 'Escape') return close.current()
      if (e.key !== 'Tab') return
      const items = focusable()
      if (!items.length) return
      const first = items[0]
      const last = items[items.length - 1]
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault()
        last.focus()
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault()
        first.focus()
      }
    }
    window.addEventListener('keydown', handler)
    const overflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    return () => {
      window.removeEventListener('keydown', handler)
      document.body.style.overflow = overflow
      opener?.focus?.()
    }
  }, [open])

  if (!open) return null
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/40 p-4 backdrop-blur-sm sm:p-8">
      <div
        ref={panel}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className={cx(
          'card my-auto w-full animate-fade-in shadow-pop',
          wide ? 'max-w-3xl' : 'max-w-lg',
        )}
      >
        <header className="flex items-start justify-between gap-4 border-b px-5 py-4">
          <div>
            <h2 id={titleId} className="text-base font-semibold text-ink">{title}</h2>
            {description && <p className="mt-1 text-xs text-ink-muted">{description}</p>}
          </div>
          <button className="btn-ghost btn-sm" onClick={onClose} aria-label="Close" data-modal-close>
            <X className="h-4 w-4" />
          </button>
        </header>
        <div className="px-5 py-4">{children}</div>
      </div>
    </div>
  )
}

export function Table({
  columns,
  children,
  className,
}: {
  columns: ReactNode[]
  children: ReactNode
  className?: string
}) {
  return (
    <div className={cx('overflow-x-auto', className)}>
      <table className="w-full border-collapse">
        <thead className="border-b bg-surface-sunken">
          <tr>
            {columns.map((c, i) => (
              <th key={i} className="table-head whitespace-nowrap">
                {c}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y">{children}</tbody>
      </table>
    </div>
  )
}

export function Tabs({
  tabs,
  active,
  onChange,
}: {
  tabs: { id: string; label: string; count?: number }[]
  active: string
  onChange: (id: string) => void
}) {
  return (
    <div className="flex gap-1 overflow-x-auto border-b" role="tablist">
      {tabs.map((t) => (
        <button
          key={t.id}
          role="tab"
          aria-selected={active === t.id}
          onClick={() => onChange(t.id)}
          className={cx(
            'relative whitespace-nowrap px-3 py-2.5 text-sm font-medium transition-colors',
            active === t.id
              ? 'text-accent'
              : 'text-ink-muted hover:text-ink',
          )}
        >
          {t.label}
          {t.count !== undefined && (
            <span className="ml-1.5 rounded bg-surface-sunken px-1.5 py-0.5 text-[11px] tabular-nums text-ink-muted">
              {t.count}
            </span>
          )}
          {active === t.id && (
            <span className="absolute inset-x-2 -bottom-px h-0.5 rounded-full bg-accent" />
          )}
        </button>
      ))}
    </div>
  )
}

/* ------------------------------------------------------------------ toasts */

type Toast = { id: number; kind: 'ok' | 'error' | 'info'; title: string; body?: string; rule?: string }

const ToastContext = createContext<{
  push: (t: Omit<Toast, 'id'>) => void
}>({ push: () => {} })

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([])

  const push = useCallback((t: Omit<Toast, 'id'>) => {
    const id = Date.now() + Math.random()
    setToasts((prev) => [...prev, { ...t, id }])
    // A refusal carries the rule and what to do about it, so it stays until it
    // is dismissed. It used to disappear after nine seconds, read or not.
    if (t.kind !== 'error') setTimeout(() => setToasts((prev) => prev.filter((x) => x.id !== id)), 4500)
  }, [])

  const value = useMemo(() => ({ push }), [push])

  return (
    <ToastContext.Provider value={value}>
      {children}
      <div
        className="pointer-events-none fixed bottom-4 right-4 z-[60] flex w-full max-w-sm flex-col gap-2"
        role="status"
        aria-live="polite"
      >
        {toasts.map((t) => (
          <div
            key={t.id}
            className={cx(
              'pointer-events-auto card animate-fade-in border-l-4 px-4 py-3 shadow-pop',
              t.kind === 'ok'
                ? 'border-l-emerald-500'
                : t.kind === 'error'
                  ? 'border-l-rose-500'
                  : 'border-l-sky-500',
            )}
          >
            <div className="flex items-start gap-2.5">
              {t.kind === 'ok' ? (
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
              ) : t.kind === 'error' ? (
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
              ) : (
                <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-500" />
              )}
              <div className="min-w-0 flex-1">
                <p className="text-sm font-medium text-ink">{t.title}</p>
                {t.rule && (
                  <p className="mono mt-1 inline-block rounded bg-surface-sunken px-1.5 py-0.5 text-ink-muted">
                    {t.rule}
                  </p>
                )}
                {t.body && <p className="mt-1 text-xs leading-relaxed text-ink-muted">{t.body}</p>}
              </div>
              <button
                className="text-ink-faint hover:text-ink"
                onClick={() => setToasts((prev) => prev.filter((x) => x.id !== t.id))}
                aria-label="Dismiss"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  )
}

export function useToast() {
  return useContext(ToastContext)
}
