/** Choosing how much of the engine runs (PRF-1..7).
 *
 * Everything shown comes from /engine/profile, which the engine itself
 * serves: the presets, every switch, and which are on. Nothing is hard-coded
 * here, so the page can never offer a switch the engine does not honour, and
 * the Engine page and every gate panel show the same profile this page saves.
 */

import { useEffect, useMemo, useState } from 'react'
import { AlertTriangle, Check, ShieldCheck } from 'lucide-react'
import { api, ApiError, getStoredUser } from '../lib/api'
import { clearConfigCache } from '../lib/config'
import { cx } from '../lib/format'
import { Card, PageLoader, useToast } from './ui'

type Section = 'modules' | 'switches' | 'automatic' | 'cascades'
type Overrides = Partial<Record<Section, Record<string, boolean>>>

type Item = { key: string; label: string; description?: string; cost?: string; rules?: string[]; on: boolean }

type Profile = {
  profile: string
  overrides: Overrides
  version: number
  presets: Record<string, { summary: string } & Record<Section, string[]>>
  modules: Item[]
  switches: Item[]
  automatic: Item[]
  cascades: (Omit<Item, 'key'> & { event: string })[]
  relaxed_rules: string[]
}

type Impact = {
  changes: Record<string, unknown>
  records_breaking_new_rules: { rule: string; entity: string; records: string[]; count: number }[]
  modules_hidden: { module: string; label: string }[]
  waiting_at_automatic_steps?: { entity: string; states: string[]; count: number }[]
  advanced?: string[]
  note: string
}

const ORDER = ['Low', 'Medium', 'High']

const SECTIONS: { id: Section; title: string; subtitle: string }[] = [
  {
    id: 'modules',
    title: 'Modules',
    subtitle: 'Risks and controls are the platform and always on. A module switched off is hidden, and its records are kept.',
  },
  {
    id: 'switches',
    title: 'Process rules',
    subtitle:
      'Each exists for a reason, given beside it. Switched off, a rule still shows in every gate as "not required", never as met.',
  },
  {
    id: 'automatic',
    title: 'Automatic steps',
    subtitle:
      'The platform fires these gates by itself as soon as their conditions hold. The state is still entered and the transition still audited.',
  },
  {
    id: 'cascades',
    title: 'Optional cascades',
    subtitle: 'Deadlines and queues that only mean something with a forum to meet. The cascades that keep records true always run.',
  },
]

const keyOf = (section: Section, item: any): string => (section === 'cascades' ? item.event : item.key)

export function ComplexityPanel() {
  const [current, setCurrent] = useState<Profile | null>(null)
  const [draft, setDraft] = useState<{ profile: string; overrides: Overrides } | null>(null)
  const [impact, setImpact] = useState<Impact | null>(null)
  const [busy, setBusy] = useState(false)
  const { push } = useToast()
  const admin = !!getStoredUser()?.roles.includes('Admin')

  const load = () =>
    api.get<Profile>('/engine/profile').then((p) => {
      setCurrent(p)
      setDraft({ profile: p.profile, overrides: p.overrides ?? {} })
      setImpact(null)
    })

  useEffect(() => {
    load().catch(() => undefined)
  }, [])

  const isOn = useMemo(
    () => (section: Section, key: string) => {
      if (!current || !draft) return false
      const override = draft.overrides[section]?.[key]
      return override ?? current.presets[draft.profile][section].includes(key)
    },
    [current, draft],
  )

  if (!current || !draft) return <PageLoader />

  const changed =
    draft.profile !== current.profile || JSON.stringify(draft.overrides) !== JSON.stringify(current.overrides ?? {})

  const toggle = (section: Section, key: string) => {
    const preset = current.presets[draft.profile][section].includes(key)
    const next = !isOn(section, key)
    const values = { ...(draft.overrides[section] ?? {}) }
    if (next === preset) delete values[key]
    else values[key] = next
    const overrides = { ...draft.overrides, [section]: values }
    if (!Object.keys(values).length) delete overrides[section]
    setDraft({ ...draft, overrides })
    setImpact(null)
  }

  const send = async (dryRun: boolean) => {
    setBusy(true)
    try {
      const r = await api.put<{ saved: boolean; impact: Impact }>('/engine/profile', {
        profile: draft.profile,
        overrides: draft.overrides,
        dry_run: dryRun,
      })
      setImpact(r.impact)
      if (!dryRun && r.saved) {
        const moved = r.impact.advanced?.length ?? 0
        push({
          kind: 'ok',
          title: `${draft.profile} profile in force`,
          body:
            (moved ? `${moved} waiting record${moved === 1 ? '' : 's'} moved on automatically. ` : '') +
            'Reloading so every screen reflects it.',
        })
        clearConfigCache()
        setTimeout(() => window.location.reload(), 900)
      }
    } catch (err) {
      if (err instanceof ApiError) push({ kind: 'error', title: 'Not saved', body: err.message, rule: err.rule })
    } finally {
      setBusy(false)
    }
  }

  const overrideCount = Object.values(draft.overrides).reduce((n, v) => n + Object.keys(v ?? {}).length, 0)

  return (
    <div className="space-y-4">
      <p className="text-sm text-ink-muted">
        One engine, run at the complexity your organisation needs. A profile switches modules,
        process rules, automatic steps and optional cascades. It never switches off a rule that keeps
        a record true: whether a control is Operating, whether a requirement is Covered, that a
        Critical risk is never accepted, that history is immutable. Those are not in the list below
        because no profile can name them.
        {!admin && ' Only an Admin changes the profile.'}
      </p>

      <div className="grid gap-3 md:grid-cols-3">
        {ORDER.map((name) => (
          <button
            key={name}
            disabled={!admin}
            onClick={() => {
              setDraft({ profile: name, overrides: {} })
              setImpact(null)
            }}
            className={cx(
              'rounded-xl border p-4 text-left transition',
              draft.profile === name ? 'border-accent bg-accent-soft' : 'bg-surface-raised hover:bg-surface-sunken',
              !admin && 'cursor-default',
            )}
          >
            <span className="flex items-center justify-between">
              <span className="font-semibold text-ink">{name}</span>
              {current.profile === name && (
                <span className="chip border-emerald-300 bg-emerald-50 text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/50 dark:text-emerald-300">
                  In force
                </span>
              )}
            </span>
            <span className="mt-1 block text-xs leading-relaxed text-ink-muted">{current.presets[name].summary}</span>
          </button>
        ))}
      </div>

      {SECTIONS.map((section) => (
        <Card key={section.id} title={section.title} subtitle={section.subtitle} bodyClassName="p-0">
          <ul className="divide-y">
            {(current[section.id] as any[]).map((item) => {
              const key = keyOf(section.id, item)
              const on = isOn(section.id, key)
              const overridden = draft.overrides[section.id]?.[key] !== undefined
              return (
                <li key={key} className="flex gap-3 px-5 py-3">
                  <label className="flex min-w-0 flex-1 cursor-pointer gap-3">
                    <input
                      type="checkbox"
                      className="mt-1 h-4 w-4 shrink-0"
                      checked={on}
                      disabled={!admin}
                      onChange={() => toggle(section.id, key)}
                    />
                    <span className="min-w-0">
                      <span className="flex flex-wrap items-center gap-2 text-sm font-medium text-ink">
                        {item.label}
                        {section.id !== 'modules' && section.id !== 'switches' && (
                          <span className="mono text-xs font-normal text-ink-faint">{key}</span>
                        )}
                        {overridden && <span className="chip">Overrides {draft.profile}</span>}
                      </span>
                      {item.description && (
                        <span className="mt-0.5 block text-xs leading-relaxed text-ink-muted">{item.description}</span>
                      )}
                      {item.cost && (
                        <span className="mt-1 block text-xs leading-relaxed text-amber-700 dark:text-amber-400">
                          Off: {item.cost}
                        </span>
                      )}
                      {item.rules && (
                        <span className="mt-1 flex flex-wrap gap-1">
                          {item.rules.map((r: string) => (
                            <span key={r} className="mono rounded bg-surface-sunken px-1.5 py-0.5 text-[11px] text-ink-muted">
                              {r}
                            </span>
                          ))}
                        </span>
                      )}
                    </span>
                  </label>
                </li>
              )
            })}
          </ul>
        </Card>
      ))}

      {impact && (
        <Card title={changed ? 'What this change does' : 'Nothing to change'}>
          {impact.records_breaking_new_rules.length > 0 ? (
            <div className="mb-3 rounded-md border border-amber-300 bg-amber-50 p-3 text-sm text-amber-800 dark:border-amber-900 dark:bg-amber-950/40 dark:text-amber-200">
              <p className="flex items-center gap-2 font-medium">
                <AlertTriangle className="h-4 w-4" /> Records that break a rule this switches back on
              </p>
              <ul className="mt-2 space-y-1 text-xs">
                {impact.records_breaking_new_rules.map((b) => (
                  <li key={b.rule}>
                    <span className="mono">{b.rule}</span>: {b.count} {b.entity.replace('_', ' ')}
                    {b.count === 1 ? '' : 's'} ({b.records.join(', ')})
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <p className="mb-3 flex items-center gap-2 text-sm text-ink-muted">
              <ShieldCheck className="h-4 w-4 text-emerald-600" /> No existing record breaks a rule this switches on.
            </p>
          )}
          {(impact.waiting_at_automatic_steps ?? []).length > 0 && (
            <p className="mb-2 text-sm text-ink-muted">
              Waiting at a step this makes automatic:{' '}
              {impact.waiting_at_automatic_steps!
                .map((w) => `${w.count} ${w.entity.replace('_', ' ')}${w.count === 1 ? '' : 's'} in ${w.states.join(' or ')}`)
                .join('; ')}
              . Each moves on when this is applied if its step's conditions hold, and is audited as an automatic transition.
            </p>
          )}
          {impact.modules_hidden.length > 0 && (
            <p className="mb-2 text-sm text-ink-muted">
              Hidden, records kept: {impact.modules_hidden.map((m) => m.label).join(', ')}.
            </p>
          )}
          <p className="text-xs text-ink-faint">{impact.note}</p>
        </Card>
      )}

      {admin && (
        <div className="sticky bottom-0 flex flex-wrap items-center justify-end gap-2 border-t bg-surface/95 py-3 backdrop-blur">
          <span className="mr-auto text-xs text-ink-muted">
            {changed
              ? `${draft.profile}${overrideCount ? ` with ${overrideCount} override${overrideCount === 1 ? '' : 's'}` : ''}, not saved`
              : (
                <span className="inline-flex items-center gap-1">
                  <Check className="h-3.5 w-3.5" /> Saved
                </span>
              )}
          </span>
          <button
            className="btn-ghost"
            disabled={!changed || busy}
            onClick={() => {
              setDraft({ profile: current.profile, overrides: current.overrides ?? {} })
              setImpact(null)
            }}
          >
            Discard
          </button>
          <button className="btn-ghost" disabled={!changed || busy} onClick={() => send(true)}>
            Preview impact
          </button>
          <button className="btn-primary" disabled={!changed || busy} onClick={() => send(false)}>
            Apply {draft.profile}
          </button>
        </div>
      )}
    </div>
  )
}
