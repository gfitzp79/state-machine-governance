/** Making, importing and versioning frameworks in the platform (CFV-3, CFV-4, ADO-4).
 *
 * A framework made here is a Draft until it is adopted: its requirements and
 * version can change freely while nothing is asserted against them. Adopting
 * publishes it and freezes it. A change after that is a new version, which
 * starts as a draft copy and, once adopted, carries links on unchanged refs
 * and the asset scopes across and retires the version it replaces. */

import { useState } from 'react'
import { api, ApiError } from '../lib/api'
import { Field, Modal, useToast } from '../components/ui'

export type ManagedFramework = {
  framework_id: string
  name: string
  version: string
  authority: string | null
  source_url: string | null
  licence_note: string | null
}

export type EditableRequirement = {
  id: string
  ref: string
  title: string
  requirement_text: string | null
  category: string | null
}

/** Roles that may adopt, make and retire frameworks: APPROVER in compliance/machine.py. */
export const FRAMEWORK_MANAGERS = ['GRC_Engineer', 'CISO', 'Admin']

function useFailure() {
  const { push } = useToast()
  return (err: unknown) => {
    if (err instanceof ApiError) {
      push({ kind: 'error', title: err.rule ? `Blocked by ${err.rule}` : 'Refused', body: err.message, rule: err.rule })
    } else {
      push({ kind: 'error', title: 'Something went wrong', body: String(err) })
    }
  }
}

function Actions({
  busy,
  onClose,
  submit,
  disabled,
  children,
}: {
  busy: boolean
  onClose: () => void
  submit: () => void
  disabled?: boolean
  children: string
}) {
  return (
    <div className="mt-5 flex justify-end gap-2">
      <button className="btn-ghost" onClick={onClose}>
        Cancel
      </button>
      <button className="btn-primary" disabled={busy || disabled} onClick={submit}>
        {children}
      </button>
    </div>
  )
}

/** Create a framework, or change a draft's details. */
export function FrameworkModal({
  existing,
  onClose,
  onSaved,
}: {
  existing?: ManagedFramework
  onClose: () => void
  onSaved: (frameworkId: string) => void
}) {
  const [form, setForm] = useState({
    framework_id: existing?.framework_id ?? '',
    name: existing?.name ?? '',
    version: existing?.version ?? '1',
    authority: existing?.authority ?? '',
    source_url: existing?.source_url ?? '',
  })
  const [busy, setBusy] = useState(false)
  const fail = useFailure()
  const set = (key: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm((f) => ({ ...f, [key]: e.target.value }))

  const save = async () => {
    setBusy(true)
    try {
      const details = {
        name: form.name,
        version: form.version,
        authority: form.authority || null,
        source_url: form.source_url || null,
      }
      if (existing) {
        await api.patch(`/compliance/frameworks/${existing.framework_id}`, details)
        onSaved(existing.framework_id)
      } else {
        const made = await api.post<{ framework_id: string }>('/compliance/frameworks', {
          framework_id: form.framework_id,
          ...details,
        })
        onSaved(made.framework_id)
      }
    } catch (err) {
      fail(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal
      open
      title={existing ? `Edit ${existing.framework_id}` : 'New framework'}
      description={
        existing
          ? undefined
          : 'It starts as a draft. Add its requirements, then adopt it: adopting publishes and freezes it.'
      }
      onClose={onClose}
    >
      <div className="grid gap-4">
        {!existing && (
          <Field label="Identifier" hint="Letters, digits, dots and dashes, e.g. ACME-SEC-2027. It cannot change later.">
            <input className="field mono" value={form.framework_id} onChange={set('framework_id')} />
          </Field>
        )}
        <Field label="Name">
          <input className="field" value={form.name} onChange={set('name')} />
        </Field>
        <div className="grid grid-cols-2 gap-4">
          <Field label="Version">
            <input className="field" value={form.version} onChange={set('version')} />
          </Field>
          <Field label="Authority" hint="Who issues it. Your organisation, for an internal standard.">
            <input className="field" value={form.authority} onChange={set('authority')} />
          </Field>
        </div>
        <Field label="Source link">
          <input className="field" value={form.source_url} onChange={set('source_url')} />
        </Field>
      </div>
      <Actions
        busy={busy}
        onClose={onClose}
        submit={save}
        disabled={!form.name.trim() || !form.version.trim() || (!existing && !form.framework_id.trim())}
      >
        {existing ? 'Save' : 'Create draft'}
      </Actions>
    </Modal>
  )
}

const CSV_HINT =
  'A CSV needs a column for the reference and one for the title. Usual names are recognised: ' +
  'ref, id, control id, clause; title, name, control; text, description; category, domain, family.'

const YAML_HINT =
  'A YAML file in the catalogue format: id, name, version, authority and a list of requirements, ' +
  'each with a ref and a title.'

/** Import a whole framework (target unset) or requirements into one (target set). */
export function ImportModal({
  target,
  onClose,
  onImported,
}: {
  target?: string
  onClose: () => void
  onImported: (frameworkId: string, summary: string) => void
}) {
  const [content, setContent] = useState('')
  const [format, setFormat] = useState<'csv' | 'yaml'>('csv')
  const [fileName, setFileName] = useState<string | null>(null)
  const [meta, setMeta] = useState({ framework_id: '', name: '', version: '1', authority: '' })
  const [busy, setBusy] = useState(false)
  const fail = useFailure()

  const readFile = async (file: File | undefined) => {
    if (!file) return
    setFileName(file.name)
    setFormat(/\.ya?ml$/i.test(file.name) ? 'yaml' : 'csv')
    setContent(await file.text())
  }

  const needsMeta = !target && format === 'csv'

  const submit = async () => {
    setBusy(true)
    try {
      if (target) {
        const r = await api.post<{ added: number; updated: number }>(
          `/compliance/frameworks/${target}/requirements/import`,
          { format, content },
        )
        onImported(target, `${r.added} added, ${r.updated} updated`)
      } else {
        const f = await api.post<{ framework_id: string; requirements: number }>(
          '/compliance/frameworks/import',
          {
            format,
            content,
            ...(needsMeta
              ? {
                  framework_id: meta.framework_id,
                  name: meta.name,
                  version: meta.version,
                  authority: meta.authority || null,
                }
              : {}),
          },
        )
        onImported(f.framework_id, `${f.requirements} requirements, as a draft`)
      }
    } catch (err) {
      fail(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal
      open
      wide
      title={target ? `Import requirements into ${target}` : 'Import a framework'}
      description={
        target
          ? 'A ref the framework already has is updated; a new ref is added.'
          : 'The framework arrives as a draft, to check before you adopt it. Licensed text you import stays in this database and is never written back to the repository.'
      }
      onClose={onClose}
    >
      <div className="grid gap-4">
        <div className="flex flex-wrap items-end gap-4">
          <Field label="File">
            <input
              type="file"
              accept=".csv,.yaml,.yml,text/csv"
              className="text-sm"
              onChange={(e) => readFile(e.target.files?.[0])}
            />
          </Field>
          <Field label="Format">
            <select className="field" value={format} onChange={(e) => setFormat(e.target.value as 'csv' | 'yaml')}>
              <option value="csv">CSV</option>
              <option value="yaml">YAML</option>
            </select>
          </Field>
        </div>
        <Field label={fileName ? `Contents of ${fileName}` : 'Or paste the contents'} hint={format === 'csv' ? CSV_HINT : YAML_HINT}>
          <textarea
            className="field mono min-h-40 text-xs"
            value={content}
            onChange={(e) => setContent(e.target.value)}
          />
        </Field>
        {needsMeta && (
          <div className="grid grid-cols-2 gap-4">
            <Field label="Identifier">
              <input className="field mono" value={meta.framework_id} onChange={(e) => setMeta({ ...meta, framework_id: e.target.value })} />
            </Field>
            <Field label="Name">
              <input className="field" value={meta.name} onChange={(e) => setMeta({ ...meta, name: e.target.value })} />
            </Field>
            <Field label="Version">
              <input className="field" value={meta.version} onChange={(e) => setMeta({ ...meta, version: e.target.value })} />
            </Field>
            <Field label="Authority">
              <input className="field" value={meta.authority} onChange={(e) => setMeta({ ...meta, authority: e.target.value })} />
            </Field>
          </div>
        )}
      </div>
      <Actions
        busy={busy}
        onClose={onClose}
        submit={submit}
        disabled={!content.trim() || (needsMeta && (!meta.framework_id.trim() || !meta.name.trim()))}
      >
        Import
      </Actions>
    </Modal>
  )
}

/** Add a requirement to a draft, or change one. */
export function RequirementModal({
  frameworkId,
  existing,
  onClose,
  onSaved,
}: {
  frameworkId: string
  existing?: EditableRequirement
  onClose: () => void
  onSaved: () => void
}) {
  const [form, setForm] = useState({
    ref: existing?.ref ?? '',
    title: existing?.title ?? '',
    requirement_text: existing?.requirement_text ?? '',
    category: existing?.category ?? '',
  })
  const [busy, setBusy] = useState(false)
  const fail = useFailure()

  const save = async () => {
    setBusy(true)
    const body = {
      ref: form.ref,
      title: form.title,
      requirement_text: form.requirement_text || null,
      category: form.category || null,
    }
    try {
      if (existing) await api.patch(`/compliance/requirements/${existing.id}`, body)
      else await api.post(`/compliance/frameworks/${frameworkId}/requirements`, body)
      onSaved()
    } catch (err) {
      fail(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal open title={existing ? `Edit ${existing.ref}` : `Add a requirement to ${frameworkId}`} onClose={onClose}>
      <div className="grid gap-4">
        <div className="grid grid-cols-[140px_1fr] gap-4">
          <Field label="Ref">
            <input className="field mono" value={form.ref} onChange={(e) => setForm({ ...form, ref: e.target.value })} />
          </Field>
          <Field label="Title">
            <input className="field" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />
          </Field>
        </div>
        <Field label="Text">
          <textarea
            className="field min-h-24"
            value={form.requirement_text}
            onChange={(e) => setForm({ ...form, requirement_text: e.target.value })}
          />
        </Field>
        <Field label="Category">
          <input className="field" value={form.category} onChange={(e) => setForm({ ...form, category: e.target.value })} />
        </Field>
      </div>
      <Actions busy={busy} onClose={onClose} submit={save} disabled={!form.ref.trim() || !form.title.trim()}>
        {existing ? 'Save' : 'Add'}
      </Actions>
    </Modal>
  )
}

/** Start the next version of a published framework (CFV-4). */
export function NewVersionModal({
  from,
  onClose,
  onMade,
}: {
  from: ManagedFramework
  onClose: () => void
  onMade: (frameworkId: string) => void
}) {
  const [form, setForm] = useState({ framework_id: '', version: '', name: from.name })
  const [busy, setBusy] = useState(false)
  const fail = useFailure()

  const make = async () => {
    setBusy(true)
    try {
      const made = await api.post<{ framework_id: string }>(`/compliance/frameworks/${from.framework_id}/versions`, {
        framework_id: form.framework_id,
        version: form.version,
        name: form.name || null,
      })
      onMade(made.framework_id)
    } catch (err) {
      fail(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal
      open
      title={`New version of ${from.framework_id}`}
      description={
        'It starts as a draft copy of every requirement in v' +
        from.version +
        '. Change what the new version changed, then adopt it. Adopting carries each control link on a ref that is still there, moves the assets in scope across, and retires v' +
        from.version +
        '. Every position starts again at Not Assessed, because a clause that kept its number may not mean the same thing.'
      }
      onClose={onClose}
    >
      <div className="grid gap-4">
        <div className="grid grid-cols-2 gap-4">
          <Field label="New identifier" hint="A version is a new record (AINV-7).">
            <input className="field mono" value={form.framework_id} onChange={(e) => setForm({ ...form, framework_id: e.target.value })} />
          </Field>
          <Field label="Version">
            <input className="field" value={form.version} onChange={(e) => setForm({ ...form, version: e.target.value })} />
          </Field>
        </div>
        <Field label="Name">
          <input className="field" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
        </Field>
      </div>
      <Actions busy={busy} onClose={onClose} submit={make} disabled={!form.framework_id.trim() || !form.version.trim()}>
        Start the draft
      </Actions>
    </Modal>
  )
}
