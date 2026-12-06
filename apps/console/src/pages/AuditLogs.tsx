import { ChevronDown, ChevronRight, Download } from 'lucide-react'
import { Fragment, useEffect, useState } from 'react'
import {
  DecisionBadge,
  Notice,
  PageHeader,
} from '../components/ui'
import { buttonClass } from '../lib/styles'
import {
  ApiError,
  fetchLogs,
  logsExportUrl,
  type AuditEvent,
  type Category,
  type Decision,
  type LogFilters,
  type LogPage,
} from '../lib/api'
import { CATEGORIES, CATEGORY_INK, CATEGORY_LABEL, DECISION_VERB, formatMs } from '../lib/categories'
import { useSession } from '../lib/session'

const PAGE_SIZE = 25
const SINCE = [
  { id: '', label: 'Any time' },
  { id: '24h', label: 'Last 24 hours' },
  { id: '7d', label: 'Last 7 days' },
]

function sinceIso(id: string): string | undefined {
  const hours = id === '24h' ? 24 : id === '7d' ? 24 * 7 : 0
  return hours ? new Date(Date.now() - hours * 3_600_000).toISOString() : undefined
}

const selectClass =
  'rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-100 focus:border-primary-500'

export function AuditLogs() {
  const { isAdmin } = useSession()
  const [decision, setDecision] = useState<Decision | ''>('')
  const [category, setCategory] = useState<Category | ''>('')
  const [endpoint, setEndpoint] = useState<LogFilters['endpoint'] | ''>('')
  const [since, setSince] = useState('')
  const [page, setPage] = useState(1)
  const [data, setData] = useState<LogPage | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [open, setOpen] = useState<number | null>(null)

  const filters: LogFilters = {
    decision: decision || undefined,
    category: category || undefined,
    endpoint: endpoint || undefined,
    since: sinceIso(since),
  }
  const filterKey = `${decision}|${category}|${endpoint}|${since}`

  useEffect(() => {
    const controller = new AbortController()
    const f: LogFilters = {
      decision: decision || undefined,
      category: category || undefined,
      endpoint: endpoint || undefined,
      since: sinceIso(since),
    }
    fetchLogs(f, page, PAGE_SIZE, controller.signal)
      .then((d) => {
        setData(d)
        setError(null)
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return
        setError(err instanceof ApiError ? err.message : 'The gateway could not be reached.')
      })
    return () => controller.abort()
  }, [decision, category, endpoint, since, page])

  // Back to the first page whenever a filter changes.
  const [lastKey, setLastKey] = useState(filterKey)
  if (lastKey !== filterKey) {
    setLastKey(filterKey)
    setPage(1)
    setOpen(null)
  }

  const pages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1

  return (
    <section className="p-6 lg:p-10" aria-labelledby="page-title">
      <PageHeader title="Audit Logs">
        One row per request. Detected values are never stored: only their type, position and
        confidence{isAdmin ? ', and the prompt with every detected value replaced by a token' : ''}.
      </PageHeader>

      <div className="mb-6 flex flex-wrap items-end gap-3">
        <Filter label="Decision">
          <select className={selectClass} value={decision} onChange={(e) => setDecision(e.target.value as Decision | '')}>
            <option value="">All decisions</option>
            {(['ALLOW', 'REDACT', 'BLOCK'] as Decision[]).map((d) => (
              <option key={d} value={d}>{DECISION_VERB[d]}</option>
            ))}
          </select>
        </Filter>
        <Filter label="Category">
          <select className={selectClass} value={category} onChange={(e) => setCategory(e.target.value as Category | '')}>
            <option value="">All categories</option>
            {CATEGORIES.map((c) => (
              <option key={c} value={c}>{CATEGORY_LABEL[c]}</option>
            ))}
          </select>
        </Filter>
        <Filter label="Source">
          <select className={selectClass} value={endpoint} onChange={(e) => setEndpoint(e.target.value as LogFilters['endpoint'] | '')}>
            <option value="">All sources</option>
            <option value="chat">Gateway (API keys)</option>
            <option value="demo">Public demo</option>
            <option value="analyze">Analyze</option>
          </select>
        </Filter>
        <Filter label="When">
          <select className={selectClass} value={since} onChange={(e) => setSince(e.target.value)}>
            {SINCE.map((s) => (
              <option key={s.id} value={s.id}>{s.label}</option>
            ))}
          </select>
        </Filter>
        <a href={logsExportUrl(filters)} className={`${buttonClass.secondary} ml-auto`} download>
          <Download size={16} aria-hidden="true" />
          Export CSV
        </a>
      </div>

      {error && <Notice tone="error">{error}</Notice>}

      {data && !error && (
        <>
          <div className="overflow-x-auto rounded-lg border border-slate-800">
            <table className="w-full min-w-[56rem] text-left text-sm">
              <thead className="bg-slate-900 text-xs text-slate-400">
                <tr>
                  <th className="w-8 px-3 py-2"><span className="sr-only">Details</span></th>
                  <th className="px-3 py-2 font-medium">Time</th>
                  <th className="px-3 py-2 font-medium">Decision</th>
                  <th className="px-3 py-2 font-medium">Risk</th>
                  <th className="px-3 py-2 font-medium">Found</th>
                  <th className="px-3 py-2 font-medium">Source</th>
                  <th className="px-3 py-2 font-medium">Policy</th>
                  <th className="px-3 py-2 text-right font-medium">Time taken</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {data.items.length === 0 && (
                  <tr>
                    <td colSpan={8} className="px-3 py-10 text-center text-slate-500">
                      No requests match these filters.
                    </td>
                  </tr>
                )}
                {data.items.map((e) => (
                  <Fragment key={e.id}>
                    <Row event={e} open={open === e.id} onToggle={() => setOpen(open === e.id ? null : e.id)} />
                    {open === e.id && (
                      <tr className="bg-slate-900/60">
                        <td colSpan={8} className="px-6 py-5">
                          <Details event={e} isAdmin={isAdmin} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>

          <nav className="mt-4 flex items-center justify-between text-sm text-slate-400" aria-label="Pages">
            <span>
              {data.total.toLocaleString()} {data.total === 1 ? 'request' : 'requests'}
            </span>
            <span className="flex items-center gap-2">
              <button type="button" className={buttonClass.quiet} disabled={page <= 1} onClick={() => setPage(page - 1)}>
                Previous
              </button>
              <span className="tabular-nums">Page {page} of {pages}</span>
              <button type="button" className={buttonClass.quiet} disabled={page >= pages} onClick={() => setPage(page + 1)}>
                Next
              </button>
            </span>
          </nav>
        </>
      )}
    </section>
  )
}

function Filter({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="flex flex-col gap-1 text-xs text-slate-400">
      {label}
      {children}
    </label>
  )
}

const SOURCE: Record<AuditEvent['endpoint'], string> = {
  chat: 'Gateway',
  demo: 'Demo',
  analyze: 'Analyze',
}

function Row({ event: e, open, onToggle }: { event: AuditEvent; open: boolean; onToggle: () => void }) {
  return (
    <tr className="cursor-pointer hover:bg-slate-900/70" onClick={onToggle}>
      <td className="px-3 py-2 text-slate-500">
        <button
          type="button"
          aria-expanded={open}
          aria-label={open ? 'Hide details' : 'Show details'}
          onClick={(ev) => {
            ev.stopPropagation()
            onToggle()
          }}
          className="rounded p-0.5 hover:text-slate-200"
        >
          {open ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
        </button>
      </td>
      <td className="px-3 py-2 whitespace-nowrap tabular-nums text-slate-300">
        {new Date(e.created_at).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })}
      </td>
      <td className="px-3 py-2">
        <DecisionBadge decision={e.decision} />
      </td>
      <td className="px-3 py-2 tabular-nums text-slate-300">{e.risk_score}</td>
      <td className="px-3 py-2">
        <span className="flex flex-wrap gap-1">
          {e.categories.length === 0 && <span className="text-slate-600">Nothing</span>}
          {e.categories.map((c) => (
            <span key={c} className="rounded px-1.5 py-0.5 text-xs font-medium text-ink" style={{ background: CATEGORY_INK[c] }}>
              {CATEGORY_LABEL[c]}
            </span>
          ))}
        </span>
      </td>
      <td className="px-3 py-2 text-slate-400">
        {SOURCE[e.endpoint]}
        {e.tenant && e.endpoint === 'chat' ? <span className="text-slate-500"> ({e.tenant})</span> : null}
      </td>
      <td className="px-3 py-2 text-slate-400">{e.policy}</td>
      <td className="px-3 py-2 text-right tabular-nums text-slate-400">{formatMs(e.total_ms)}</td>
    </tr>
  )
}

function Details({ event: e, isAdmin }: { event: AuditEvent; isAdmin: boolean }) {
  const timings = Object.entries(e.timings_ms).filter(([k]) => !k.includes('.'))
  return (
    <div className="grid gap-6 lg:grid-cols-[1fr_16rem]">
      <div className="min-w-0 space-y-4">
        <div>
          <h3 className="mb-1.5 text-xs font-medium text-slate-400">Stored prompt</h3>
          {e.redacted_prompt ? (
            <pre className="max-h-48 overflow-auto rounded-lg border border-paper-edge bg-paper px-3 py-2 font-mono text-xs leading-relaxed whitespace-pre-wrap text-ink">
              {e.redacted_prompt}
            </pre>
          ) : (
            <p className="text-sm text-slate-500">
              {isAdmin
                ? 'No text stored for this request (production default, or a demo request).'
                : 'Prompt text is only visible to signed-in admins.'}
            </p>
          )}
        </div>
        <div>
          <h3 className="mb-1.5 text-xs font-medium text-slate-400">Detections</h3>
          {e.detections.length === 0 ? (
            <p className="text-sm text-slate-500">None.</p>
          ) : (
            <ul className="space-y-1 text-sm text-slate-300">
              {e.detections.map((d, i) => (
                <li key={i} className="flex flex-wrap items-center gap-2">
                  <span className="h-2.5 w-3 rounded-sm" style={{ background: CATEGORY_INK[d.category] }} aria-hidden="true" />
                  <span className="font-mono text-xs">{d.entity_type}</span>
                  <span className="text-slate-500">
                    confidence {d.confidence.toFixed(2)}, characters {d.start}–{d.end}
                    {d.message_index !== undefined ? ` of message ${d.message_index + 1}` : ''}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
      <dl className="space-y-1 text-xs text-slate-400">
        <div className="flex justify-between gap-3"><dt>Request</dt><dd className="font-mono text-slate-300">{e.request_id.slice(0, 12)}</dd></div>
        <div className="flex justify-between gap-3"><dt>Status</dt><dd className="tabular-nums text-slate-300">{e.status_code}</dd></div>
        {e.outbound_decision && (
          <div className="flex justify-between gap-3"><dt>Reply check</dt><dd className="text-slate-300">{DECISION_VERB[e.outbound_decision]}</dd></div>
        )}
        {e.model && <div className="flex justify-between gap-3"><dt>Model</dt><dd className="text-slate-300">{e.model}</dd></div>}
        {e.error && <div className="flex justify-between gap-3"><dt>Error</dt><dd className="text-slate-300">{e.error}</dd></div>}
        {timings.map(([k, v]) => (
          <div key={k} className="flex justify-between gap-3">
            <dt>{k.replace('_', ' ')}</dt>
            <dd className="tabular-nums text-slate-300">{formatMs(v)}</dd>
          </div>
        ))}
      </dl>
    </div>
  )
}
