import { RefreshCw } from 'lucide-react'
import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Notice,
  PageHeader,
} from '../components/ui'
import { buttonClass } from '../lib/styles'
import { ApiError, fetchStats, type Decision, type Stats } from '../lib/api'
import { CATEGORIES, CATEGORY_CHART, CATEGORY_LABEL, DECISION_COLOR, DECISION_VERB, formatMs } from '../lib/categories'

const WINDOWS = [
  { hours: 24, label: '24 hours' },
  { hours: 24 * 7, label: '7 days' },
  { hours: 24 * 30, label: '30 days' },
]
const DECISIONS: Decision[] = ['ALLOW', 'REDACT', 'BLOCK']

export function Dashboard() {
  const [hours, setHours] = useState(24)
  const [stats, setStats] = useState<Stats | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)

  const load = useCallback(async (h: number, signal?: AbortSignal) => {
    setLoading(true)
    try {
      setStats(await fetchStats(h, signal))
      setError(null)
    } catch (err) {
      if (signal?.aborted) return
      setError(err instanceof ApiError ? err.message : 'The gateway could not be reached.')
    } finally {
      if (!signal?.aborted) setLoading(false)
    }
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    // Fetch the stats for the selected window.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void load(hours, controller.signal)
    return () => controller.abort()
  }, [hours, load])

  return (
    <section className="p-6 lg:p-10" aria-labelledby="page-title">
      <PageHeader title="Dashboard">
        Every decision the gateway made, from the audit log.
      </PageHeader>

      <div className="mb-8 flex flex-wrap items-center gap-3">
        <div role="group" aria-label="Time window" className="inline-flex rounded-lg border border-slate-700 p-0.5">
          {WINDOWS.map((w) => (
            <button
              key={w.hours}
              type="button"
              aria-pressed={hours === w.hours}
              onClick={() => setHours(w.hours)}
              className={`rounded-md px-3 py-1.5 text-sm ${
                hours === w.hours ? 'bg-slate-700 text-slate-50' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {w.label}
            </button>
          ))}
        </div>
        <button type="button" className={buttonClass.quiet} onClick={() => void load(hours)} disabled={loading}>
          <RefreshCw size={14} className={loading ? 'animate-spin' : ''} aria-hidden="true" />
          Refresh
        </button>
      </div>

      {error && <Notice tone="error">{error}</Notice>}
      {stats && !error && (stats.total === 0 ? <Empty /> : <Overview stats={stats} />)}
    </section>
  )
}

function Empty() {
  return (
    <Notice>
      No requests in this window yet. Send one from the Playground, or seed synthetic traffic
      with <code className="font-mono">uv run python scripts/seed_demo.py</code>.
    </Notice>
  )
}

function pct(n: number, total: number): string {
  return total ? `${Math.round((n / total) * 100)}%` : '0%'
}

function Overview({ stats }: { stats: Stats }) {
  const total = stats.total
  const d = stats.by_decision
  const window = WINDOWS.find((w) => w.hours === stats.window_hours)?.label ?? `${stats.window_hours} hours`
  return (
    <div className="max-w-6xl space-y-12">
      <p className="max-w-3xl text-lg leading-relaxed text-slate-300">
        <strong className="font-semibold text-slate-50">{total.toLocaleString()}</strong> requests in the
        last {window}: {pct(d.ALLOW, total)} allowed, {pct(d.REDACT, total)} redacted and{' '}
        <strong className="font-semibold text-slate-50">{pct(d.BLOCK, total)} blocked</strong>. Median time
        per request {formatMs(stats.latency_ms.p50)}, 95th percentile {formatMs(stats.latency_ms.p95)}, LLM
        time included.
      </p>

      <Timeline stats={stats} />

      <div className="grid gap-12 lg:grid-cols-2">
        <CategoryBars stats={stats} />
        <EntityTable stats={stats} />
      </div>
    </div>
  )
}

interface Bin {
  start: Date
  counts: Record<Decision, number>
  total: number
}

/** A continuous series of bins (hourly up to 48 hours, daily beyond), zeros included. */
function bins(stats: Stats): { bins: Bin[]; hourly: boolean } {
  const hourly = stats.window_hours <= 48
  const step = (hourly ? 1 : 24) * 3_600_000
  const now = Date.now()
  const floor = (t: number) => {
    const date = new Date(t)
    if (hourly) date.setMinutes(0, 0, 0)
    else date.setHours(0, 0, 0, 0)
    return date.getTime()
  }
  const last = floor(now)
  const first = floor(now - stats.window_hours * 3_600_000 + step)
  const map = new Map<number, Bin>()
  for (let t = first; t <= last; t += step) {
    map.set(floor(t), { start: new Date(floor(t)), counts: { ALLOW: 0, REDACT: 0, BLOCK: 0 }, total: 0 })
  }
  for (const row of stats.timeline) {
    const bin = map.get(floor(new Date(row.hour).getTime()))
    if (!bin) continue
    for (const dec of DECISIONS) bin.counts[dec] += row[dec]
    bin.total += row.total
  }
  return { bins: [...map.values()], hourly }
}

function Timeline({ stats }: { stats: Stats }) {
  const { bins: data, hourly } = useMemo(() => bins(stats), [stats])
  const [hover, setHover] = useState<number | null>(null)
  const W = 960
  const H = 220
  const pad = { top: 8, right: 8, bottom: 26, left: 36 }
  const max = Math.max(1, ...data.map((b) => b.total))
  const niceMax = niceCeil(max)
  const innerW = W - pad.left - pad.right
  const innerH = H - pad.top - pad.bottom
  const slot = innerW / data.length
  const barW = Math.max(1, Math.min(28, slot - 2))
  const y = (v: number) => pad.top + innerH - (v / niceMax) * innerH
  const ticks = [0, niceMax / 2, niceMax]
  const fmt = (d: Date) =>
    hourly
      ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      : d.toLocaleDateString([], { month: 'short', day: 'numeric' })
  const labelEvery = Math.ceil(data.length / 8)
  const hovered = hover !== null ? data[hover] : undefined

  return (
    <section aria-labelledby="timeline-title">
      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-4">
        <h2 id="timeline-title" className="text-sm font-medium text-slate-300">
          Requests per {hourly ? 'hour' : 'day'}, by decision
        </h2>
        <Legend />
      </div>
      <div className="relative">
        <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="img" aria-label={`Requests per ${hourly ? 'hour' : 'day'}, stacked by decision`} onMouseLeave={() => setHover(null)}>
          {ticks.map((t) => (
            <g key={t}>
              <line x1={pad.left} x2={W - pad.right} y1={y(t)} y2={y(t)} stroke="var(--color-slate-800)" strokeWidth={1} />
              <text x={pad.left - 8} y={y(t) + 4} textAnchor="end" fontSize={11} fill="var(--color-slate-500)">
                {Math.round(t)}
              </text>
            </g>
          ))}
          {data.map((b, i) => {
            const x = pad.left + i * slot + (slot - barW) / 2
            let acc = 0
            const segments = DECISIONS.filter((dec) => b.counts[dec] > 0)
            return (
              <g key={b.start.getTime()}>
                {segments.map((dec, j) => {
                  const v = b.counts[dec]
                  const top = y(acc + v)
                  // 2px surface gap between stacked segments; the top one gets rounded ends.
                  const h = Math.max(0, y(acc) - top - (j > 0 ? 2 : 0))
                  acc += v
                  const isTop = j === segments.length - 1
                  return (
                    <path
                      key={dec}
                      d={barPath(x, top, barW, h, isTop ? Math.min(4, barW / 2, h) : 0)}
                      fill={DECISION_COLOR[dec]}
                      opacity={hover === null || hover === i ? 1 : 0.45}
                    />
                  )
                })}
                {i % labelEvery === 0 && (
                  <text x={x + barW / 2} y={H - 8} textAnchor="middle" fontSize={11} fill="var(--color-slate-500)">
                    {fmt(b.start)}
                  </text>
                )}
                {/* Hit target: the whole column, taller and wider than the bar. */}
                <rect
                  x={pad.left + i * slot}
                  y={pad.top}
                  width={slot}
                  height={innerH}
                  fill="transparent"
                  onMouseEnter={() => setHover(i)}
                  onFocus={() => setHover(i)}
                  tabIndex={b.total > 0 ? 0 : -1}
                  aria-label={`${fmt(b.start)}: ${b.total} requests`}
                />
              </g>
            )
          })}
          <line x1={pad.left} x2={W - pad.right} y1={y(0)} y2={y(0)} stroke="var(--color-slate-600)" strokeWidth={1} />
        </svg>
        {hovered && hover !== null && (
          <div
            className="pointer-events-none absolute top-2 z-10 min-w-40 rounded-lg border border-slate-700 bg-slate-900/95 px-3 py-2 text-xs shadow-lg"
            style={{ left: `clamp(0px, calc(${((pad.left + (hover + 0.5) * slot) / W) * 100}% - 80px), calc(100% - 170px))` }}
          >
            <p className="mb-1 font-medium text-slate-100">
              {hourly ? hovered.start.toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit' }) : hovered.start.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' })}
            </p>
            {DECISIONS.map((dec) => (
              <p key={dec} className="flex items-center justify-between gap-4 text-slate-300">
                <span className="flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-sm" style={{ background: DECISION_COLOR[dec] }} aria-hidden="true" />
                  {DECISION_VERB[dec]}
                </span>
                <span className="tabular-nums">{hovered.counts[dec]}</span>
              </p>
            ))}
          </div>
        )}
      </div>
      <details className="mt-3 text-sm text-slate-400">
        <summary className="cursor-pointer select-none hover:text-slate-200">Show as a table</summary>
        <div className="mt-3 max-h-72 overflow-auto rounded-lg border border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-slate-900 text-slate-400">
              <tr>
                <th className="px-3 py-2 font-medium">{hourly ? 'Hour' : 'Day'}</th>
                {DECISIONS.map((dec) => (
                  <th key={dec} className="px-3 py-2 text-right font-medium">{DECISION_VERB[dec]}</th>
                ))}
                <th className="px-3 py-2 text-right font-medium">Total</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800 tabular-nums">
              {data.filter((b) => b.total > 0).map((b) => (
                <tr key={b.start.getTime()}>
                  <td className="px-3 py-1.5">{b.start.toLocaleString()}</td>
                  {DECISIONS.map((dec) => (
                    <td key={dec} className="px-3 py-1.5 text-right">{b.counts[dec]}</td>
                  ))}
                  <td className="px-3 py-1.5 text-right text-slate-200">{b.total}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </section>
  )
}

function Legend() {
  return (
    <ul className="flex gap-4 text-xs text-slate-400" aria-label="Legend">
      {DECISIONS.map((dec) => (
        <li key={dec} className="flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm" style={{ background: DECISION_COLOR[dec] }} aria-hidden="true" />
          {DECISION_VERB[dec]}
        </li>
      ))}
    </ul>
  )
}

function CategoryBars({ stats }: { stats: Stats }) {
  const max = Math.max(1, ...CATEGORIES.map((c) => stats.by_category[c] ?? 0))
  return (
    <section aria-labelledby="categories-title">
      <h2 id="categories-title" className="mb-1 text-sm font-medium text-slate-300">
        Requests with a detection, by category
      </h2>
      <p className="mb-4 text-xs text-slate-500">One request can count in several categories.</p>
      <ul className="space-y-3">
        {CATEGORIES.map((c) => {
          const n = stats.by_category[c] ?? 0
          return (
            <li key={c} className="grid grid-cols-[8.5rem_1fr_3rem] items-center gap-3 text-sm" title={`${CATEGORY_LABEL[c]}: ${n} requests`}>
              <span className="text-slate-300">{CATEGORY_LABEL[c]}</span>
              <span className="h-2.5 rounded-r bg-slate-800/60">
                <span
                  className="block h-full rounded-r-[4px]"
                  style={{ width: `${(n / max) * 100}%`, background: CATEGORY_CHART[c] }}
                />
              </span>
              <span className="text-right tabular-nums text-slate-300">{n.toLocaleString()}</span>
            </li>
          )
        })}
      </ul>
    </section>
  )
}

function EntityTable({ stats }: { stats: Stats }) {
  const rows = Object.entries(stats.by_entity_type).slice(0, 8)
  return (
    <section aria-labelledby="entities-title">
      <h2 id="entities-title" className="mb-1 text-sm font-medium text-slate-300">
        Most frequent entity types
      </h2>
      <p className="mb-4 text-xs text-slate-500">Requests in which each type was found.</p>
      {rows.length === 0 ? (
        <p className="text-sm text-slate-500">Nothing detected in this window.</p>
      ) : (
        <table className="w-full text-left text-sm">
          <tbody className="divide-y divide-slate-800">
            {rows.map(([entity, n]) => (
              <tr key={entity}>
                <td className="py-1.5 font-mono text-xs text-slate-200">{entity}</td>
                <td className="py-1.5 text-right tabular-nums text-slate-300">{n.toLocaleString()}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  )
}

function niceCeil(v: number): number {
  const exp = 10 ** Math.floor(Math.log10(v))
  for (const m of [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]) if (m * exp >= v) return m * exp
  return 10 * exp
}

/** A bar anchored to the baseline, rounded only at its top end. */
function barPath(x: number, y: number, w: number, h: number, r: number): string {
  if (h <= 0) return ''
  if (r <= 0) return `M${x},${y}h${w}v${h}h${-w}z`
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}z`
}
