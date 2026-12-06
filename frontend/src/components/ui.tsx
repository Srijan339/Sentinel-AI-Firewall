import type { ReactNode } from 'react'
import type { Category, Decision, DetectionMeta } from '../lib/api'
import {
  CATEGORIES,
  CATEGORY_INK,
  CATEGORY_LABEL,
  DECISION_COLOR,
  DECISION_VERB,
  segment,
  segmentTokens,
} from '../lib/categories'

export function PageHeader({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <header className="mb-8 max-w-3xl">
      <h1 id="page-title" className="text-2xl font-semibold tracking-tight text-slate-50">
        {title}
      </h1>
      {children && <p className="mt-2 text-[15px] leading-relaxed text-slate-400">{children}</p>}
    </header>
  )
}

export function DecisionBadge({ decision, large }: { decision: Decision; large?: boolean }) {
  return (
    <span
      className={`inline-flex items-center gap-2 rounded-md border font-semibold text-slate-100 ${
        large ? 'px-3 py-1.5 text-base' : 'px-2 py-0.5 text-xs'
      }`}
      style={{
        borderColor: `color-mix(in srgb, ${DECISION_COLOR[decision]} 45%, transparent)`,
        background: `color-mix(in srgb, ${DECISION_COLOR[decision]} 12%, transparent)`,
      }}
    >
      <span
        className={large ? 'h-2 w-2 rounded-full' : 'h-1.5 w-1.5 rounded-full'}
        style={{ background: DECISION_COLOR[decision] }}
        aria-hidden="true"
      />
      {DECISION_VERB[decision]}
    </span>
  )
}

/** A light "paper" panel: prompt and reply text is always shown on one. */
export function Specimen({
  title,
  aside,
  children,
  muted,
}: {
  title: string
  aside?: ReactNode
  children: ReactNode
  muted?: boolean
}) {
  return (
    <section className="flex min-w-0 flex-col">
      <div className="mb-2 flex items-baseline justify-between gap-3">
        <h2 className="text-sm font-medium text-slate-300">{title}</h2>
        {aside && <div className="text-xs text-slate-500">{aside}</div>}
      </div>
      <div
        className={`min-h-28 flex-1 rounded-lg border border-paper-edge px-4 py-3 font-mono text-[13px] leading-[1.75] break-words whitespace-pre-wrap shadow-[inset_0_1px_0_rgba(255,255,255,.6)] ${
          muted ? 'bg-paper/80 text-ink-soft' : 'bg-paper text-ink'
        }`}
      >
        {children}
      </div>
    </section>
  )
}

function describe(d: DetectionMeta): string {
  return `${d.entity_type} (${CATEGORY_LABEL[d.category]}), confidence ${d.confidence.toFixed(2)}, found by ${d.detector}`
}

/** Original text with each detection marked in its category's ink. */
export function MarkedText({ text, detections }: { text: string; detections: DetectionMeta[] }) {
  return (
    <>
      {segment(text, detections).map((s, i) =>
        s.detection ? (
          <mark
            key={i}
            className="mark-ink"
            style={{ background: CATEGORY_INK[s.detection.category] }}
            title={describe(s.detection)}
          >
            {s.text}
          </mark>
        ) : (
          <span key={i}>{s.text}</span>
        ),
      )}
    </>
  )
}

/** Sanitized text with each redaction token outlined in its category's ink. */
export function TokenText({
  text,
  categoryOf,
}: {
  text: string
  categoryOf: (entity: string) => Category | null
}) {
  return (
    <>
      {segmentTokens(text, categoryOf).map((s, i) => {
        if (!s.token) return <span key={i}>{s.text}</span>
        const ink = s.token.category ? CATEGORY_INK[s.token.category] : 'var(--color-ink-soft)'
        return (
          <span
            key={i}
            className="rounded-[3px] px-0.5 font-semibold"
            style={{
              color: 'var(--color-ink)',
              boxShadow: `inset 0 0 0 1.5px ${ink}`,
              background: `color-mix(in srgb, ${ink} 22%, transparent)`,
            }}
            title={s.token.category ? `Replaced ${CATEGORY_LABEL[s.token.category].toLowerCase()}` : undefined}
          >
            {s.text}
          </span>
        )
      })}
    </>
  )
}

export function CategoryLegend({ present }: { present?: Set<Category> }) {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1.5 text-xs text-slate-400" aria-label="Highlight colours">
      {CATEGORIES.map((c) => (
        <li key={c} className={`flex items-center gap-1.5 ${present && !present.has(c) ? 'opacity-40' : ''}`}>
          <span className="h-2.5 w-4 rounded-sm" style={{ background: CATEGORY_INK[c] }} aria-hidden="true" />
          {CATEGORY_LABEL[c]}
        </li>
      ))}
    </ul>
  )
}

export function Notice({
  tone = 'info',
  children,
}: {
  tone?: 'info' | 'error'
  children: ReactNode
}) {
  return (
    <div
      role={tone === 'error' ? 'alert' : 'status'}
      className={`rounded-lg border px-4 py-3 text-sm leading-relaxed ${
        tone === 'error'
          ? 'border-danger/40 bg-danger/10 text-red-200'
          : 'border-slate-700 bg-slate-900 text-slate-300'
      }`}
    >
      {children}
    </div>
  )
}
