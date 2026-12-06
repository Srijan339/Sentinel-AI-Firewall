import type { TokenVeilMeta } from '../lib/api'
import { DECISION_COLOR, DECISION_VERB, formatMs } from '../lib/categories'

interface Stage {
  name: string
  detail: string
  ms: number | null
  state: 'done' | 'stopped' | 'skipped'
}

const DETECTOR_NAMES: Record<string, string> = {
  normalize: 'normalise',
  regex_pii: 'personal & financial',
  phi: 'health',
  secrets: 'secrets',
  injection: 'injection',
}

function stages(meta: TokenVeilMeta, model: string | null): Stage[] {
  const t = meta.timings_ms
  const blocked = meta.decision === 'BLOCK'
  const detectors = Object.keys(t)
    .filter((k) => k.startsWith('inbound.'))
    .map((k) => {
      const name = k.slice('inbound.'.length)
      return `${DETECTOR_NAMES[name] ?? name} ${formatMs(t[k] ?? 0)}`
    })
  const hits = meta.detections.length
  const out = meta.outbound
  return [
    {
      name: 'Inbound scan',
      detail: `${hits} ${hits === 1 ? 'detection' : 'detections'}; ${detectors.join(', ')}`,
      ms: t.inbound_scan ?? null,
      state: 'done',
    },
    {
      name: 'Policy',
      detail: `${DECISION_VERB[meta.decision]} by “${meta.policy}”, risk ${meta.risk.level.toLowerCase()} (${meta.risk.score})`,
      ms: null,
      state: blocked ? 'stopped' : 'done',
    },
    {
      name: 'LLM',
      detail: blocked ? 'Not called: nothing left the gateway' : `${model ?? 'provider'} received sanitized text`,
      ms: t.provider ?? null,
      state: blocked ? 'skipped' : 'done',
    },
    {
      name: 'Outbound scan',
      detail: out
        ? `${DECISION_VERB[out.decision]}; ${out.detections.length} in the reply`
        : 'Not run',
      ms: t.outbound_scan ?? null,
      state: blocked ? 'skipped' : out?.decision === 'BLOCK' ? 'stopped' : 'done',
    },
    {
      name: 'Restore',
      detail: blocked ? 'Not run' : 'Tokens swapped back for the original values',
      ms: t.restore ?? null,
      state: blocked || out?.decision === 'BLOCK' ? 'skipped' : 'done',
    },
  ]
}

/** The five stages a request goes through, in order, with measured times. */
export function PipelineTrace({ meta, model }: { meta: TokenVeilMeta; model: string | null }) {
  const list = stages(meta, model)
  const total = meta.timings_ms.total
  const color = DECISION_COLOR[meta.decision]
  return (
    <section aria-labelledby="trace-title">
      <div className="mb-3 flex items-baseline justify-between gap-4">
        <h2 id="trace-title" className="text-sm font-medium text-slate-300">
          Pipeline trace
        </h2>
        {total !== undefined && (
          <p className="text-xs text-slate-500">
            {formatMs(total)} in total, request <span className="font-mono">{meta.request_id.slice(0, 8)}</span>
          </p>
        )}
      </div>
      <ol className="grid gap-px overflow-hidden rounded-lg border border-slate-800 bg-slate-800 sm:grid-cols-5">
        {list.map((s, i) => (
          <li
            key={s.name}
            className={`relative bg-slate-900 px-4 py-3 ${s.state === 'skipped' ? 'opacity-45' : ''}`}
          >
            {s.state !== 'skipped' && (
              <span
                className="absolute inset-x-0 top-0 h-0.5"
                style={{ background: s.state === 'stopped' ? color : 'var(--color-slate-600)' }}
                aria-hidden="true"
              />
            )}
            <div className="flex items-baseline justify-between gap-2">
              <span className="text-sm font-medium text-slate-100">
                <span className="mr-1.5 text-slate-500">{i + 1}</span>
                {s.name}
              </span>
              {s.ms !== null && <span className="font-mono text-xs text-slate-400">{formatMs(s.ms)}</span>}
            </div>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">{s.detail}</p>
          </li>
        ))}
      </ol>
    </section>
  )
}
