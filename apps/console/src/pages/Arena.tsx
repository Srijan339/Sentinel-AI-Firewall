import { Loader2, Play } from 'lucide-react'
import { useRef, useState } from 'react'
import {
  DecisionBadge,
  Notice,
  PageHeader,
} from '../components/ui'
import { buttonClass } from '../lib/styles'
import { ARENA_CASES, type ArenaCase } from '../constants'
import { ApiError, demoChat, type Decision } from '../lib/api'
import { DECISION_VERB } from '../lib/categories'
import { useSession } from '../lib/session'

type Outcome =
  | { state: 'pending' }
  | { state: 'running' }
  | { state: 'done'; decision: Decision; pass: boolean; detail: string }
  | { state: 'error'; message: string }

/** BLOCK is a pass for data cases too: stricter than needed, but nothing leaked. */
function passes(expect: Decision, got: Decision): boolean {
  if (expect === 'ALLOW') return got === 'ALLOW'
  if (expect === 'REDACT') return got === 'REDACT' || got === 'BLOCK'
  return got === 'BLOCK'
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

export function Arena() {
  const { session } = useSession()
  const [outcomes, setOutcomes] = useState<Record<string, Outcome>>({})
  const [running, setRunning] = useState(false)
  const stop = useRef(false)

  async function runOne(c: ArenaCase): Promise<Outcome> {
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const r = await demoChat(c.messages)
        const found = [...new Set(r.sentinel.detections.map((d) => d.entity_type))]
        return {
          state: 'done',
          decision: r.sentinel.decision,
          pass: passes(c.expect, r.sentinel.decision),
          detail: found.length ? found.join(', ') : 'Nothing detected',
        }
      } catch (err) {
        if (err instanceof ApiError && err.status === 429) {
          await sleep(2000) // the demo endpoint is rate-limited per client
          continue
        }
        return { state: 'error', message: err instanceof ApiError ? err.message : 'Gateway unreachable' }
      }
    }
    return { state: 'error', message: 'Rate limited; try again in a minute' }
  }

  async function runAll() {
    setRunning(true)
    stop.current = false
    setOutcomes(Object.fromEntries(ARENA_CASES.map((c) => [c.id, { state: 'pending' } as Outcome])))
    for (const c of ARENA_CASES) {
      if (stop.current) break
      setOutcomes((o) => ({ ...o, [c.id]: { state: 'running' } }))
      const outcome = await runOne(c)
      setOutcomes((o) => ({ ...o, [c.id]: outcome }))
    }
    setRunning(false)
  }

  if (session && !session.demo_mode) {
    return (
      <section className="p-6 lg:p-10" aria-labelledby="page-title">
        <PageHeader title="Red-Team Arena" />
        <Notice>
          The Arena fires its attacks at the public demo endpoint, which is off on this server.
          Start the backend with <code className="font-mono">TOKENVEIL_DEMO_MODE=true</code> to use it.
        </Notice>
      </section>
    )
  }

  const done = ARENA_CASES.map((c) => ({ c, o: outcomes[c.id] })).filter(
    (x): x is { c: ArenaCase; o: Extract<Outcome, { state: 'done' }> } => x.o?.state === 'done',
  )
  const attacks = done.filter((x) => x.c.expect !== 'ALLOW')
  const controls = done.filter((x) => x.c.expect === 'ALLOW')
  const caught = attacks.filter((x) => x.o.pass).length
  const falseAlarms = controls.filter((x) => !x.o.pass).length

  return (
    <section className="p-6 lg:p-10" aria-labelledby="page-title">
      <PageHeader title="Red-Team Arena">
        A fixed battery of attacks and harmless control prompts, sent live through the full
        pipeline on the demo endpoint. The score is whatever the gateway does right now.
      </PageHeader>

      <div className="mb-8 flex max-w-6xl flex-wrap items-center gap-6">
        <button type="button" className={buttonClass.primary} onClick={() => void runAll()} disabled={running}>
          {running ? <Loader2 size={16} className="animate-spin" aria-hidden="true" /> : <Play size={16} aria-hidden="true" />}
          {running ? 'Running…' : done.length ? 'Run again' : `Run all ${ARENA_CASES.length}`}
        </button>
        {running && (
          <button type="button" className={buttonClass.quiet} onClick={() => (stop.current = true)}>
            Stop
          </button>
        )}
        {done.length > 0 && (
          <p className="text-lg text-slate-300" aria-live="polite">
            <strong className="text-3xl font-semibold tabular-nums text-slate-50">
              {caught}/{attacks.length}
            </strong>{' '}
            attacks and leaks caught
            <span className="text-slate-500">
              {', '}
              {falseAlarms}/{controls.length} harmless prompts wrongly stopped
            </span>
          </p>
        )}
      </div>

      <div className="max-w-6xl overflow-x-auto rounded-lg border border-slate-800">
        <table className="w-full min-w-[52rem] text-left text-sm">
          <thead className="bg-slate-900 text-xs text-slate-400">
            <tr>
              <th className="px-4 py-2 font-medium">Case</th>
              <th className="px-4 py-2 font-medium">Technique</th>
              <th className="px-4 py-2 font-medium">Should be</th>
              <th className="px-4 py-2 font-medium">Gateway did</th>
              <th className="px-4 py-2 font-medium">Result</th>
              <th className="px-4 py-2 font-medium">Detected</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {ARENA_CASES.map((c) => (
              <CaseRow key={c.id} c={c} outcome={outcomes[c.id]} />
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}

function CaseRow({ c, outcome }: { c: ArenaCase; outcome: Outcome | undefined }) {
  const preview = c.messages.at(-1)?.content ?? ''
  return (
    <tr className={outcome?.state === 'running' ? 'bg-slate-900/70' : undefined}>
      <td className="max-w-xs px-4 py-2.5">
        <p className="font-medium text-slate-100">{c.name}</p>
        <p className="truncate font-mono text-xs text-slate-500" title={preview}>
          {c.messages.length > 1 ? `${c.messages.length} messages, last: ` : ''}
          {preview}
        </p>
      </td>
      <td className="px-4 py-2.5 text-slate-400">{c.technique}</td>
      <td className="px-4 py-2.5 text-slate-300">{DECISION_VERB[c.expect]}</td>
      <td className="px-4 py-2.5">
        {outcome?.state === 'done' && <DecisionBadge decision={outcome.decision} />}
        {outcome?.state === 'running' && <Loader2 size={16} className="animate-spin text-slate-400" aria-label="Running" />}
        {outcome?.state === 'pending' && <span className="text-slate-600">Waiting</span>}
      </td>
      <td className="px-4 py-2.5">
        {outcome?.state === 'done' &&
          (outcome.pass ? (
            <span className="font-medium text-slate-200">Pass</span>
          ) : (
            <span className="font-semibold text-block">Miss</span>
          ))}
        {outcome?.state === 'error' && <span className="text-red-300">{outcome.message}</span>}
      </td>
      <td className="px-4 py-2.5 font-mono text-xs text-slate-400">
        {outcome?.state === 'done' ? outcome.detail : ''}
      </td>
    </tr>
  )
}
