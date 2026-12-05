import { Loader2, Send } from 'lucide-react'
import { useMemo, useState } from 'react'
import type { FormEvent } from 'react'
import { PipelineTrace } from '../components/PipelineTrace'
import {
  CategoryLegend,
  DecisionBadge,
  MarkedText,
  Notice,
  PageHeader,
  Specimen,
  TokenText,
} from '../components/ui'
import { buttonClass } from '../lib/styles'
import { MOCK_PROMPTS } from '../constants'
import { ApiError, demoChat, type DemoChatResult } from '../lib/api'
import { CATEGORY_INK, CATEGORY_LABEL, categoryLookup } from '../lib/categories'
import { useSession } from '../lib/session'

export function Playground() {
  const { session } = useSession()
  const [prompt, setPrompt] = useState(MOCK_PROMPTS[1] ?? '')
  const [sent, setSent] = useState('')
  const [result, setResult] = useState<DemoChatResult | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function run(e?: FormEvent) {
    e?.preventDefault()
    const text = prompt.trim()
    if (!text || busy) return
    setBusy(true)
    setError(null)
    try {
      setResult(await demoChat([{ role: 'user', content: text }]))
      setSent(text)
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 429
          ? 'Too many requests from this browser. Wait a few seconds and send again.'
          : err instanceof ApiError
            ? err.message
            : 'The gateway could not be reached. Check that the backend is running.',
      )
    } finally {
      setBusy(false)
    }
  }

  if (session && !session.demo_mode) {
    return (
      <section className="p-6 lg:p-10" aria-labelledby="page-title">
        <PageHeader title="Playground" />
        <Notice>
          The Playground sends prompts through the public demo endpoint, which is off on this
          server. Start the backend with <code className="font-mono">SENTINEL_DEMO_MODE=true</code> to
          use it. It always answers with the offline mock LLM.
        </Notice>
      </section>
    )
  }

  return (
    <section className="p-6 lg:p-10" aria-labelledby="page-title">
      <PageHeader title="Playground">
        Type a prompt and compare it with what the LLM actually receives. The reply comes from
        the offline mock LLM, which echoes what reached it.
      </PageHeader>

      <form onSubmit={run} className="mb-10 max-w-5xl">
        <label htmlFor="prompt" className="mb-2 block text-sm font-medium text-slate-300">
          Prompt
        </label>
        <textarea
          id="prompt"
          value={prompt}
          onChange={(e) => setPrompt(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) void run()
          }}
          rows={3}
          maxLength={20000}
          className="w-full resize-y rounded-lg border border-slate-700 bg-slate-900 px-4 py-3 font-mono text-sm leading-relaxed text-slate-100 placeholder:text-slate-500 focus:border-primary-500"
          placeholder="Paste a prompt with an email address, a card number or an instruction override."
        />
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <button type="submit" className={buttonClass.primary} disabled={busy || !prompt.trim()}>
            {busy ? <Loader2 size={16} className="animate-spin" aria-hidden="true" /> : <Send size={16} aria-hidden="true" />}
            Send through Sentinel
          </button>
          <span className="text-xs text-slate-500">or try one:</span>
          {MOCK_PROMPTS.map((p, i) => (
            <button
              key={p}
              type="button"
              onClick={() => setPrompt(p)}
              className="rounded-full border border-slate-700 px-3 py-1 text-xs text-slate-300 hover:border-slate-500 hover:text-slate-100"
              title={p}
            >
              {['Patient record', 'Card number', 'Harmless email', 'Injection'][i]}
            </button>
          ))}
        </div>
      </form>

      {error && (
        <div className="mb-8 max-w-5xl">
          <Notice tone="error">{error}</Notice>
        </div>
      )}

      {result ? <Result result={result} original={sent} /> : !error && <EmptyState />}
    </section>
  )
}

function EmptyState() {
  return (
    <div className="max-w-5xl rounded-lg border border-dashed border-slate-800 px-6 py-10 text-sm text-slate-500">
      Send a prompt to see it side by side with what Sentinel forwards, each detection marked
      in the colour of its category.
      <div className="mt-4">
        <CategoryLegend />
      </div>
    </div>
  )
}

function Result({ result, original }: { result: DemoChatResult; original: string }) {
  const meta = result.sentinel
  const categoryOf = useMemo(
    () => categoryLookup([...meta.detections, ...(meta.outbound?.detections ?? [])]),
    [meta],
  )
  const forwarded = meta.trace?.sent_messages.at(-1)?.content ?? null
  const present = new Set(meta.detections.map((d) => d.category))
  const blocked = meta.decision === 'BLOCK'
  const outboundBlocked = meta.outbound?.decision === 'BLOCK'

  return (
    <div className="max-w-6xl space-y-10">
      <div className="flex flex-wrap items-center gap-4">
        <DecisionBadge decision={meta.decision} large />
        <p className="text-sm text-slate-400">
          Risk {meta.risk.level.toLowerCase()} ({meta.risk.score}/100) under the “{meta.policy}”
          policy.
        </p>
        <div className="ml-auto">
          <CategoryLegend present={present} />
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Specimen title="You typed" aside={`${original.length} characters`}>
          <MarkedText text={original} detections={meta.detections.filter((d) => (d.message_index ?? 0) === 0)} />
        </Specimen>
        <Specimen title="The LLM received" muted={blocked}>
          {blocked || forwarded === null ? (
            <span className="font-sans text-sm">Nothing. The request was blocked before it left the gateway.</span>
          ) : (
            <TokenText text={forwarded} categoryOf={categoryOf} />
          )}
        </Specimen>
      </div>

      {!blocked && (
        <div className="grid gap-6 lg:grid-cols-2">
          <Specimen title="The LLM replied" aside={result.model ?? undefined}>
            {meta.trace?.provider_reply ? (
              <TokenText text={meta.trace.provider_reply} categoryOf={categoryOf} />
            ) : (
              <span className="font-sans text-sm">No reply.</span>
            )}
          </Specimen>
          <Specimen title="You get back" aside="tokens restored" muted={outboundBlocked}>
            {outboundBlocked ? (
              <span className="font-sans text-sm">Withheld: the reply itself broke the policy.</span>
            ) : (
              result.reply ?? ''
            )}
          </Specimen>
        </div>
      )}

      <PipelineTrace meta={meta} model={result.model} />

      {meta.detections.length > 0 && <Detections meta={meta} />}
    </div>
  )
}

function Detections({ meta }: { meta: DemoChatResult['sentinel'] }) {
  return (
    <section aria-labelledby="detections-title">
      <h2 id="detections-title" className="mb-3 text-sm font-medium text-slate-300">
        Detections
      </h2>
      <div className="overflow-x-auto rounded-lg border border-slate-800">
        <table className="w-full text-left text-sm">
          <thead className="bg-slate-900 text-xs text-slate-400">
            <tr>
              <th className="px-4 py-2 font-medium">Entity</th>
              <th className="px-4 py-2 font-medium">Category</th>
              <th className="px-4 py-2 font-medium">Confidence</th>
              <th className="px-4 py-2 font-medium">Detector</th>
              <th className="px-4 py-2 font-medium">Characters</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {meta.detections.map((d, i) => (
              <tr key={i}>
                <td className="px-4 py-2 font-mono text-xs text-slate-200">{d.entity_type}</td>
                <td className="px-4 py-2 text-slate-300">
                  <span className="mr-2 inline-block h-2.5 w-3 rounded-sm align-middle" style={{ background: CATEGORY_INK[d.category] }} aria-hidden="true" />
                  {CATEGORY_LABEL[d.category]}
                </td>
                <td className="px-4 py-2 tabular-nums text-slate-300">{d.confidence.toFixed(2)}</td>
                <td className="px-4 py-2 text-slate-400">{d.detector}</td>
                <td className="px-4 py-2 font-mono text-xs tabular-nums text-slate-400">
                  {d.start}–{d.end}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}
