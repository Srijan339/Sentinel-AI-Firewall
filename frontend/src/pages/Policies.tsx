import { FlaskConical, Loader2, Upload } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import {
  DecisionBadge,
  MarkedText,
  Notice,
  PageHeader,
  Specimen,
  TokenText,
} from '../components/ui'
import { buttonClass, fieldClass } from '../lib/styles'
import {
  ApiError,
  applyPolicy,
  dryRunPolicy,
  fetchPolicies,
  type DryRunResult,
  type Evaluation,
  type PolicyView,
} from '../lib/api'
import { categoryLookup } from '../lib/categories'
import { useSession } from '../lib/session'

const SAMPLE = 'Refund card 4432-1234-5678-9007 for jane.doe@example.com, patient ID MRN-0042917.'

export function Policies() {
  const { isAdmin } = useSession()
  const [view, setView] = useState<PolicyView | null>(null)
  const [yaml, setYaml] = useState('')
  const [sample, setSample] = useState(SAMPLE)
  const [result, setResult] = useState<DryRunResult | null>(null)
  const [problem, setProblem] = useState<string | null>(null)
  const [status, setStatus] = useState<string | null>(null)
  const [busy, setBusy] = useState<'dry-run' | 'apply' | null>(null)

  useEffect(() => {
    const controller = new AbortController()
    fetchPolicies(controller.signal)
      .then((v) => {
        setView(v)
        setYaml(v.active.yaml)
      })
      .catch((err: unknown) => {
        if (!controller.signal.aborted) {
          setProblem(err instanceof ApiError ? err.message : 'The gateway could not be reached.')
        }
      })
    return () => controller.abort()
  }, [])

  async function dryRun() {
    setBusy('dry-run')
    setProblem(null)
    setStatus(null)
    try {
      setResult(await dryRunPolicy(yaml, sample))
    } catch (err) {
      setResult(null)
      setProblem(err instanceof ApiError ? err.message : 'The gateway could not be reached.')
    } finally {
      setBusy(null)
    }
  }

  async function apply(change: { yaml: string } | { name: string }) {
    const label = 'name' in change ? `the built-in “${change.name}” policy` : 'this policy'
    if (!window.confirm(`Apply ${label}? Every request from now on uses it.`)) return
    setBusy('apply')
    setProblem(null)
    try {
      const next = await applyPolicy(change)
      setView(next)
      setYaml(next.active.yaml)
      setResult(null) // the comparison was against the policy that is no longer active
      setStatus(`Applied “${next.active.name}” (version ${next.active.version}). It is active now.`)
    } catch (err) {
      setProblem(err instanceof ApiError ? err.message : 'The gateway could not be reached.')
    } finally {
      setBusy(null)
    }
  }

  return (
    <section className="p-6 lg:p-10" aria-labelledby="page-title">
      <PageHeader title="Policies">
        The policy decides, per category and entity type, whether a request is allowed,
        redacted or blocked. Try changes against a sample prompt before applying them.
      </PageHeader>

      {view && (
        <div className="mb-8 flex max-w-6xl flex-wrap items-start justify-between gap-6 border-b border-slate-800 pb-6">
          <div className="max-w-xl">
            <p className="text-lg font-semibold text-slate-50">
              {view.active.name} <span className="text-sm font-normal text-slate-500">version {view.active.version}</span>
            </p>
            {view.active.description && <p className="mt-1 text-sm text-slate-400">{view.active.description}</p>}
            <p className="mt-1 text-xs text-slate-500">
              {view.active.source === 'file' ? 'Built-in policy file' : 'Applied from edited YAML'}
            </p>
          </div>
          {isAdmin && (
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <span className="text-slate-400">Switch to</span>
              {view.available
                .filter((n) => n !== view.active.name)
                .map((n) => (
                  <button key={n} type="button" className={buttonClass.secondary} disabled={busy !== null} onClick={() => void apply({ name: n })}>
                    {n}
                  </button>
                ))}
            </div>
          )}
        </div>
      )}

      <div className="grid max-w-6xl gap-8 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <div className="space-y-4">
          <div>
            <label htmlFor="policy-yaml" className="mb-2 block text-sm font-medium text-slate-300">
              Policy YAML
            </label>
            <textarea
              id="policy-yaml"
              value={yaml}
              onChange={(e) => setYaml(e.target.value)}
              spellCheck={false}
              rows={22}
              maxLength={64000}
              className={`${fieldClass} resize-y font-mono text-[13px] leading-relaxed`}
            />
          </div>
          <div>
            <label htmlFor="sample" className="mb-2 block text-sm font-medium text-slate-300">
              Sample prompt
            </label>
            <textarea
              id="sample"
              value={sample}
              onChange={(e) => setSample(e.target.value)}
              rows={3}
              maxLength={20000}
              className={`${fieldClass} resize-y font-mono text-[13px]`}
            />
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <button type="button" className={buttonClass.primary} onClick={() => void dryRun()} disabled={busy !== null || !yaml.trim()}>
              {busy === 'dry-run' ? <Loader2 size={16} className="animate-spin" aria-hidden="true" /> : <FlaskConical size={16} aria-hidden="true" />}
              Try on sample
            </button>
            {isAdmin ? (
              <button type="button" className={buttonClass.secondary} onClick={() => void apply({ yaml })} disabled={busy !== null || !yaml.trim()}>
                <Upload size={16} aria-hidden="true" />
                Apply policy
              </button>
            ) : (
              <span className="text-xs text-slate-500">Sign in as an admin to apply a policy.</span>
            )}
          </div>
          {problem && <Notice tone="error">{problem}</Notice>}
          {status && <Notice>{status}</Notice>}
        </div>

        <div>
          {result ? (
            <Comparison result={result} sample={sample} />
          ) : (
            <div className="rounded-lg border border-dashed border-slate-800 px-6 py-10 text-sm text-slate-500">
              “Try on sample” checks the YAML and shows how the edited policy and the active one
              each treat the sample prompt. Nothing is saved.
            </div>
          )}
        </div>
      </div>
    </section>
  )
}

function Comparison({ result, sample }: { result: DryRunResult; sample: string }) {
  const same = result.draft.decision === result.active.decision
  return (
    <div className="space-y-6">
      <p className="text-sm text-slate-300">
        The YAML is valid.{' '}
        {same
          ? 'Both policies make the same decision on this sample.'
          : `“${result.policy.name}” would decide differently from the active policy.`}
      </p>
      <Specimen title="Sample prompt">
        <MarkedText text={sample} detections={result.draft.detections} />
      </Specimen>
      <EvaluationView title={`Edited: ${result.policy.name}`} evaluation={result.draft} />
      <EvaluationView title={`Active: ${result.active.policy}`} evaluation={result.active} />
    </div>
  )
}

function EvaluationView({ title, evaluation: e }: { title: string; evaluation: Evaluation }) {
  const categoryOf = useMemo(() => categoryLookup(e.detections), [e.detections])
  return (
    <section>
      <div className="mb-2 flex items-center justify-between gap-3">
        <h2 className="text-sm font-medium text-slate-300">{title}</h2>
        <DecisionBadge decision={e.decision} />
      </div>
      <Specimen title="Would be sent as" muted={e.sanitized_text === null}>
        {e.sanitized_text === null ? (
          <span className="font-sans text-sm">Nothing: blocked.</span>
        ) : (
          <TokenText text={e.sanitized_text} categoryOf={categoryOf} />
        )}
      </Specimen>
      <ul className="mt-2 space-y-0.5 text-xs text-slate-500">
        {e.reasons.map((r) => (
          <li key={r} className="font-mono">{r}</li>
        ))}
      </ul>
    </section>
  )
}
