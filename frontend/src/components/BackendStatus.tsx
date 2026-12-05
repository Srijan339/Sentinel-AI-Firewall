import { useEffect, useState } from 'react'
import { fetchHealth, type Health } from '../lib/api'

type State =
  | { kind: 'loading' }
  | { kind: 'ok'; health: Health }
  | { kind: 'error' }

export function BackendStatus() {
  const [state, setState] = useState<State>({ kind: 'loading' })

  useEffect(() => {
    const controller = new AbortController()
    fetchHealth(controller.signal)
      .then((health) => setState({ kind: 'ok', health }))
      .catch((err: unknown) => {
        if (!controller.signal.aborted) {
          console.warn('Backend health check failed', err)
          setState({ kind: 'error' })
        }
      })
    return () => controller.abort()
  }, [])

  const dot =
    state.kind === 'ok' ? 'bg-success animate-pulse' : state.kind === 'error' ? 'bg-danger' : 'bg-warning'

  return (
    <div
      className="rounded-xl border border-slate-700/50 bg-slate-800/50 p-4"
      role="status"
      aria-live="polite"
    >
      <div className="mb-2 flex items-center gap-2">
        <span className={`h-2 w-2 rounded-full ${dot}`} aria-hidden="true" />
        <span className="font-mono text-xs text-slate-400">GATEWAY</span>
      </div>
      {state.kind === 'loading' && <p className="text-xs text-slate-400">Connecting…</p>}
      {state.kind === 'error' && <p className="text-xs text-danger">Backend unreachable</p>}
      {state.kind === 'ok' && (
        <dl className="space-y-0.5 text-xs text-slate-400">
          <div>
            <dt className="inline">Provider: </dt>
            <dd className="inline font-semibold text-primary-400">{state.health.provider}</dd>
          </div>
          <div>
            <dt className="inline">Version: </dt>
            <dd className="inline font-mono text-slate-300">{state.health.version}</dd>
          </div>
        </dl>
      )}
    </div>
  )
}
