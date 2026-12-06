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
    state.kind === 'ok' ? 'bg-success' : state.kind === 'error' ? 'bg-danger' : 'bg-warning'

  return (
    <div
      className="rounded-lg border border-slate-800 p-3"
      role="status"
      aria-live="polite"
    >
      <div className="mb-2 flex items-center gap-2 text-xs text-slate-300">
        <span className={`h-2 w-2 rounded-full ${dot}`} aria-hidden="true" />
        {state.kind === 'ok' ? 'Gateway online' : state.kind === 'error' ? 'Gateway offline' : 'Connecting…'}
      </div>
      {state.kind === 'error' && <p className="text-xs text-danger">Start the backend, then reload.</p>}
      {state.kind === 'ok' && (
        <dl className="space-y-0.5 text-xs text-slate-400">
          <div>
            <dt className="inline">Provider: </dt>
            <dd className="inline font-semibold text-primary-400">{state.health.provider}</dd>
          </div>
          <div>
            <dt className="inline">Version: </dt>
            <dd className="inline text-slate-300">{state.health.version}</dd>
          </div>
        </dl>
      )}
    </div>
  )
}
