import { LogIn, LogOut } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import { ApiError } from '../lib/api'
import { useSession } from '../lib/session'
import { buttonClass, fieldClass } from '../lib/styles'

/** Sidebar block: who you are, and sign in / sign out. */
export function SignIn() {
  const { session, isAdmin, signOut } = useSession()
  const [open, setOpen] = useState(false)
  if (!session) return null

  return (
    <div className="space-y-2 text-xs text-slate-400">
      <p>
        {isAdmin
          ? 'Signed in as admin.'
          : session.demo_mode
            ? 'Public demo: read-only.'
            : 'Signed out.'}
      </p>
      {isAdmin ? (
        <button type="button" className={buttonClass.quiet} onClick={() => void signOut()}>
          <LogOut size={14} aria-hidden="true" />
          Sign out
        </button>
      ) : session.login_enabled ? (
        <button type="button" className={buttonClass.quiet} onClick={() => setOpen(true)}>
          <LogIn size={14} aria-hidden="true" />
          Sign in as admin
        </button>
      ) : null}
      {open && <SignInDialog onClose={() => setOpen(false)} />}
    </div>
  )
}

function SignInDialog({ onClose }: { onClose: () => void }) {
  const { signIn } = useSession()
  const ref = useRef<HTMLDialogElement>(null)
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    ref.current?.showModal()
  }, [])

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await signIn(password)
      onClose()
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 429
          ? 'Too many attempts. Wait a minute, then try again.'
          : err instanceof ApiError && err.status === 401
            ? 'That password is not right.'
            : 'Sign-in failed: the gateway could not be reached.',
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <dialog
      ref={ref}
      onClose={onClose}
      aria-labelledby="signin-title"
      className="m-auto w-full max-w-sm rounded-xl border border-slate-700 bg-slate-900 p-6 text-slate-100 backdrop:bg-slate-950/70"
    >
      <form onSubmit={submit} className="space-y-4">
        <h2 id="signin-title" className="text-lg font-semibold">
          Sign in as admin
        </h2>
        {/* There is one admin and no username; this lets password managers file the entry. */}
        <input type="text" name="username" value="admin" autoComplete="username" readOnly hidden />
        <p className="text-sm text-slate-400">
          Admins can change the active policy and see the stored, redacted prompts.
        </p>
        <div>
          <label htmlFor="admin-password" className="mb-1.5 block text-sm text-slate-300">
            Password
          </label>
          <input
            id="admin-password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className={fieldClass}
            autoFocus
            required
          />
        </div>
        {error && (
          <p role="alert" className="text-sm text-red-300">
            {error}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <button type="button" className={buttonClass.quiet} onClick={() => ref.current?.close()}>
            Cancel
          </button>
          <button type="submit" className={buttonClass.primary} disabled={busy || !password}>
            Sign in
          </button>
        </div>
      </form>
    </dialog>
  )
}
