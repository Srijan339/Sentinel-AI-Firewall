import { CircleUserRound } from 'lucide-react'
import { useEffect, useId, useRef, useState } from 'react'
import { BackendStatus } from './BackendStatus'
import { SignIn } from './SignIn'

/** Below the lg breakpoint the sidebar is an icon rail and its footer is hidden; this
 * button opens the same footer (sign-in and gateway status) as a panel beside the rail. */
export function MobileAccountMenu() {
  const [open, setOpen] = useState(false)
  const rootRef = useRef<HTMLDivElement>(null)
  const panelId = useId()

  useEffect(() => {
    if (!open) return
    const close = () => setOpen(false)
    const onPointer = (e: PointerEvent) => {
      if (!rootRef.current?.contains(e.target as Node)) close()
    }
    const onKey = (e: KeyboardEvent) => {
      // Escape inside the sign-in dialog closes the dialog only, not the panel.
      if (e.key === 'Escape' && !document.querySelector('dialog[open]')) close()
    }
    document.addEventListener('pointerdown', onPointer)
    document.addEventListener('keydown', onKey)
    window.addEventListener('hashchange', close)
    return () => {
      document.removeEventListener('pointerdown', onPointer)
      document.removeEventListener('keydown', onKey)
      window.removeEventListener('hashchange', close)
    }
  }, [open])

  return (
    <div ref={rootRef} className="relative border-t border-slate-800 p-3 lg:hidden">
      <button
        type="button"
        aria-label="Account and gateway status"
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => setOpen((v) => !v)}
        className={`flex w-full items-center justify-center rounded-lg py-2.5 transition-colors ${
          open ? 'bg-slate-800 text-white' : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
        }`}
      >
        <CircleUserRound size={20} aria-hidden="true" />
      </button>
      {open && (
        <div
          id={panelId}
          className="absolute bottom-3 left-full z-20 ml-2 w-64 space-y-4 rounded-lg border border-slate-700 bg-slate-900 p-4 shadow-xl shadow-black/40"
        >
          <SignIn />
          <BackendStatus />
        </div>
      )}
    </div>
  )
}
