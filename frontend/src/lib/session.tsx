import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import * as api from './api'

interface SessionContextValue {
  session: api.SessionState | null
  /** Unreachable backend or another error while loading the session. */
  failed: boolean
  isAdmin: boolean
  signIn: (password: string) => Promise<void>
  signOut: () => Promise<void>
  refresh: () => Promise<void>
}

const SessionContext = createContext<SessionContextValue | null>(null)

export function SessionProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<api.SessionState | null>(null)
  const [failed, setFailed] = useState(false)

  const refresh = useCallback(async () => {
    try {
      const state = await api.fetchSession()
      api.setCsrfToken(state.csrf_token)
      setSession(state)
      setFailed(false)
    } catch {
      setFailed(true)
    }
  }, [])

  useEffect(() => {
    // Initial load of the session state from the backend.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void refresh()
  }, [refresh])

  const signIn = useCallback(
    async (password: string) => {
      const result = await api.login(password)
      api.setCsrfToken(result.csrf_token)
      await refresh()
    },
    [refresh],
  )

  const signOut = useCallback(async () => {
    await api.logout()
    api.setCsrfToken(null)
    await refresh()
  }, [refresh])

  const value = useMemo(
    () => ({
      session,
      failed,
      isAdmin: session?.role === 'admin',
      signIn,
      signOut,
      refresh,
    }),
    [session, failed, signIn, signOut, refresh],
  )
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>
}

// eslint-disable-next-line react-refresh/only-export-components
export function useSession(): SessionContextValue {
  const ctx = useContext(SessionContext)
  if (!ctx) throw new Error('useSession must be used inside SessionProvider')
  return ctx
}
