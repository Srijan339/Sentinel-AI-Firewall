import { Shield } from 'lucide-react'
import { useEffect, useState } from 'react'
import { BackendStatus } from './components/BackendStatus'
import { MobileAccountMenu } from './components/MobileAccountMenu'
import { SignIn } from './components/SignIn'
import { Notice } from './components/ui'
import { useSession } from './lib/session'
import { PAGES, type PageId } from './pages'

function pageFromHash(): PageId {
  const id = window.location.hash.replace('#/', '')
  return PAGES.some((p) => p.id === id) ? (id as PageId) : 'playground'
}

function App() {
  const [current, setCurrent] = useState<PageId>(pageFromHash)
  const { session, failed } = useSession()
  const page = PAGES.find((p) => p.id === current) ?? PAGES[0]!
  const Page = page.component

  useEffect(() => {
    const onHash = () => {
      setCurrent(pageFromHash())
      window.scrollTo(0, 0)
    }
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  useEffect(() => {
    document.title = `${page.label} | Sentinel-AI`
  }, [page])

  const needsSignIn = session && !session.demo_mode && session.role === null && current !== 'playground' && current !== 'arena'

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100 selection:bg-primary-500/30">
      <aside className="sticky top-0 z-10 flex h-screen w-16 shrink-0 flex-col border-r border-slate-800 bg-slate-900 lg:w-60">
        <div className="flex h-16 items-center justify-center border-b border-slate-800 lg:justify-start lg:px-5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary-600">
            <Shield className="text-white" size={18} aria-hidden="true" />
          </div>
          <span className="ml-3 hidden text-base font-semibold tracking-tight lg:block">Sentinel-AI</span>
        </div>

        <nav className="flex-1 space-y-1 p-3" aria-label="Main">
          {PAGES.map(({ id, label, icon: Icon }) => {
            const active = id === current
            return (
              <a
                key={id}
                href={`#/${id}`}
                aria-current={active ? 'page' : undefined}
                aria-label={label}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm transition-colors ${
                  active ? 'bg-slate-800 text-white' : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
                }`}
              >
                <Icon size={18} aria-hidden="true" className={active ? 'text-primary-400' : undefined} />
                <span className="hidden font-medium lg:block">{label}</span>
              </a>
            )
          })}
        </nav>

        <div className="hidden space-y-4 border-t border-slate-800 p-4 lg:block">
          <SignIn />
          <BackendStatus />
        </div>
        <MobileAccountMenu />
      </aside>

      <main className="min-w-0 flex-1 bg-slate-950">
        {failed ? (
          <div className="p-10">
            <Notice tone="error">
              The gateway could not be reached. Start the backend on port 8000, then reload.
            </Notice>
          </div>
        ) : needsSignIn ? (
          <div className="max-w-2xl p-10">
            <h1 id="page-title" className="mb-4 text-2xl font-semibold">{page.label}</h1>
            <Notice>Sign in as an admin to see this page. Public demo access is off on this server.</Notice>
            <div className="mt-4 lg:hidden"><SignIn /></div>
          </div>
        ) : (
          <Page key={current} />
        )}
      </main>
    </div>
  )
}

export default App
