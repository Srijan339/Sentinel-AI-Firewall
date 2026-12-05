import { Shield } from 'lucide-react'
import { useState } from 'react'
import { BackendStatus } from './components/BackendStatus'
import { PlaceholderPage } from './components/PlaceholderPage'
import { PAGES, type PageId } from './pages'

function App() {
  const [current, setCurrent] = useState<PageId>('playground')
  const page = PAGES.find((p) => p.id === current) ?? PAGES[0]!

  return (
    <div className="flex h-screen w-screen bg-slate-950 text-slate-100 selection:bg-primary-500/30">
      <aside className="flex w-20 shrink-0 flex-col border-r border-slate-800 bg-slate-900 lg:w-64">
        <div className="flex h-16 items-center justify-center border-b border-slate-800 lg:justify-start lg:px-6">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary-600 shadow-lg shadow-primary-500/20">
            <Shield className="text-white" size={20} aria-hidden="true" />
          </div>
          <span className="ml-3 hidden text-lg font-bold tracking-tight lg:block">Sentinel-AI</span>
        </div>

        <nav className="flex-1 space-y-2 p-4" aria-label="Main">
          {PAGES.map(({ id, label, icon: Icon }) => {
            const active = id === current
            return (
              <button
                key={id}
                type="button"
                onClick={() => setCurrent(id)}
                aria-current={active ? 'page' : undefined}
                aria-label={label}
                className={`flex w-full items-center gap-3 rounded-xl p-3 transition-all focus-visible:ring-2 focus-visible:ring-primary-400 focus-visible:outline-none ${
                  active
                    ? 'bg-primary-600 text-white shadow-md'
                    : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                }`}
              >
                <Icon size={20} aria-hidden="true" />
                <span className="hidden font-medium lg:block">{label}</span>
              </button>
            )
          })}
        </nav>

        <div className="hidden border-t border-slate-800 p-4 lg:block">
          <BackendStatus />
        </div>
      </aside>

      <main className="relative h-full flex-1 overflow-hidden bg-slate-950">
        <PlaceholderPage page={page} />
      </main>
    </div>
  )
}

export default App
