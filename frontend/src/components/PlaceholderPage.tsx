import type { PageDef } from '../pages'

export function PlaceholderPage({ page }: { page: PageDef }) {
  const Icon = page.icon
  return (
    <section className="h-full overflow-y-auto p-8" aria-labelledby="page-title">
      <h1 id="page-title" className="mb-2 text-3xl font-bold text-slate-100">
        {page.label}
      </h1>
      <p className="mb-8 max-w-2xl text-slate-400">{page.summary}</p>
      <div className="flex max-w-2xl items-center gap-4 rounded-2xl border border-dashed border-slate-700 bg-slate-900 p-8">
        <Icon className="shrink-0 text-primary-400" size={32} aria-hidden="true" />
        <p className="text-sm text-slate-400">
          Not built yet. Scheduled for{' '}
          <span className="font-mono text-slate-200">{page.phase}</span>.
        </p>
      </div>
    </section>
  )
}
