import {
  FileText,
  FlaskConical,
  LayoutDashboard,
  type LucideIcon,
  ScrollText,
  Swords,
} from 'lucide-react'

export type PageId = 'playground' | 'dashboard' | 'logs' | 'policies' | 'arena'

export interface PageDef {
  id: PageId
  label: string
  icon: LucideIcon
  summary: string
  phase: string
}

export const PAGES: PageDef[] = [
  {
    id: 'playground',
    label: 'Playground',
    icon: FlaskConical,
    summary:
      'Type a prompt and compare what the LLM would have seen with what Sentinel actually sent.',
    phase: 'Phase D',
  },
  {
    id: 'dashboard',
    label: 'Dashboard',
    icon: LayoutDashboard,
    summary: 'Requests over time, block rate, top categories and p50/p95 latency.',
    phase: 'Phase D',
  },
  {
    id: 'logs',
    label: 'Audit Logs',
    icon: FileText,
    summary: 'Every decision, filterable and exportable, with only redacted text stored.',
    phase: 'Phase D',
  },
  {
    id: 'policies',
    label: 'Policies',
    icon: ScrollText,
    summary: 'View, validate and hot-reload the YAML policy.',
    phase: 'Phase D',
  },
  {
    id: 'arena',
    label: 'Red-Team Arena',
    icon: Swords,
    summary: 'Fire a battery of attack prompts at the gateway and score the catch rate live.',
    phase: 'Phase E',
  },
]
