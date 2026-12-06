import {
  FileText,
  FlaskConical,
  LayoutDashboard,
  type LucideIcon,
  ScrollText,
  Swords,
} from 'lucide-react'
import type { ComponentType } from 'react'
import { Arena } from './pages/Arena'
import { AuditLogs } from './pages/AuditLogs'
import { Dashboard } from './pages/Dashboard'
import { Playground } from './pages/Playground'
import { Policies } from './pages/Policies'

export type PageId = 'playground' | 'dashboard' | 'logs' | 'policies' | 'arena'

export interface PageDef {
  id: PageId
  label: string
  icon: LucideIcon
  component: ComponentType
}

export const PAGES: PageDef[] = [
  { id: 'playground', label: 'Playground', icon: FlaskConical, component: Playground },
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard, component: Dashboard },
  { id: 'logs', label: 'Audit Logs', icon: FileText, component: AuditLogs },
  { id: 'policies', label: 'Policies', icon: ScrollText, component: Policies },
  { id: 'arena', label: 'Red-Team Arena', icon: Swords, component: Arena },
]
