// The only module that talks to the backend. The browser never holds the admin key
// or a provider key: admins sign in and get an httpOnly session cookie, and every
// write carries the CSRF token the backend issued for that session.
const BASE_URL = import.meta.env.VITE_API_BASE_URL ?? ''

export type Decision = 'ALLOW' | 'REDACT' | 'BLOCK'
export type Category = 'PII' | 'PHI' | 'FINANCIAL' | 'SECRET' | 'INJECTION'
export type RiskLevel = 'SAFE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly body: unknown

  constructor(status: number, code: string, message: string, body: unknown) {
    super(message)
    this.status = status
    this.code = code
    this.body = body
  }
}

let csrfToken: string | null = null

export function setCsrfToken(token: string | null): void {
  csrfToken = token
}

interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT'
  body?: unknown
  signal?: AbortSignal
}

async function request<T>(path: string, { method = 'GET', body, signal }: RequestOptions = {}) {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (method !== 'GET' && csrfToken) headers['X-CSRF-Token'] = csrfToken

  const res = await fetch(`${BASE_URL}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin',
    signal,
  })
  if (res.status === 204) return undefined as T

  const data: unknown = await res.json().catch(() => null)
  if (!res.ok) {
    const error = (data as { error?: { code?: string; message?: string } } | null)?.error
    throw new ApiError(
      res.status,
      error?.code ?? 'http_error',
      error?.message ?? `Request failed with status ${res.status}.`,
      data,
    )
  }
  return data as T
}

// ---- Health and session --------------------------------------------------------------

export interface Health {
  status: 'ok'
  version: string
  provider: 'mock' | 'gemini' | 'openai_compat'
}

export const fetchHealth = (signal?: AbortSignal) => request<Health>('/health', { signal })

export interface SessionState {
  authenticated: boolean
  role: 'admin' | 'demo' | null
  csrf_token: string | null
  demo_mode: boolean
  login_enabled: boolean
}

export const fetchSession = (signal?: AbortSignal) =>
  request<SessionState>('/api/auth/session', { signal })

export const login = (password: string) =>
  request<{ csrf_token: string }>('/api/auth/login', { method: 'POST', body: { password } })

export const logout = () => request<void>('/api/auth/logout', { method: 'POST' })

// ---- Detection results -------------------------------------------------------------------

export interface DetectionMeta {
  message_index?: number
  category: Category
  entity_type: string
  confidence: number
  detector: string
  start: number
  end: number
}

export interface Risk {
  score: number
  level: RiskLevel
  injection_score: number
}

export interface TokenVeilMeta {
  request_id: string
  policy: string
  decision: Decision
  risk: Risk
  detections: DetectionMeta[]
  outbound: { decision: Decision; detections: DetectionMeta[] } | null
  timings_ms: Record<string, number>
  trace?: {
    sent_messages: { role: string; content: string }[]
    provider_reply: string | null
  }
}

export interface ChatMessage {
  role: 'system' | 'user' | 'assistant' | 'tool'
  content: string
}

export interface DemoChatResult {
  /** The restored reply; null when the request or the reply was blocked. */
  reply: string | null
  finishReason: string | null
  /** null when the LLM was never called (the request was blocked first). */
  model: string | null
  sentinel: TokenVeilMeta
}

/** The full gateway pipeline on the offline mock LLM (demo mode only). A blocked
 * request is a normal result here: content null, finish_reason "content_filter". */
export async function demoChat(
  messages: ChatMessage[],
  signal?: AbortSignal,
): Promise<DemoChatResult> {
  const data = await request<{
    model: string | null
    choices: { message: { content: string | null }; finish_reason: string }[]
    sentinel: TokenVeilMeta
  }>('/api/demo/chat', { method: 'POST', body: { messages }, signal })
  const choice = data.choices[0]
  return {
    reply: choice?.message.content ?? null,
    finishReason: choice?.finish_reason ?? null,
    model: data.model,
    sentinel: data.sentinel,
  }
}

// ---- Logs and stats ----------------------------------------------------------------------

export interface AuditEvent {
  id: number
  created_at: string
  request_id: string
  endpoint: 'chat' | 'analyze' | 'demo'
  tenant: string | null
  policy: string
  decision: Decision
  status_code: number
  risk_score: number
  risk_level: RiskLevel
  injection_score: number
  categories: Category[]
  entity_types: string[]
  detections: DetectionMeta[]
  outbound_decision: Decision | null
  outbound_entity_types: string[]
  provider: string | null
  model: string | null
  error: string | null
  timings_ms: Record<string, number>
  total_ms: number
  redacted_prompt: string | null
}

export interface LogFilters {
  decision?: Decision
  category?: Category
  endpoint?: 'chat' | 'analyze' | 'demo'
  since?: string
}

export interface LogPage {
  total: number
  page: number
  limit: number
  items: AuditEvent[]
}

function query(params: Record<string, string | number | undefined>): string {
  const q = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== '') q.set(key, String(value))
  }
  const s = q.toString()
  return s ? `?${s}` : ''
}

export const fetchLogs = (filters: LogFilters, page: number, limit: number, signal?: AbortSignal) =>
  request<LogPage>(`/api/logs${query({ ...filters, page, limit })}`, { signal })

export const logsExportUrl = (filters: LogFilters) =>
  `${BASE_URL}/api/logs/export.csv${query({ ...filters })}`

export interface Stats {
  window_hours: number
  total: number
  by_decision: Record<Decision, number>
  by_category: Partial<Record<Category, number>>
  by_entity_type: Record<string, number>
  latency_ms: { p50: number; p95: number }
  timeline: ({ hour: string; total: number } & Record<Decision, number>)[]
}

export const fetchStats = (hours: number, signal?: AbortSignal) =>
  request<Stats>(`/api/stats?hours=${hours}`, { signal })

// ---- Policies ---------------------------------------------------------------------------

export interface PolicyView {
  active: {
    name: string
    version: number
    description: string
    source: 'file' | 'yaml'
    yaml: string
  }
  available: string[]
}

export const fetchPolicies = (signal?: AbortSignal) =>
  request<PolicyView>('/api/policies', { signal })

export const applyPolicy = (change: { name: string } | { yaml: string }) =>
  request<PolicyView>('/api/policies', { method: 'PUT', body: change })

export interface Evaluation {
  policy: string
  decision: Decision
  reasons: string[]
  risk: Risk
  detections: DetectionMeta[]
  sanitized_text: string | null
}

export interface DryRunResult {
  valid: true
  policy: { name: string; version: number }
  draft: Evaluation
  active: Evaluation
}

export const dryRunPolicy = (yaml: string, prompt: string) =>
  request<DryRunResult>('/api/policies/dry-run', { method: 'POST', body: { yaml, prompt } })
