import type { Category, Decision, DetectionMeta } from './api'

export const CATEGORIES: Category[] = ['PII', 'PHI', 'FINANCIAL', 'SECRET', 'INJECTION']

/** Highlighter ink per category; the same colour means the same thing everywhere. */
export const CATEGORY_INK: Record<Category, string> = {
  PII: 'var(--color-cat-pii)',
  PHI: 'var(--color-cat-phi)',
  FINANCIAL: 'var(--color-cat-financial)',
  SECRET: 'var(--color-cat-secret)',
  INJECTION: 'var(--color-cat-injection)',
}

/** The same hues stepped for bars and marks on the dark background. */
export const CATEGORY_CHART: Record<Category, string> = {
  PII: 'var(--color-chart-pii)',
  PHI: 'var(--color-chart-phi)',
  FINANCIAL: 'var(--color-chart-financial)',
  SECRET: 'var(--color-chart-secret)',
  INJECTION: 'var(--color-chart-injection)',
}

export const CATEGORY_LABEL: Record<Category, string> = {
  PII: 'Personal data',
  PHI: 'Health data',
  FINANCIAL: 'Financial data',
  SECRET: 'Secrets',
  INJECTION: 'Prompt injection',
}

export const DECISION_COLOR: Record<Decision, string> = {
  ALLOW: 'var(--color-allow)',
  REDACT: 'var(--color-redact)',
  BLOCK: 'var(--color-block)',
}

export const DECISION_VERB: Record<Decision, string> = {
  ALLOW: 'Allowed',
  REDACT: 'Redacted',
  BLOCK: 'Blocked',
}

export interface Segment {
  text: string
  detection?: DetectionMeta
}

/** Split text into plain and detected runs. Overlapping detections keep the one that
 * starts first (the longer one on a tie), so every character is marked at most once. */
export function segment(text: string, detections: DetectionMeta[]): Segment[] {
  const sorted = [...detections]
    .filter((d) => d.start >= 0 && d.end <= text.length && d.end > d.start)
    .sort((a, b) => a.start - b.start || b.end - a.end)
  const out: Segment[] = []
  let cursor = 0
  for (const d of sorted) {
    if (d.start < cursor) continue
    if (d.start > cursor) out.push({ text: text.slice(cursor, d.start) })
    out.push({ text: text.slice(d.start, d.end), detection: d })
    cursor = d.end
  }
  if (cursor < text.length) out.push({ text: text.slice(cursor) })
  return out
}

export interface TokenSegment {
  text: string
  token?: { entity: string; category: Category | null }
}

const TOKEN_RE = /<([A-Z][A-Z0-9_]*?)_(\d+)>/g

/** Split sanitized text around redaction tokens such as <EMAIL_1>. */
export function segmentTokens(
  text: string,
  categoryOf: (entity: string) => Category | null,
): TokenSegment[] {
  const out: TokenSegment[] = []
  let cursor = 0
  for (const m of text.matchAll(TOKEN_RE)) {
    const start = m.index
    if (start > cursor) out.push({ text: text.slice(cursor, start) })
    const entity = m[1] ?? ''
    out.push({ text: m[0], token: { entity, category: categoryOf(entity) } })
    cursor = start + m[0].length
  }
  if (cursor < text.length) out.push({ text: text.slice(cursor) })
  return out
}

/** Entity type -> category, learned from the detections of the same request. */
export function categoryLookup(detections: DetectionMeta[]): (entity: string) => Category | null {
  // Redaction tokens use short labels for some entity types (backend TOKEN_LABELS).
  const label: Record<string, string> = {
    CREDIT_CARD: 'CARD',
    PHONE_NUMBER: 'PHONE',
    DATE_OF_BIRTH: 'DOB',
    MEDICAL_RECORD_NUMBER: 'MRN',
    ICD10_CODE: 'ICD10',
    SECRET_ASSIGNMENT: 'SECRET',
    HIGH_ENTROPY_STRING: 'SECRET',
  }
  const map = new Map<string, Category>()
  for (const d of detections) {
    map.set(d.entity_type, d.category)
    map.set(label[d.entity_type] ?? d.entity_type, d.category)
  }
  return (entity) => map.get(entity) ?? null
}

export function formatMs(ms: number): string {
  if (ms < 1) return `${ms.toFixed(2)} ms`
  if (ms < 100) return `${ms.toFixed(1)} ms`
  return `${Math.round(ms)} ms`
}
