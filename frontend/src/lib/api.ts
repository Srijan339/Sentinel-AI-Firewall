// The browser only ever talks to the Sentinel backend; it never holds a provider key.
// In dev, Vite proxies these paths to the backend. In production, VITE_API_BASE_URL
// is the backend's public URL (an address, not a secret).
const BASE_URL = import.meta.env.VITE_API_BASE_URL ?? ''

export interface Health {
  status: 'ok'
  version: string
  provider: 'mock' | 'gemini' | 'openai_compat'
}

export async function fetchHealth(signal?: AbortSignal): Promise<Health> {
  const res = await fetch(`${BASE_URL}/health`, { signal })
  if (!res.ok) {
    throw new Error(`Health check failed: ${res.status}`)
  }
  return (await res.json()) as Health
}
