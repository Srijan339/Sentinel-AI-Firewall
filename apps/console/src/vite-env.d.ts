/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Public URL of the TokenVeil backend. Never put a secret in a VITE_ variable. */
  readonly VITE_API_BASE_URL?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}
