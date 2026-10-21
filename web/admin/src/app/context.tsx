import { createContext, useContext } from "react"

import type { ApiClient } from "@/lib/api"

export type NoticeTone = "info" | "success" | "error"

export interface Notice {
  id: number
  text: string
  tone: NoticeTone
}

export interface Notify {
  (text: string, tone?: NoticeTone): void
  error: (text: string) => void
  success: (text: string) => void
  clear: () => void
}

export interface ConfirmRequest {
  text: string
  /** Destructive confirmations (disable, delete) use the stop colour. */
  destructive?: boolean
  confirmLabel?: string
}

export interface AppContextValue {
  client: ApiClient
  notify: Notify
  /** Resolves with the re-entered current password, or null when cancelled. */
  confirmPassword: (request: ConfirmRequest) => Promise<string | null>
  resetLogin: (text?: string, tone?: NoticeTone) => void
}

export const AppContext = createContext<AppContextValue | null>(null)

export function useApp(): AppContextValue {
  const value = useContext(AppContext)
  if (!value) throw new Error("AppContext missing")
  return value
}
