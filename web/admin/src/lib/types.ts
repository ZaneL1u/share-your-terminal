// Admin API DTOs (internal/platform/admin.go, helpers.go and
// internal/admin/config_http.go, totp_http.go). The UI shows only these
// fields; there are no session IDs, connection commands or routing identities.

export interface SessionRow {
  display_id: string
  version: string
  os: string
  arch: string
  state: string
  target_channels: number | null
  relay_streams: number
  status_stale: boolean
  /** Decimal uint64 strings. */
  rx_bytes: string
  tx_bytes: string
}

export interface HelperKey {
  name: string
  fingerprint: string
  enabled: boolean
  added_at: string
}

export interface KeyChange {
  time: string
  action: string
  fingerprint: string
}

export interface HelpersView {
  revision: number
  helpers: HelperKey[]
  key_changes: KeyChange[]
  last_key_change: string | null
  require_invitation: boolean
  show_helpers: boolean
  degraded: boolean
}

export interface LaunchSettings {
  consent: string
  language: string
  show_tui: boolean
  notice_zh: string
  notice_en: string
}

export interface ConfigView {
  revision: number
  persisted: LaunchSettings
  effective: LaunchSettings
  restart_required: string[]
  degraded: boolean
  login_limit: number
  registration_limit: number
}

export interface TotpView {
  revision: number
  enabled: boolean
  degraded: boolean
}

export interface TotpSetup {
  secret: string
  otpauth_uri: string
}

export type View = "sessions" | "helpers" | "settings" | "totp" | "password"
