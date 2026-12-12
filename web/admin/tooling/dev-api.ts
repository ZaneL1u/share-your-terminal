// Development-only mock of the admin API (research R6). It is registered with
// apply: "serve" and only through configureServer, so it never reaches the
// production bundle. All data is synthetic and lives in memory; nothing is
// written to disk. Request and response shapes follow internal/admin/*_http.go
// and internal/platform DTOs.
//
// Synthetic behavior for exercising the UI:
//   - any non-empty password is accepted, except the literal "wrong";
//   - with two-step verification on, any 6-digit code except "000000" passes;
//   - helper public keys must start with "ssh-ed25519 " or "ssh-rsa ";
//   - POST /api/__mock_reset restores the initial data and
//     POST /api/__mock_degrade freezes writes (degraded configuration).
import { createHash, randomBytes } from "node:crypto"
import type { IncomingMessage, ServerResponse } from "node:http"
import type { Plugin } from "vite"

type Json = Record<string, unknown>

interface Helper {
  name: string
  fingerprint: string
  enabled: boolean
  added_at: string
}

interface KeyChange {
  time: string
  action: "add" | "disable" | "enable" | "delete"
  fingerprint: string
}

interface Session {
  display_id: string
  version: string
  os: string
  arch: string
  state: "active" | "disconnected"
  target_channels: number | null
  relay_streams: number
  status_stale: boolean
  rx: number
  tx: number
}

const cookieName = "syt_mock_admin"
const wrongPassword = "wrong"

function stamp(date = new Date()): string {
  return new Date(Math.floor(date.getTime() / 1000) * 1000).toISOString().replace(".000Z", "Z")
}

function fingerprintOf(publicKey: string): string {
  const digest = createHash("sha256").update(publicKey).digest("base64").replace(/=+$/, "")
  return `SHA256:${digest}`
}

function token(): string {
  return randomBytes(32).toString("base64url")
}

function createState() {
  const now = Date.now()
  const helpers: Helper[] = [
    { name: "示例协助方 A", fingerprint: fingerprintOf("synthetic-helper-a"), enabled: true, added_at: stamp(new Date(now - 86_400_000 * 3)) },
    { name: "示例协助方 B", fingerprint: fingerprintOf("synthetic-helper-b"), enabled: false, added_at: stamp(new Date(now - 86_400_000)) },
  ]
  const keyChanges: KeyChange[] = [
    { time: helpers[1].added_at, action: "add", fingerprint: helpers[1].fingerprint },
    { time: helpers[0].added_at, action: "add", fingerprint: helpers[0].fingerprint },
  ]
  const sessions: Session[] = [
    { display_id: "D-3F9A", version: "0.0.0-mock", os: "darwin", arch: "arm64", state: "active", target_channels: 2, relay_streams: 2, status_stale: false, rx: 182_400, tx: 40_960 },
    { display_id: "D-71C2", version: "0.0.0-mock", os: "windows", arch: "amd64", state: "active", target_channels: null, relay_streams: 1, status_stale: true, rx: 5_120, tx: 2_048 },
    { display_id: "D-08BE", version: "0.0.0-mock", os: "linux", arch: "amd64", state: "disconnected", target_channels: 0, relay_streams: 0, status_stale: false, rx: 1_048_576, tx: 262_144 },
  ]
  return {
    revision: 7,
    login: null as null | { cookie: string; csrf: string },
    totpEnabled: false,
    totpPending: null as null | { secret: string; expires: number },
    degraded: false,
    launch: { consent: "prompt", language: "auto", show_tui: true, notice_zh: "", notice_en: "" },
    effective: { consent: "prompt", language: "auto", show_tui: true, notice_zh: "", notice_en: "" },
    loginLimit: 30,
    registrationLimit: 30,
    requireInvitation: false,
    showHelpers: false,
    helpers,
    keyChanges,
    sessions,
  }
}

type State = ReturnType<typeof createState>

function send(res: ServerResponse, status: number, body?: unknown, headers: Record<string, string> = {}) {
  res.statusCode = status
  res.setHeader("Cache-Control", "no-store")
  for (const [name, value] of Object.entries(headers)) res.setHeader(name, value)
  if (body === undefined) {
    res.end()
    return
  }
  res.setHeader("Content-Type", "application/json")
  res.end(`${JSON.stringify(body)}\n`)
}

function refused(res: ServerResponse, status: number, reason = "refused") {
  send(res, status, { error: reason })
}

async function readJson(req: IncomingMessage): Promise<Json | null> {
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(chunk as Buffer)
  if (chunks.length === 0) return null
  try {
    const value: unknown = JSON.parse(Buffer.concat(chunks).toString("utf8"))
    return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Json) : null
  } catch {
    return null
  }
}

function cookieValue(req: IncomingMessage): string | undefined {
  for (const part of (req.headers.cookie ?? "").split(";")) {
    const [name, ...rest] = part.trim().split("=")
    if (name === cookieName) return rest.join("=")
  }
  return undefined
}

function configView(s: State) {
  const restart = (Object.keys(s.launch) as (keyof State["launch"])[]).filter((key) => s.launch[key] !== s.effective[key])
  return {
    revision: s.revision,
    persisted: { ...s.launch },
    effective: { ...s.effective },
    restart_required: restart,
    degraded: s.degraded,
    login_limit: s.loginLimit,
    registration_limit: s.registrationLimit,
  }
}

function helpersView(s: State) {
  return {
    revision: s.revision,
    helpers: s.helpers.map((h) => ({ ...h })),
    key_changes: s.keyChanges.map((c) => ({ ...c })),
    last_key_change: s.keyChanges[0]?.time ?? null,
    require_invitation: s.requireInvitation,
    show_helpers: s.showHelpers,
    degraded: s.degraded,
  }
}

function sessionsView(s: State) {
  return s.sessions.map((row) => {
    if (row.state === "active") {
      row.rx += Math.floor(Math.random() * 4096)
      row.tx += Math.floor(Math.random() * 1024)
    }
    return {
      display_id: row.display_id,
      version: row.version,
      os: row.os,
      arch: row.arch,
      state: row.state,
      target_channels: row.target_channels,
      relay_streams: row.relay_streams,
      status_stale: row.status_stale,
      rx_bytes: String(row.rx),
      tx_bytes: String(row.tx),
    }
  })
}

function recordChange(s: State, action: KeyChange["action"], fingerprint: string) {
  s.keyChanges.unshift({ time: stamp(), action, fingerprint })
  s.keyChanges.length = Math.min(s.keyChanges.length, 50)
}

export function mockApiPlugin(): Plugin {
  let state = createState()

  async function handle(req: IncomingMessage, res: ServerResponse) {
    const url = new URL(req.url ?? "/", "http://mock.invalid")
    const route = `${req.method ?? "GET"} ${url.pathname}`
    const s = state

    if (route === "POST /api/login") {
      const body = await readJson(req)
      const password = typeof body?.password === "string" ? body.password : ""
      if (!password || password === wrongPassword) return refused(res, 401)
      if (s.totpEnabled) {
        if (typeof body?.code !== "string") return refused(res, 401, "code_required")
        if (!/^[0-9]{6}$/.test(body.code) || body.code === "000000") return refused(res, 401)
      }
      s.login = { cookie: token(), csrf: token() }
      return send(res, 200, { csrf_token: s.login.csrf }, { "Set-Cookie": `${cookieName}=${s.login.cookie}; Path=/api/; HttpOnly; SameSite=Strict` })
    }

    if (!s.login || cookieValue(req) !== s.login.cookie) return refused(res, 401)
    if (req.method !== "GET" && req.headers["x-csrf-token"] !== s.login.csrf) return refused(res, 403)

    const clearCookie = { "Set-Cookie": `${cookieName}=; Path=/api/; HttpOnly; SameSite=Strict; Max-Age=0` }
    const body = req.method === "GET" ? null : await readJson(req)
    if (req.method !== "GET" && body === null) return refused(res, 400)
    const revisionOK = () => body?.expected_revision === s.revision
    const passwordOK = () => typeof body?.current_password === "string" && body.current_password !== "" && body.current_password !== wrongPassword

    switch (route) {
      case "GET /api/session-status":
        return send(res, 200, sessionsView(s))
      case "POST /api/logout":
        s.login = null
        return send(res, 204, undefined, clearCookie)
      case "GET /api/config":
        return send(res, 200, configView(s))
      case "PATCH /api/config": {
        if (s.degraded) return refused(res, 503)
        if (!revisionOK()) return refused(res, 409)
        const consent = body?.consent, language = body?.language, showTUI = body?.show_tui
        const login = body?.login_limit, registration = body?.registration_limit
        const limit = (v: unknown) => Number.isInteger(v) && (v as number) >= 1 && (v as number) <= 65536
        if ((consent !== "prompt" && consent !== "skip") || !["auto", "zh-CN", "en"].includes(language as string) || typeof showTUI !== "boolean" || !limit(login) || !limit(registration)) {
          return refused(res, 400)
        }
        const zh = body?.notice_zh, en = body?.notice_en
        if (typeof zh !== "string" || typeof en !== "string") return refused(res, 400)
        s.launch = { consent, language: language as string, show_tui: showTUI, notice_zh: zh, notice_en: en }
        s.loginLimit = login as number
        s.registrationLimit = registration as number
        s.revision += 1
        return send(res, 200, configView(s))
      }
      case "POST /api/config/check":
        return send(res, 200, configView(s))
      case "POST /api/config/recover":
        s.degraded = false
        return send(res, 200, configView(s))
      case "POST /api/password": {
        if (!passwordOK()) return refused(res, 403)
        if (!revisionOK()) return refused(res, 409)
        if (typeof body?.password !== "string" || body.password.length < 1) return refused(res, 400)
        s.revision += 1
        s.login = null
        return send(res, 204, undefined, clearCookie)
      }
      case "GET /api/helpers":
        return send(res, 200, helpersView(s))
      case "POST /api/helpers":
      case "PATCH /api/helpers":
      case "DELETE /api/helpers":
      case "PATCH /api/switches": {
        if (!passwordOK()) return refused(res, 403)
        if (s.degraded) return refused(res, 503)
        if (!revisionOK()) return refused(res, 409, "conflict")
        if (route === "POST /api/helpers") {
          const name = typeof body?.name === "string" ? body.name : ""
          const key = typeof body?.public_key === "string" ? body.public_key.trim() : ""
          if (!name || name.length > 128 || name !== name.trim()) return refused(res, 400, "invalid_name")
          if (!/^ssh-(ed25519|rsa) \S+/.test(key)) return refused(res, 400, "invalid_key")
          const fingerprint = fingerprintOf(key.split(" ").slice(0, 2).join(" "))
          if (s.helpers.some((h) => h.fingerprint === fingerprint)) return refused(res, 409, "duplicate")
          if (s.helpers.length >= 64) return refused(res, 409, "limit")
          s.helpers.push({ name, fingerprint, enabled: true, added_at: stamp() })
          recordChange(s, "add", fingerprint)
        } else if (route === "PATCH /api/switches") {
          if (typeof body?.require_invitation !== "boolean" || typeof body?.show_helpers !== "boolean") return refused(res, 400)
          s.requireInvitation = body.require_invitation
          s.showHelpers = body.show_helpers
        } else {
          const index = s.helpers.findIndex((h) => h.fingerprint === body?.fingerprint)
          if (index < 0) return refused(res, 404, "not_found")
          const helper = s.helpers[index]
          if (route === "DELETE /api/helpers") {
            s.helpers.splice(index, 1)
            recordChange(s, "delete", helper.fingerprint)
          } else {
            if (typeof body?.enabled !== "boolean") return refused(res, 400)
            if (helper.enabled !== body.enabled) {
              helper.enabled = body.enabled
              recordChange(s, body.enabled ? "enable" : "disable", helper.fingerprint)
            }
          }
        }
        s.revision += 1
        return send(res, 200, helpersView(s))
      }
      case "GET /api/totp":
        return send(res, 200, { revision: s.revision, enabled: s.totpEnabled, degraded: s.degraded })
      case "POST /api/totp/setup": {
        if (s.totpEnabled) return refused(res, 409, "already_enabled")
        if (s.degraded) return refused(res, 503)
        const secret = randomBytes(20).toString("hex").toUpperCase().replace(/[^A-Z2-7]/g, "A").slice(0, 32)
        s.totpPending = { secret, expires: Date.now() + 10 * 60_000 }
        return send(res, 200, { secret, otpauth_uri: `otpauth://totp/syt%20platform:admin?secret=${secret}&issuer=syt%20platform&algorithm=SHA1&digits=6&period=30` })
      }
      case "POST /api/totp/enable":
      case "POST /api/totp/disable": {
        const enabling = route === "POST /api/totp/enable"
        const code = body?.code
        if (!passwordOK() || typeof code !== "string" || !/^[0-9]{6}$/.test(code) || code === "000000") return refused(res, 403)
        if (!revisionOK()) return refused(res, 409, "conflict")
        if (enabling && s.totpEnabled) return refused(res, 409, "already_enabled")
        if (!enabling && !s.totpEnabled) return refused(res, 409, "not_enabled")
        if (enabling && (!s.totpPending || s.totpPending.expires < Date.now())) {
          s.totpPending = null
          return refused(res, 409, "setup_expired")
        }
        s.totpEnabled = enabling
        s.totpPending = null
        s.revision += 1
        s.login = null
        return send(res, 204, undefined, clearCookie)
      }
      default:
        return refused(res, 404)
    }
  }

  return {
    name: "syt-admin-mock-api",
    apply: "serve",
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        if (!req.url?.startsWith("/api/")) return next()
        // Dev-only controls: reset the synthetic state, or freeze writes the
        // way an unknown configuration durability state does.
        if (req.url === "/api/__mock_reset" && req.method === "POST") {
          state = createState()
          return send(res, 204)
        }
        if (req.url === "/api/__mock_degrade" && req.method === "POST") {
          state.degraded = true
          return send(res, 204)
        }
        handle(req, res).catch(() => refused(res, 500))
      })
    },
  }
}
