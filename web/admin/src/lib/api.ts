// Admin API client. Behaviour follows the P09 admin.js: same-origin
// credentials, no-store cache, no referrer, a 10 s deadline per request,
// X-CSRF-Token on every non-GET request and the `reasons` copy below.
// The CSRF token lives only in this object (memory); nothing is written to
// URLs or browser storage.

export const reasons: Record<string, string> = {
  duplicate: "该公钥已经登记，不能重复添加。",
  invalid_key: "请粘贴一行完整的 ssh-ed25519 或 ssh-rsa 公钥。RSA 至少需要 3072 位。",
  invalid_name: "名称长度应为 1–128 字节，不能含控制字符或首尾空格。",
  limit: "协助方密钥数量已达上限，请先删除不再使用的密钥。",
  not_found: "该密钥已不存在，列表已刷新。",
  conflict: "配置已更改。请重新加载并检查后再试。",
  invalid: "修改未通过配置校验，未做任何更改。",
  code_required: "已开启两步验证，请输入密码和验证器中的 6 位动态码。",
  already_enabled: "两步验证已经开启。",
  not_enabled: "两步验证尚未开启。",
  setup_expired: "待确认的密钥已失效，请重新生成。",
}

export class ApiError extends Error {
  status: number
  reason: string
  constructor(message: string, status: number, reason: string) {
    super(message)
    this.status = status
    this.reason = reason
  }
}

/** True for requests that were cancelled by navigation, logout or a 401 reset. */
export function isAbort(error: unknown): boolean {
  return error instanceof Error && error.name === "AbortError"
}

function aborted(): Error {
  const error = new Error("请求已取消。")
  error.name = "AbortError"
  return error
}

function fallback(status: number): string {
  if (status === 409) return "配置已被修改，请取消修改并重新加载。"
  if (status === 429) return "请求过于频繁，请稍后再试。"
  if (status === 503) return "平台暂不可用；请在本机核验配置或重启服务。"
  return "请求被拒绝，请检查输入与登录状态。"
}

type Method = "GET" | "POST" | "PATCH" | "DELETE"

export class ApiClient {
  csrf = ""
  signedIn = false
  /** Bumped by stop(); results from an older generation are discarded. */
  generation = 0
  onUnauthorized: () => void = () => {}
  private controllers = new Set<AbortController>()
  private stopHooks = new Set<() => void>()
  private resumeHooks = new Set<() => void>()

  /** Abort every in-flight request and run the registered stop hooks (timers). */
  stop() {
    this.generation += 1
    for (const hook of this.stopHooks) hook()
    for (const controller of this.controllers) controller.abort()
    this.controllers.clear()
  }

  onStop(hook: () => void) {
    this.stopHooks.add(hook)
    return () => {
      this.stopHooks.delete(hook)
    }
  }

  onResume(hook: () => void) {
    this.resumeHooks.add(hook)
    return () => {
      this.resumeHooks.delete(hook)
    }
  }

  resume() {
    for (const hook of this.resumeHooks) hook()
  }

  async request<T>(path: string, method: Method = "GET", body?: unknown): Promise<T> {
    const controller = new AbortController()
    this.controllers.add(controller)
    let timedOut = false
    const deadline = setTimeout(() => {
      timedOut = true
      controller.abort()
    }, 10_000)
    try {
      const headers: Record<string, string> = {}
      if (method !== "GET") {
        headers["Content-Type"] = "application/json"
        if (this.csrf) headers["X-CSRF-Token"] = this.csrf
      }
      const response = await fetch(path, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: "same-origin",
        cache: "no-store",
        referrerPolicy: "no-referrer",
        signal: controller.signal,
      })
      if (!response.ok) {
        if (response.status === 401 && this.signedIn) {
          // Back to the login page with "登录已失效，请重新登录。"; callers
          // treat this like a cancelled request so that message stays.
          this.onUnauthorized()
          throw aborted()
        }
        let reason = ""
        try {
          const detail: unknown = await response.json()
          const error = (detail as { error?: unknown } | null)?.error
          if (typeof error === "string" && error !== "refused") reason = error
        } catch {
          // Body is optional.
        }
        throw new ApiError(reasons[reason] || fallback(response.status), response.status, reason)
      }
      return (response.status === 204 ? null : await response.json()) as T
    } catch (error) {
      if (timedOut) throw new Error("管理请求超时，请检查平台连接后重试。")
      throw error
    } finally {
      clearTimeout(deadline)
      this.controllers.delete(controller)
    }
  }
}

export function errorStatus(error: unknown): number {
  return error instanceof ApiError ? error.status : 0
}

export function errorReason(error: unknown): string {
  return error instanceof ApiError ? error.reason : ""
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "请求失败。"
}
