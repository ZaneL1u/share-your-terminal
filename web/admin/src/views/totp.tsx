import { CheckIcon, CopyIcon, ShieldCheckIcon, ShieldOffIcon } from "lucide-react"
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react"

import { useApp } from "@/app/context"
import { usePending, useResource } from "@/app/hooks"
import { Field } from "@/components/app/field"
import { PageHeader } from "@/components/app/page-header"
import { PasswordInput } from "@/components/app/password-input"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { errorMessage, errorReason, errorStatus, isAbort } from "@/lib/api"
import type { TotpSetup, TotpView } from "@/lib/types"
import { cn } from "@/lib/utils"
import { degradedText, DegradedAlert } from "@/views/helpers"

function CodeInput({ id, value, onChange }: { id: string; value: string; onChange: (value: string) => void }) {
  return (
    <Input
      id={id}
      type="text"
      inputMode="numeric"
      autoComplete="one-time-code"
      pattern="[0-9]{6}"
      minLength={6}
      maxLength={6}
      required
      spellCheck={false}
      className="font-mono tracking-[0.3em] tnum"
      value={value}
      onChange={(event) => onChange(event.target.value)}
    />
  )
}

function SecretBox({ label, value, copyLabel }: { label: string; value: string; copyLabel: string }) {
  const { notify } = useApp()
  const [copied, setCopied] = useState(false)
  async function copy() {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      setTimeout(() => setCopied(false), 1600)
      notify.success(`已复制${label}。`)
    } catch {
      notify.error("复制失败，请手动选择文本复制。")
    }
  }
  return (
    <div className="grid gap-1.5">
      <dt className="text-xs font-medium text-muted-foreground">{label}</dt>
      <dd className="flex items-start gap-2 rounded-[6px] border border-border bg-muted px-3 py-2.5">
        <code className="min-w-0 flex-1 font-mono text-[12.5px] leading-relaxed break-all select-all">{value}</code>
        <Button type="button" variant="outline" size="icon-xs" onClick={() => void copy()} className="shrink-0">
          {copied ? <CheckIcon aria-hidden="true" className="text-primary" /> : <CopyIcon aria-hidden="true" />}
          <span className="sr-only">{copyLabel}</span>
        </Button>
      </dd>
    </div>
  )
}

function Step({ index, title, active, done, last, children }: { index: number; title: string; active: boolean; done?: boolean; last?: boolean; children: ReactNode }) {
  return (
    <li className="relative grid grid-cols-[28px_minmax(0,1fr)] gap-x-4 pb-7 last:pb-0">
      {!last && <span aria-hidden="true" className="absolute top-8 bottom-1 left-[13.5px] w-px bg-border" />}
      <span
        aria-hidden="true"
        className={cn(
          "relative z-10 inline-flex size-7 items-center justify-center rounded-[6px] border font-mono text-xs font-medium tnum",
          done ? "border-primary bg-primary text-primary-foreground" : active ? "border-primary bg-[#ecf4ee] text-primary" : "border-border bg-card text-muted-foreground"
        )}
      >
        {done ? <CheckIcon className="size-3.5" /> : index}
      </span>
      <div className="min-w-0 pt-0.5">
        <h3 className={cn("text-sm font-semibold", !active && !done && "text-muted-foreground")}>{title}</h3>
        <div className="mt-2.5">{children}</div>
      </div>
    </li>
  )
}

export function TotpPage({ onCodeRequired }: { onCodeRequired: (value: boolean) => void }) {
  const { client, notify, resetLogin } = useApp()
  const { data: totp, load } = useResource<TotpView>("/api/totp")
  // The pending secret exists only while this page is open; leaving the page
  // unmounts it (P09 clearTOTPSecret on navigation).
  const [setup, setSetup] = useState<TotpSetup | null>(null)
  const [enablePassword, setEnablePassword] = useState("")
  const [enableCode, setEnableCode] = useState("")
  const [disablePassword, setDisablePassword] = useState("")
  const [disableCode, setDisableCode] = useState("")
  const [generating, setGenerating] = useState(false)
  const [enabling, runEnable] = usePending()
  const [disabling, runDisable] = usePending()
  const enablePasswordRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    if (setup) enablePasswordRef.current?.focus()
  }, [setup])

  const degraded = totp?.degraded ?? false

  function clearSecret() {
    setSetup(null)
    setEnablePassword("")
    setEnableCode("")
  }

  async function generate() {
    setGenerating(true)
    notify.clear()
    try {
      const data = await client.request<TotpSetup>("/api/totp/setup", "POST", {})
      setSetup(data)
      notify("新密钥只显示这一次。添加到认证器后，输入当前密码和动态码确认开启。")
    } catch (error) {
      if (!isAbort(error)) notify.error(errorMessage(error))
      if (errorReason(error) === "already_enabled") {
        try {
          await load()
        } catch {
          // Keep the error above.
        }
      }
    } finally {
      setGenerating(false)
    }
  }

  async function change(path: string, current: string, rawCode: string, done: string, enabled: boolean) {
    const code = rawCode.trim()
    if (!totp) throw new Error("状态未加载，请重新打开此页面。")
    if (!/^[0-9]{6}$/.test(code)) throw new Error("动态码应为 6 位数字。")
    try {
      await client.request(path, "POST", { current_password: current, code, expected_revision: totp.revision })
    } catch (error) {
      if (errorStatus(error) === 403) throw new Error("当前密码或动态码不正确，未做任何修改。")
      const reason = errorReason(error)
      if (["conflict", "already_enabled", "not_enabled", "setup_expired"].includes(reason)) {
        if (reason === "setup_expired") clearSecret()
        try {
          await load()
        } catch {
          // Keep the error below.
        }
      }
      throw error
    }
    onCodeRequired(enabled)
    resetLogin(done, "success")
  }

  function enable(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const current = enablePassword
    const code = enableCode
    setEnablePassword("")
    setEnableCode("")
    void runEnable(() => change("/api/totp/enable", current, code, "两步验证已开启，请用密码和动态码重新登录。", true))
  }

  function disable(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const current = disablePassword
    const code = disableCode
    setDisablePassword("")
    setDisableCode("")
    void runDisable(() => change("/api/totp/disable", current, code, "两步验证已关闭，请重新登录。", false))
  }

  const stateText = totp ? (totp.degraded ? degradedText : totp.enabled ? "两步验证已开启：登录需要密码和动态码。" : "两步验证未开启：登录只需要密码。") : "正在加载…"

  return (
    <>
      <PageHeader
        title="两步验证"
        description="可选。开启后登录需要管理员密码和认证器生成的 6 位动态码（TOTP，30 秒一换）。开启或关闭后所有后台登录失效，请重新登录。"
      />

      {degraded && <DegradedAlert />}

      <Card className="mb-6">
        <div className="flex flex-wrap items-center gap-4 px-5 py-4">
          <span
            aria-hidden="true"
            className={cn(
              "inline-flex size-10 shrink-0 items-center justify-center rounded-[8px] border",
              totp?.enabled ? "border-[#cfe0d3] bg-[#ecf4ee] text-primary" : "border-border bg-muted text-muted-foreground"
            )}
          >
            {totp?.enabled ? <ShieldCheckIcon className="size-5" /> : <ShieldOffIcon className="size-5" />}
          </span>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-[15px] font-semibold">两步验证状态</h2>
              {totp && (
                <Badge tone={totp.enabled ? "success" : "neutral"} dot>
                  {totp.enabled ? "已开启" : "未开启"}
                </Badge>
              )}
            </div>
            <p role="status" className="mt-0.5 text-[13px] text-muted-foreground">
              {stateText}
            </p>
          </div>
        </div>
      </Card>

      {totp && !totp.enabled && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>开启两步验证</CardTitle>
              <CardDescription>
                点击“生成密钥”后，平台只显示一次新密钥。请把它添加到认证器，再输入当前密码和认证器显示的动态码完成开启。未完成的密钥 10 分钟后失效，且不会保存。
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent className="pt-1">
            <ol className="max-w-[640px]">
              <Step index={1} title="生成密钥" active={!setup} done={Boolean(setup)}>
                {setup ? (
                  <p className="text-[13px] text-muted-foreground">已生成新密钥，离开此页面后不再显示。</p>
                ) : (
                  <Button type="button" onClick={() => void generate()} disabled={generating || degraded}>
                    生成密钥
                  </Button>
                )}
              </Step>
              <Step index={2} title="添加到认证器" active={Boolean(setup)}>
                {setup ? (
                  <>
                    <p className="mb-3 text-[13px] leading-relaxed text-muted-foreground">在认证器中手动输入密钥，或复制下面的 otpauth 文本。离开此页面后不再显示。</p>
                    <dl className="grid gap-3">
                      <SecretBox label="密钥（base32）" value={setup.secret} copyLabel="复制密钥" />
                      <SecretBox label="otpauth 文本" value={setup.otpauth_uri} copyLabel="复制 otpauth 文本" />
                    </dl>
                  </>
                ) : (
                  <p className="text-[13px] text-muted-foreground">生成密钥后在这里显示 base32 密钥和 otpauth 文本。</p>
                )}
              </Step>
              <Step index={3} title="确认开启" active={Boolean(setup)} last>
                {setup ? (
                  <form onSubmit={enable} className="grid gap-4">
                    <div className="grid gap-4 xs:grid-cols-2">
                      <Field id="totp-enable-password" label="当前密码">
                        <PasswordInput
                          ref={enablePasswordRef}
                          id="totp-enable-password"
                          autoComplete="current-password"
                          required
                          maxLength={1024}
                          value={enablePassword}
                          onChange={(event) => setEnablePassword(event.target.value)}
                        />
                      </Field>
                      <Field id="totp-enable-code" label="动态码">
                        <CodeInput id="totp-enable-code" value={enableCode} onChange={setEnableCode} />
                      </Field>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <Button type="submit" disabled={enabling || degraded}>
                        确认开启
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        onClick={() => {
                          clearSecret()
                          notify("已放弃，未开启两步验证。")
                        }}
                      >
                        放弃
                      </Button>
                    </div>
                  </form>
                ) : (
                  <p className="text-[13px] text-muted-foreground">输入当前密码和认证器显示的 6 位动态码。</p>
                )}
              </Step>
            </ol>
          </CardContent>
        </Card>
      )}

      {totp?.enabled && (
        <Card className="max-w-[720px]">
          <form onSubmit={disable}>
            <CardHeader>
              <div>
                <CardTitle>关闭两步验证</CardTitle>
                <CardDescription>
                  关闭需要当前密码和一个有效动态码。丢失认证器时，请在平台本机执行 <code className="rounded-[4px] bg-muted px-1 py-px font-mono text-[12px] text-foreground">syt-server admin reset</code>，它会重设密码并同时关闭两步验证。
                </CardDescription>
              </div>
            </CardHeader>
            <CardContent className="grid gap-4 xs:grid-cols-2">
              <Field id="totp-disable-password" label="当前密码">
                <PasswordInput
                  id="totp-disable-password"
                  autoComplete="current-password"
                  required
                  maxLength={1024}
                  value={disablePassword}
                  onChange={(event) => setDisablePassword(event.target.value)}
                />
              </Field>
              <Field id="totp-disable-code" label="动态码">
                <CodeInput id="totp-disable-code" value={disableCode} onChange={setDisableCode} />
              </Field>
            </CardContent>
            <CardFooter>
              <Button type="submit" variant="danger" disabled={disabling || degraded}>
                关闭两步验证
              </Button>
            </CardFooter>
          </form>
        </Card>
      )}
    </>
  )
}
