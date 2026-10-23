import { LoaderCircleIcon } from "lucide-react"
import { useEffect, useRef, useState, type FormEvent } from "react"

import { useApp } from "@/app/context"
import { usePending } from "@/app/hooks"
import { BrandMark } from "@/components/app/brand"
import { Field } from "@/components/app/field"
import { PasswordInput } from "@/components/app/password-input"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { errorReason, errorStatus } from "@/lib/api"

export function LoginPage({
  codeRequired,
  setCodeRequired,
  onSignedIn,
}: {
  codeRequired: boolean
  setCodeRequired: (value: boolean) => void
  onSignedIn: (csrf: string) => void
}) {
  const { client } = useApp()
  const [password, setPassword] = useState("")
  const [code, setCode] = useState("")
  const [pending, run] = usePending()
  const passwordRef = useRef<HTMLInputElement>(null)
  const codeRef = useRef<HTMLInputElement>(null)
  const [focusCode, setFocusCode] = useState(0)

  useEffect(() => {
    passwordRef.current?.focus()
  }, [])
  useEffect(() => {
    if (focusCode) codeRef.current?.focus()
  }, [focusCode])

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    // Inputs are cleared as soon as they are read.
    const typed = password
    const askCode = codeRequired
    const typedCode = code.trim()
    setPassword("")
    setCode("")
    void run(async () => {
      if (askCode && !/^[0-9]{6}$/.test(typedCode)) {
        setPassword(typed)
        setFocusCode((n) => n + 1)
        throw new Error("动态码应为 6 位数字。")
      }
      let data: { csrf_token: string }
      try {
        data = await client.request<{ csrf_token: string }>("/api/login", "POST", askCode ? { password: typed, code: typedCode } : { password: typed })
      } catch (error) {
        if (errorReason(error) === "code_required") {
          // No factor was checked; keep the typed password and ask for the code.
          setCodeRequired(true)
          setPassword(typed)
          setFocusCode((n) => n + 1)
        } else if (errorStatus(error) === 401) {
          throw new Error(askCode ? "密码或动态码不正确，请重新输入。" : "密码不正确，请重新输入。")
        }
        throw error
      }
      onSignedIn(data.csrf_token)
    })
  }

  return (
    <div className="flex min-h-svh flex-col items-center justify-center px-4 py-10">
      <main id="main" className="w-full max-w-[400px]">
        <section aria-labelledby="login-title" className="rounded-[8px] border border-border bg-card px-6 pt-7 pb-6 xs:px-8 xs:pt-8 xs:pb-7">
          <div className="mb-6 flex items-center gap-2.5">
            <BrandMark />
            <div className="leading-tight">
              <p className="text-[13.5px] font-semibold tracking-[-0.01em]">Share Your Terminal</p>
              <p className="text-xs text-muted-foreground">平台管理</p>
            </div>
          </div>
          <h1 id="login-title" className="text-[22px] leading-tight font-semibold tracking-[-0.03em]">
            登录管理后台
          </h1>
          <p className="mt-1.5 text-[13px] leading-relaxed text-muted-foreground">首次登录请在平台本机领取一次性密码。</p>

          <form className="mt-6 grid gap-4" onSubmit={submit}>
            <Field id="login-password" label="管理员密码">
              <PasswordInput
                ref={passwordRef}
                id="login-password"
                autoComplete="current-password"
                required
                maxLength={1024}
                value={password}
                onChange={(event) => setPassword(event.target.value)}
              />
            </Field>
            {codeRequired && (
              <Field
                id="login-code"
                label="动态码"
                hint="已开启两步验证：请输入认证器中当前的 6 位动态码。丢失设备时请在平台本机执行 syt-server admin reset。"
              >
                <Input
                  ref={codeRef}
                  id="login-code"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  pattern="[0-9]{6}"
                  minLength={6}
                  maxLength={6}
                  spellCheck={false}
                  aria-describedby="login-code-hint"
                  className="font-mono tracking-[0.3em] tnum"
                  value={code}
                  onChange={(event) => setCode(event.target.value)}
                />
              </Field>
            )}
            <Button type="submit" size="lg" className="mt-1 w-full" disabled={pending}>
              {pending && <LoaderCircleIcon aria-hidden="true" className="animate-spin" />}
              {pending ? "正在登录…" : "登录"}
            </Button>
          </form>
        </section>
        <p className="mt-5 text-center text-xs text-muted-foreground">Share Your Terminal · 状态只保留在平台运行期间</p>
      </main>
    </div>
  )
}
