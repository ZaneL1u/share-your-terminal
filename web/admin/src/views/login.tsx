import { LoaderCircleIcon } from "lucide-react"
import { useEffect, useRef, useState, type FormEvent } from "react"

import { useApp } from "@/app/context"
import { usePending } from "@/app/hooks"
import { Brand } from "@/components/app/brand"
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
  const [error, setError] = useState("")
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
    setError("")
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
          return
        } else if (errorStatus(error) === 401) {
          setError(askCode ? "密码或动态码不正确，请重新输入。" : "密码不正确，请重新输入。")
          passwordRef.current?.focus()
          return
        }
        throw error
      }
      onSignedIn(data.csrf_token)
    })
  }

  return (
    <div className="flex min-h-svh flex-col items-center justify-center px-4 py-10">
      <main id="main" className="w-full max-w-[416px]">
        <section aria-labelledby="login-title" className="rounded-2xl border border-border bg-card px-6 pt-7 pb-6 xs:px-8 xs:pt-8 xs:pb-8">
          <Brand className="mb-7 border-b pb-6" />
          <h1 id="login-title" className="text-2xl leading-tight font-semibold tracking-[-0.03em]">
            登录管理后台
          </h1>
          <p className="mt-1.5 text-[13px] leading-relaxed text-muted-foreground">首次登录请在服务器上领取初始密码。</p>

          <form className="mt-6 grid gap-4" onSubmit={submit}>
            <Field id="login-password" label="管理员密码" error={error}>
              <PasswordInput
                ref={passwordRef}
                id="login-password"
                aria-invalid={!!error}
                aria-describedby={error ? "login-password-error" : undefined}
                autoComplete="current-password"
                required
                maxLength={1024}
                value={password}
                onChange={(event) => { setError(""); setPassword(event.target.value) }}
              />
            </Field>
            {codeRequired && (
              <Field
                id="login-code"
                label="动态码"
                hint="请输入验证器里的 6 位动态码。如果无法使用验证器，请在服务器上运行 share-your-terminal-server admin reset。"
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
                  aria-invalid={!!error}
                  aria-describedby={error ? "login-password-error login-code-hint" : "login-code-hint"}
                  className="font-mono tracking-[0.3em] tnum"
                  value={code}
                  onChange={(event) => { setError(""); setCode(event.target.value) }}
                />
              </Field>
            )}
            <Button type="submit" size="lg" className="mt-1 w-full" disabled={pending}>
              {pending && <LoaderCircleIcon aria-hidden="true" className="animate-spin" />}
              {pending ? "正在登录…" : "登录"}
            </Button>
          </form>
        </section>
      </main>
    </div>
  )
}
