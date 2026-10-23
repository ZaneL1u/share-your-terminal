import { useRef, useState, type FormEvent } from "react"

import { useApp } from "@/app/context"
import { usePending, useResource } from "@/app/hooks"
import { Field } from "@/components/app/field"
import { PageHeader } from "@/components/app/page-header"
import { PasswordInput } from "@/components/app/password-input"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { errorStatus } from "@/lib/api"
import type { ConfigView } from "@/lib/types"

export function PasswordPage() {
  const { client, notify, resetLogin } = useApp()
  // The configuration revision is the password change precondition.
  const { data: config } = useResource<ConfigView>("/api/config")
  const [current, setCurrent] = useState("")
  const [password, setPassword] = useState("")
  const [confirmation, setConfirmation] = useState("")
  const [pending, run] = usePending()
  const currentRef = useRef<HTMLInputElement>(null)

  function clear() {
    setCurrent("")
    setPassword("")
    setConfirmation("")
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const values = { current, password, confirmation }
    clear()
    void run(async () => {
      if (values.password !== values.confirmation) throw new Error("两次密码不一致，请重新输入。")
      if (!config) throw new Error("配置未加载，请重新打开此页面。")
      try {
        await client.request("/api/password", "POST", { current_password: values.current, password: values.password, expected_revision: config.revision })
      } catch (error) {
        if (errorStatus(error) === 403) throw new Error("当前密码不正确，请重新输入。")
        throw error
      }
      resetLogin("密码已修改，请重新登录。", "success")
    })
  }

  return (
    <>
      <PageHeader title="修改管理员密码" description="保存成功后所有后台登录失效，请重新登录。" />
      <Card className="max-w-[560px]">
        <form onSubmit={submit}>
          <CardHeader>
            <div>
              <CardTitle>管理员密码</CardTitle>
              <CardDescription>新密码至少 12 个字符，两次输入需一致。</CardDescription>
            </div>
          </CardHeader>
          <CardContent className="grid gap-4">
            <Field id="current-password" label="当前密码">
              <PasswordInput
                ref={currentRef}
                id="current-password"
                autoComplete="current-password"
                required
                maxLength={1024}
                value={current}
                onChange={(event) => setCurrent(event.target.value)}
              />
            </Field>
            <Field id="new-password" label="新密码">
              <PasswordInput
                id="new-password"
                autoComplete="new-password"
                minLength={12}
                maxLength={1024}
                required
                value={password}
                onChange={(event) => setPassword(event.target.value)}
              />
            </Field>
            <Field id="confirm-password" label="确认新密码">
              <PasswordInput
                id="confirm-password"
                autoComplete="new-password"
                required
                maxLength={1024}
                value={confirmation}
                onChange={(event) => setConfirmation(event.target.value)}
              />
            </Field>
          </CardContent>
          <CardFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => {
                client.stop()
                clear()
                currentRef.current?.focus()
                notify("已取消修改。")
              }}
            >
              取消修改
            </Button>
            <Button type="submit" disabled={pending}>
              保存密码
            </Button>
          </CardFooter>
        </form>
      </Card>
    </>
  )
}
