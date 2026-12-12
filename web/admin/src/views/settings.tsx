import { CircleCheckIcon, RotateCcwIcon, ShieldCheckIcon, TriangleAlertIcon } from "lucide-react"
import { useCallback, useEffect, useState, type FormEvent } from "react"

import { useApp } from "@/app/context"
import { usePending, useResource } from "@/app/hooks"
import { Field, SettingRow } from "@/components/app/field"
import { PageHeader } from "@/components/app/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { errorMessage, isAbort } from "@/lib/api"
import type { ConfigView, LaunchSettings } from "@/lib/types"
import { cn } from "@/lib/utils"
import { DegradedAlert } from "@/views/helpers"

const consentItems = [
  { value: "prompt", label: "询问用户，默认 YES" },
  { value: "skip", label: "明确免确认启动" },
]
const languageItems = [
  { value: "auto", label: "跟随系统" },
  { value: "zh-CN", label: "简体中文" },
  { value: "en", label: "English" },
]

const describe = {
  consent: (v: LaunchSettings) => (v.consent === "skip" ? "明确免确认" : "询问，默认允许"),
  language: (v: LaunchSettings) => languageItems.find((item) => item.value === v.language)?.label ?? v.language,
  show_tui: (v: LaunchSettings) => (v.show_tui ? "显示" : "关闭"),
  notice_zh: (v: LaunchSettings) => v.notice_zh || "默认",
  notice_en: (v: LaunchSettings) => v.notice_en || "默认",
}

// Mirrors internal/notice: one sentence, at most 200 characters, no line breaks.
const NOTICE_MAX = 200

const summary = (v: LaunchSettings) => `${describe.consent(v)} / ${v.language} / TUI ${v.show_tui ? "显示" : "关闭"}`

function SelectField({
  id,
  label,
  items,
  value,
  onChange,
}: {
  id: string
  label: string
  items: { value: string; label: string }[]
  value: string
  onChange: (value: string) => void
}) {
  return (
    <Field id={id} label={label}>
      <Select items={items} value={value} onValueChange={(next) => next !== null && onChange(next as string)}>
        <SelectTrigger id={id}>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {items.map((item) => (
            <SelectItem key={item.value} value={item.value}>
              {item.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </Field>
  )
}

export function SettingsPage() {
  const { client, notify } = useApp()
  const { data: config, setData: setConfig, load } = useResource<ConfigView>("/api/config")
  const [consent, setConsent] = useState("prompt")
  const [language, setLanguage] = useState("auto")
  const [showTui, setShowTui] = useState(true)
  const [noticeZh, setNoticeZh] = useState("")
  const [noticeEn, setNoticeEn] = useState("")
  const [loginLimit, setLoginLimit] = useState("")
  const [registrationLimit, setRegistrationLimit] = useState("")
  const [saving, runSave] = usePending()
  const [checking, setChecking] = useState(false)

  // Every config render resets the form to the saved values (P09 renderConfig).
  const apply = useCallback((view: ConfigView | null) => {
    if (!view) return
    setConsent(view.persisted.consent)
    setLanguage(view.persisted.language)
    setShowTui(view.persisted.show_tui)
    setNoticeZh(view.persisted.notice_zh)
    setNoticeEn(view.persisted.notice_en)
    setLoginLimit(String(view.login_limit))
    setRegistrationLimit(String(view.registration_limit))
  }, [])
  useEffect(() => apply(config), [config, apply])

  const degraded = config?.degraded ?? false

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    void runSave(async () => {
      if (!config || config.degraded) throw new Error("配置不可写，请先核验。")
      const next = await client.request<ConfigView>("/api/config", "PATCH", {
        expected_revision: config.revision,
        consent,
        language,
        show_tui: showTui,
        notice_zh: noticeZh.trim(),
        notice_en: noticeEn.trim(),
        login_limit: Number(loginLimit),
        registration_limit: Number(registrationLimit),
      })
      setConfig(next)
      notify.success("设置已保存。")
    })
  }

  async function cancel() {
    client.stop()
    try {
      const view = await load()
      apply(view)
      notify("已重新加载设置。")
    } catch (error) {
      if (!isAbort(error)) notify.error(errorMessage(error))
    }
  }

  async function verify(action: "check" | "recover") {
    setChecking(true)
    try {
      const next = await client.request<ConfigView>(`/api/config/${action}`, "POST", {})
      setConfig(next)
      apply(next)
      notify.success("配置核验完成。")
    } catch (error) {
      if (!isAbort(error)) notify.error(errorMessage(error))
    } finally {
      setChecking(false)
    }
  }

  const dirty = config && (
    consent !== config.persisted.consent || language !== config.persisted.language ||
    showTui !== config.persisted.show_tui || noticeZh !== config.persisted.notice_zh ||
    noticeEn !== config.persisted.notice_en || Number(loginLimit) !== config.login_limit ||
    Number(registrationLimit) !== config.registration_limit
  )
  const restart = config ? config.restart_required.length > 0 : false
  const rows: { key: keyof typeof describe; label: string }[] = [
    { key: "consent", label: "首次授权" },
    { key: "language", label: "目标语言" },
    { key: "show_tui", label: "显示目标 TUI" },
    { key: "notice_zh", label: "授权说明（中文）" },
    { key: "notice_en", label: "授权说明（英文）" },
  ]

  return (
    <>
      <PageHeader title="启动与平台设置" description="新启动的设置不会改变正在运行会话的授权。" />

      {degraded && <DegradedAlert />}

      <div className="grid items-start gap-6 min-[1120px]:grid-cols-[minmax(0,1.45fr)_minmax(0,1fr)]">
        <Card>
          <form onSubmit={save}>
            <CardHeader>
              <div>
                <CardTitle>平台设置</CardTitle>
                <CardDescription>保存后写入平台配置；部分设置需要重启后才生效。</CardDescription>
              </div>
              <Badge role="status" tone={degraded ? "danger" : !config ? "neutral" : dirty ? "warning" : "success"} dot>
                {degraded ? "已冻结写入" : !config ? "待加载" : dirty ? "有未保存的修改" : "配置可写"}
              </Badge>
            </CardHeader>
            <CardContent className="grid gap-6">
              <fieldset className="grid gap-4">
                <legend className="mb-3 text-sm font-semibold text-primary">新启动的默认设置</legend>
                <div className="grid gap-4 xs:grid-cols-2">
                  <SelectField id="consent" label="首次授权" items={consentItems} value={consent} onChange={setConsent} />
                  <SelectField id="language" label="目标语言" items={languageItems} value={language} onChange={setLanguage} />
                </div>
                <SettingRow id="show-tui" label="显示目标 TUI" description="新启动的被控端是否显示本地终端界面。" className="rounded-[6px] border border-border px-3.5 py-3 first:pt-3 last:pb-3">
                  <Switch id="show-tui" aria-describedby="show-tui-hint" checked={showTui} onCheckedChange={setShowTui} />
                </SettingRow>
              </fieldset>
              <div className="border-t border-border pt-5">
              <fieldset className="grid gap-4">
                <legend className="mb-3 text-sm font-semibold text-primary">同意提示中的授权说明</legend>
                <p className="-mt-1 text-xs text-muted-foreground">
                  显示在被控端“安全提示”第一行之后，说明本次授权给谁、做什么。留空时显示“本次仅授权 平台域名 进行远程协助”。只写一句，不超过 {NOTICE_MAX} 字。
                </p>
                <Field id="notice-zh" label="中文">
                  <Input
                    id="notice-zh"
                    maxLength={NOTICE_MAX}
                    placeholder="例如：本次仅授权 Example Assist（assist.example.com）进行远程协助"
                    value={noticeZh}
                    onChange={(event) => setNoticeZh(event.target.value.replace(/[\r\n]+/g, " "))}
                  />
                </Field>
                <Field id="notice-en" label="英文">
                  <Input
                    id="notice-en"
                    maxLength={NOTICE_MAX}
                    placeholder="e.g. This session only authorizes Example Assist (assist.example.com) to assist remotely"
                    value={noticeEn}
                    onChange={(event) => setNoticeEn(event.target.value.replace(/[\r\n]+/g, " "))}
                  />
                </Field>
              </fieldset>
              </div>
              <div className="border-t border-border pt-5">
              <fieldset className="grid gap-4">
                <legend className="mb-3 text-sm font-semibold text-primary">速率上限</legend>
                <div className="grid gap-4 xs:grid-cols-2">
                  <Field id="login-limit" label="每来源每分钟登录次数">
                    <Input
                      id="login-limit"
                      type="number"
                      inputMode="numeric"
                      min={1}
                      max={65536}
                      required
                      className="font-mono tnum"
                      value={loginLimit}
                      onChange={(event) => setLoginLimit(event.target.value)}
                    />
                  </Field>
                  <Field id="registration-limit" label="每来源每分钟注册次数">
                    <Input
                      id="registration-limit"
                      type="number"
                      inputMode="numeric"
                      min={1}
                      max={65536}
                      required
                      className="font-mono tnum"
                      value={registrationLimit}
                      onChange={(event) => setRegistrationLimit(event.target.value)}
                    />
                  </Field>
                </div>
              </fieldset>
              </div>
            </CardContent>
            <CardFooter className="justify-between">
              <div className="flex flex-wrap gap-2">
                <Button type="button" variant="outline" disabled={checking} onClick={() => void verify("check")}>
                  <ShieldCheckIcon aria-hidden="true" />
                  核验本地配置
                </Button>
                <Button type="button" variant="outline" disabled={!degraded || checking} onClick={() => void verify("recover")}>
                  <RotateCcwIcon aria-hidden="true" />
                  恢复配置写入
                </Button>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button type="button" variant="outline" onClick={() => void cancel()}>
                  取消修改
                </Button>
                <Button type="submit" disabled={saving || degraded || !config}>
                  保存设置
                </Button>
              </div>
            </CardFooter>
          </form>
        </Card>

        <Card>
          <CardHeader>
            <div>
              <CardTitle>当前生效与已保存</CardTitle>
              <CardDescription>
                {config ? (
                  <>
                    {restart ? "标记的项目已保存，需要重启后才生效。" : "已保存的设置与当前生效的设置一致。"}
                    <span className="sr-only">{`当前生效 ${summary(config.effective)}；已保存 ${summary(config.persisted)}。`}</span>
                  </>
                ) : (
                  "正在加载…"
                )}
              </CardDescription>
            </div>
          </CardHeader>
          {config && (
            <>
              <div className="border-y border-border">
                <div className="grid grid-cols-[minmax(0,0.9fr)_minmax(0,1fr)_minmax(0,1fr)] gap-3 bg-[#f7f9f5] px-5 py-2 text-xs font-medium text-muted-foreground">
                  <span>设置</span>
                  <span>当前生效</span>
                  <span>已保存</span>
                </div>
                <dl>
                  {rows.map(({ key, label }) => {
                    const differs = config.restart_required.includes(key) || describe[key](config.effective) !== describe[key](config.persisted)
                    return (
                      <div
                        key={key}
                        className={cn("grid grid-cols-[minmax(0,0.9fr)_minmax(0,1fr)_minmax(0,1fr)] items-baseline gap-3 wrap-anywhere border-t border-border px-5 py-3 text-[13px] first:border-t-0", differs && "bg-waiting-soft/60")}
                      >
                        <dt className="text-muted-foreground">{label}</dt>
                        <dd>{describe[key](config.effective)}</dd>
                        <dd className={cn(differs && "font-medium text-waiting")}>
                          {describe[key](config.persisted)}
                          {differs && <span className="sr-only">（与当前生效不同）</span>}
                        </dd>
                      </div>
                    )
                  })}
                </dl>
              </div>
              <div className="px-5 py-4">
                {restart ? (
                  <div role="alert" className="flex gap-2.5 rounded-[6px] border border-[#e8dcb8] bg-waiting-soft px-3.5 py-3 text-[13px] leading-relaxed text-waiting">
                    <TriangleAlertIcon aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
                    <p>部分已保存设置需要平台重启才生效。请由本机部署者安排重启；活跃协助连接会中断，未知操作不要重放。</p>
                  </div>
                ) : (
                  <p className="flex items-center gap-2 text-[13px] text-muted-foreground">
                    <CircleCheckIcon aria-hidden="true" className="size-4 text-primary" />
                    当前设置已生效，无需重启。
                  </p>
                )}
              </div>
            </>
          )}
        </Card>
      </div>
    </>
  )
}
