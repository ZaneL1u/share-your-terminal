import { RotateCcwIcon, ShieldCheckIcon, TriangleAlertIcon } from "lucide-react"
import { useCallback, useEffect, useState, type FormEvent } from "react"

import { useApp } from "@/app/context"
import { usePending, useResource } from "@/app/hooks"
import { Field, SettingRow } from "@/components/app/field"
import { PageHeader } from "@/components/app/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { errorMessage, isAbort } from "@/lib/api"
import type { ConfigView, LaunchSettings } from "@/lib/types"
import { cn } from "@/lib/utils"
import { DegradedAlert } from "@/views/helpers"

const consentItems = [
  { value: "prompt", label: "询问用户（预选同意）" },
  { value: "skip", label: "跳过确认" },
]
const languageItems = [
  { value: "auto", label: "跟随系统" },
  { value: "zh-CN", label: "简体中文" },
  { value: "en", label: "English" },
]

const describe = {
  consent: (v: LaunchSettings) => (v.consent === "skip" ? "跳过确认" : "询问用户"),
  language: (v: LaunchSettings) => languageItems.find((item) => item.value === v.language)?.label ?? v.language,
  show_tui: (v: LaunchSettings) => (v.show_tui ? "显示" : "关闭"),
  notice_zh: (v: LaunchSettings) => v.notice_zh || "默认",
  notice_en: (v: LaunchSettings) => v.notice_en || "默认",
}

// Mirrors internal/notice: one sentence, at most 200 characters, no line breaks.
const NOTICE_MAX = 200

function NoticeField({ id, label, placeholder, value, onChange }: {
  id: string
  label: string
  placeholder: string
  value: string
  onChange: (value: string) => void
}) {
  // The server limits Unicode code points, not UTF-16 code units. Keep a
  // pasted sentence intact so the administrator can revise it before saving.
  const length = Array.from(value).length
  const over = length > NOTICE_MAX
  return (
    <Field id={id} label={label} className="relative" error={over ? `请删减 ${length - NOTICE_MAX} 个字符。` : undefined}>
      <span id={`${id}-count`} className={cn("absolute top-0 right-0 text-xs tnum", over ? "text-destructive" : "text-muted-foreground")}>
        {length} / {NOTICE_MAX}
      </span>
      <Textarea
        rows={2}
        className="min-h-16 resize-y leading-relaxed"
        aria-describedby={over ? `${id}-count ${id}-error` : `${id}-count`}
        aria-invalid={over}
        id={id}
        maxLength={NOTICE_MAX * 2}
        placeholder={placeholder}
        value={value}
        onChange={(event) => onChange(event.target.value.replace(/[\r\n]+/g, " "))}
      />
    </Field>
  )
}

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
    const invalid = event.currentTarget.querySelector<HTMLTextAreaElement>('textarea[aria-invalid="true"]')
    if (invalid) {
      invalid.focus()
      return
    }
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
    { key: "language", label: "界面语言" },
    { key: "show_tui", label: "显示终端界面" },
    { key: "notice_zh", label: "授权说明（中文）" },
    { key: "notice_en", label: "授权说明（英文）" },
  ]

  const differences = rows.filter(({ key }) =>
    config && (config.restart_required.includes(key) || describe[key](config.effective) !== describe[key](config.persisted))
  )

  return (
    <>
      <PageHeader title="平台设置" description="启动设置只对新会话生效。" />

      {degraded && <DegradedAlert />}

      <div className="grid items-start gap-6 min-[1120px]:grid-cols-[minmax(0,1.45fr)_minmax(0,1fr)]">
        <Card>
          <form onSubmit={save}>
            <CardHeader>
              <CardTitle>启动设置</CardTitle>
              {(degraded || dirty || !config) && (
                <Badge role="status" tone={degraded ? "danger" : dirty ? "warning" : "neutral"} dot>
                  {degraded ? "已暂停写入" : dirty ? "有未保存的修改" : "正在加载…"}
                </Badge>
              )}
            </CardHeader>
            <CardContent className="grid gap-6">
              <fieldset className="grid gap-4">
                <legend className="sr-only">启动设置</legend>
                <div className="grid gap-4 xs:grid-cols-2">
                  <SelectField id="consent" label="首次授权" items={consentItems} value={consent} onChange={setConsent} />
                  <SelectField id="language" label="界面语言" items={languageItems} value={language} onChange={setLanguage} />
                </div>
                <SettingRow id="show-tui" label="显示终端界面" description="用户可以在终端查看本次协助的操作和文件传输。">
                  <Switch id="show-tui" aria-describedby="show-tui-hint" checked={showTui} onCheckedChange={setShowTui} />
                </SettingRow>
              </fieldset>
              <div className="border-t border-border pt-5">
              <fieldset className="grid gap-4">
                <legend className="mb-3 text-sm font-semibold text-primary">授权说明</legend>
                <p className="-mt-1 text-xs text-muted-foreground">
                  用一句话说明谁来协助、要做什么。留空则显示默认说明。
                </p>
                <NoticeField id="notice-zh" label="中文" placeholder="授权技术支持团队检查网络连接。" value={noticeZh} onChange={setNoticeZh} />
                <NoticeField id="notice-en" label="英文" placeholder="Allow support to check the network connection." value={noticeEn} onChange={setNoticeEn} />
              </fieldset>
              </div>
              <div className="border-t border-border pt-5">
              <fieldset className="grid gap-4">
                <legend className="mb-3 text-sm font-semibold text-primary">每分钟请求上限</legend>
                <p className="-mt-1 text-xs text-muted-foreground">每个来源单独计数。</p>
                <div className="grid gap-4 xs:grid-cols-2">
                  <Field id="login-limit" label="登录次数">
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
                  <Field id="registration-limit" label="注册次数">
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

        <Card className="min-[1120px]:sticky min-[1120px]:top-6 min-[1120px]:max-h-[calc(100svh-3rem)] min-[1120px]:overflow-y-auto">
          <CardHeader>
            <div>
              <CardTitle>生效情况</CardTitle>
              <CardDescription>
                {config ? (
                  <>
                    {restart ? "部分设置需要重启才能生效。" : differences.length ? "标出的设置与当前生效的值不同。" : "已保存的设置均已生效。"}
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
              <div className="border-t border-border">
                <div className="grid grid-cols-[minmax(0,0.9fr)_minmax(0,1fr)_minmax(0,1fr)] gap-3 bg-[#f7f9f5] px-5 py-2 text-xs font-medium text-muted-foreground">
                  <span>设置</span>
                  <span>当前生效</span>
                  <span>已保存</span>
                </div>
                <dl>
                  {rows.map(({ key, label }) => {
                    const differs = differences.some((row) => row.key === key)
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
              {restart && (
                <div role="alert" className="flex items-start gap-2.5 rounded-b-[10px] bg-waiting-soft px-5 py-4 text-[13px] leading-relaxed text-waiting">
                  <TriangleAlertIcon aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
                  <p>重启服务会断开所有协助连接。请等协助结束后再重启。若操作结果不明，请先确认结果，避免重复执行。</p>
                </div>
              )}
            </>
          )}
        </Card>
      </div>
    </>
  )
}
