import { HistoryIcon, KeyRoundIcon, PlusIcon, RefreshCwIcon, Trash2Icon, TriangleAlertIcon } from "lucide-react"
import { useCallback, useEffect, useState, type FormEvent } from "react"

import { useApp } from "@/app/context"
import { usePending, useResource } from "@/app/hooks"
import { EmptyState } from "@/components/app/empty-state"
import { Field, SettingRow } from "@/components/app/field"
import { ListFilters, NoMatches } from "@/components/app/list-filters"
import { PageHeader } from "@/components/app/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Switch } from "@/components/ui/switch"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Textarea } from "@/components/ui/textarea"
import { errorMessage, errorReason, errorStatus, isAbort } from "@/lib/api"
import { formatTime } from "@/lib/format"
import type { HelperKey, HelpersView } from "@/lib/types"

const actions: Record<string, string> = { add: "添加", disable: "停用", enable: "启用", delete: "删除" }

export const degradedText = "无法确认配置是否已保存，已暂停写入。请在服务器上检查配置，再恢复写入。"

export function DegradedAlert() {
  return (
    <div role="alert" className="mb-6 flex gap-3 rounded-[8px] border border-destructive/30 bg-destructive-soft px-4 py-3 text-[13px] leading-relaxed text-destructive">
      <TriangleAlertIcon aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
      <p>{degradedText}</p>
    </div>
  )
}

function Fingerprint({ value }: { value: string }) {
  return (
    <span className="block max-w-[34ch] truncate font-mono text-[12.5px] text-foreground/90 max-xs:max-w-none max-xs:break-all max-xs:whitespace-normal" title={value}>
      {value}
    </span>
  )
}

const filters = ["全部", "已启用", "已停用"] as const

export function HelpersPage() {
  const [selected, setSelected] = useState<(typeof filters)[number]>("全部")
  const [query, setQuery] = useState("")
  const { client, notify, confirmPassword } = useApp()
  const { data: helpers, setData: setHelpers, load } = useResource<HelpersView>("/api/helpers")
  const [name, setName] = useState("")
  const [publicKey, setPublicKey] = useState("")
  const [requireInvitation, setRequireInvitation] = useState(false)
  const [showHelpers, setShowHelpers] = useState(false)
  const [busy, setBusy] = useState(false)
  const [adding, runAdd] = usePending()
  const [savingSwitches, runSwitches] = usePending()

  const resetSwitches = useCallback((view: HelpersView | null) => {
    if (!view) return
    setRequireInvitation(view.require_invitation)
    setShowHelpers(view.show_helpers)
  }, [])
  useEffect(() => resetSwitches(helpers), [helpers, resetSwitches])

  const degraded = helpers?.degraded ?? false
  const enabledCount = helpers?.helpers.filter((helper) => helper.enabled).length ?? 0

  const needle = query.trim().toLowerCase()
  const searched = (helpers?.helpers ?? []).filter((helper) =>
    [helper.name, helper.fingerprint].some((value) => value.toLowerCase().includes(needle))
  )
  const matches = (helper: HelperKey, status: typeof selected) => status === "全部" || helper.enabled === (status === "已启用")
  const visible = searched.filter((helper) => matches(helper, selected))

  async function mutate(text: string, method: "POST" | "PATCH" | "DELETE", path: string, body: Record<string, unknown>, done: string, destructive = false) {
    if (!helpers || helpers.degraded) {
      notify.error("配置不可写，请先核验。")
      return false
    }
    const password = await confirmPassword({ text, destructive })
    if (password === null) {
      notify("已取消修改。")
      return false
    }
    notify.clear()
    setBusy(true)
    try {
      const next = await client.request<HelpersView>(path, method, { ...body, current_password: password, expected_revision: helpers.revision })
      setHelpers(next)
      notify.success(done)
      return true
    } catch (error) {
      if (isAbort(error)) return false
      notify.error(errorStatus(error) === 403 ? "当前密码不正确，未做任何修改。" : errorMessage(error))
      if (["conflict", "not_found"].includes(errorReason(error))) {
        try {
          await load()
        } catch {
          // Keep the error above.
        }
      }
      return false
    } finally {
      setBusy(false)
    }
  }

  function toggle(helper: HelperKey) {
    void mutate(
      helper.enabled
        ? `停用「${helper.name}」（${helper.fingerprint}）后，使用这把密钥的连接会立即断开。`
        : `启用「${helper.name}」（${helper.fingerprint}）后，协助方就能用这把密钥连接新会话。`,
      "PATCH",
      "/api/helpers",
      { fingerprint: helper.fingerprint, enabled: !helper.enabled },
      helper.enabled ? "密钥已停用，现有连接已断开。" : "密钥已启用。",
      helper.enabled
    )
  }

  function remove(helper: HelperKey) {
    void mutate(
      `删除「${helper.name}」（${helper.fingerprint}）后，使用这把密钥的连接会立即断开，且无法再连接。`,
      "DELETE",
      "/api/helpers",
      { fingerprint: helper.fingerprint },
      "密钥已删除，现有连接已断开。",
      true
    )
  }

  function addKey(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    void runAdd(async () => {
      const trimmedName = name.trim()
      const key = publicKey.trim()
      if (!trimmedName || !key) throw new Error("请填写名称和公钥。")
      if (await mutate(`添加后，「${trimmedName}」就能用这把密钥连接新会话。`, "POST", "/api/helpers", { name: trimmedName, public_key: key }, "协助方密钥已添加。")) {
        setName("")
        setPublicKey("")
        setSelected("全部")
        setQuery("")
      }
    })
  }

  function saveSwitches(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    void runSwitches(async () => {
      await mutate("邀请要求对新注册的会话生效，名单设置在下次同步时生效。", "PATCH", "/api/switches", { require_invitation: requireInvitation, show_helpers: showHelpers }, "访问设置已保存。")
    })
  }

  async function refresh() {
    try {
      await load()
      notify.success("列表已刷新。")
    } catch (error) {
      if (!isAbort(error)) notify.error(errorMessage(error))
    }
  }

  const switchesDirty = helpers !== null && (requireInvitation !== helpers.require_invitation || showHelpers !== helpers.show_helpers)

  return (
    <>
      <PageHeader
        title="协助方密钥"
        description="只有已启用的密钥可以连接。停用或删除密钥会立即断开相关连接。"
        actions={
          <Button type="button" variant="outline" onClick={() => void refresh()}>
            <RefreshCwIcon aria-hidden="true" />
            刷新
          </Button>
        }
      />

      {degraded && <DegradedAlert />}

      <Card className="overflow-hidden">
        <p role="status" className={helpers ? "sr-only" : "px-5 pt-4 text-muted-foreground"}>
          {helpers ? (degraded ? degradedText : `已登记 ${helpers.helpers.length} 个密钥，其中 ${enabledCount} 个启用。`) : "正在加载…"}
        </p>
        <ListFilters
          label="搜索名称或公钥指纹"
          options={filters.map((value) => ({ value, count: helpers ? searched.filter((helper) => matches(helper, value)).length : null }))}
          selected={selected}
          onSelect={setSelected}
          query={query}
          onQuery={setQuery}
        />
        <div>
          {helpers && helpers.helpers.length === 0 ? (
            <EmptyState icon={KeyRoundIcon} title="尚未登记协助方密钥">
              请向协助方索取 SSH 公钥，在下方添加。
            </EmptyState>
          ) : helpers && !visible.length ? (
            <NoMatches title="没有匹配的密钥" onReset={() => { setSelected("全部"); setQuery("") }} />
          ) : (
            helpers && (
              <Table aria-label="协助方密钥表格">
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead>名称</TableHead>
                    <TableHead>公钥指纹</TableHead>
                    <TableHead>状态</TableHead>
                    <TableHead>添加时间</TableHead>
                    <TableHead className="text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {visible.map((helper) => (
                    <TableRow key={helper.fingerprint}>
                      <TableCell label="名称" className="font-medium">
                        <span className="block max-w-[22ch] truncate max-xs:max-w-none max-xs:whitespace-normal" title={helper.name}>
                          {helper.name}
                        </span>
                      </TableCell>
                      <TableCell label="公钥指纹" span>
                        <Fingerprint value={helper.fingerprint} />
                      </TableCell>
                      <TableCell label="状态">
                        {helper.enabled ? (
                          <Badge tone="success" dot>
                            已启用
                          </Badge>
                        ) : (
                          <Badge tone="neutral" dot>
                            已停用
                          </Badge>
                        )}
                      </TableCell>
                      <TableCell label="添加时间" className="font-mono text-[12.5px] whitespace-nowrap text-muted-foreground tnum max-xs:whitespace-normal">
                        {formatTime(helper.added_at)}
                      </TableCell>
                      <TableCell label="操作" span className="text-right max-xs:text-left">
                        <div className="inline-flex gap-1.5">
                          <Button type="button" size="sm" variant="outline" disabled={busy || degraded} onClick={() => toggle(helper)}>
                            {helper.enabled ? "停用" : "启用"}
                          </Button>
                          <Button type="button" size="sm" variant="ghost-destructive" disabled={busy || degraded} onClick={() => remove(helper)}>
                            <Trash2Icon aria-hidden="true" />
                            删除
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )
          )}
        </div>
      </Card>

      <div className="mt-6 grid gap-6 min-[1060px]:grid-cols-2">
        <Card>
          <form onSubmit={addKey} className="flex h-full flex-col">
            <CardHeader>
              <div>
                <CardTitle>添加公钥</CardTitle>
                <CardDescription>支持 Ed25519 和 RSA（至少 3072 位）。只粘贴公钥，别填私钥。</CardDescription>
              </div>
            </CardHeader>
            <CardContent className="grid flex-1 content-start gap-4">
              <Field id="helper-name" label="名称">
                <Input
                  id="helper-name"
                  type="text"
                  autoComplete="off"
                  required
                  maxLength={128}
                  placeholder="小林的笔记本"
                  value={name}
                  onChange={(event) => setName(event.target.value)}
                />
              </Field>
              <Field id="helper-key" label="SSH 公钥（一行）">
                <Textarea
                  id="helper-key"
                  rows={4}
                  required
                  maxLength={16384}
                  spellCheck={false}
                  autoComplete="off"
                  placeholder="ssh-ed25519 AAAA… 备注"
                  className="resize-y font-mono text-[12.5px] leading-relaxed break-all"
                  value={publicKey}
                  onChange={(event) => setPublicKey(event.target.value)}
                />
              </Field>
            </CardContent>
            <CardFooter>
              <Button type="submit" disabled={adding || degraded}>
                <PlusIcon aria-hidden="true" />
                添加密钥
              </Button>
            </CardFooter>
          </form>
        </Card>

        <Card>
          <form onSubmit={saveSwitches} className="flex h-full flex-col">
            <CardHeader>
              <div>
                <CardTitle>访问设置</CardTitle>
                <CardDescription>这里的设置不会改变现有会话的授权。</CardDescription>
              </div>
            </CardHeader>
            <CardContent className="flex-1 divide-y divide-border">
              <SettingRow id="require-invitation" label="注册需要邀请" description="开启后，用户需要邀请才能发起共享。">
                <Switch
                  id="require-invitation"
                  aria-describedby="require-invitation-hint"
                  checked={requireInvitation}
                  onCheckedChange={setRequireInvitation}
                  disabled={!helpers}
                />
              </SettingRow>
              <SettingRow id="show-helpers" label="向用户展示协助方名单" description="用户会看到协助方的名称和公钥指纹。">
                <Switch id="show-helpers" aria-describedby="show-helpers-hint" checked={showHelpers} onCheckedChange={setShowHelpers} disabled={!helpers} />
              </SettingRow>
            </CardContent>
            <CardFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => {
                  resetSwitches(helpers)
                  notify("已取消修改。")
                }}
              >
                取消修改
              </Button>
              <Button type="submit" disabled={savingSwitches || degraded || !helpers}>
                保存访问设置
                {switchesDirty && <span className="sr-only">（有未保存的修改）</span>}
              </Button>
            </CardFooter>
          </form>
        </Card>
      </div>

      <Card className="mt-6 overflow-hidden">
        <CardHeader>
          <div>
            <CardTitle>密钥变更记录</CardTitle>
            <CardDescription>仅保留最近 50 条。</CardDescription>
          </div>
        </CardHeader>
        <div className="border-t border-border">
          {helpers && helpers.key_changes.length === 0 ? (
            <EmptyState icon={HistoryIcon} title="暂无变更记录" />
          ) : (
            helpers && (
              <Table aria-label="密钥变更记录">
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead>时间</TableHead>
                    <TableHead>操作</TableHead>
                    <TableHead>公钥指纹</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {helpers.key_changes.map((change, index) => (
                    <TableRow key={`${change.time}-${change.fingerprint}-${index}`}>
                      <TableCell label="时间" className="xs:w-[200px] font-mono text-[12.5px] whitespace-nowrap text-muted-foreground tnum max-xs:whitespace-normal">
                        {formatTime(change.time)}
                      </TableCell>
                      <TableCell label="操作" className="xs:w-[120px]">
                        <Badge tone={change.action === "delete" ? "danger" : change.action === "disable" ? "warning" : change.action === "add" ? "success" : "neutral"}>
                          {actions[change.action] || "未知"}
                        </Badge>
                      </TableCell>
                      <TableCell label="公钥指纹" span>
                        <Fingerprint value={change.fingerprint} />
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )
          )}
        </div>
      </Card>
    </>
  )
}
