import {
  ArrowDownToLineIcon,
  ArrowUpFromLineIcon,
  InfoIcon,
  MonitorOffIcon,
  PauseIcon,
  PlayIcon,
  RadioIcon,
  RefreshCwIcon,
  SearchIcon,
  SearchXIcon,
  WaypointsIcon,
  type LucideIcon,
} from "lucide-react"
import { useCallback, useEffect, useMemo, useRef, useState, type Dispatch, type SetStateAction } from "react"

import { useApp } from "@/app/context"
import { EmptyState } from "@/components/app/empty-state"
import { PageHeader } from "@/components/app/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { errorMessage, isAbort } from "@/lib/api"
import { exactBytes, formatBytes, formatTime, parseBytes } from "@/lib/format"
import type { HelpersView, SessionRow } from "@/lib/types"
import { cn } from "@/lib/utils"

export type UpdateStatus = "loading" | "live" | "stale" | "paused" | "resumed" | "error"

export interface SessionsState {
  /** null until the first status arrives. */
  rows: SessionRow[] | null
  status: UpdateStatus
}

export const initialSessions: SessionsState = { rows: null, status: "loading" }

// P09 update-state copy.
const statusText: Record<UpdateStatus, string> = {
  loading: "正在加载",
  live: "每 2 秒更新 · 中继当前状态",
  stale: "状态未更新 · 通道未知",
  paused: "更新已暂停 · 缓存状态，通道未知",
  resumed: "正在更新",
  error: "状态不可用",
}

const statusTone: Record<UpdateStatus, "success" | "warning" | "neutral"> = {
  loading: "neutral",
  live: "success",
  stale: "warning",
  paused: "warning",
  resumed: "neutral",
  error: "neutral",
}

function markStale(rows: SessionRow[] | null): SessionRow[] | null {
  return rows && rows.map((row) => ({ ...row, target_channels: null, status_stale: true }))
}

function StatusPill({ status }: { status: UpdateStatus }) {
  const tone = statusTone[status]
  return (
    <span
      className={cn(
        "inline-flex h-8 items-center gap-2 rounded-[6px] border px-3 text-[12.5px] font-medium whitespace-nowrap",
        tone === "success" && "border-[#cfe0d3] bg-[#ecf4ee] text-sidebar-accent-foreground",
        tone === "warning" && "border-[#e8dcb8] bg-waiting-soft text-waiting",
        tone === "neutral" && "border-border bg-muted text-muted-foreground"
      )}
    >
      <span aria-hidden="true" className="relative flex size-2">
        {status === "live" && <span className="absolute inset-0 animate-ping rounded-full bg-primary/50 [animation-duration:2s]" />}
        <span
          className={cn(
            "relative size-2 rounded-full",
            tone === "success" && "bg-primary",
            tone === "warning" && "bg-waiting",
            tone === "neutral" && "bg-[#9aa79f]"
          )}
        />
      </span>
      {statusText[status]}
    </span>
  )
}

function Stat({
  icon: Icon,
  label,
  value,
  hint,
  title,
}: {
  icon: LucideIcon
  label: string
  value: string
  hint: string
  title?: string
}) {
  return (
    <div className="min-w-0 rounded-[8px] border border-border bg-card px-4 pt-3.5 pb-3.5">
      <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
        <Icon aria-hidden="true" className="size-3.5" />
        {label}
      </p>
      <p className="mt-1.5 truncate font-mono text-[22px] leading-tight font-medium tracking-[-0.02em] tnum" title={title} aria-label={title ? `${label} ${title}` : undefined}>
        {value}
      </p>
      <p className="mt-1 truncate text-xs text-muted-foreground">{hint}</p>
    </div>
  )
}

export function SessionsPage({
  paused,
  setPaused,
  state,
  setState,
}: {
  paused: boolean
  setPaused: (value: boolean) => void
  state: SessionsState
  setState: Dispatch<SetStateAction<SessionsState>>
}) {
  const { client, notify } = useApp()
  const [filter, setFilter] = useState("")
  const [helpers, setHelpers] = useState<HelpersView | null>(null)
  const [helpersUnknown, setHelpersUnknown] = useState(false)

  const pausedRef = useRef(paused)
  const polling = useRef(false)
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  const staleTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  const mounted = useRef(false)
  const pollRef = useRef<() => Promise<void>>(async () => {})

  const poll = useCallback(async () => {
    if (!client.signedIn || !mounted.current || pausedRef.current || polling.current || document.hidden) return
    const current = client.generation
    polling.current = true
    try {
      const data = await client.request<SessionRow[]>("/api/session-status")
      if (current !== client.generation) return
      setState({ rows: data, status: "live" })
      clearTimeout(staleTimer.current)
      // No status for 4 s: channels become 未知.
      staleTimer.current = setTimeout(() => {
        if (current === client.generation) setState((s) => ({ rows: markStale(s.rows), status: "stale" }))
      }, 4000)
    } catch (error) {
      if (current !== client.generation || isAbort(error)) return
      clearTimeout(staleTimer.current)
      setState({ rows: [], status: "error" })
      notify.error(errorMessage(error))
    } finally {
      if (current === client.generation) {
        polling.current = false
        if (client.signedIn && mounted.current && !pausedRef.current && !document.hidden) {
          timer.current = setTimeout(() => void pollRef.current(), 2000)
        }
      }
    }
  }, [client, notify, setState])
  pollRef.current = poll

  useEffect(() => {
    mounted.current = true
    const stopHook = client.onStop(() => {
      clearTimeout(timer.current)
      clearTimeout(staleTimer.current)
      timer.current = undefined
      staleTimer.current = undefined
      polling.current = false
    })
    const resumeHook = client.onResume(() => void pollRef.current())
    void pollRef.current()
    const current = client.generation
    client
      .request<HelpersView>("/api/helpers")
      .then((data) => {
        if (current === client.generation) setHelpers(data)
      })
      .catch(() => {
        if (client.signedIn) setHelpersUnknown(true)
      })
    return () => {
      mounted.current = false
      stopHook()
      resumeHook()
      clearTimeout(timer.current)
      clearTimeout(staleTimer.current)
      polling.current = false
    }
  }, [client])

  function refresh() {
    clearTimeout(timer.current)
    void poll()
  }

  function togglePause() {
    const next = !pausedRef.current
    pausedRef.current = next
    setPaused(next)
    client.stop()
    if (next) {
      setState((s) => ({ rows: markStale(s.rows), status: "paused" }))
    } else {
      setState((s) => ({ ...s, status: "resumed" }))
      void poll()
    }
  }

  const rows = state.rows
  const failed = state.status === "error"
  const visible = useMemo(() => {
    const needle = filter.toLowerCase()
    return (rows ?? []).filter((row) => [row.display_id, row.os, row.arch].some((text) => text.toLowerCase().includes(needle)))
  }, [rows, filter])

  const totals = useMemo(() => {
    let rx = 0n
    let tx = 0n
    let streams = 0
    for (const row of rows ?? []) {
      rx += parseBytes(row.rx_bytes)
      tx += parseBytes(row.tx_bytes)
      streams += row.relay_streams
    }
    return { rx, tx, streams }
  }, [rows])

  const known = rows !== null && !failed
  const activeCount = known ? String(rows.filter((row) => row.state === "active").length) : "—"
  const lastChange = helpers?.last_key_change ? formatTime(helpers.last_key_change) : helpers ? "尚无变更" : helpersUnknown ? "未知" : "—"

  return (
    <>
      <PageHeader
        title="在线协助"
        description="查看当前协助状态。连接信息由用户私下分享。"
        actions={
          <>
            <Button type="button" variant="outline" onClick={togglePause} aria-pressed={paused}>
              {paused ? <PlayIcon aria-hidden="true" /> : <PauseIcon aria-hidden="true" />}
              {paused ? "继续更新" : "暂停更新"}
            </Button>
            <Button type="button" variant="outline" onClick={refresh}>
              <RefreshCwIcon aria-hidden="true" />
              刷新状态
            </Button>
          </>
        }
      />

      <div className="grid grid-cols-2 gap-3 nav:grid-cols-4">
        <Stat icon={RadioIcon} label="当前在线" value={activeCount} hint={`共 ${known ? rows.length : "—"} 个协助会话`} />
        <Stat icon={WaypointsIcon} label="中继流" value={known ? String(totals.streams) : "—"} hint="当前打开的中继流" />
        <Stat
          icon={ArrowDownToLineIcon}
          label="累计 RX"
          value={known ? formatBytes(totals.rx) : "—"}
          hint="目标下载 · 内层加密载荷"
          title={known ? exactBytes(totals.rx) : undefined}
        />
        <Stat
          icon={ArrowUpFromLineIcon}
          label="累计 TX"
          value={known ? formatBytes(totals.tx) : "—"}
          hint="目标上传 · 内层加密载荷"
          title={known ? exactBytes(totals.tx) : undefined}
        />
      </div>

      <Card className="mt-6 overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3">
          <StatusPill status={state.status} />
          <div className="relative w-full xs:w-72">
            <label htmlFor="search" className="sr-only">
              筛选系统或展示编号
            </label>
            <SearchIcon aria-hidden="true" className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              id="search"
              type="search"
              autoComplete="off"
              maxLength={64}
              placeholder="筛选系统或展示编号"
              className="pl-9"
              value={filter}
              onChange={(event) => setFilter(event.target.value)}
            />
          </div>
        </div>

        {rows === null ? (
          <p className="px-4 py-10 text-center text-[13px] text-muted-foreground">正在加载协助状态…</p>
        ) : failed ? (
          <EmptyState icon={MonitorOffIcon} title="状态不可用">
            暂时无法读取中继状态，稍后会自动重试。
          </EmptyState>
        ) : visible.length === 0 ? (
          rows.length ? (
            <EmptyState icon={SearchXIcon} title="没有匹配的协助会话">
              换一个系统名称或展示编号再试。
            </EmptyState>
          ) : (
            <EmptyState icon={MonitorOffIcon} title="当前没有协助会话">
              新协助上线后会自动出现在这里。
            </EmptyState>
          )
        ) : (
          <Table aria-label="协助会话状态表格">
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>展示编号 / 目标自报系统</TableHead>
                <TableHead>状态</TableHead>
                <TableHead className="text-right">目标自报通道</TableHead>
                <TableHead className="text-right">中继流</TableHead>
                <TableHead className="text-right">中继观测累计字节</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {visible.map((row) => {
                const rx = parseBytes(row.rx_bytes)
                const tx = parseBytes(row.tx_bytes)
                const exact = `RX ${row.rx_bytes} B / TX ${row.tx_bytes} B`
                const channelsUnknown = row.target_channels === null || row.status_stale
                return (
                  <TableRow key={row.display_id}>
                    <TableCell label="展示编号 / 目标自报系统" span>
                      <span className="block font-mono text-[13px] font-medium">{row.display_id}</span>
                      <span className="mt-0.5 block text-xs text-muted-foreground">
                        {`${row.os || "未知系统"} / ${row.arch || "未知架构"} · ${row.version || "未知版本"}`}
                      </span>
                    </TableCell>
                    <TableCell label="状态">
                      {row.state === "active" ? (
                        <Badge tone="success" dot>
                          在线
                        </Badge>
                      ) : (
                        <Badge tone="neutral" dot>
                          断开
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell label="目标自报通道" className="text-right max-xs:text-left">
                      {channelsUnknown ? (
                        <span className="text-waiting">未知</span>
                      ) : (
                        <span className="font-mono tnum">{row.target_channels}</span>
                      )}
                    </TableCell>
                    <TableCell label="中继流" className="text-right font-mono tnum max-xs:text-left">
                      {row.relay_streams}
                    </TableCell>
                    <TableCell label="中继观测累计字节" className="text-right max-xs:text-left">
                      <span className="inline-flex flex-col items-end gap-0.5 font-mono text-[12.5px] whitespace-nowrap tnum max-xs:items-start" title={exact} aria-label={exact}>
                        <span>
                          <span className="text-muted-foreground">RX</span> {formatBytes(rx)}
                        </span>
                        <span>
                          <span className="text-muted-foreground">TX</span> {formatBytes(tx)}
                        </span>
                      </span>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        )}
      </Card>

      <p className="mt-3 flex gap-2 text-xs leading-relaxed text-muted-foreground">
        <InfoIcon aria-hidden="true" className="mt-0.5 size-3.5 shrink-0" />
        <span>
          版本、系统和通道由已认证目标自报。超过 4 秒未收到状态时，通道显示未知。字节仅统计本次协助的内层加密 DATA 载荷，RX 为目标下载，TX 为目标上传，不含整机流量。
        </span>
      </p>

      <Card className="mt-6">
        <CardHeader className="pb-3">
          <CardTitle>当前运行策略</CardTitle>
        </CardHeader>
        <dl className="grid grid-cols-1 border-t border-border xs:grid-cols-2 nav:grid-cols-4">
          {[
            ["会话时限", "不设时限"],
            ["定期重新授权", "关闭"],
            ["访问和会话日志", "不记录"],
            ["最近一次协助方密钥变更", lastChange],
          ].map(([term, detail], index) => (
            <div
              key={term}
              className={cn(
                "px-5 py-4",
                index > 0 && "border-t border-border xs:border-t-0",
                index % 2 === 1 && "xs:border-l",
                index >= 2 && "xs:border-t nav:border-t-0",
                index === 2 && "nav:border-l"
              )}
            >
              <dt className="text-xs text-muted-foreground">{term}</dt>
              <dd className={cn("mt-1 text-sm font-medium", index === 3 && "font-mono text-[13px] tnum")}>{detail}</dd>
            </div>
          ))}
        </dl>
      </Card>
    </>
  )
}
