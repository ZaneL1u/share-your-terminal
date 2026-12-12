import {
  ArrowDownToLineIcon,
  ArrowUpFromLineIcon,
  ChevronDownIcon,
  InfoIcon,
  MonitorOffIcon,
  PauseIcon,
  PlayIcon,
  RadioIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  WaypointsIcon,
  type LucideIcon,
} from "lucide-react"
import { useCallback, useEffect, useMemo, useRef, useState, type Dispatch, type SetStateAction } from "react"

import { useApp } from "@/app/context"
import { EmptyState } from "@/components/app/empty-state"
import { ListFilters, NoMatches } from "@/components/app/list-filters"
import { PageHeader } from "@/components/app/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { errorMessage, isAbort } from "@/lib/api"
import { exactBytes, formatBytes, formatTime, parseBytes } from "@/lib/format"
import type { HelpersView, SessionRow } from "@/lib/types"
import { cn } from "@/lib/utils"

export type UpdateStatus = "loading" | "live" | "stale" | "paused" | "resumed" | "error"

export interface SessionsState {
  /** Last successful snapshot, cleared on failure. */
  rows: SessionRow[] | null
  status: UpdateStatus
  updatedAt?: string
}

export const initialSessions: SessionsState = { rows: null, status: "loading" }

const statusText: Record<UpdateStatus, string> = {
  loading: "正在加载",
  live: "每 2 秒更新",
  stale: "状态未更新，通道未知",
  paused: "已暂停 · 缓存通道未知",
  resumed: "正在更新",
  error: "状态不可用",
}

const filters = ["全部", "需关注", "在线", "断开", "通道未知"] as const
type SessionFilter = (typeof filters)[number]

function channelsUnknown(row: SessionRow) {
  return row.state !== "active" || row.target_channels === null || row.status_stale
}

// Filters use the last server snapshot. Hiding old channel counts during a
// pause must not move healthy sessions into the attention filter.
function matches(row: SessionRow, selected: SessionFilter) {
  switch (selected) {
    case "全部": return true
    case "需关注": return channelsUnknown(row)
    case "在线": return row.state === "active"
    case "断开": return row.state !== "active"
    case "通道未知": return row.state === "active" && channelsUnknown(row)
  }
}

function Stat({ icon: Icon, label, value, title, tone }: {
  icon: LucideIcon
  label: string
  value: string
  title?: string
  tone?: string
}) {
  const [number, unit] = value.split(" ")
  return (
    <div className="min-w-0 px-4 even:border-l min-[1024px]:px-6 nav:border-l nav:first:border-0">
      <p className="flex items-center gap-2 text-[13px] text-muted-foreground">
        <Icon aria-hidden="true" className={cn("size-4", tone)} />
        {label}
      </p>
      <p className={cn("mt-1 font-mono text-[22px] leading-tight font-semibold tracking-tight tnum min-[1024px]:text-[28px]", tone)}
        title={title} aria-label={title ? `${label} ${title}` : undefined}>
        {number}{unit && <span className="text-sm font-medium tracking-normal"> {unit}</span>}
      </p>
    </div>
  )
}

function Traffic({ direction, bytes, total }: { direction: "RX" | "TX"; bytes: bigint; total: bigint }) {
  const percent = total ? Number((bytes * 10000n) / total) / 100 : 0
  return (
    <span className="flex items-center gap-2 font-mono text-[13px] whitespace-nowrap tnum">
      <span className={direction === "RX" ? "text-receive" : "text-primary"}>{direction}</span>
      <svg aria-hidden="true" width="88" height="5" className="hidden min-[1100px]:block">
        <rect width="100%" height="5" rx="2" className="fill-accent" />
        <rect width={percent + "%"} height="5" rx="2" className={direction === "RX" ? "fill-receive" : "fill-primary"} />
      </svg>
      <span className="w-[9ch] text-right">{formatBytes(bytes)}</span>
    </span>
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
  const [selected, setSelected] = useState<SessionFilter>("全部")
  const [explained, setExplained] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const [filter, setFilter] = useState("")
  const [lastChange, setLastChange] = useState("—")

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
      setState({ rows: data, status: "live", updatedAt: new Date().toLocaleTimeString("zh-CN", { hour12: false }) })
      clearTimeout(staleTimer.current)
      // No status for 4 s: channels become 未知.
      staleTimer.current = setTimeout(() => {
        if (current === client.generation) setState((s) => ({ ...s, status: "stale" }))
      }, 4000)
    } catch (error) {
      if (current !== client.generation || isAbort(error)) return
      clearTimeout(staleTimer.current)
      setState((s) => ({ ...s, rows: null, status: "error" }))
      notify.error(errorMessage(error))
    } finally {
      if (current === client.generation) {
        setRefreshing(false)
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
      setRefreshing(false)
      setState((s) => s.status === "live" ? { ...s, status: "stale" } : s)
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
        if (current === client.generation) setLastChange(data.last_key_change ? formatTime(data.last_key_change) : "尚无变更")
      })
      .catch(() => {
        if (mounted.current && client.signedIn) setLastChange("未知")
      })
    return () => {
      mounted.current = false
      stopHook()
      resumeHook()
      clearTimeout(timer.current)
      clearTimeout(staleTimer.current)
      polling.current = false
    }
  }, [client, setState])

  function refresh() {
    clearTimeout(timer.current)
    setRefreshing(true)
    void poll()
  }

  function togglePause() {
    const next = !pausedRef.current
    pausedRef.current = next
    setPaused(next)
    client.stop()
    if (next) {
      setState((s) => ({ ...s, status: "paused" }))
    } else {
      setState((s) => ({ ...s, status: "resumed" }))
      void poll()
    }
  }

  const rows = state.rows
  const failed = state.status === "error"
  const known = rows !== null
  const needle = filter.trim().toLowerCase()
  const searched = useMemo(() => (rows ?? []).filter((row) =>
    !needle || [row.display_id, row.os, row.arch, row.version].some((text) => text.toLowerCase().includes(needle))
  ), [rows, needle])
  const visible = searched.filter((row) => matches(row, selected))
  const options = filters.map((value) => ({
    value, count: known ? searched.filter((row) => matches(row, value)).length : null,
  }))

  const totals = useMemo(() => {
    let rx = 0n
    let tx = 0n
    let streams = 0
    let active = 0
    for (const row of rows ?? []) {
      rx += parseBytes(row.rx_bytes)
      tx += parseBytes(row.tx_bytes)
      streams += row.relay_streams
      if (row.state === "active") active++
    }
    return { rx, tx, streams, active }
  }, [rows])

  return (
    <>
      <PageHeader
        title="在线协助"
        compact
        description={
          <span className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px]">
            <span className={cn("flex items-center gap-2", state.status === "live" && "text-primary", (paused || state.status === "stale") && "text-waiting", failed && "text-destructive")}>
              <span aria-hidden="true" className="size-2 rounded-full bg-current" />
              {statusText[state.status]}
            </span>
            {state.updatedAt && <span className="tnum"><span className="max-xs:sr-only">上次更新 </span>{state.updatedAt}</span>}
          </span>
        }
        actions={
          <>
            <Button type="button" variant={paused ? "default" : "outline"} className="max-xs:size-10 max-xs:px-0" title={paused ? "继续更新" : "暂停更新"} onClick={togglePause} aria-pressed={paused}>
              {paused ? <PlayIcon aria-hidden="true" /> : <PauseIcon aria-hidden="true" />}
              <span className="max-xs:sr-only">{paused ? "继续更新" : "暂停更新"}</span>
            </Button>
            <Button type="button" variant="outline" className="max-xs:size-10 max-xs:px-0" title="刷新状态" onClick={refresh} disabled={paused || refreshing}>
              <RefreshCwIcon aria-hidden="true" className={cn(refreshing && "animate-spin")} />
              <span className="max-xs:sr-only">刷新状态</span>
            </Button>
          </>
        }
      />

      <section aria-label="全部会话汇总" className="grid grid-cols-2 gap-y-3 rounded-xl border bg-card py-3 nav:grid-cols-4 nav:py-5">
        <Stat icon={RadioIcon} label="当前在线" value={known ? String(totals.active) : "—"} tone="text-primary" />
        <Stat icon={WaypointsIcon} label="中继流" value={known ? String(totals.streams) : "—"} />
        <Stat icon={ArrowDownToLineIcon} label="累计下载 RX" value={known ? formatBytes(totals.rx) : "—"}
          title={known ? exactBytes(totals.rx) : undefined} tone="text-receive" />
        <Stat icon={ArrowUpFromLineIcon} label="累计上传 TX" value={known ? formatBytes(totals.tx) : "—"}
          title={known ? exactBytes(totals.tx) : undefined} tone="text-primary" />
      </section>

      <Card className="mt-4 overflow-hidden xs:mt-5">
        <ListFilters
          label="筛选系统或展示编号"
          placeholder="搜索展示编号、系统、架构或版本"
          options={options}
          highlight="需关注"
          selected={selected}
          onSelect={setSelected}
          query={filter}
          onQuery={setFilter}
        />
        {failed ? (
          <EmptyState icon={MonitorOffIcon} title="状态不可用">
            暂时无法读取中继状态，稍后会自动重试。
          </EmptyState>
        ) : rows === null ? (
          <p className="px-4 py-10 text-center text-sm text-muted-foreground">{paused ? "继续更新后查看会话。" : "正在加载协助状态…"}</p>
        ) : visible.length === 0 ? (
          selected === "需关注" && !needle ? (
            <EmptyState icon={ShieldCheckIcon} title="没有需要关注的会话">
              {state.status === "live" ? "没有断开或在线但通道未知的会话。" : "当前显示上次更新的结果。"}
            </EmptyState>
          ) : rows.length || needle || selected !== "全部" ? (
            <NoMatches title="没有匹配的协助会话" onReset={() => { setFilter(""); setSelected("全部") }} />
          ) : (
            <EmptyState icon={MonitorOffIcon} title="当前没有协助会话">
              {paused ? "继续更新后查看新会话。" : "新协助上线后会自动出现在这里。"}
            </EmptyState>
          )
        ) : (
          <Table className="session-table" aria-label="协助会话状态表格">
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>展示编号 / 系统</TableHead>
                <TableHead>状态</TableHead>
                <TableHead className="text-right">目标通道</TableHead>
                <TableHead className="text-right">中继流</TableHead>
                <TableHead className="text-right">累计流量</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {visible.map((row) => {
                const exact = `RX ${row.rx_bytes} B / TX ${row.tx_bytes} B`
                return (
                  <TableRow key={row.display_id}>
                    <TableCell label="展示编号 / 系统" span className="wrap-anywhere">
                      <span className="block font-mono text-[13px] font-semibold">{row.display_id}</span>
                      <span className="mt-1 block text-[13px] text-muted-foreground">
                        {`${row.os || "未知系统"} / ${row.arch || "未知架构"} · ${row.version || "未知版本"}`}
                      </span>
                    </TableCell>
                    <TableCell label="状态">
                      {row.state === "active" ? <Badge tone="success" dot>在线</Badge> : <Badge tone="danger" dot>断开</Badge>}
                    </TableCell>
                    <TableCell label="目标通道" className="text-right max-xs:text-left">
                      {state.status !== "live" || channelsUnknown(row) ? (
                        <span className={matches(row, "通道未知") ? "font-medium text-waiting" : "text-muted-foreground"}>未知</span>
                      ) : (
                        <span className="font-mono text-sm tnum">{row.target_channels}</span>
                      )}
                    </TableCell>
                    <TableCell label="中继流" className="text-right font-mono text-sm tnum max-xs:text-left">
                      {row.relay_streams}
                    </TableCell>
                    <TableCell label="累计流量" span className="text-right max-xs:text-left">
                      <span className="inline-flex flex-col gap-1 max-xs:w-full max-xs:flex-row max-xs:justify-between" title={exact} aria-label={exact}>
                        <Traffic direction="RX" bytes={parseBytes(row.rx_bytes)} total={totals.rx} />
                        <Traffic direction="TX" bytes={parseBytes(row.tx_bytes)} total={totals.tx} />
                      </span>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        )}
        <div className="flex flex-wrap items-center justify-between gap-x-4 border-t px-4 text-[13px] text-muted-foreground min-[1120px]:px-5">
          <span className="py-3 tnum">
            {known ? `显示 ${visible.length} / ${rows.length} 个会话` : "暂无统计"}
            {known && (state.status !== "live" ? " · 按上次状态筛选" :
              selected === "需关注" ? " · 断开或在线但通道未知" :
              selected === "通道未知" ? " · 仅统计在线会话" : " · 汇总含全部会话")}
          </span>
          <button type="button" aria-expanded={explained} onClick={() => setExplained(!explained)}
            className="focus-ring flex cursor-pointer items-center gap-1.5 py-3 hover:text-primary">
            <InfoIcon aria-hidden="true" className="size-4" />
            指标说明
            <ChevronDownIcon aria-hidden="true" className={cn("size-4 transition-transform", explained && "rotate-180")} />
          </button>
          {explained && (
            <div className="w-full space-y-1 border-t py-4 leading-relaxed">
              <p>“需关注”包括已断开的会话，以及仍在线但通道未知的会话。暂停或更新中断时按上次状态筛选。顶部汇总不受筛选影响。</p>
              <p>系统、架构、版本和通道由已认证目标自报。断开、暂停或超过 4 秒未收到状态时，通道显示未知。在线会话也可能暂时没有通道数据。</p>
              <p>RX 为目标下载，TX 为目标上传。中继只统计协助通道的内层加密 DATA 载荷，不含整机流量。<span className="hidden min-[1100px]:inline">色条表示该会话占全部会话同方向累计流量的比例。</span></p>
            </div>
          )}
        </div>
      </Card>

      <section className="mt-7">
        <h2 className="flex items-center gap-2 text-[15px] font-semibold"><ShieldCheckIcon aria-hidden="true" className="size-[18px] text-primary" />当前运行策略</h2>
        <dl className="mt-3 grid grid-cols-2 gap-4 border-t pt-4 min-[940px]:grid-cols-4">
          {[
            ["会话时限", "不设时限"],
            ["定期重新授权", "关闭"],
            ["访问和会话日志", "不记录"],
            ["最近一次协助方密钥变更", lastChange],
          ].map(([term, detail]) => (
            <div key={term}>
              <dt className="text-[13px] text-balance text-muted-foreground">{term}</dt>
              <dd className="mt-1 text-sm font-medium tnum">{detail}</dd>
            </div>
          ))}
        </dl>
      </section>
    </>
  )
}
