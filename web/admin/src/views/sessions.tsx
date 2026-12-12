import {
  ArrowDownToLineIcon,
  ArrowUpFromLineIcon,
  ChevronDownIcon,
  MonitorOffIcon,
  PauseIcon,
  PlayIcon,
  MonitorIcon,
  RefreshCwIcon,
  CheckIcon,
  KeyRoundIcon,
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
  stale: "未收到最新状态",
  paused: "已暂停更新",
  resumed: "正在更新…",
  error: "状态不可用",
}

const filters = ["全部", "需关注", "在线", "断开", "通道未知"] as const
type SessionFilter = (typeof filters)[number]

function systemName(os: string) {
  switch (os) {
    case "darwin": return "macOS"
    case "windows": return "Windows"
    case "linux": return "Linux"
    default: return os || "未知系统"
  }
}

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
    <div className="min-w-0 even:border-l max-nav:even:pl-4 nav:border-l nav:px-4 nav:first:border-0 min-[1120px]:px-6">
      <p className="flex items-center gap-2 text-[13px] text-muted-foreground">
        <Icon aria-hidden="true" className={cn("size-4", tone)} />
        {label}
      </p>
      <p className={cn("mt-1.5 text-[25px] leading-tight font-semibold tracking-tight tnum min-[1024px]:text-[30px]")}
        title={title} aria-label={title ? `${label} ${title}` : undefined}>
        {number}{unit && <span className="ml-1 text-sm font-normal tracking-normal text-muted-foreground"> {unit}</span>}
      </p>
    </div>
  )
}

function Traffic({ direction, bytes, total }: { direction: "RX" | "TX"; bytes: bigint; total: bigint }) {
  const percent = total ? Number((bytes * 10000n) / total) / 100 : 0
  return (
    <span className="flex items-center gap-2.5 font-mono text-xs whitespace-nowrap tnum">
      <span className={direction === "RX" ? "text-receive" : "text-primary"}>{direction}</span>
      <svg aria-hidden="true" width="92" height="4" className="hidden min-[1100px]:block">
        <rect width="100%" height="4" rx="2" className="fill-accent" />
        <rect width={percent + "%"} height="4" rx="2" className={direction === "RX" ? "fill-receive" : "fill-primary"} />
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
    !needle || [row.display_id, row.os, systemName(row.os), row.arch, row.version].some((text) => text.toLowerCase().includes(needle))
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
          <span className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px] text-muted-foreground">
            <span className={cn("flex items-center gap-2", state.status === "live" && "text-primary", (paused || state.status === "stale") && "text-waiting", failed && "text-destructive")}>
              <span aria-hidden="true" className="size-1.5 rounded-full bg-current" />
              {statusText[state.status]}
            </span>
            {state.updatedAt && <span className="tnum"><span className="sr-only">上次更新 </span>{state.updatedAt}</span>}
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

      <section aria-label="全部会话汇总" className="grid grid-cols-2 gap-y-3 border-t pt-4 nav:grid-cols-4 nav:pt-7">
        <Stat icon={MonitorIcon} label="当前在线" value={known ? String(totals.active) : "—"} tone="text-primary" />
        <Stat icon={WaypointsIcon} label="中继流" value={known ? String(totals.streams) : "—"} />
        <Stat icon={ArrowDownToLineIcon} label="累计下载" value={known ? formatBytes(totals.rx) : "—"}
          title={known ? exactBytes(totals.rx) : undefined} tone="text-receive" />
        <Stat icon={ArrowUpFromLineIcon} label="累计上传" value={known ? formatBytes(totals.tx) : "—"}
          title={known ? exactBytes(totals.tx) : undefined} tone="text-primary" />
      </section>

      <Card className="mt-5 overflow-hidden nav:mt-8">
        <ListFilters
          label="搜索编号、系统、架构或版本"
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
          rows.length > 0 && selected === "需关注" && !needle ? (
            <EmptyState icon={CheckIcon} title="暂无需要关注的会话">
              {state.status === "live" ? "所有会话都在线，通道数已更新。" : "当前显示上次更新的结果。"}
            </EmptyState>
          ) : rows.length || needle || selected !== "全部" ? (
            <NoMatches title="没找到匹配的会话" onReset={() => { setFilter(""); setSelected("全部") }} />
          ) : (
            <EmptyState icon={MonitorOffIcon} title="当前没有协助会话">
              {paused ? "继续更新后查看新会话。" : "有人开始共享终端时，列表会自动更新。"}
            </EmptyState>
          )
        ) : (
          <Table className="session-table" aria-label="协助会话状态表格">
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>编号与系统</TableHead>
                <TableHead>状态</TableHead>
                <TableHead className="text-right">通道数</TableHead>
                <TableHead className="text-right">中继流</TableHead>
                <TableHead className="text-right">累计流量</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {visible.map((row) => {
                const exact = `RX ${row.rx_bytes} B / TX ${row.tx_bytes} B`
                return (
                  <TableRow key={row.display_id}>
                    <TableCell label="编号与系统" span className="wrap-anywhere">
                      <span className="block font-mono text-[13px] font-medium tracking-tight">{row.display_id}</span>
                      <span className="mt-1 block text-[13px] text-muted-foreground">
                        {`${systemName(row.os)} · ${row.arch || "未知架构"} · ${row.version || "未知版本"}`}
                      </span>
                    </TableCell>
                    <TableCell label="状态">
                      {row.state === "active" ? <Badge tone="success" dot>在线</Badge> : <Badge tone="danger" dot>断开</Badge>}
                    </TableCell>
                    <TableCell label="通道数" className="text-right max-xs:text-left">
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
        <div className="flex flex-wrap items-center justify-between gap-x-4 border-t px-4 text-[13px] text-muted-foreground min-[1120px]:px-6">
          <span className="py-3 tnum">
            {known && (visible.length === rows.length ? `共 ${rows.length} 个会话` : `显示 ${visible.length} 个，共 ${rows.length} 个`)}
            {known && state.status !== "live" && "（上次更新）"}
          </span>
          <button type="button" aria-expanded={explained} onClick={() => setExplained(!explained)}
            className="focus-ring flex cursor-pointer items-center gap-1.5 py-3 hover:text-primary">
            指标说明
            <ChevronDownIcon aria-hidden="true" className={cn("size-4 transition-transform", explained && "rotate-180")} />
          </button>
          {explained && (
            <div className="w-full space-y-2 border-t py-4 leading-relaxed">
              <p>“需关注”包括已断开的会话，以及在线但通道数未知的会话。暂停更新时，按上一次收到的状态筛选。</p>
              <p>系统、架构、版本和通道数由被协助的电脑上报。超过 4 秒没收到更新、暂停更新或连接断开时，通道数显示为“未知”。</p>
              <p>下载（RX）和上传（TX）以被协助的电脑为准。中继只统计本次协助传输的加密数据，不包括电脑上的其他流量。顶部数字始终统计全部会话。<span className="hidden min-[1100px]:inline">色条表示这条会话占总下载量或总上传量的比例。</span></p>
            </div>
          )}
        </div>
      </Card>

      <section className="mt-5 flex flex-wrap items-start justify-between gap-x-5 gap-y-3 text-[13px] text-muted-foreground">
        <details className="group min-w-0 flex-1 basis-64">
          <summary className="focus-ring flex w-fit cursor-pointer list-none items-center gap-2 rounded-sm py-1 hover:text-primary [&::-webkit-details-marker]:hidden">
            <ShieldCheckIcon aria-hidden="true" className="size-4" />
            会话与隐私
            <ChevronDownIcon aria-hidden="true" className="size-3.5 transition-transform group-open:rotate-180" />
          </summary>
          <div className="mt-2 space-y-1 leading-relaxed">
            <p>会话没有时限，也不需要定期重新授权。</p>
            <p>平台不保存访问日志和会话历史，重启后列表会清空。</p>
            <p>连接信息由用户私下发送，后台无法查看。</p>
          </div>
        </details>
        <dl className="flex flex-wrap items-center gap-x-2 py-1">
          <dt className="flex items-center gap-2"><KeyRoundIcon aria-hidden="true" className="size-4" />协助方密钥上次变更</dt>
          <dd className="text-foreground tnum">{lastChange}</dd>
        </dl>
      </section>
    </>
  )
}
