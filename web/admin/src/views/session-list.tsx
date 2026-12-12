import { ArrowDownWideNarrowIcon, ChevronRightIcon, CircleAlertIcon } from "lucide-react"
import { useId, useState } from "react"

import { Badge } from "@/components/ui/badge"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { formatBytes, parseBytes } from "@/lib/format"
import type { SessionRow } from "@/lib/types"
import { cn } from "@/lib/utils"
import type { UpdateStatus } from "@/views/sessions"

export function systemName(os: string) {
  switch (os) {
    case "darwin": return "macOS"
    case "windows": return "Windows"
    case "linux": return "Linux"
    default: return os || "未知系统"
  }
}

export function channelsUnknown(row: SessionRow) {
  return row.state !== "active" || row.target_channels === null || row.status_stale
}

const orders = [
  { value: "id", label: "按编号" },
  { value: "attention", label: "需关注优先" },
  { value: "rx_bytes", label: "下载量优先" },
  { value: "tx_bytes", label: "上传量优先" },
] as const

export type SessionOrder = (typeof orders)[number]["value"]

export function SessionSort({ value, onChange }: { value: SessionOrder; onChange: (order: SessionOrder) => void }) {
  return (
    <Select items={orders} value={value} onValueChange={(next) => { if (next) onChange(next) }}>
      <SelectTrigger aria-label="会话排序" className={cn("w-auto shrink-0 rounded-lg px-2.5 text-[13px]", value !== "id" && "border-primary/40 bg-accent text-primary")}>
        <ArrowDownWideNarrowIcon aria-hidden="true" className={cn("size-4 text-muted-foreground", value !== "id" && "max-xs:hidden")} />
        <SelectValue className={cn("max-xs:text-xs", value === "id" && "max-xs:sr-only")} />
      </SelectTrigger>
      <SelectContent>
        {orders.map(({ value, label }) => <SelectItem key={value} value={value}>{label}</SelectItem>)}
      </SelectContent>
    </Select>
  )
}

// Stable, deterministic tie-breaks prevent movement on identical polls.
export function compareSessions(a: SessionRow, b: SessionRow, order: SessionOrder) {
  if (order === "attention") {
    const priority = Number(channelsUnknown(b)) - Number(channelsUnknown(a))
    if (priority) return priority
  } else if (order !== "id") {
    const diff = parseBytes(b[order]) - parseBytes(a[order])
    if (diff !== 0n) return diff > 0n ? 1 : -1
  }
  return a.display_id.localeCompare(b.display_id)
}

function channelNote(row: SessionRow, status: UpdateStatus) {
  if (status === "paused") return "更新已暂停。继续更新后可查看最新通道数。"
  if (status !== "live") return "尚未收到最新状态，暂时无法确认通道数。"
  if (row.state !== "active") return "连接已断开，无法获取当前通道数。"
  if (channelsUnknown(row)) return "电脑在线，最近 4 秒未收到通道数。"
  if (row.target_channels === 0) return "电脑在线，当前没有打开的通道。"
  return `电脑在线，当前有 ${row.target_channels} 个通道。`
}

function Traffic({ direction, bytes, total }: { direction: "RX" | "TX"; bytes: bigint; total: bigint }) {
  const percent = total ? Number((bytes * 10000n) / total) / 100 : 0
  return (
    <span className="flex items-center gap-2.5 font-mono text-xs whitespace-nowrap tnum">
      <span className={direction === "RX" ? "text-receive" : "text-primary"}>{direction}</span>
      <svg aria-hidden="true" width="90" height="5" className="hidden min-[1140px]:block">
        <rect width="100%" height="5" rx="2.5" className="fill-accent" />
        <rect width={percent + "%"} height="5" rx="2.5" className={direction === "RX" ? "fill-receive" : "fill-primary"} />
      </svg>
      <span className="w-[9ch] text-right">{formatBytes(bytes)}</span>
    </span>
  )
}

interface Snapshot {
  status: UpdateStatus
  totals: { rx: bigint; tx: bigint }
}

const grouped = new Intl.NumberFormat("zh-CN")
function SessionLine({ row, status, totals }: Snapshot & { row: SessionRow }) {
  const [open, setOpen] = useState(false)
  const detailID = useId()
  const online = row.state === "active"
  const unknown = channelsUnknown(row)
  const rx = parseBytes(row.rx_bytes)
  const tx = parseBytes(row.tx_bytes)
  const exact = `RX ${row.rx_bytes} B / TX ${row.tx_bytes} B`
  return (
    <>
      <TableRow className={cn("group", open && "border-b-0 bg-accent/65")}>
        <TableCell label="系统与编号" span className="wrap-anywhere">
          <div className="flex items-center gap-1.5 xs:gap-3">
            <button
              type="button"
              aria-label={`${open ? "收起" : "展开"} ${row.display_id} 的详情`}
              title={open ? "收起详情" : "查看通道状态和流量"}
              aria-expanded={open}
              aria-controls={open ? detailID : undefined}
              onClick={() => setOpen(!open)}
              className="focus-ring -ml-2 flex size-8 max-xs:size-11 shrink-0 cursor-pointer items-center justify-center rounded-lg text-muted-foreground transition-colors group-hover:bg-accent hover:text-primary aria-expanded:bg-sidebar-accent aria-expanded:text-primary"
            >
              <ChevronRightIcon aria-hidden="true" className={cn("size-4 transition-transform duration-150", open && "rotate-90")} />
            </button>
            <div className="flex min-w-0 flex-col gap-1">
              <span className="font-mono text-xs text-muted-foreground">{row.display_id}</span>
              <span className="order-first text-sm font-semibold">
                {systemName(row.os)}
                <span className="ml-2 text-xs font-normal text-muted-foreground">{row.arch || "未知架构"} · {row.version || "未知版本"}</span>
              </span>
            </div>
          </div>
        </TableCell>
        <TableCell label="状态">
          <Badge tone={online ? "success" : "danger"} dot>{online ? "在线" : "断开"}</Badge>
        </TableCell>
        <TableCell label="通道数" className="xs:text-center">
          {status === "live" && !unknown ? (
            <span className="text-sm tnum">{row.target_channels}</span>
          ) : online && status === "live" ? (
            <span className="inline-flex items-center gap-1.5 font-medium whitespace-nowrap text-waiting">
              <CircleAlertIcon aria-hidden="true" className="size-3.5" />未知
            </span>
          ) : <span className="text-muted-foreground">未知</span>}
        </TableCell>
        <TableCell label="中继流" className="text-sm tnum xs:text-center">{row.relay_streams}</TableCell>
        <TableCell label="累计流量" span className="xs:text-right">
          <span className="inline-flex flex-col gap-1 max-xs:w-full max-xs:flex-row max-xs:justify-between" title={exact} aria-label={exact}>
            <Traffic direction="RX" bytes={rx} total={totals.rx} />
            <Traffic direction="TX" bytes={tx} total={totals.tx} />
          </span>
        </TableCell>
      </TableRow>
      {open && (
        <TableRow className="bg-accent/65 hover:bg-accent/65">
          <TableCell id={detailID} colSpan={5} span className="pt-0">
            <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 border-t pt-3 leading-relaxed xs:ml-9">
              <p>{channelNote(row, status)}</p>
              <dl className="flex flex-wrap gap-x-5 gap-y-1">
                {([["下载", rx], ["上传", tx]] as const).map(([label, bytes]) => (
                  <div key={label} className="flex items-center gap-2">
                    <dt className="text-muted-foreground">{label}</dt>
                    <dd className="font-mono text-xs tnum">{grouped.format(bytes)} B</dd>
                  </div>
                ))}
              </dl>
            </div>
          </TableCell>
        </TableRow>
      )}
    </>
  )
}

export function SessionList({ rows, status, totals }: Snapshot & { rows: SessionRow[] }) {
  return (
    <Table className="session-table" aria-label="协助会话状态表格">
      <TableHeader>
        <TableRow className="hover:bg-transparent">
          <TableHead className="pl-[52px] min-[1120px]:pl-[60px]">系统与编号</TableHead>
          <TableHead>状态</TableHead>
          <TableHead className="text-center">通道数</TableHead>
          <TableHead className="text-center">中继流</TableHead>
          <TableHead className="text-right">累计流量</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((row) => <SessionLine key={row.display_id} row={row} status={status} totals={totals} />)}
      </TableBody>
    </Table>
  )
}
