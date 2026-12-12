import { TerminalIcon } from "lucide-react"

import { cn } from "@/lib/utils"

export function BrandMark({ className }: { className?: string }) {
  return (
    <span
      aria-hidden="true"
      className={cn("inline-flex size-8 shrink-0 items-center justify-center rounded-[7px] bg-primary text-primary-foreground", className)}
    >
      <TerminalIcon className="size-5" strokeWidth={2.4} />
    </span>
  )
}

export function Brand({ className }: { className?: string }) {
  return (
    <div className={cn("flex items-center gap-2.5", className)}>
      <BrandMark />
      <div className="min-w-0 leading-tight">
        <p className="truncate text-sm font-semibold tracking-[-0.01em]">Share Your Terminal</p>
        <p className="text-xs text-muted-foreground">平台管理{import.meta.env.DEV && " · 模拟数据"}</p>
      </div>
    </div>
  )
}
