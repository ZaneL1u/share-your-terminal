import { TerminalIcon } from "lucide-react"

import { cn } from "@/lib/utils"

export function BrandMark({ className }: { className?: string }) {
  return (
    <span
      aria-hidden="true"
      className={cn("inline-flex size-[30px] shrink-0 items-center justify-center rounded-[7px] bg-primary text-primary-foreground", className)}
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
        <p className="truncate text-sm font-semibold tracking-[-0.025em]">Share Your Terminal</p>
        {import.meta.env.DEV && <p className="mt-0.5 text-xs text-muted-foreground">模拟数据</p>}
      </div>
    </div>
  )
}
