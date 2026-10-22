import { SquareTerminalIcon } from "lucide-react"

import { cn } from "@/lib/utils"

export function BrandMark({ className }: { className?: string }) {
  return (
    <span
      aria-hidden="true"
      className={cn("inline-flex size-8 shrink-0 items-center justify-center rounded-[7px] bg-primary text-primary-foreground", className)}
    >
      <SquareTerminalIcon className="size-[18px]" strokeWidth={1.9} />
    </span>
  )
}

export function Brand({ className }: { className?: string }) {
  return (
    <div className={cn("flex items-center gap-2.5", className)}>
      <BrandMark />
      <div className="min-w-0 leading-tight">
        <p className="truncate text-[13.5px] font-semibold tracking-[-0.01em]">Share Your Terminal</p>
        <p className="text-xs text-muted-foreground">平台管理</p>
      </div>
    </div>
  )
}
