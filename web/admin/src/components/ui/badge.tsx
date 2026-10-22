import * as React from "react"
import { cva, type VariantProps } from "class-variance-authority"
import { cn } from "@/lib/utils"

// Tags use rounded.tag (4px); the optional dot is the only circle (DESIGN.md Shapes).
const badgeVariants = cva(
  "inline-flex h-[22px] w-fit shrink-0 items-center gap-1.5 rounded-[4px] border px-2 text-xs leading-none font-medium whitespace-nowrap",
  {
    variants: {
      tone: {
        success: "border-[#cfe0d3] bg-[#ecf4ee] text-sidebar-accent-foreground",
        neutral: "border-border bg-muted text-muted-foreground",
        warning: "border-[#e8dcb8] bg-waiting-soft text-waiting",
        danger: "border-destructive/20 bg-destructive-soft text-destructive",
      },
    },
    defaultVariants: { tone: "neutral" },
  }
)

const dotTone = {
  success: "bg-primary",
  neutral: "bg-[#9aa79f]",
  warning: "bg-waiting",
  danger: "bg-destructive",
} as const

function Badge({
  className,
  tone = "neutral",
  dot = false,
  children,
  ...props
}: React.ComponentProps<"span"> & VariantProps<typeof badgeVariants> & { dot?: boolean }) {
  return (
    <span data-slot="badge" className={cn(badgeVariants({ tone }), className)} {...props}>
      {dot && <span aria-hidden="true" className={cn("size-1.5 rounded-full", dotTone[tone ?? "neutral"])} />}
      {children}
    </span>
  )
}

export { Badge, badgeVariants }
