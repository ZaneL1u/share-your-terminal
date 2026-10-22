import type { LucideIcon } from "lucide-react"
import type { ReactNode } from "react"

export function EmptyState({ icon: Icon, title, children }: { icon: LucideIcon; title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center px-6 py-12 text-center">
      <span aria-hidden="true" className="mb-3.5 inline-flex size-10 items-center justify-center rounded-[8px] border border-border bg-muted text-muted-foreground">
        <Icon className="size-[18px]" />
      </span>
      <h2 className="text-sm font-semibold">{title}</h2>
      {children && <p className="mt-1 max-w-[44ch] text-[13px] leading-relaxed text-muted-foreground">{children}</p>}
    </div>
  )
}
