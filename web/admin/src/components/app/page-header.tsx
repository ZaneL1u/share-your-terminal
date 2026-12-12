import type { ReactNode } from "react"

export function PageHeader({ title, description, actions, compact }: { title: string; description: ReactNode; actions?: ReactNode; compact?: boolean }) {
  return (
    <header className="mb-7 flex flex-wrap items-center justify-between gap-x-6 gap-y-4">
      <div className={compact ? "flex min-w-0 flex-1 flex-col min-[1040px]:flex-row min-[1040px]:items-center min-[1040px]:gap-5" : "min-w-0 flex-[1_1_280px]"}>
        <h1 className="text-[24px] leading-[1.3] font-semibold tracking-tight nav:text-[28px]">{title}</h1>
        <p className={compact ? "mt-1 min-[1040px]:mt-0" : "mt-2 max-w-[70ch] text-sm leading-relaxed text-muted-foreground"}>{description}</p>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  )
}
