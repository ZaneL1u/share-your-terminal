import type { ReactNode } from "react"

export function PageHeader({ title, description, actions, compact }: { title: string; description: ReactNode; actions?: ReactNode; compact?: boolean }) {
  return (
    <header className="mb-6 flex flex-wrap items-center justify-between gap-x-6 gap-y-4">
      <div className={compact ? "min-w-0 flex-1" : "min-w-0 flex-[1_1_280px]"}>
        <h1 className="text-[24px] leading-[1.3] font-semibold tracking-tight nav:text-[28px]">{title}</h1>
        <p className="mt-1.5 max-w-[76ch] text-sm leading-relaxed text-muted-foreground">{description}</p>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  )
}
