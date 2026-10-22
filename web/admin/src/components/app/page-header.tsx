import type { ReactNode } from "react"

export function PageHeader({ title, description, actions }: { title: string; description: ReactNode; actions?: ReactNode }) {
  return (
    <header className="mb-7 flex flex-wrap items-end justify-between gap-x-6 gap-y-4">
      <div className="min-w-0 flex-[1_1_420px]">
        <h1 className="text-[24px] leading-[1.3] font-semibold tracking-[-0.035em] nav:text-[27px]">{title}</h1>
        <p className="mt-1.5 max-w-[76ch] text-[13.5px] leading-relaxed text-muted-foreground">{description}</p>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  )
}
