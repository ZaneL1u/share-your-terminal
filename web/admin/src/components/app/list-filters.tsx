import { useId, type ReactNode } from "react"
import { SearchIcon, SearchXIcon } from "lucide-react"

import { EmptyState } from "@/components/app/empty-state"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { cn } from "@/lib/utils"

interface ListFiltersProps<T extends string> {
  label: string
  placeholder?: string
  highlight?: T
  tools?: ReactNode
  options: { value: T; count: number | null }[]
  selected: T
  onSelect: (value: T) => void
  query: string
  onQuery: (value: string) => void
}

export function ListFilters<T extends string>({ label, placeholder, highlight, tools, options, selected, onSelect, query, onQuery }: ListFiltersProps<T>) {
  const searchId = useId()
  return (
    <div className="@container border-b">
      <div className="flex flex-col gap-x-4 px-4 @min-[860px]:flex-row @min-[860px]:items-center @min-[860px]:justify-between @min-[860px]:px-6 @min-[860px]:pt-0">
        <div role="group" aria-label="按状态筛选" className="flex flex-wrap justify-between gap-x-0 xs:justify-start xs:gap-x-5 min-[1260px]:gap-x-6">
          {options.map(({ value, count }) => (
            <button
              key={value}
              type="button"
              aria-pressed={selected === value}
              onClick={() => onSelect(value)}
              className={cn(
                "focus-ring -mb-px flex h-12 min-w-11 cursor-pointer justify-center items-center gap-1 border-b-2 text-[13px] whitespace-nowrap transition-colors xs:gap-1.5 xs:text-sm @min-[860px]:h-16",
                selected === value ? "border-primary font-semibold text-primary" : "border-transparent text-muted-foreground hover:text-foreground"
              )}
            >
              {value}
              <span className={cn(
                "text-xs font-medium tnum",
                value !== highlight && options.length > 4 && "@max-[460px]:sr-only",
                options.length > 4 && "@max-[320px]:sr-only",
                value === highlight && !!count && "rounded-md bg-waiting-soft text-waiting @min-[321px]:px-1.5 @min-[321px]:py-0.5"
              )}>
                {count ?? "—"}
              </span>
            </button>
          ))}
        </div>
        <div className="flex items-center gap-2 py-3 @min-[860px]:py-0">
          <div className="relative min-w-0 flex-1 @min-[860px]:w-60 @min-[860px]:flex-none">
            <label className="sr-only" htmlFor={searchId}>{label}</label>
            <SearchIcon aria-hidden="true" className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              id={searchId}
              type="search"
              autoComplete="off"
              spellCheck={false}
              maxLength={128}
              placeholder={placeholder ?? label}
              className="h-9 rounded-lg bg-background/80 pl-9 text-[13px] focus:bg-card"
              value={query}
              onChange={(event) => onQuery(event.target.value)}
            />
          </div>
          {tools}
        </div>
      </div>
    </div>
  )
}

export function NoMatches({ title, onReset }: { title: string; onReset: () => void }) {
  return (
    <EmptyState icon={SearchXIcon} title={title}>
      <Button type="button" variant="link" onClick={onReset}>清除筛选</Button>
    </EmptyState>
  )
}
