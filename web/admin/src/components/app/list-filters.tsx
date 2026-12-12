import { SearchIcon, SearchXIcon } from "lucide-react"

import { EmptyState } from "@/components/app/empty-state"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { cn } from "@/lib/utils"

interface ListFiltersProps<T extends string> {
  label: string
  placeholder?: string
  highlight?: T
  options: { value: T; count: number | null }[]
  selected: T
  onSelect: (value: T) => void
  query: string
  onQuery: (value: string) => void
}

export function ListFilters<T extends string>({ label, placeholder, highlight, options, selected, onSelect, query, onQuery }: ListFiltersProps<T>) {
  return (
    <div className="@container border-b">
      <div className="flex flex-col gap-x-5 px-4 pt-3 @min-[745px]:flex-row @min-[745px]:items-center @min-[745px]:justify-between @min-[745px]:px-6 @min-[745px]:pt-0">
        <div role="group" aria-label="按状态筛选" className="flex flex-wrap justify-between gap-x-2 xs:justify-start xs:gap-x-5 min-[1200px]:gap-x-7">
          {options.map(({ value, count }) => (
            <button
              key={value}
              type="button"
              aria-pressed={selected === value}
              onClick={() => onSelect(value)}
              className={cn(
                "focus-ring -mb-px flex h-12 cursor-pointer items-center gap-1 border-b-2 text-[13px] whitespace-nowrap transition-colors xs:gap-2 xs:text-sm @min-[745px]:h-16",
                selected === value ? "border-primary font-semibold text-primary" : "border-transparent text-muted-foreground hover:text-foreground"
              )}
            >
              {value}
              <span className={cn(
                "text-xs font-medium tnum",
                value !== highlight && options.length > 4 && "@max-[460px]:sr-only",
                value === highlight && !!count && "rounded-md bg-waiting-soft px-1.5 py-0.5 text-waiting"
              )}>
                {count ?? "—"}
              </span>
            </button>
          ))}
        </div>
        <label className="relative order-first block @min-[745px]:order-last @min-[745px]:w-64">
          <span className="sr-only">{label}</span>
          <SearchIcon aria-hidden="true" className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            type="search"
            autoComplete="off"
            spellCheck={false}
            maxLength={128}
            placeholder={placeholder ?? label}
            className="h-9 rounded-lg bg-background/80 pl-9 text-[13px] focus:bg-card"
            value={query}
            onChange={(event) => onQuery(event.target.value)}
          />
        </label>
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
