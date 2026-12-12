import * as React from "react"
import { cn } from "@/lib/utils"

// Tables reflow into labelled field blocks at <=540px through the
// .stack-table rules in index.css; each cell carries its column label in
// data-label.
function Table({ className, stack = true, ...props }: React.ComponentProps<"table"> & { stack?: boolean }) {
  return (
    <div data-slot="table-container" className="relative w-full overflow-x-auto">
      <table
        data-slot="table"
        className={cn("w-full border-collapse text-[13px]", stack && "stack-table", className)}
        {...props}
      />
    </div>
  )
}

function TableHeader({ className, ...props }: React.ComponentProps<"thead">) {
  return <thead data-slot="table-header" className={cn("bg-[#f7f9f5]", className)} {...props} />
}

function TableBody({ className, ...props }: React.ComponentProps<"tbody">) {
  return <tbody data-slot="table-body" className={cn("[&_tr:last-child]:border-0", className)} {...props} />
}

function TableRow({ className, ...props }: React.ComponentProps<"tr">) {
  return (
    <tr
      data-slot="table-row"
      className={cn("border-b border-border transition-colors duration-150 hover:bg-[#f9fbf8]", className)}
      {...props}
    />
  )
}

function TableHead({ className, ...props }: React.ComponentProps<"th">) {
  return (
    <th
      data-slot="table-head"
      scope="col"
      className={cn(
        "h-10 border-b border-border px-4 min-[1120px]:px-5 text-left align-middle text-xs font-medium whitespace-nowrap text-muted-foreground",
        className
      )}
      {...props}
    />
  )
}

function TableCell({
  className,
  label,
  span,
  ...props
}: React.ComponentProps<"td"> & { label?: string; span?: boolean }) {
  return (
    <td
      data-slot="table-cell"
      data-label={label}
      data-span={span ? "2" : undefined}
      className={cn("px-4 min-[1120px]:px-5 py-3.5 align-middle", className)}
      {...props}
    />
  )
}

export { Table, TableHeader, TableBody, TableHead, TableRow, TableCell }
