import type { ReactNode } from "react"

import { Label } from "@/components/ui/label"
import { cn } from "@/lib/utils"

/** Stacked label, control and hint, paired by id for assistive technology. */
export function Field({
  id,
  label,
  hint,
  error,
  children,
  className,
}: {
  id: string
  label: ReactNode
  hint?: ReactNode
  error?: string
  children: ReactNode
  className?: string
}) {
  return (
    <div className={cn("grid gap-1.5", className)}>
      <Label htmlFor={id}>{label}</Label>
      {children}
      {error && (
        <p id={`${id}-error`} role="alert" className="text-[13px] text-destructive">
          {error}
        </p>
      )}
      {hint && (
        <p id={`${id}-hint`} className="text-xs leading-relaxed text-muted-foreground">
          {hint}
        </p>
      )}
    </div>
  )
}

/** A row with a label and description on the left and a switch or select on the right. */
export function SettingRow({
  id,
  label,
  description,
  children,
  className,
}: {
  id: string
  label: ReactNode
  description?: ReactNode
  children: ReactNode
  className?: string
}) {
  return (
    <div className={cn("flex items-start justify-between gap-6 py-4 first:pt-0 last:pb-0", className)}>
      <div className="min-w-0">
        <Label htmlFor={id} id={`${id}-label`} className="cursor-pointer">
          {label}
        </Label>
        {description && (
          <p id={`${id}-hint`} className="mt-1 max-w-[62ch] text-xs leading-relaxed text-muted-foreground">
            {description}
          </p>
        )}
      </div>
      <div className="shrink-0 pt-0.5">{children}</div>
    </div>
  )
}
