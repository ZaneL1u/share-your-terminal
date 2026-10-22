import * as React from "react"
import { Input as InputPrimitive } from "@base-ui/react/input"
import { cn } from "@/lib/utils"

function Input({ className, type, ...props }: React.ComponentProps<"input">) {
  return (
    <InputPrimitive
      type={type}
      data-slot="input"
      className={cn(
        "focus-ring-field h-9 w-full min-w-0 rounded-[5px] border border-input bg-card px-3 text-sm text-foreground transition-colors duration-150 outline-none placeholder:text-muted-foreground/80 hover:border-[#cbd5cc] focus-visible:border-ring disabled:cursor-not-allowed disabled:bg-muted disabled:opacity-60 aria-invalid:border-destructive",
        className
      )}
      {...props}
    />
  )
}

export { Input }
