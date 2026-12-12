import { EyeIcon, EyeOffIcon } from "lucide-react"
import { useEffect, useState, type ComponentProps } from "react"

import { Input } from "@/components/ui/input"
import { cn } from "@/lib/utils"

/** Password field with a show/hide toggle button. */
export function PasswordInput({ className, ...props }: Omit<ComponentProps<"input">, "type">) {
  const [visible, setVisible] = useState(false)
  // Clearing the field (after submit) also hides it again.
  useEffect(() => {
    if (props.value === "") setVisible(false)
  }, [props.value])
  return (
    <div className="relative">
      <Input {...props} type={visible ? "text" : "password"} className={cn("pr-11", className)} />
      <button
        type="button"
        aria-pressed={visible}
        aria-controls={props.id}
        onClick={() => setVisible((value) => !value)}
        className="focus-ring absolute top-1/2 right-0 inline-flex size-9 max-nav:size-11 -translate-y-1/2 cursor-pointer items-center justify-center rounded-[4px] text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
      >
        {visible ? <EyeOffIcon aria-hidden="true" className="size-4" /> : <EyeIcon aria-hidden="true" className="size-4" />}
        <span className="sr-only">显示密码</span>
      </button>
    </div>
  )
}
