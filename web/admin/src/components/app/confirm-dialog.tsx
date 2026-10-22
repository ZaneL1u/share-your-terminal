import { ShieldAlertIcon } from "lucide-react"
import { useEffect, useRef, useState, type FormEvent } from "react"

import type { ConfirmRequest } from "@/app/context"
import { PasswordInput } from "@/components/app/password-input"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Label } from "@/components/ui/label"
import { cn } from "@/lib/utils"

export interface ConfirmState extends ConfirmRequest {
  open: boolean
  /** Incremented by App for every confirmation request. */
  id: number
}

// Re-entered password confirmation for every helper-key and switch change.
// Focus is trapped while open; Esc, the backdrop and 取消 all cancel. The
// password is cleared whenever the dialog closes, whatever closed it: its own
// paths below, or an external close such as logout or a 401 (resetLogin),
// for which Base UI does not call onOpenChange. A new request (a new id) also
// starts empty, even if it arrives while the dialog is still open.
export function ConfirmDialog({
  state,
  onClose,
}: {
  state: ConfirmState
  onClose: (password: string | null) => void
}) {
  const [password, setPassword] = useState("")
  const [requestId, setRequestId] = useState(state.id)
  if (requestId !== state.id) {
    setRequestId(state.id)
    setPassword("")
  }
  const inputRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    if (!state.open) setPassword("")
  }, [state.open])

  function close(value: string | null) {
    setPassword("")
    onClose(value)
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const value = password
    if (value) close(value)
  }

  return (
    <Dialog
      open={state.open}
      onOpenChange={(open) => {
        if (!open) close(null)
      }}
    >
      <DialogContent initialFocus={inputRef}>
        <form onSubmit={submit}>
          <DialogHeader>
            <div className="flex items-start gap-3">
              <span
                aria-hidden="true"
                className={cn(
                  "mt-0.5 inline-flex size-8 shrink-0 items-center justify-center rounded-[6px] border",
                  state.destructive
                    ? "border-destructive/20 bg-destructive-soft text-destructive"
                    : "border-[#cfe0d3] bg-[#ecf4ee] text-primary"
                )}
              >
                <ShieldAlertIcon className="size-4" />
              </span>
              <div className="min-w-0 space-y-1.5">
                <DialogTitle>确认修改</DialogTitle>
                <DialogDescription className="break-words">{state.text}</DialogDescription>
              </div>
            </div>
          </DialogHeader>
          <div className="grid gap-1.5 px-5 pt-4 pb-5">
            <Label htmlFor="confirm-dialog-password">当前密码</Label>
            <PasswordInput
              ref={inputRef}
              id="confirm-dialog-password"
              autoComplete="current-password"
              required
              maxLength={1024}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
            <p className="text-xs text-muted-foreground">修改协助方密钥或访问开关前需重新输入当前密码。</p>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => close(null)}>
              取消
            </Button>
            <Button type="submit" variant={state.destructive ? "danger" : "default"}>
              {state.confirmLabel ?? "确认"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
