import { CircleAlertIcon, CircleCheckIcon, InfoIcon, XIcon } from "lucide-react"

import type { Notice } from "@/app/context"
import { cn } from "@/lib/utils"

const toneIcon = {
  info: InfoIcon,
  success: CircleCheckIcon,
  error: CircleAlertIcon,
} as const

// In-house status region (FR-068; sonner would inject <style>). The live
// region stays mounted so screen readers announce every new message.
export function NoticeRegion({ notice, onDismiss }: { notice: Notice | null; onDismiss: () => void }) {
  const Icon = notice ? toneIcon[notice.tone] : InfoIcon
  return (
    <div
      role="status"
      aria-live="polite"
      aria-atomic="true"
      className="pointer-events-none fixed inset-x-3 top-[68px] z-[60] flex justify-center nav:inset-x-auto nav:top-auto nav:right-6 nav:bottom-6 nav:justify-end"
    >
      {notice && (
        <div
          key={notice.id}
          data-tone={notice.tone}
          className={cn(
            "pointer-events-auto flex w-full max-w-[400px] items-start gap-2.5 rounded-[7px] border bg-card py-2.5 pr-2 pl-3.5 text-[13px] leading-relaxed duration-200 animate-in fade-in-0 slide-in-from-top-1 nav:slide-in-from-bottom-1",
            notice.tone === "error" && "border-destructive/35 bg-[#fdf6f4] text-destructive",
            notice.tone === "success" && "border-[#bcd3c3] text-foreground",
            notice.tone === "info" && "border-[#c9d3ca] text-foreground"
          )}
        >
          <Icon
            aria-hidden="true"
            className={cn(
              "mt-[3px] size-4 shrink-0",
              notice.tone === "success" && "text-primary",
              notice.tone === "info" && "text-muted-foreground"
            )}
          />
          <p className="min-w-0 flex-1 py-px">{notice.text}</p>
          <button
            type="button"
            onClick={onDismiss}
            className="focus-ring -my-0.5 inline-flex size-6 shrink-0 max-nav:size-11 max-nav:-my-3 cursor-pointer items-center justify-center rounded-[4px] text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
          >
            <XIcon aria-hidden="true" className="size-3.5" />
            <span className="sr-only">关闭提示</span>
          </button>
        </div>
      )}
    </div>
  )
}
