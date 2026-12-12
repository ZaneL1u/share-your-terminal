import {
  ActivityIcon,
  KeyRoundIcon,
  LockKeyholeIcon,
  LogOutIcon,
  MenuIcon,
  ShieldCheckIcon,
  SlidersHorizontalIcon,
  UserRoundIcon,
  XIcon,
  type LucideIcon,
} from "lucide-react"
import { useState, type ReactNode, type RefObject } from "react"

import { Brand, BrandMark } from "@/components/app/brand"
import { Button } from "@/components/ui/button"
import { Sheet, SheetClose, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet"
import type { View } from "@/lib/types"
import { cn } from "@/lib/utils"

export const navItems: { view: View; label: string; icon: LucideIcon }[] = [
  { view: "sessions", label: "在线协助", icon: ActivityIcon },
  { view: "helpers", label: "协助方密钥", icon: KeyRoundIcon },
  { view: "settings", label: "启动与平台设置", icon: SlidersHorizontalIcon },
  { view: "totp", label: "两步验证", icon: ShieldCheckIcon },
  { view: "password", label: "修改密码", icon: LockKeyholeIcon },
]

function NavList({ view, onNavigate }: { view: View; onNavigate: (view: View) => void }) {
  return (
    <nav aria-label="平台功能">
      <ul className="grid gap-1 p-1">
        {navItems.map(({ view: item, label, icon: Icon }) => {
          const current = item === view
          return (
            <li key={item}>
              {(item === "sessions" || item === "totp") && (
                <p className={cn("px-3 pb-2 text-xs font-medium text-muted-foreground", item === "totp" && "mt-5 border-t pt-6")}>
                  {item === "sessions" ? "协助管理" : "账号安全"}
                </p>
              )}
              <button
                type="button"
                aria-current={current ? "page" : undefined}
                onClick={() => onNavigate(item)}
                className={cn(
                  "focus-ring group flex h-11 w-full cursor-pointer items-center gap-3 rounded-lg px-3 text-left text-sm transition-colors duration-150",
                  current
                    ? "bg-sidebar-accent font-semibold text-sidebar-accent-foreground"
                    : "text-foreground/85 hover:bg-[#ebefe7] hover:text-foreground"
                )}
              >
                <Icon
                  aria-hidden="true"
                  className={cn("size-[17px] shrink-0", current ? "text-primary" : "text-muted-foreground group-hover:text-foreground")}
                  strokeWidth={current ? 2.1 : 1.8}
                />
                <span className="truncate">{label}</span>
              </button>
            </li>
          )
        })}
      </ul>
    </nav>
  )
}

function AccountFooter({ onLogout, loggingOut }: { onLogout: () => void; loggingOut: boolean }) {
  return (
    <div className="border-t border-border pt-3">
      <p className="flex items-center gap-2 px-2.5 pb-2 text-xs text-muted-foreground">
        <UserRoundIcon aria-hidden="true" className="size-3.5" />
        唯一管理员
      </p>
      <Button type="button" variant="ghost" className="w-full justify-start gap-2.5 px-2.5 font-normal" onClick={onLogout} disabled={loggingOut}>
        <LogOutIcon aria-hidden="true" className="text-muted-foreground" />
        退出登录
      </Button>
    </div>
  )
}

export function AppShell({
  view,
  onNavigate,
  onLogout,
  loggingOut,
  mainRef,
  children,
}: {
  view: View
  onNavigate: (view: View) => void
  onLogout: () => void
  loggingOut: boolean
  mainRef: RefObject<HTMLElement | null>
  children: ReactNode
}) {
  const [menuOpen, setMenuOpen] = useState(false)
  const current = navItems.find((item) => item.view === view)

  return (
    <div className="min-h-svh nav:grid nav:grid-cols-[218px_minmax(0,1fr)]">
      <a
        href="#main"
        className="focus-ring sr-only z-[70] rounded-[6px] bg-primary px-3 py-2 text-sm font-medium text-primary-foreground focus:not-sr-only focus:fixed focus:top-3 focus:left-3"
      >
        跳至主要内容
      </a>

      <aside className="hidden border-r border-border bg-sidebar nav:block">
        <div className="sticky top-0 flex h-svh flex-col gap-7 px-2.5 pt-7 pb-4">
          <Brand className="px-2" />
          <div className="min-h-0 flex-1 overflow-y-auto">
            <NavList view={view} onNavigate={onNavigate} />
          </div>
          <AccountFooter onLogout={onLogout} loggingOut={loggingOut} />
        </div>
      </aside>

      <header className="sticky top-0 z-40 flex h-14 items-center justify-between gap-3 border-b border-border bg-sidebar px-4 nav:hidden">
        <div className="flex min-w-0 items-center gap-2.5">
          <BrandMark className="size-7" />
          <div className="min-w-0 leading-tight">
            <p className="truncate text-[13px] font-semibold">Share Your Terminal</p>
            <p className="truncate text-xs text-muted-foreground">{current?.label ?? "平台管理"}{import.meta.env.DEV && " · 模拟数据"}</p>
          </div>
        </div>
        <Button
          type="button"
          variant="outline"
          size="icon"
          aria-expanded={menuOpen}
          aria-haspopup="dialog"
          onClick={() => setMenuOpen(true)}
        >
          <MenuIcon aria-hidden="true" />
          <span className="sr-only">打开导航</span>
        </Button>
      </header>

      <Sheet open={menuOpen} onOpenChange={setMenuOpen}>
        <SheetContent>
          <SheetTitle>平台功能导航</SheetTitle>
          <SheetDescription>选择要打开的管理页面。</SheetDescription>
          <div className="flex items-center justify-between gap-2 px-4 pt-4 pb-5">
            <Brand />
            <SheetClose render={<Button type="button" variant="ghost" size="icon-sm" />}>
              <XIcon aria-hidden="true" />
              <span className="sr-only">关闭导航</span>
            </SheetClose>
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto px-3">
            <NavList
              view={view}
              onNavigate={(next) => {
                setMenuOpen(false)
                onNavigate(next)
              }}
            />
          </div>
          <div className="px-3 pb-4">
            <AccountFooter
              onLogout={() => {
                setMenuOpen(false)
                onLogout()
              }}
              loggingOut={loggingOut}
            />
          </div>
        </SheetContent>
      </Sheet>

      <div className="flex min-w-0 flex-col">
        <main
          id="main"
          ref={mainRef}
          tabIndex={-1}
          className="mx-auto w-full max-w-[1180px] flex-1 px-4 pt-6 pb-10 outline-none xs:px-6 nav:px-6 min-[1120px]:px-11 nav:pt-9"
        >
          {children}
        </main>
        <footer className="mx-auto w-full max-w-[1180px] px-4 pb-6 text-xs text-muted-foreground xs:px-6 nav:px-6 min-[1120px]:px-11">
          协助状态仅在平台运行期间保留。连接信息由用户私下分享。
        </footer>
      </div>
    </div>
  )
}
