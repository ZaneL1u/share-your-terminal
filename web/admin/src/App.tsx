import { useCallback, useEffect, useMemo, useRef, useState } from "react"

import { AppContext, type AppContextValue, type ConfirmRequest, type Notice, type NoticeTone, type Notify } from "@/app/context"
import { AppShell } from "@/components/app/app-shell"
import { ConfirmDialog, type ConfirmState } from "@/components/app/confirm-dialog"
import { NoticeRegion } from "@/components/app/notice-region"
import { ApiClient } from "@/lib/api"
import type { View } from "@/lib/types"
import { HelpersPage } from "@/views/helpers"
import { LoginPage } from "@/views/login"
import { PasswordPage } from "@/views/password"
import { initialSessions, SessionsPage, type SessionsState } from "@/views/sessions"
import { SettingsPage } from "@/views/settings"
import { TotpPage } from "@/views/totp"

// Application state follows the P09 admin.js: the CSRF token, passwords and
// TOTP secrets exist only in memory; logout or any 401 clears everything and
// returns to the login page.
export function App() {
  const clientRef = useRef<ApiClient | null>(null)
  if (!clientRef.current) clientRef.current = new ApiClient()
  const client = clientRef.current

  const [signedIn, setSignedIn] = useState(false)
  const [view, setView] = useState<View>("sessions")
  const [viewKey, setViewKey] = useState(0)
  const [loginKey, setLoginKey] = useState(0)
  const [codeRequired, setCodeRequired] = useState(false)
  const [paused, setPaused] = useState(false)
  const [sessions, setSessions] = useState<SessionsState>(initialSessions)
  const [notice, setNotice] = useState<Notice | null>(null)
  const [confirm, setConfirm] = useState<ConfirmState>({ open: false, text: "", id: 0 })
  const [loggingOut, setLoggingOut] = useState(false)
  const confirmResolve = useRef<((value: string | null) => void) | null>(null)
  const mainRef = useRef<HTMLElement | null>(null)
  const noticeId = useRef(0)

  const notify = useMemo<Notify>(() => {
    const show = (text: string, tone: NoticeTone = "info") => {
      if (!text) {
        setNotice(null)
        return
      }
      noticeId.current += 1
      setNotice({ id: noticeId.current, text, tone })
    }
    return Object.assign(show, {
      error: (text: string) => show(text, "error"),
      success: (text: string) => show(text, "success"),
      clear: () => setNotice(null),
    })
  }, [])

  const closeConfirm = useCallback((value: string | null) => {
    const resolve = confirmResolve.current
    confirmResolve.current = null
    setConfirm((state) => ({ ...state, open: false }))
    if (resolve) resolve(value)
  }, [])

  const confirmPassword = useCallback(
    (request: ConfirmRequest) => {
      closeConfirm(null)
      return new Promise<string | null>((resolve) => {
        confirmResolve.current = resolve
        setConfirm((state) => ({ ...request, open: true, id: state.id + 1 }))
      })
    },
    [closeConfirm]
  )

  const resetLogin = useCallback(
    (text = "", tone: NoticeTone = "info") => {
      client.stop()
      client.signedIn = false
      client.csrf = ""
      closeConfirm(null)
      setSignedIn(false)
      setSessions(initialSessions)
      setView("sessions")
      setLoggingOut(false)
      setLoginKey((key) => key + 1)
      notify(text, tone)
    },
    [client, closeConfirm, notify]
  )

  useEffect(() => {
    client.onUnauthorized = () => resetLogin("登录已失效，请重新登录。", "error")
  }, [client, resetLogin])

  // Hidden tabs stop polling; returning resumes it (P09 visibilitychange).
  useEffect(() => {
    const onVisibility = () => {
      client.stop()
      if (!document.hidden) client.resume()
    }
    const onPageHide = () => client.stop()
    document.addEventListener("visibilitychange", onVisibility)
    window.addEventListener("pagehide", onPageHide)
    return () => {
      document.removeEventListener("visibilitychange", onVisibility)
      window.removeEventListener("pagehide", onPageHide)
    }
  }, [client])

  const navigate = useCallback(
    (next: View) => {
      client.stop()
      notify.clear()
      setView(next)
      setViewKey((key) => key + 1)
    },
    [client, notify]
  )

  // Move focus to the page after every navigation, as admin.js did.
  useEffect(() => {
    if (!signedIn) return
    window.scrollTo({ top: 0 })
    mainRef.current?.focus({ preventScroll: true })
  }, [signedIn, viewKey])

  const onSignedIn = useCallback(
    (csrf: string) => {
      client.csrf = csrf
      client.signedIn = true
      setPaused(false)
      setSessions(initialSessions)
      setSignedIn(true)
      navigate("sessions")
    },
    [client, navigate]
  )

  const logout = useCallback(async () => {
    client.stop()
    setLoggingOut(true)
    try {
      await client.request("/api/logout", "POST", {})
      resetLogin("已退出登录。")
    } catch {
      setLoggingOut(false)
      if (client.signedIn) notify.error("无法确认是否已退出，请重试。自动更新已暂停。")
    }
  }, [client, notify, resetLogin])

  const context = useMemo<AppContextValue>(
    () => ({ client, notify, confirmPassword, resetLogin }),
    [client, notify, confirmPassword, resetLogin]
  )

  return (
    <AppContext.Provider value={context}>
      {signedIn ? (
        <AppShell view={view} onNavigate={navigate} onLogout={logout} loggingOut={loggingOut} mainRef={mainRef}>
          {view === "sessions" && (
            <SessionsPage key={viewKey} paused={paused} setPaused={setPaused} state={sessions} setState={setSessions} />
          )}
          {view === "helpers" && <HelpersPage key={viewKey} />}
          {view === "settings" && <SettingsPage key={viewKey} />}
          {view === "totp" && <TotpPage key={viewKey} onCodeRequired={setCodeRequired} />}
          {view === "password" && <PasswordPage key={viewKey} />}
        </AppShell>
      ) : (
        <LoginPage key={loginKey} codeRequired={codeRequired} setCodeRequired={setCodeRequired} onSignedIn={onSignedIn} />
      )}
      <ConfirmDialog state={confirm} onClose={closeConfirm} />
      <NoticeRegion notice={notice} onDismiss={notify.clear} />
    </AppContext.Provider>
  )
}
