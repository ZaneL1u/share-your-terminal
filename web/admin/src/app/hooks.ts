import { useCallback, useEffect, useRef, useState } from "react"

import { useApp } from "@/app/context"
import { errorMessage, isAbort } from "@/lib/api"

/**
 * The P09 submit() wrapper: disables the trigger while running, clears the
 * status message first and reports any non-cancelled error.
 */
export function usePending() {
  const { notify } = useApp()
  const [pending, setPending] = useState(false)
  const mounted = useRef(true)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])
  const run = useCallback(
    async (action: () => Promise<unknown>) => {
      setPending(true)
      notify.clear()
      try {
        await action()
      } catch (error) {
        if (!isAbort(error)) notify.error(errorMessage(error))
      } finally {
        if (mounted.current) setPending(false)
      }
    },
    [notify]
  )
  return [pending, run] as const
}

/**
 * Loads one admin resource when the view opens. A result is applied only if
 * no navigation, pause or logout (client.stop()) happened in between.
 */
export function useResource<T>(path: string, onError?: (error: unknown) => void) {
  const { client, notify } = useApp()
  const [data, setData] = useState<T | null>(null)
  const load = useCallback(async () => {
    const current = client.generation
    const value = await client.request<T>(path)
    if (current === client.generation) setData(value)
    return value
  }, [client, path])

  const onErrorRef = useRef(onError)
  onErrorRef.current = onError
  useEffect(() => {
    load().catch((error: unknown) => {
      if (onErrorRef.current) onErrorRef.current(error)
      else if (!isAbort(error)) notify.error(errorMessage(error))
    })
  }, [load, notify])

  return { data, setData, load }
}
