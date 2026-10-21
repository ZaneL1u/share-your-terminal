import { CSPProvider } from "@base-ui/react/csp-provider"
import { StrictMode } from "react"
import { createRoot } from "react-dom/client"

import { App } from "@/App"
import "@/index.css"

const root = document.getElementById("root")
if (root) {
  createRoot(root).render(
    <StrictMode>
      {/* style-src 'self': Base UI must not render <style> elements. */}
      <CSPProvider disableStyleElements>
        <App />
      </CSPProvider>
    </StrictMode>
  )
}
