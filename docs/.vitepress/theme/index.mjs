// The docs theme is the VitePress default theme plus the playground
// component. The component (and its generated frames) loads only on pages
// that use it. LocaleFallback redirects English links to Chinese-only pages.
import DefaultTheme from 'vitepress/theme'
import { defineAsyncComponent, h } from 'vue'
import LocaleFallback from './components/LocaleFallback.vue'

export default {
  extends: DefaultTheme,
  Layout() {
    return h(DefaultTheme.Layout, null, { 'layout-top': () => h(LocaleFallback) })
  },
  enhanceApp({ app }) {
    app.component('SytPlayground', defineAsyncComponent(() => import('./components/SytPlayground.vue')))
  }
}
