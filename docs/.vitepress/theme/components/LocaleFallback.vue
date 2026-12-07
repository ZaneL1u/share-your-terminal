<script setup>
// Some pages (protocol, engineering, test evidence) exist only in Chinese.
// The language switcher still links to /en/<page>; when that page is missing,
// send the reader to the Chinese page instead of a bare 404.
import { onMounted, ref } from 'vue'
import { useData, useRouter, withBase } from 'vitepress'

const router = useRouter()
const { page } = useData()
const target = ref('')

onMounted(async () => {
  const base = withBase('/')
  const path = window.location.pathname
  if (!page.value.isNotFound || !path.startsWith(base + 'en/')) return
  const chinese = base + path.slice((base + 'en/').length)
  try {
    const response = await fetch(chinese, { method: 'HEAD' })
    if (response.ok) {
      target.value = chinese
      router.go(chinese + window.location.hash)
    }
  } catch {
    // Offline or blocked: keep the default not-found page.
  }
})
</script>

<template>
  <p v-if="target" class="syt-locale-fallback">
    This page is available in Chinese only. Opening <a :href="target">the Chinese version</a>…
  </p>
</template>

<style scoped>
.syt-locale-fallback {
  margin: 1rem auto;
  max-width: 40rem;
  text-align: center;
  color: var(--vp-c-text-2);
}
</style>
