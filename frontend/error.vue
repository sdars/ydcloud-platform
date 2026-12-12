<script setup lang="ts">
import type { NuxtError } from '#app'

const props = defineProps<{ error: NuxtError }>()
const router = useRouter()

const statusCode = computed(() => Number(props.error.statusCode || 500))
const title = computed(() => statusCode.value === 404 ? '页面不存在' : '页面暂时无法加载')
const description = computed(() => statusCode.value === 404
  ? '你访问的地址不存在，或对应内容已经被移除。'
  : (props.error.message || '运行过程中出现异常，请返回控制台后重试。'))

function goHome() {
  clearError({ redirect: '/' })
}

function goBack() {
  if (import.meta.client && window.history.length > 1) router.back()
  else goHome()
}
</script>

<template>
  <div class="error-page">
    <main class="error-card">
      <BrandMark />
      <div class="error-code">{{ statusCode }}</div>
      <p class="eyebrow">UNEXPECTED INTERRUPTION</p>
      <h1>{{ title }}</h1>
      <p class="error-description">{{ description }}</p>
      <div class="error-actions">
        <button class="btn btn--secondary" type="button" @click="goBack">返回上一页</button>
        <button class="btn btn--accent" type="button" @click="goHome">回到运营总览<AppIcon name="arrow-right" :size="15" /></button>
      </div>
    </main>
  </div>
</template>

<style scoped>
.error-page { min-height: 100dvh; display: grid; place-items: center; padding: 24px; background: var(--paper); }
.error-card { width: min(100%, 520px); padding: clamp(28px, 6vw, 48px); border: 1px solid var(--line); border-radius: 20px; background: var(--surface); box-shadow: var(--shadow-sm); }
.error-code { margin-top: 46px; color: var(--accent); font-family: var(--font-mono); font-size: 78px; font-weight: 500; line-height: .9; letter-spacing: -.08em; }
.eyebrow { margin: 26px 0 7px; }
h1 { margin: 0; font-size: 30px; letter-spacing: -.04em; }
.error-description { margin: 11px 0 0; color: var(--muted); font-size: 12px; line-height: 1.7; }
.error-actions { display: flex; gap: 9px; margin-top: 27px; }
@media (max-width: 480px) { .error-actions { flex-direction: column; } .error-actions .btn { width: 100%; } }
</style>
