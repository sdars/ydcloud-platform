<script setup lang="ts">
const { toasts, dismiss } = useToast()
</script>

<template>
  <Teleport to="body">
    <div class="toast-host" aria-live="polite" aria-atomic="false">
      <TransitionGroup name="toast">
        <div v-for="toast in toasts" :key="toast.id" class="toast" :class="`toast--${toast.tone}`">
          <div class="toast__icon"><AppIcon :name="toast.tone === 'success' ? 'check' : toast.tone === 'error' ? 'alert' : 'pulse'" :size="17" /></div>
          <div class="toast__copy"><strong>{{ toast.title }}</strong><p v-if="toast.message">{{ toast.message }}</p></div>
          <button type="button" aria-label="关闭提示" @click="dismiss(toast.id)"><AppIcon name="close" :size="15" /></button>
        </div>
      </TransitionGroup>
    </div>
  </Teleport>
</template>

<style scoped>
.toast-host { position: fixed; z-index: 1200; right: max(18px, env(safe-area-inset-right)); bottom: max(18px, env(safe-area-inset-bottom)); display: grid; gap: 9px; width: min(390px, calc(100vw - 36px)); }
.toast { display: grid; grid-template-columns: 34px 1fr 24px; gap: 10px; align-items: flex-start; padding: 13px 13px 13px 12px; border: 1px solid var(--line); border-radius: 13px; background: var(--surface); box-shadow: var(--shadow-md); }
.toast__icon { display: grid; place-items: center; width: 32px; height: 32px; border-radius: 9px; background: var(--surface-3); color: var(--ink-2); }
.toast--success .toast__icon { color: var(--green); background: var(--green-soft); }
.toast--error .toast__icon { color: var(--red); background: var(--red-soft); }
.toast strong { display: block; font-size: 12px; }
.toast p { margin: 3px 0 0; color: var(--muted); font-size: 11px; line-height: 1.55; }
.toast button { display: grid; place-items: center; width: 32px; height: 32px; border: 0; border-radius: 7px; background: transparent; color: var(--muted); }
.toast-enter-active, .toast-leave-active { transition: opacity 180ms ease, transform 220ms var(--ease-out); }
.toast-enter-from, .toast-leave-to { opacity: 0; transform: translateY(8px) scale(0.98); }
</style>
