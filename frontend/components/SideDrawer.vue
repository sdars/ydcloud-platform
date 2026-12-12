<script setup lang="ts">
const props = withDefaults(defineProps<{
  open: boolean
  title: string
  eyebrow?: string
  width?: 'sm' | 'md' | 'lg'
  closeOnBackdrop?: boolean
}>(), {
  eyebrow: '',
  width: 'md',
  closeOnBackdrop: true
})
const emit = defineEmits<{ close: [] }>()
const panel = ref<HTMLElement | null>(null)
const body = ref<HTMLElement | null>(null)
let previousFocus: HTMLElement | null = null

function close() { emit('close') }

function onKeydown(event: KeyboardEvent) {
  if (event.key === 'Escape' && props.open) close()
  if (event.key !== 'Tab' || !panel.value) return
  const focusables = Array.from(panel.value.querySelectorAll<HTMLElement>('button:not([disabled]),a[href],input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])'))
  if (!focusables.length) return
  const first = focusables[0]
  const last = focusables[focusables.length - 1]
  if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus() }
  else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus() }
}

watch(() => props.open, async (open) => {
  if (!import.meta.client) return
  if (open) {
    previousFocus = document.activeElement as HTMLElement | null
    document.body.style.overflow = 'hidden'
    await nextTick()
    if (body.value) body.value.scrollTop = 0
    const initial = panel.value?.querySelector<HTMLElement>('[data-autofocus]')
      || panel.value?.querySelector<HTMLElement>('.drawer__body input:not([disabled]), .drawer__body button:not([disabled]), .drawer__body select:not([disabled]), .drawer__body textarea:not([disabled])')
    initial?.focus()
  } else {
    document.body.style.overflow = ''
    previousFocus?.focus?.()
  }
})

onBeforeUnmount(() => { if (import.meta.client) document.body.style.overflow = '' })
</script>

<template>
  <Teleport to="body">
    <Transition name="drawer">
      <div v-if="open" class="drawer" role="presentation" @keydown="onKeydown" @mousedown.self="closeOnBackdrop && close()">
        <section ref="panel" class="drawer__panel" :class="`drawer__panel--${width}`" role="dialog" aria-modal="true" :aria-label="title">
          <header class="drawer__head">
            <div>
              <p v-if="eyebrow" class="eyebrow">{{ eyebrow }}</p>
              <h2>{{ title }}</h2>
            </div>
            <button class="drawer__close" type="button" aria-label="关闭" @click="close"><AppIcon name="close" :size="18" /></button>
          </header>
          <div ref="body" class="drawer__body"><slot /></div>
          <footer v-if="$slots.footer" class="drawer__foot"><slot name="footer" /></footer>
        </section>
      </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
.drawer { position: fixed; z-index: 1000; inset: 0; display: flex; justify-content: flex-end; background: rgba(15,20,17,.43); backdrop-filter: blur(2px); }
.drawer__panel { width: 100%; height: 100dvh; display: flex; flex-direction: column; background: var(--surface); border-left: 1px solid var(--line); box-shadow: -30px 0 80px rgba(17,23,19,.16); }
.drawer__panel--sm { max-width: 430px; }
.drawer__panel--md { max-width: 560px; }
.drawer__panel--lg { max-width: 720px; }
.drawer__head { display: flex; justify-content: space-between; align-items: flex-start; gap: 18px; padding: 25px 27px 18px; border-bottom: 1px solid var(--line); }
.drawer__head h2 { margin: 0; font-size: 23px; font-weight: 730; line-height: 1.16; letter-spacing: -.03em; }
.drawer__close { display: grid; place-items: center; width: 44px; height: 44px; flex: none; border: 1px solid var(--line); border-radius: 9px; background: var(--surface-2); color: var(--muted); }
.drawer__close:hover { color: var(--ink); border-color: var(--line-strong); }
.drawer__body { flex: 1; min-height: 0; overflow-y: auto; padding: 24px 27px 32px; }
.drawer__foot { display: flex; justify-content: flex-end; gap: 9px; padding: 16px 27px max(16px, env(safe-area-inset-bottom)); border-top: 1px solid var(--line); background: var(--surface-2); }
.drawer-enter-active, .drawer-leave-active { transition: opacity 200ms ease; }
.drawer-enter-active .drawer__panel, .drawer-leave-active .drawer__panel { transition: transform 280ms var(--ease-out); }
.drawer-enter-from, .drawer-leave-to { opacity: 0; }
.drawer-enter-from .drawer__panel, .drawer-leave-to .drawer__panel { transform: translateX(28px); }
@media (max-width: 620px) {
  .drawer { align-items: flex-end; }
  .drawer__panel { height: min(92dvh, 920px); max-width: none; border-left: 0; border-top: 1px solid var(--line); border-radius: 19px 19px 0 0; }
  .drawer__head, .drawer__body, .drawer__foot { padding-left: 19px; padding-right: 19px; }
  .drawer-enter-from .drawer__panel, .drawer-leave-to .drawer__panel { transform: translateY(24px); }
}
</style>
