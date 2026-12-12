<script setup lang="ts">
const props = withDefaults(defineProps<{
  open: boolean
  title: string
  eyebrow?: string
  size?: 'sm' | 'md' | 'lg'
  closeOnBackdrop?: boolean
}>(), {
  eyebrow: '',
  size: 'md',
  closeOnBackdrop: true
})
const emit = defineEmits<{ close: [] }>()
const panel = ref<HTMLElement | null>(null)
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
    const initial = panel.value?.querySelector<HTMLElement>('[data-autofocus]')
      || panel.value?.querySelector<HTMLElement>('.modal__body input:not([disabled]), .modal__body button:not([disabled]), .modal__body select:not([disabled]), .modal__body textarea:not([disabled])')
      || panel.value?.querySelector<HTMLElement>('.modal__close')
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
    <Transition name="modal">
      <div v-if="open" class="modal" role="presentation" @keydown="onKeydown" @mousedown.self="closeOnBackdrop && close()">
        <section ref="panel" class="modal__panel" :class="`modal__panel--${size}`" role="dialog" aria-modal="true" :aria-label="title">
          <header class="modal__header">
            <div>
              <p v-if="eyebrow" class="eyebrow">{{ eyebrow }}</p>
              <h2>{{ title }}</h2>
            </div>
            <button class="modal__close" type="button" aria-label="关闭" @click="close"><AppIcon name="close" :size="18" /></button>
          </header>
          <div class="modal__body"><slot /></div>
          <footer v-if="$slots.footer" class="modal__footer"><slot name="footer" /></footer>
        </section>
      </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
.modal { position: fixed; inset: 0; z-index: 1000; display: grid; place-items: center; padding: 20px; background: rgba(15, 20, 17, 0.46); backdrop-filter: blur(3px); }
.modal__panel { width: 100%; max-height: min(88vh, 920px); display: flex; flex-direction: column; overflow: hidden; border: 1px solid var(--line); border-radius: var(--radius-lg); background: var(--surface); box-shadow: var(--shadow-md); }
.modal__panel--sm { max-width: 440px; }
.modal__panel--md { max-width: 620px; }
.modal__panel--lg { max-width: 860px; }
.modal__header { display: flex; justify-content: space-between; align-items: flex-start; gap: 18px; padding: 24px 25px 18px; border-bottom: 1px solid var(--line); }
.modal__header h2 { margin: 0; font-size: 22px; letter-spacing: -0.025em; line-height: 1.15; }
.modal__close { display: grid; place-items: center; width: 36px; height: 36px; border: 1px solid var(--line); border-radius: 9px; background: var(--surface-2); color: var(--muted); }
.modal__close:hover { color: var(--ink); border-color: var(--line-strong); }
.modal__body { padding: 22px 25px; overflow-y: auto; }
.modal__footer { display: flex; justify-content: flex-end; gap: 9px; padding: 17px 25px; border-top: 1px solid var(--line); background: var(--surface-2); }
.modal-enter-active, .modal-leave-active { transition: opacity 180ms ease; }
.modal-enter-active .modal__panel, .modal-leave-active .modal__panel { transition: transform 240ms var(--ease-out), opacity 180ms ease; }
.modal-enter-from, .modal-leave-to { opacity: 0; }
.modal-enter-from .modal__panel, .modal-leave-to .modal__panel { opacity: 0; transform: translateY(14px) scale(0.985); }
@media (max-width: 620px) { .modal { padding: 10px; align-items: end; } .modal__panel { max-height: 92dvh; border-radius: 20px 20px 14px 14px; } .modal__header, .modal__body, .modal__footer { padding-left: 18px; padding-right: 18px; } .modal__close { width: 44px; height: 44px; } }
</style>
