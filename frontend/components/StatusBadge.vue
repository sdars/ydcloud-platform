<script setup lang="ts">
import type { StatusMeta } from '~/composables/useFormatters'
const props = withDefaults(defineProps<{ status?: string | null; label?: string; tone?: StatusMeta['tone'] }>(), {
  status: '',
  label: '',
  tone: undefined
})
const { statusMeta } = useFormatters()
const meta = computed(() => statusMeta(props.status))
</script>

<template>
  <span class="status-badge" :class="`status-badge--${tone || meta.tone}`">
    <span class="status-badge__dot" />
    {{ label || meta.label }}
  </span>
</template>

<style scoped>
.status-badge { display: inline-flex; align-items: center; gap: 7px; min-height: 27px; padding: 0 9px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.01em; white-space: nowrap; }
.status-badge__dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; box-shadow: 0 0 0 3px color-mix(in srgb, currentColor 14%, transparent); }
.status-badge--success { color: var(--green); background: var(--green-soft); }
.status-badge--warning { color: var(--amber); background: var(--amber-soft); }
.status-badge--danger { color: var(--red); background: var(--red-soft); }
.status-badge--info { color: #4b626d; background: #e8eef0; }
.status-badge--neutral { color: var(--muted); background: var(--surface-3); }
</style>
