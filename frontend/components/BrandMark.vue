<script setup lang="ts">
withDefaults(defineProps<{ compact?: boolean; light?: boolean }>(), {
  compact: false,
  light: false
})
</script>

<template>
  <div class="brand brand-slot brand-block" :class="{ 'brand--light': light, 'brand--compact': compact }">
    <svg class="brand__mark brand-mark" viewBox="0 0 40 40" aria-hidden="true" data-brand-mark>
      <rect x="1" y="1" width="38" height="38" rx="11" fill="currentColor" opacity="0.08" />
      <path d="M12 12.5h11.2a7.5 7.5 0 0 1 0 15H12" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" />
      <path d="M16.8 20h8.4" fill="none" stroke="var(--accent)" stroke-width="2.6" stroke-linecap="round" />
      <circle cx="30.5" cy="9.5" r="2.2" fill="var(--accent)" />
    </svg>
    <div class="brand__type brand-copy">
      <strong>云枢</strong>
      <span>Cloud Operations</span>
    </div>
  </div>
</template>

<style scoped>
.brand { display: inline-flex; align-items: center; gap: 11px; min-width: 0; color: var(--ink); transition: gap 300ms var(--ease-out); }
.brand--light { color: var(--sidebar-text); }
.brand__mark { width: 40px; height: 40px; flex: none; }
.brand__type { display: grid; max-width: 132px; overflow: hidden; line-height: 1.1; opacity: 1; transform: translateX(0); transition: max-width 360ms var(--ease-out), opacity 180ms ease, transform 360ms var(--ease-out); }
.brand__type strong { font-size: 18px; font-weight: 750; letter-spacing: 0.08em; }
.brand__type span { margin-top: 5px; color: var(--muted); font-size: 9px; font-weight: 700; letter-spacing: 0.16em; text-transform: uppercase; }
.brand--light .brand__type span { color: var(--sidebar-muted); }
.brand--compact { gap: 0; }
.brand--compact .brand__mark { width: 36px; height: 36px; }
.brand--compact .brand__type { max-width: 0; opacity: 0; transform: translateX(-6px); }
</style>
