<script setup lang="ts">
withDefaults(defineProps<{ label: string; value: string | number; hint?: string; icon?: string; tone?: 'default' | 'success' | 'warning' | 'danger' }>(), {
  hint: '', icon: '', tone: 'default'
})
</script>

<template>
  <article class="reading-stat" :class="`reading-stat--${tone}`">
    <div class="reading-stat__top"><span>{{ label }}</span><AppIcon v-if="icon" :name="icon" :size="17" /></div>
    <strong>{{ value }}</strong>
    <p v-if="hint">{{ hint }}</p>
  </article>
</template>

<style scoped>
.reading-stat { min-width: 0; padding: 18px 20px; border-left: 1px solid var(--line); }
.reading-stat:first-child { border-left: 0; }
.reading-stat__top { display: flex; align-items: center; justify-content: space-between; gap: 10px; color: var(--muted); font-size: 11px; font-weight: 650; }
.reading-stat__top svg { color: var(--muted-2); }
.reading-stat strong { display: block; margin-top: 11px; font-size: clamp(28px, 3vw, 38px); line-height: 1; letter-spacing: -0.055em; font-weight: 740; font-variant-numeric: tabular-nums; }
.reading-stat p { margin: 8px 0 0; color: var(--muted); font-size: 11px; }
.reading-stat--success strong { color: var(--green); }
.reading-stat--warning strong { color: var(--amber); }
.reading-stat--danger strong { color: var(--red); }
@media (max-width: 760px) { .reading-stat { padding: 15px 16px; border-left: 0; border-top: 1px solid var(--line); } .reading-stat:nth-child(2) { border-top: 0; } }
</style>
