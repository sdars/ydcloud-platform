<script setup lang="ts">
withDefaults(defineProps<{ eyebrow?: string; title: string; description?: string }>(), {
  eyebrow: '',
  description: ''
})
</script>

<template>
  <header class="page-header">
    <div class="page-header__copy">
      <p v-if="eyebrow" class="eyebrow">{{ eyebrow }}</p>
      <h1>{{ title }}</h1>
      <p v-if="description" class="page-header__description">{{ description }}</p>
    </div>
    <div v-if="$slots.actions" class="page-header__actions">
      <slot name="actions" />
    </div>
  </header>
</template>

<style scoped>
.page-header { display: flex; align-items: flex-end; justify-content: space-between; gap: 24px; margin-bottom: 24px; }
.page-header__copy { min-width: 0; }
h1 { margin: 0; font-size: clamp(28px, 3vw, 42px); line-height: 1.08; letter-spacing: -0.045em; font-weight: 760; }
.page-header__description { max-width: 700px; margin: 9px 0 0; color: var(--muted); font-size: 13px; line-height: 1.65; }
.page-header__actions { display: flex; align-items: center; gap: 9px; flex: none; }
@media (max-width: 720px) { .page-header { align-items: flex-start; flex-direction: column; gap: 16px; } .page-header__actions { width: 100%; } }
</style>
