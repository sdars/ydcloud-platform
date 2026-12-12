<script setup lang="ts">
withDefaults(defineProps<{ icon?: string; title: string; description?: string }>(), { icon: 'grid', description: '' })
</script>

<template>
  <div class="empty-state">
    <div class="empty-state__icon"><AppIcon :name="icon" :size="25" /></div>
    <h3>{{ title }}</h3>
    <p v-if="description">{{ description }}</p>
    <div v-if="$slots.default" class="empty-state__action"><slot /></div>
  </div>
</template>

<style scoped>
.empty-state { display: grid; justify-items: center; padding: clamp(38px, 7vw, 78px) 24px; text-align: center; }
.empty-state__icon { display: grid; place-items: center; width: 56px; height: 56px; margin-bottom: 16px; border: 1px solid var(--line); border-radius: 17px; background: var(--surface-2); color: var(--muted); }
h3 { margin: 0; font-size: 17px; letter-spacing: -0.02em; }
p { max-width: 420px; margin: 7px 0 0; color: var(--muted); font-size: 12px; line-height: 1.7; }
.empty-state__action { margin-top: 18px; }
</style>
