<script setup lang="ts">
defineProps<{ message: string; title?: string }>()
defineEmits<{ retry: [] }>()
</script>

<template>
  <div class="error-state" role="alert">
    <div class="error-state__icon"><AppIcon name="alert" :size="21" /></div>
    <div><strong>{{ title || '数据暂时不可用' }}</strong><p>{{ message }}</p></div>
    <button class="btn btn--secondary btn--sm" type="button" @click="$emit('retry')"><AppIcon name="refresh" :size="14" />重试</button>
  </div>
</template>

<style scoped>
.error-state { display: flex; align-items: center; gap: 12px; padding: 14px 16px; border: 1px solid #e7c9c5; border-radius: 12px; background: var(--red-soft); color: var(--red); }
.error-state__icon { display: grid; place-items: center; width: 34px; height: 34px; flex: none; border-radius: 9px; background: rgba(255,255,255,.48); }
.error-state div:nth-child(2) { flex: 1; min-width: 0; }
.error-state strong { display: block; font-size: 12px; }
.error-state p { margin: 2px 0 0; font-size: 11px; line-height: 1.5; }
.error-state .btn { flex: none; }
@media (max-width: 620px) { .error-state { align-items: flex-start; flex-wrap: wrap; } .error-state .btn { width: 100%; } }
</style>
