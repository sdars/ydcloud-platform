<script setup lang="ts">
withDefaults(defineProps<{
  open: boolean
  title: string
  message: string
  confirmLabel?: string
  busy?: boolean
  tone?: 'danger' | 'primary'
}>(), { confirmLabel: '确认', busy: false, tone: 'primary' })
const emit = defineEmits<{ close: []; confirm: [] }>()
</script>

<template>
  <BaseModal :open="open" :title="title" size="sm" :close-on-backdrop="!busy" @close="!busy && emit('close')">
    <div class="confirm-copy">
      <div class="confirm-icon" :class="{ 'confirm-icon--danger': tone === 'danger' }"><AppIcon :name="tone === 'danger' ? 'alert' : 'shield'" :size="22" /></div>
      <p>{{ message }}</p>
    </div>
    <template #footer>
      <button class="btn btn--secondary" type="button" :disabled="busy" @click="emit('close')">取消</button>
      <button class="btn" :class="tone === 'danger' ? 'btn--danger' : 'btn--accent'" type="button" :disabled="busy" @click="emit('confirm')">
        <span v-if="busy" class="spinner" />{{ busy ? '正在执行…' : confirmLabel }}
      </button>
    </template>
  </BaseModal>
</template>

<style scoped>
.confirm-copy { display: flex; gap: 15px; align-items: flex-start; }
.confirm-copy p { margin: 2px 0 0; color: var(--ink-2); line-height: 1.75; }
.confirm-icon { display: grid; place-items: center; width: 44px; height: 44px; flex: none; border-radius: 12px; color: var(--green); background: var(--green-soft); }
.confirm-icon--danger { color: var(--red); background: var(--red-soft); }
.spinner { width: 14px; height: 14px; border: 2px solid currentColor; border-right-color: transparent; border-radius: 50%; animation: spin 0.7s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
</style>
