<script setup lang="ts">
import type { MachineCandidate } from '~/types/api'

const props = withDefaults(defineProps<{
  open: boolean
  accountId: string
  machines: MachineCandidate[]
  selectedMachineId?: string | null
  loading?: boolean
}>(), { selectedMachineId: '', loading: false })
const emit = defineEmits<{ close: []; selected: [machine: MachineCandidate] }>()
const { request } = useApi()
const toast = useToast()
const { safeDisplay } = useFormatters()

const query = ref('')
const activeKey = ref('')
const busy = ref(false)
const errorMessage = ref('')

const usableMachines = computed(() => props.machines.filter((machine) => machine.machineId || machine.instanceId))
const filteredMachines = computed(() => {
  const term = query.value.trim().toLowerCase()
  if (!term) return usableMachines.value
  return usableMachines.value.filter((machine) => `${machine.machineName} ${machine.resourceStatus} ${machine.machineStatus}`.toLowerCase().includes(term))
})

function machineKey(machine: MachineCandidate) {
  return [machine.machineId, machine.instanceId, machine.resourcePoolUid].filter(Boolean).join('|') || machine.machineName
}

function machineName(machine: MachineCandidate, index: number) {
  return machine.machineName?.trim() ? safeDisplay(machine.machineName) : `云桌面 ${String(index + 1).padStart(2, '0')}`
}

function statusLabel(value?: string) {
  const normalized = String(value || '').toLowerCase()
  const map: Record<string, string> = {
    running: '运行中', online: '在线', available: '可用', started: '运行中',
    stopped: '已关机', offline: '离线', shutdown: '已关机', unavailable: '不可用',
    creating: '创建中', starting: '启动中', stopping: '停止中', error: '异常'
  }
  if (map[normalized]) return map[normalized]
  const raw = String(value || '')
  return /[\u4e00-\u9fff]/.test(raw) ? raw : (raw ? '状态已同步' : '')
}

async function confirmSelection() {
  if (busy.value || !activeKey.value) return
  const machine = usableMachines.value.find((item) => machineKey(item) === activeKey.value)
  if (!machine) return
  busy.value = true
  errorMessage.value = ''
  try {
    const body: Record<string, string> = { machine_id: machine.machineId || machine.instanceId }
    if (machine.machineName) body.machine_name = machine.machineName
    if (machine.instanceId) body.instance_id = machine.instanceId
    if (machine.resourcePoolUid) body.resource_pool_uid = machine.resourcePoolUid
    await request<unknown>(`/api/accounts/${props.accountId}/select-machine`, { method: 'POST', body })
    toast.success('云桌面已选定', machine.machineName ? safeDisplay(machine.machineName) : '连接目标已更新')
    emit('selected', machine)
    emit('close')
  } catch (error: unknown) {
    errorMessage.value = error instanceof Error ? error.message : '云桌面选择失败'
  } finally {
    busy.value = false
  }
}

watch(() => props.open, (open) => {
  if (!open) return
  query.value = ''
  errorMessage.value = ''
  activeKey.value = ''
  const machine = usableMachines.value.find((item) => item.machineId === props.selectedMachineId)
  if (machine) activeKey.value = machineKey(machine)
}, { immediate: true })
</script>

<template>
  <BaseModal :open="open" title="选择云桌面" eyebrow="CLOUD DESKTOP TARGET" size="md" :close-on-backdrop="!busy" @close="!busy && emit('close')">
    <div class="picker-intro">
      <span class="picker-intro__icon"><AppIcon name="monitor" :size="21" /></span>
      <p>从当前账号可访问的资源中选择连接目标。切换后，后续保活与设备操作都会作用于这台云桌面。</p>
    </div>

    <div v-if="loading" class="picker-loading">
      <SkeletonBlock v-for="n in 3" :key="n" height="66px" radius="11px" />
    </div>
    <div v-else-if="usableMachines.length" class="picker-content">
      <div class="picker-tools">
        <div class="search-field">
          <AppIcon name="search" :size="15" />
          <input v-model="query" type="search" name="machine_search" placeholder="搜索云桌面名称或状态" aria-label="搜索云桌面">
        </div>
        <span>{{ filteredMachines.length }} 台可选</span>
      </div>
      <div class="machine-list">
        <label
          v-for="(machine, index) in filteredMachines"
          :key="machineKey(machine)"
          class="machine-option"
          :class="{ 'machine-option--selected': activeKey === machineKey(machine) }"
        >
            <input v-model="activeKey" class="sr-only" type="radio" name="selected_machine" :value="machineKey(machine)">
          <span class="machine-option__icon"><AppIcon name="monitor" :size="18" /></span>
          <span class="machine-option__copy">
            <strong>{{ machineName(machine, index) }}</strong>
            <span>
              <span v-if="statusLabel(machine.resourceStatus)" class="machine-state">{{ statusLabel(machine.resourceStatus) }}</span>
              <span v-if="statusLabel(machine.machineStatus)" class="machine-state machine-state--muted">{{ statusLabel(machine.machineStatus) }}</span>
              <span v-if="!statusLabel(machine.resourceStatus) && !statusLabel(machine.machineStatus)" class="machine-state machine-state--muted">状态待同步</span>
            </span>
          </span>
          <span class="machine-option__radio"><span /></span>
        </label>
        <EmptyState v-if="!filteredMachines.length" icon="search" title="没有匹配的云桌面" description="尝试更换搜索关键词，或关闭后重新发现资源。" />
      </div>
      <div v-if="errorMessage" class="form-error" role="alert"><AppIcon name="alert" :size="16" /><span>{{ errorMessage }}</span></div>
    </div>
    <EmptyState v-else icon="monitor" title="没有发现可连接的云桌面" description="当前账号尚未返回可用资源。请确认登录状态、权限与资源分配后重新发现。" />

    <template #footer>
      <button class="btn btn--secondary" type="button" :disabled="busy" @click="emit('close')">取消</button>
      <button class="btn btn--accent" type="button" :disabled="busy || !activeKey" @click="confirmSelection">
        <span v-if="busy" class="spinner" />{{ busy ? '正在切换…' : '设为连接目标' }}
      </button>
    </template>
  </BaseModal>
</template>

<style scoped>
.picker-intro { display: flex; gap: 12px; align-items: flex-start; margin-bottom: 18px; padding: 13px 14px; border: 1px solid var(--line); border-radius: 11px; background: var(--surface-2); }
.picker-intro__icon { display: grid; place-items: center; width: 36px; height: 36px; flex: none; border-radius: 9px; background: var(--surface); color: var(--accent); }
.picker-intro p { margin: 1px 0 0; color: var(--muted); font-size: 11px; line-height: 1.65; }
.picker-loading { display: grid; gap: 8px; }
.picker-tools { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 10px; }
.picker-tools > span { flex: none; color: var(--muted); font-size: 10px; }
.search-field { display: flex; align-items: center; gap: 8px; width: min(100%, 320px); height: 46px; padding: 0 11px; border: 1px solid var(--line); border-radius: 9px; background: var(--surface); color: var(--muted); }
.search-field:focus-within { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(201,88,50,.1); }
.search-field input { min-width: 0; height: 44px; flex: 1; border: 0; outline: 0; background: transparent; color: var(--ink); font-size: 11px; }
.machine-list { max-height: 320px; overflow-y: auto; display: grid; gap: 7px; padding-right: 2px; }
.machine-option { display: grid; grid-template-columns: 38px 1fr 20px; gap: 11px; align-items: center; min-height: 66px; padding: 10px 12px; border: 1px solid var(--line); border-radius: 11px; background: var(--surface); cursor: pointer; transition: border-color .15s ease, background .15s ease; }
.machine-option:hover { border-color: var(--line-strong); background: var(--surface-2); }
.machine-option--selected { border-color: var(--accent); background: #fdf7f2; }
.machine-option__icon { display: grid; place-items: center; width: 38px; height: 38px; border-radius: 9px; background: var(--surface-3); color: var(--muted); }
.machine-option--selected .machine-option__icon { background: var(--accent-soft); color: var(--accent-strong); }
.machine-option__copy { min-width: 0; }
.machine-option__copy strong { display: block; overflow: hidden; font-size: 12px; font-weight: 680; text-overflow: ellipsis; white-space: nowrap; }
.machine-option__copy > span { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 5px; }
.machine-state { padding: 2px 6px; border-radius: 5px; background: var(--green-soft); color: var(--green); font-size: 9px; font-weight: 650; }
.machine-state--muted { background: var(--surface-3); color: var(--muted); }
.machine-option__radio { display: grid; place-items: center; width: 18px; height: 18px; border: 1px solid var(--line-strong); border-radius: 50%; }
.machine-option__radio span { width: 8px; height: 8px; border-radius: 50%; background: transparent; }
.machine-option--selected .machine-option__radio { border-color: var(--accent); }
.machine-option--selected .machine-option__radio span { background: var(--accent); }
.form-error { display: flex; gap: 8px; align-items: flex-start; margin-top: 12px; padding: 10px 12px; border: 1px solid #e7c9c5; border-radius: 9px; background: var(--red-soft); color: var(--red); font-size: 11px; line-height: 1.55; }
.form-error svg { flex: none; margin-top: 1px; }
.spinner { width: 14px; height: 14px; border: 2px solid currentColor; border-right-color: transparent; border-radius: 50%; animation: spin .7s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
@media (max-width: 520px) { .picker-tools { align-items: stretch; flex-direction: column; } .search-field { width: 100%; } .machine-list { max-height: 46dvh; } }
</style>
