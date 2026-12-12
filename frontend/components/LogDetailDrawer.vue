<script setup lang="ts">
import type { JobLog } from '~/types/api'

const props = withDefaults(defineProps<{ open: boolean; log?: JobLog | null; accountName?: string }>(), { log: null, accountName: '' })
const emit = defineEmits<{ close: [] }>()
const { actionLabel, formatDate, detailRows, logSummary, maskIdentifier, safeText } = useFormatters()

const rows = computed(() => props.log ? detailRows(props.log.detail) : [])
const summary = computed(() => props.log ? logSummary(props.log) : '')
</script>

<template>
  <SideDrawer :open="open" title="运行记录" eyebrow="ACTIVITY DETAIL" width="sm" @close="emit('close')">
    <template v-if="log">
      <div class="log-verdict" :class="{ 'log-verdict--failed': !log.ok }">
        <span class="log-verdict__icon"><AppIcon :name="log.ok ? 'check' : 'alert'" :size="20" /></span>
        <div>
          <span>{{ log.ok ? '执行完成' : '执行未完成' }}</span>
          <strong>{{ actionLabel(log.action) }}</strong>
        </div>
        <StatusBadge :status="log.ok ? 'ok' : 'error'" :label="log.ok ? '成功' : '失败'" :tone="log.ok ? 'success' : 'danger'" />
      </div>

      <div class="log-summary">
        <p>{{ safeText(log.message) || summary }}</p>
      </div>

      <dl class="detail-list">
        <div><dt>云账号</dt><dd>{{ accountName || maskIdentifier(log.account_id) }}</dd></div>
        <div><dt>执行动作</dt><dd>{{ actionLabel(log.action) }}</dd></div>
        <div><dt>发生时间</dt><dd>{{ formatDate(log.created_at) }}</dd></div>
        <div><dt>记录编号</dt><dd class="mono">{{ maskIdentifier(log.id) }}</dd></div>
      </dl>

      <section class="diagnostic-section">
        <div class="diagnostic-section__head">
          <div><p class="eyebrow">PROTOCOL NOTES</p><h3>协议执行摘要</h3></div>
          <span class="chip">已脱敏</span>
        </div>
        <dl v-if="rows.length" class="diagnostic-list">
          <div v-for="(row, index) in rows" :key="`${row.label}-${index}`"><dt>{{ row.label }}</dt><dd>{{ row.value }}</dd></div>
        </dl>
        <div v-else class="diagnostic-empty">
          <AppIcon name="clipboard" :size="19" />
          <span>该记录没有附加协议字段。原始执行结果仍可在后端运行轨迹中查询。</span>
        </div>
        <p class="diagnostic-note"><AppIcon name="lock" :size="13" />访问凭据、票据、密码、网络地址与完整设备标识不会在此显示。</p>
      </section>
    </template>
  </SideDrawer>
</template>

<style scoped>
.log-verdict { display: flex; align-items: center; gap: 12px; padding: 15px; border: 1px solid #cfe0d6; border-radius: 12px; background: var(--green-soft); }
.log-verdict--failed { border-color: #e7c9c5; background: var(--red-soft); }
.log-verdict__icon { display: grid; place-items: center; width: 38px; height: 38px; flex: none; border-radius: 10px; background: rgba(255,255,255,.52); color: var(--green); }
.log-verdict--failed .log-verdict__icon { color: var(--red); }
.log-verdict div { display: grid; flex: 1; gap: 2px; }
.log-verdict div span { color: var(--muted); font-size: 9.5px; }
.log-verdict div strong { color: var(--ink-2); font-size: 13px; }
.log-summary { margin: 18px 0; padding: 2px 2px 18px; border-bottom: 1px solid var(--line); }
.log-summary p { margin: 0; color: var(--ink-2); font-size: 13px; line-height: 1.75; }
.detail-list, .diagnostic-list { margin: 0; }
.detail-list > div, .diagnostic-list > div { display: grid; grid-template-columns: minmax(90px, .72fr) 1.5fr; gap: 15px; padding: 9px 2px; border-bottom: 1px solid rgba(222,217,207,.65); }
.detail-list > div:last-child, .diagnostic-list > div:last-child { border-bottom: 0; }
dt { color: var(--muted); font-size: 10.5px; }
dd { margin: 0; min-width: 0; overflow-wrap: anywhere; color: var(--ink-2); font-size: 11px; text-align: right; }
.diagnostic-section { margin-top: 26px; padding-top: 21px; border-top: 1px solid var(--line); }
.diagnostic-section__head { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; margin-bottom: 9px; }
.diagnostic-section__head h3 { margin: 0; font-size: 15px; letter-spacing: -.02em; }
.diagnostic-list { padding: 3px 11px; border: 1px solid var(--line); border-radius: 10px; background: var(--surface-2); }
.diagnostic-empty { display: flex; gap: 10px; align-items: flex-start; padding: 14px; border: 1px dashed var(--line-strong); border-radius: 10px; color: var(--muted); font-size: 10.5px; line-height: 1.6; }
.diagnostic-empty svg { flex: none; }
.diagnostic-note { display: flex; align-items: flex-start; gap: 7px; margin: 12px 0 0; color: var(--muted-2); font-size: 9.5px; line-height: 1.55; }
.diagnostic-note svg { flex: none; margin-top: 1px; }
</style>
