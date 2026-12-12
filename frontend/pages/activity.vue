<script setup lang="ts">
import type { CloudAccount, JobLog } from '~/types/api'

definePageMeta({ title: '运行日志' })
useHead({ title: '运行日志' })

const route = useRoute()
const router = useRouter()
const { request } = useApi()
const toast = useToast()
const { actionLabel, formatDate, relativeTime, logSummary, safeText, safeDisplay } = useFormatters()

const logs = ref<JobLog[]>([])
const accounts = ref<CloudAccount[]>([])
const loading = ref(true)
const refreshing = ref(false)
const errorMessage = ref('')
const accountFilter = ref('')
const outcomeFilter = ref<'all' | 'success' | 'failed'>('all')
const actionFilter = ref('')
const searchTerm = ref('')
const limit = ref(100)
const selectedLog = ref<JobLog | null>(null)
const drawerOpen = ref(false)
const outcomeOptions: Array<{ key: 'all' | 'success' | 'failed'; label: string }> = [
  { key: 'all', label: '全部' }, { key: 'success', label: '成功' }, { key: 'failed', label: '未完成' }
]
let hydrated = false

const accountMap = computed(() => new Map(accounts.value.map((account) => [account.id, account])))
const actionOptions = computed(() => {
  const counts = new Map<string, number>()
  for (const log of logs.value) counts.set(log.action, (counts.get(log.action) || 0) + 1)
  return [...counts.entries()].sort((a, b) => b[1] - a[1])
})
const filteredLogs = computed(() => {
  const term = searchTerm.value.trim().toLowerCase()
  return logs.value.filter((log) => {
    if (accountFilter.value && log.account_id !== accountFilter.value) return false
    if (outcomeFilter.value === 'success' && !log.ok) return false
    if (outcomeFilter.value === 'failed' && log.ok) return false
    if (actionFilter.value && log.action !== actionFilter.value) return false
    if (!term) return true
    return [log.message, logSummary(log), actionLabel(log.action), accountName(log.account_id)]
      .some((value) => String(value).toLowerCase().includes(term))
  })
})
const groupedLogs = computed(() => {
  const groups = new Map<string, JobLog[]>()
  for (const log of filteredLogs.value) {
    const key = dateKey(log.created_at)
    if (!groups.has(key)) groups.set(key, [])
    groups.get(key)!.push(log)
  }
  return [...groups.entries()].map(([key, items]) => ({ key, label: dateGroupLabel(items[0]?.created_at), items }))
})
const summary = computed(() => ({
  total: logs.value.length,
  success: logs.value.filter((log) => log.ok).length,
  failed: logs.value.filter((log) => !log.ok).length,
  accounts: new Set(logs.value.map((log) => log.account_id)).size
}))

function accountName(accountId: string) {
  return safeDisplay(accountMap.value.get(accountId)?.label || '已移除的云账号')
}

function dateKey(value: string) {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? 'unknown' : `${date.getFullYear()}-${date.getMonth() + 1}-${date.getDate()}`
}

function dateGroupLabel(value?: string) {
  if (!value) return '日期未知'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '日期未知'
  const now = new Date()
  const today = date.toDateString() === now.toDateString()
  const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1).toDateString() === date.toDateString()
  if (today) return '今天'
  if (yesterday) return '昨天'
  return new Intl.DateTimeFormat('zh-CN', { year: 'numeric', month: 'long', day: 'numeric', weekday: 'short' }).format(date)
}

function openLog(log: JobLog) {
  selectedLog.value = log
  drawerOpen.value = true
}

function setAccountFilter(value: string) {
  accountFilter.value = value
  void router.replace({ query: { ...route.query, account: value || undefined, action: undefined } })
}

function clearFilters() {
  accountFilter.value = ''
  outcomeFilter.value = 'all'
  actionFilter.value = ''
  searchTerm.value = ''
  void router.replace({ query: {} })
}

async function load(initial = false) {
  if (initial) loading.value = true
  else refreshing.value = true
  try {
    const [accountResult, logResult] = await Promise.allSettled([
      request<CloudAccount[]>('/api/accounts'),
      request<JobLog[]>('/api/logs', { query: { limit: limit.value } })
    ])
    if (logResult.status === 'rejected') throw logResult.reason
    accounts.value = accountResult.status === 'fulfilled' ? accountResult.value : []
    logs.value = logResult.value
    errorMessage.value = ''
  } catch (error: unknown) {
    errorMessage.value = error instanceof Error ? error.message : '运行记录加载失败'
  } finally {
    loading.value = false
    refreshing.value = false
  }
}

async function manualRefresh() {
  await load(false)
  if (!errorMessage.value) toast.success('运行记录已同步')
}

function hydrateState() {
  if (typeof route.query.account === 'string') accountFilter.value = route.query.account
  if (typeof route.query.action === 'string') actionFilter.value = route.query.action
  if (import.meta.client) {
    const storedLimit = Number(window.localStorage.getItem('yd:logs-limit'))
    if ([50, 100, 200, 500].includes(storedLimit)) limit.value = storedLimit
    const storedOutcome = window.localStorage.getItem('yd:logs-outcome')
    if (storedOutcome && ['all', 'success', 'failed'].includes(storedOutcome)) outcomeFilter.value = storedOutcome as typeof outcomeFilter.value
    actionFilter.value = window.localStorage.getItem('yd:logs-action') || ''
    searchTerm.value = window.localStorage.getItem('yd:logs-search') || ''
  }
}

watch(outcomeFilter, (value) => { if (import.meta.client) window.localStorage.setItem('yd:logs-outcome', value) })
watch(actionFilter, (value) => { if (import.meta.client) window.localStorage.setItem('yd:logs-action', value) })
watch(searchTerm, (value) => { if (import.meta.client) window.localStorage.setItem('yd:logs-search', value) })
watch(limit, (value) => {
  if (import.meta.client) window.localStorage.setItem('yd:logs-limit', String(value))
  if (hydrated) void load(false)
})
watch(() => route.query.account, (value) => { accountFilter.value = typeof value === 'string' ? value : '' })

onMounted(() => {
  hydrateState()
  hydrated = true
  void load(true)
})

usePoll(() => load(false), 20_000)
</script>

<template>
  <div class="activity-page">
    <PageHeader
      eyebrow="OPERATIONS ACTIVITY"
      title="运行日志"
      description="检索登录、验证、保活与设备操作的真实执行结果。点击任一记录查看已脱敏的协议执行摘要。"
    >
      <template #actions>
        <button class="btn btn--secondary" type="button" :disabled="refreshing || loading" @click="manualRefresh">
          <AppIcon name="refresh" :size="15" :class="{ 'is-spinning': refreshing }" />{{ refreshing ? '同步中' : '刷新记录' }}
        </button>
      </template>
    </PageHeader>

    <div v-if="errorMessage && logs.length" class="inline-error" role="status"><AppIcon name="alert" :size="16" /><span>{{ errorMessage }}。当前展示上一次同步记录。</span><button type="button" @click="load(false)">重试</button></div>

    <div v-if="loading" class="activity-layout">
      <aside class="surface activity-sidebar"><div class="sidebar-skeleton"><SkeletonBlock v-for="n in 4" :key="n" height="60px" radius="9px" /></div></aside>
      <div class="surface activity-main"><div class="log-skeleton"><SkeletonBlock v-for="n in 7" :key="n" height="66px" radius="9px" /></div></div>
    </div>

    <ErrorState v-else-if="errorMessage && !logs.length" :message="errorMessage" title="无法加载运行日志" @retry="load(true)" />

    <div v-else class="activity-layout">
      <aside class="surface activity-sidebar">
        <header class="activity-sidebar__head"><p class="eyebrow">OBSERVATION WINDOW</p><h2>记录概览</h2></header>
        <div class="summary-stack">
          <div class="summary-cell"><span>已载入记录</span><strong>{{ summary.total }}</strong><small>最近 {{ limit }} 条窗口</small></div>
          <div class="summary-row"><span><i class="summary-dot summary-dot--green" />执行成功</span><strong>{{ summary.success }}</strong></div>
          <div class="summary-row"><span><i class="summary-dot summary-dot--red" />执行未完成</span><strong>{{ summary.failed }}</strong></div>
          <div class="summary-row"><span><i class="summary-dot summary-dot--muted" />涉及云账号</span><strong>{{ summary.accounts }}</strong></div>
        </div>
        <div class="activity-sidebar__section">
          <label for="log-account-filter">云账号</label>
          <select id="log-account-filter" :value="accountFilter" class="select" name="account_filter" @change="setAccountFilter(($event.target as HTMLSelectElement).value)">
            <option value="">全部云账号</option>
            <option v-for="account in accounts" :key="account.id" :value="account.id">{{ safeDisplay(account.label) }}</option>
          </select>
        </div>
        <div class="activity-sidebar__section">
          <label for="log-action-filter">执行动作</label>
          <select id="log-action-filter" v-model="actionFilter" class="select" name="action_filter">
            <option value="">全部动作</option>
            <option v-for="[action, count] in actionOptions" :key="action" :value="action">{{ actionLabel(action) }} · {{ count }}</option>
          </select>
        </div>
        <div class="activity-sidebar__section">
          <label for="log-limit">记录窗口</label>
          <select id="log-limit" v-model.number="limit" class="select" name="log_limit">
            <option :value="50">最近 50 条</option>
            <option :value="100">最近 100 条</option>
            <option :value="200">最近 200 条</option>
            <option :value="500">最近 500 条</option>
          </select>
        </div>
        <div class="activity-sidebar__note"><AppIcon name="lock" :size="14" /><span>访问凭据、密码、网络地址与完整设备标识不会显示在日志视图中。</span></div>
      </aside>

      <section class="surface activity-main">
        <div class="activity-toolbar">
          <div class="outcome-tabs" role="tablist" aria-label="执行结果筛选">
            <button v-for="item in outcomeOptions" :key="item.key" type="button" role="tab" :aria-selected="outcomeFilter === item.key" :class="{ 'outcome-tab--active': outcomeFilter === item.key }" @click="outcomeFilter = item.key">{{ item.label }}</button>
          </div>
          <div class="activity-search"><AppIcon name="search" :size="14" /><input v-model="searchTerm" type="search" name="log_search" placeholder="搜索动作、账号或结果" aria-label="搜索运行日志"><button v-if="searchTerm || accountFilter || actionFilter || outcomeFilter !== 'all'" type="button" aria-label="清除全部筛选" @click="clearFilters"><AppIcon name="close" :size="12" /></button></div>
        </div>

        <div v-if="groupedLogs.length" class="timeline">
          <section v-for="group in groupedLogs" :key="group.key" class="timeline-group">
            <header class="timeline-group__head"><span>{{ group.label }}</span><i /> <small>{{ group.items.length }} 条</small></header>
            <div class="timeline-list task-list">
              <button v-for="log in group.items" :key="log.id" type="button" class="timeline-row" @click="openLog(log)">
                <span class="timeline-row__rail"><i :class="{ 'failed': !log.ok }" /></span>
                <span class="timeline-row__time"><strong>{{ formatDate(log.created_at).split(' ').at(-1) }}</strong><small>{{ relativeTime(log.created_at) }}</small></span>
                <span class="timeline-row__copy">
                  <span class="timeline-row__action"><strong>{{ actionLabel(log.action) }}</strong><span class="timeline-account">{{ accountName(log.account_id) }}</span><StatusBadge :status="log.ok ? 'ok' : 'error'" :label="log.ok ? '成功' : '未完成'" :tone="log.ok ? 'success' : 'danger'" /></span>
                  <span class="timeline-row__message">{{ safeText(log.message) || logSummary(log) }}</span>
                </span>
                <span class="timeline-row__open"><AppIcon name="chevron-right" :size="14" /></span>
              </button>
            </div>
          </section>
        </div>

        <EmptyState v-else-if="!logs.length" icon="activity" title="还没有运行记录" description="接入云账号并执行登录、发现或保活后，真实结果会出现在这里。">
          <NuxtLink class="btn btn--accent" to="/accounts">前往云账号</NuxtLink>
        </EmptyState>
        <EmptyState v-else icon="search" title="没有匹配的运行记录" description="当前账号、动作、结果或搜索条件没有找到记录。调整筛选条件后再试。">
          <button class="btn btn--secondary" type="button" @click="clearFilters">清除全部筛选</button>
        </EmptyState>

        <footer class="activity-footer"><span>当前显示 {{ filteredLogs.length }} 条记录</span><span><i />打开页面期间自动同步</span></footer>
      </section>
    </div>

    <LogDetailDrawer :open="drawerOpen" :log="selectedLog" :account-name="selectedLog ? accountName(selectedLog.account_id) : ''" @close="drawerOpen = false" />
  </div>
</template>

<style scoped>
.activity-page { display: grid; gap: 20px; }
.inline-error { display: flex; gap: 8px; align-items: center; padding: 9px 11px; border: 1px solid #e7c9c5; border-radius: 8px; background: var(--red-soft); color: var(--red); font-size: 10px; }
.inline-error span { flex: 1; }
.inline-error button { border: 0; background: transparent; color: var(--red); font-size: 9.5px; text-decoration: underline; }
.activity-layout { display: grid; grid-template-columns: 228px minmax(0, 1fr); gap: 17px; align-items: start; }
.activity-sidebar { overflow: hidden; position: sticky; top: 82px; }
.activity-sidebar__head { padding: 18px 17px 14px; border-bottom: 1px solid var(--line); }
.activity-sidebar__head h2 { margin: 0; font-size: 16px; font-weight: 720; letter-spacing: -.025em; }
.activity-sidebar__head .eyebrow { margin-bottom: 4px; font-size: 8.5px; }
.summary-stack { padding: 8px 17px 13px; border-bottom: 1px solid var(--line); }
.summary-cell { padding: 8px 0 12px; border-bottom: 1px solid var(--line); }
.summary-cell span { color: var(--muted); font-size: 9px; }
.summary-cell strong { display: block; margin: 3px 0 1px; font-size: 27px; font-weight: 740; line-height: 1; letter-spacing: -.05em; }
.summary-cell small { color: var(--muted-2); font-size: 8.5px; }
.summary-row { display: flex; align-items: center; justify-content: space-between; padding: 7px 0; color: var(--muted); font-size: 9px; }
.summary-row span { display: inline-flex; align-items: center; gap: 6px; }
.summary-row strong { color: var(--ink-2); font-size: 10px; font-variant-numeric: tabular-nums; }
.summary-dot { width: 5px; height: 5px; border-radius: 50%; }
.summary-dot--green { background: var(--green); }
.summary-dot--red { background: var(--red); }
.summary-dot--muted { background: var(--muted-2); }
.activity-sidebar__section { display: grid; gap: 6px; padding: 12px 17px 0; }
.activity-sidebar__section label { color: var(--muted); font-size: 8.5px; font-weight: 650; }
.activity-sidebar__section .select { min-height: 44px; height: 44px; font-size: 9.5px; padding-left: 9px; background-position: calc(100% - 15px) 19px, calc(100% - 10px) 19px; }
.activity-sidebar__note { display: flex; gap: 7px; align-items: flex-start; margin: 15px 12px 14px; padding: 10px; border-radius: 8px; background: var(--surface-2); color: var(--muted); font-size: 8.5px; line-height: 1.55; }
.activity-sidebar__note svg { flex: none; margin-top: 1px; }
.sidebar-skeleton, .log-skeleton { display: grid; gap: 9px; padding: 17px; }
.activity-main { min-width: 0; overflow: hidden; }
.activity-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 15px; padding: 13px 17px; border-bottom: 1px solid var(--line); }
.outcome-tabs { display: flex; gap: 2px; }
.outcome-tabs button { min-width: 44px; min-height: 44px; padding: 0 10px; border: 0; border-radius: 6px; background: transparent; color: var(--muted); font-size: 9.5px; font-weight: 620; }
.outcome-tabs button:hover { background: var(--surface-2); color: var(--ink-2); }
.outcome-tabs .outcome-tab--active { background: var(--ink); color: var(--surface); }
.activity-search { display: flex; align-items: center; gap: 7px; width: min(230px, 100%); height: 46px; padding: 0 9px; border: 1px solid var(--line); border-radius: 8px; color: var(--muted); }
.activity-search:focus-within { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(201,88,50,.1); }
.activity-search input { min-width: 0; height: 44px; flex: 1; border: 0; outline: 0; background: transparent; color: var(--ink); font-size: 9.5px; }
.activity-search button { display: grid; place-items: center; width: 44px; height: 44px; margin-right: -9px; border: 0; border-radius: 7px; background: transparent; color: var(--muted); }
.timeline { padding: 2px 20px 9px; }
.timeline-group__head { display: flex; align-items: center; gap: 9px; padding: 15px 0 5px; color: var(--ink-2); font-size: 10px; font-weight: 680; }
.timeline-group__head i { height: 1px; flex: 1; background: var(--line); }
.timeline-group__head small { color: var(--muted); font-size: 8.5px; font-weight: 500; }
.timeline-row { position: relative; width: 100%; display: grid; grid-template-columns: 21px 54px minmax(0,1fr) 16px; gap: 10px; align-items: start; min-height: 63px; padding: 10px 0; border: 0; border-bottom: 1px solid rgba(222,217,207,.58); background: transparent; color: var(--ink); text-align: left; }
.timeline-row:hover { background: linear-gradient(90deg, transparent, rgba(248,245,238,.8), transparent); }
.timeline-row__rail { display: flex; justify-content: center; padding-top: 4px; }
.timeline-row__rail i { width: 7px; height: 7px; border-radius: 50%; background: var(--green); box-shadow: 0 0 0 3px var(--green-soft); }
.timeline-row__rail i.failed { background: var(--red); box-shadow: 0 0 0 3px var(--red-soft); }
.timeline-row__time { display: grid; gap: 2px; padding-top: 1px; }
.timeline-row__time strong { color: var(--ink-2); font-family: var(--font-mono); font-size: 9.5px; font-weight: 550; }
.timeline-row__time small { color: var(--muted-2); font-size: 8px; white-space: nowrap; }
.timeline-row__copy { display: grid; min-width: 0; gap: 5px; }
.timeline-row__action { display: flex; align-items: center; flex-wrap: wrap; gap: 7px; }
.timeline-row__action > strong { font-size: 10.5px; font-weight: 680; }
.timeline-account { max-width: 190px; overflow: hidden; padding: 1px 5px; border-radius: 4px; background: var(--surface-3); color: var(--muted); font-size: 8px; text-overflow: ellipsis; white-space: nowrap; }
.timeline-row__message { overflow: hidden; color: var(--muted); font-size: 9.5px; line-height: 1.5; text-overflow: ellipsis; white-space: nowrap; }
.timeline-row__open { display: grid; place-items: center; align-self: center; color: var(--line-strong); }
.activity-footer { display: flex; justify-content: space-between; padding: 11px 18px; border-top: 1px solid var(--line); background: var(--surface-2); color: var(--muted); font-size: 8.5px; }
.activity-footer span:last-child { display: inline-flex; align-items: center; gap: 5px; }
.activity-footer i { width: 5px; height: 5px; border-radius: 50%; background: var(--green); }
.is-spinning { animation: spin .8s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
@media (max-width: 950px) { .activity-layout { grid-template-columns: 1fr; } .activity-sidebar { position: static; } .summary-stack { display: grid; grid-template-columns: repeat(4,1fr); gap: 12px; } .summary-cell { border-bottom: 0; } .activity-sidebar__section { display: inline-grid; width: calc(50% - 7px); margin-bottom: 13px; } .activity-sidebar__section:nth-of-type(2) { margin-left: 0; } .activity-sidebar__note { margin-top: 0; } }
@media (max-width: 1040px) {
}
@media (max-width: 620px) {
  .activity-toolbar { align-items: stretch; flex-direction: column; }
  .activity-search { width: 100%; }
  .summary-stack { grid-template-columns: 1fr 1fr; }
  .summary-cell { border-bottom: 1px solid var(--line); }
  .activity-sidebar__section { width: 100%; }
  .timeline { padding-left: 14px; padding-right: 14px; }
  .timeline-row { grid-template-columns: 16px 44px minmax(0,1fr) 14px; gap: 7px; }
  .timeline-row__message { display: -webkit-box; white-space: normal; -webkit-box-orient: vertical; -webkit-line-clamp: 2; }
  .timeline-account { max-width: 110px; }
}
</style>
