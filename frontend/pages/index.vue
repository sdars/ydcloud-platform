<script setup lang="ts">
import type { CloudAccount, DashboardPayload, JobLog } from '~/types/api'

definePageMeta({ title: '运营总览' })
useHead({ title: '运营总览' })

const { request } = useApi()
const auth = useAuth()
const toast = useToast()
const { formatDate, relativeTime, statusMeta, accountAttention, exchangeNotice, maskIdentity, actionLabel, logSummary, safeText, safeDisplay } = useFormatters()

const dashboard = ref<DashboardPayload | null>(null)
const loading = ref(true)
const refreshing = ref(false)
const errorMessage = ref('')
const createOpen = ref(false)
const selectedLog = ref<JobLog | null>(null)
const logDrawerOpen = ref(false)

const accounts = computed(() => dashboard.value?.accounts || [])
const recentLogs = computed(() => dashboard.value?.recent_logs || [])
const stats = computed(() => dashboard.value?.stats || { total_accounts: 0, enabled_accounts: 0, online_accounts: 0, error_accounts: 0 })
const attentionAccounts = computed(() => accounts.value.filter(accountAttention))
const focusedAccounts = computed(() => {
  return [...accounts.value].sort((a, b) => {
    const attentionDelta = Number(accountAttention(b)) - Number(accountAttention(a))
    if (attentionDelta) return attentionDelta
    return new Date(b.last_run_at || b.updated_at).getTime() - new Date(a.last_run_at || a.updated_at).getTime()
  }).slice(0, 6)
})
const onlinePercent = computed(() => stats.value.total_accounts ? Math.round((stats.value.online_accounts / stats.value.total_accounts) * 100) : 0)
const enabledPercent = computed(() => stats.value.total_accounts ? Math.round((stats.value.enabled_accounts / stats.value.total_accounts) * 100) : 0)
const dialStyle = computed(() => ({ '--value': `${onlinePercent.value * 3.6}deg` }))
const greeting = computed(() => {
  const hour = new Date().getHours()
  if (hour < 6) return '夜深了'
  if (hour < 12) return '上午好'
  if (hour < 18) return '下午好'
  return '晚上好'
})
const displayName = computed(() => {
  const value = auth.user.value?.display_name || auth.user.value?.username || ''
  return value ? safeDisplay(value) : ''
})
const scopeLabel = computed(() => auth.isAdmin.value ? '平台全域' : '当前租户')

const accountMap = computed(() => new Map(accounts.value.map((account) => [account.id, account])))

function accountName(accountId: string) {
  return accountMap.value.get(accountId)?.label || '已移除的云账号'
}

function openLog(log: JobLog) {
  selectedLog.value = log
  logDrawerOpen.value = true
}

async function load(initial = false) {
  if (initial) loading.value = true
  else refreshing.value = true
  try {
    dashboard.value = await request<DashboardPayload>('/api/dashboard')
    errorMessage.value = ''
  } catch (error: unknown) {
    errorMessage.value = error instanceof Error ? error.message : '运营数据加载失败'
  } finally {
    loading.value = false
    refreshing.value = false
  }
}

async function manualRefresh() {
  await load(false)
  if (!errorMessage.value) toast.success('数据已同步')
}

function handleAccountSaved(account: CloudAccount) {
  if (account.status === 'ticket_pending') toast.info(statusMeta(account.status).label, exchangeNotice(account))
  else toast.success('云账号已接入', '正在同步最新运行状态')
  void load(false)
}

onMounted(() => { void load(true) })
usePoll(() => load(false), 20_000)
</script>

<template>
  <div class="dashboard-page">
    <PageHeader
      eyebrow="OPERATIONS OVERVIEW"
      :title="`${greeting}，${displayName}`"
      :description="auth.isAdmin.value ? '查看平台全部租户的云账号运行态势、待处理会话与最近操作。' : '查看你的云账号运行态势、待处理会话与最近操作。'"
    >
      <template #actions>
        <button class="btn btn--secondary" type="button" :disabled="refreshing || loading" @click="manualRefresh">
          <AppIcon name="refresh" :size="15" :class="{ 'is-spinning': refreshing }" />{{ refreshing ? '同步中' : '刷新' }}
        </button>
        <button class="btn btn--accent" type="button" @click="createOpen = true"><AppIcon name="plus" :size="16" />接入云账号</button>
      </template>
    </PageHeader>

    <div v-if="errorMessage && dashboard" class="inline-error" role="status">
      <AppIcon name="alert" :size="16" /><span>{{ errorMessage }}。当前展示上一次成功同步的数据。</span>
      <button type="button" @click="manualRefresh">重试</button>
    </div>

    <template v-if="loading">
      <section class="surface metric-strip metric-strip--loading">
        <div v-for="n in 4" :key="n" class="metric-skeleton"><SkeletonBlock width="45%" height="11px" /><SkeletonBlock width="34%" height="36px" /><SkeletonBlock width="60%" height="9px" /></div>
      </section>
      <div class="dashboard-grid">
        <section class="surface panel"><div class="panel__head"><SkeletonBlock width="120px" height="18px" /></div><div class="skeleton-list"><SkeletonBlock v-for="n in 5" :key="n" height="57px" radius="9px" /></div></section>
        <section class="surface panel"><div class="panel__head"><SkeletonBlock width="100px" height="18px" /></div><div class="skeleton-list"><SkeletonBlock v-for="n in 3" :key="n" height="80px" radius="9px" /></div></section>
      </div>
    </template>

    <ErrorState v-else-if="errorMessage && !dashboard" :message="errorMessage" title="无法加载运营数据" @retry="load(true)" />

    <template v-else-if="dashboard">
      <section class="surface metric-strip" aria-label="账号运行指标">
        <MetricStat label="云账号总数" :value="stats.total_accounts" hint="已接入当前工作空间" icon="servers" />
        <MetricStat label="守护已开启" :value="stats.enabled_accounts" :hint="`${enabledPercent}% 的账号纳入自动保活`" icon="pulse" tone="success" />
        <MetricStat label="会话在线" :value="stats.online_accounts" hint="心跳或连接状态正常" icon="wifi" tone="success" />
        <MetricStat label="运行异常" :value="stats.error_accounts" hint="需要检查最近运行记录" icon="alert" :tone="stats.error_accounts ? 'danger' : 'default'" />
      </section>

      <div class="dashboard-grid">
        <section class="surface panel operations-panel">
          <header class="panel__head">
            <div><p class="eyebrow">ACCOUNT PULSE</p><h2>账号运行态势</h2></div>
            <NuxtLink class="text-link" to="/accounts">全部账号<AppIcon name="arrow-right" :size="14" /></NuxtLink>
          </header>

          <div class="pulse-summary">
            <div class="pulse-dial" :style="dialStyle">
              <div class="pulse-dial__center"><strong>{{ onlinePercent }}<small>%</small></strong><span>在线率</span></div>
            </div>
            <div class="pulse-copy">
              <span>{{ scopeLabel }} · 会话覆盖</span>
              <strong>{{ stats.online_accounts }}<small> / {{ stats.total_accounts }}</small></strong>
              <p>{{ stats.total_accounts ? '在线账号已完成会话连接或最近一次心跳。' : '接入首个云账号后，这里会显示真实会话覆盖情况。' }}</p>
            </div>
            <div class="pulse-signal">
              <span><i class="signal-dot signal-dot--green" />守护开启 <strong>{{ stats.enabled_accounts }}</strong></span>
              <span><i class="signal-dot signal-dot--amber" />待处理 <strong>{{ attentionAccounts.length }}</strong></span>
              <span><i class="signal-dot signal-dot--red" />异常 <strong>{{ stats.error_accounts }}</strong></span>
            </div>
          </div>

          <div v-if="focusedAccounts.length" class="account-list task-list">
            <NuxtLink v-for="account in focusedAccounts" :key="account.id" :to="`/accounts/${account.id}`" class="account-row">
              <span class="account-row__mark" :class="`tone-${statusMeta(account.status).tone}`"><AppIcon name="monitor" :size="17" /></span>
              <span class="account-row__main"><strong>{{ safeDisplay(account.label) }}</strong><small>{{ maskIdentity(account.username) }} · {{ account.machine_name ? safeDisplay(account.machine_name) : '未选择云桌面' }}</small></span>
              <span class="account-row__meta"><StatusBadge :status="account.status" /><small>{{ relativeTime(account.last_run_at) }}</small></span>
            </NuxtLink>
          </div>
          <EmptyState v-else icon="servers" title="还没有云账号" description="接入第一个账号后，即可在这里看到真实运行状态与保活结果。">
            <button class="btn btn--accent btn--sm" type="button" @click="createOpen = true"><AppIcon name="plus" :size="14" />接入云账号</button>
          </EmptyState>
        </section>

        <section class="focus-panel">
          <header class="focus-panel__head">
            <div><p class="eyebrow">NEEDS ATTENTION</p><h2>待处理会话</h2></div>
            <span class="focus-count" :class="{ 'focus-count--clear': !attentionAccounts.length }">{{ attentionAccounts.length }}</span>
          </header>
          <div v-if="attentionAccounts.length" class="attention-list">
            <NuxtLink v-for="account in attentionAccounts.slice(0, 4)" :key="account.id" :to="`/accounts/${account.id}`" class="attention-item">
              <span class="attention-item__top"><strong>{{ safeDisplay(account.label) }}</strong><StatusBadge :status="account.status" /></span>
              <p>{{ account.status === 'ticket_pending' ? exchangeNotice(account) : safeText(account.last_error) || '该账号需要完成验证或重新建立会话。' }}</p>
              <span class="attention-item__foot">{{ relativeTime(account.last_run_at) }}<AppIcon name="arrow-up-right" :size="13" /></span>
            </NuxtLink>
            <NuxtLink v-if="attentionAccounts.length > 4" to="/accounts?filter=attention" class="attention-more">查看其余 {{ attentionAccounts.length - 4 }} 个待处理账号<AppIcon name="arrow-right" :size="13" /></NuxtLink>
          </div>
          <div v-else class="focus-clear">
            <span class="focus-clear__icon"><AppIcon name="check" :size="21" /></span>
            <strong>当前没有待处理会话</strong>
            <p>所有已接入账号都处于可执行状态。新的验证或运行异常会立即出现在这里。</p>
          </div>
          <div class="focus-panel__foot">
            <span><i class="live-dot" />页面打开时自动同步</span>
            <button type="button" @click="manualRefresh"><AppIcon name="refresh" :size="13" />立即同步</button>
          </div>
        </section>
      </div>

      <section class="surface panel activity-panel">
        <header class="panel__head">
          <div><p class="eyebrow">RECENT ACTIVITY</p><h2>最近运行记录</h2></div>
          <NuxtLink class="text-link" to="/activity">查看全部<AppIcon name="arrow-right" :size="14" /></NuxtLink>
        </header>
        <div v-if="recentLogs.length" class="activity-list task-list">
          <button v-for="log in recentLogs.slice(0, 8)" :key="log.id" class="activity-row" type="button" @click="openLog(log)">
            <span class="activity-row__status" :class="{ 'activity-row__status--failed': !log.ok }"><AppIcon :name="log.ok ? 'check' : 'alert'" :size="14" /></span>
            <span class="activity-row__action"><strong>{{ actionLabel(log.action) }}</strong><small>{{ accountName(log.account_id) }}</small></span>
            <span class="activity-row__message">{{ safeText(log.message) || logSummary(log) }}</span>
            <time>{{ formatDate(log.created_at) }}</time>
            <AppIcon name="chevron-right" :size="14" class="activity-row__arrow" />
          </button>
        </div>
        <EmptyState v-else icon="activity" title="还没有运行记录" description="执行登录、发现、保活或设备操作后，真实结果会记录在这里。" />
      </section>
    </template>

    <AccountDrawer :open="createOpen" @close="createOpen = false" @saved="handleAccountSaved" @changed="load(false)" />
    <LogDetailDrawer
      :open="logDrawerOpen"
      :log="selectedLog"
      :account-name="selectedLog ? accountName(selectedLog.account_id) : ''"
      @close="logDrawerOpen = false"
    />
  </div>
</template>

<style scoped>
.dashboard-page { display: grid; gap: 22px; }
.inline-error { display: flex; align-items: center; gap: 9px; padding: 10px 13px; border: 1px solid #e7c9c5; border-radius: 10px; background: var(--red-soft); color: var(--red); font-size: 10.5px; }
.inline-error span { flex: 1; }
.inline-error button { border: 0; background: transparent; color: var(--red); font-size: 10px; font-weight: 700; text-decoration: underline; }
.metric-strip { display: grid; grid-template-columns: repeat(4, 1fr); overflow: hidden; }
.metric-strip--loading { padding: 17px; gap: 12px; }
.metric-skeleton { display: grid; gap: 12px; padding: 9px 14px; min-height: 103px; align-content: center; border-left: 1px solid var(--line); }
.metric-skeleton:first-child { border-left: 0; }
.dashboard-grid { display: grid; grid-template-columns: minmax(0, 1.62fr) minmax(300px, .8fr); gap: 18px; align-items: stretch; }
.panel { min-width: 0; }
.panel__head { display: flex; align-items: flex-start; justify-content: space-between; gap: 20px; padding: 19px 21px 15px; border-bottom: 1px solid var(--line); }
.panel__head h2 { margin: 0; font-size: 17px; font-weight: 720; letter-spacing: -.025em; }
.panel__head .eyebrow { margin-bottom: 4px; font-size: 9px; }
.text-link { display: inline-flex; align-items: center; gap: 5px; min-height: 44px; margin-top: 2px; color: var(--muted); font-size: 10.5px; font-weight: 650; }
.text-link:hover { color: var(--accent-strong); }
.skeleton-list { display: grid; gap: 9px; padding: 18px 21px; }
.pulse-summary { display: grid; grid-template-columns: 112px 1fr; gap: 19px; align-items: center; padding: 20px 21px 17px; }
.pulse-dial { position: relative; display: grid; place-items: center; width: min(105px, 100%); aspect-ratio: 1; border-radius: 50%; background: conic-gradient(var(--green) var(--value), #e9e5dc 0); }
.pulse-dial::after { content: ''; position: absolute; inset: 9px; border-radius: 50%; background: var(--surface); }
.pulse-dial__center { position: relative; z-index: 1; display: grid; justify-items: center; }
.pulse-dial__center strong { font-size: 27px; line-height: 1; letter-spacing: -.06em; }
.pulse-dial__center strong small { margin-left: 1px; font-size: 11px; font-weight: 600; letter-spacing: 0; }
.pulse-dial__center span { margin-top: 4px; color: var(--muted); font-size: 9px; }
.pulse-copy > span { color: var(--muted); font-size: 9.5px; letter-spacing: .04em; }
.pulse-copy > strong { display: block; margin: 4px 0 3px; font-size: 25px; font-weight: 740; letter-spacing: -.045em; }
.pulse-copy > strong small { color: var(--muted); font-size: 12px; font-weight: 550; letter-spacing: 0; }
.pulse-copy p { max-width: 370px; margin: 0; color: var(--muted); font-size: 10px; line-height: 1.55; }
.pulse-signal { grid-column: 1 / -1; display: flex; flex-wrap: wrap; gap: 9px 20px; padding-top: 14px; border-top: 1px solid var(--line); color: var(--muted); font-size: 9.5px; }
.pulse-signal span { display: inline-flex; align-items: center; gap: 5px; }
.pulse-signal strong { color: var(--ink-2); font-size: 11px; }
.signal-dot { width: 6px; height: 6px; border-radius: 50%; }
.signal-dot--green { background: var(--green); }
.signal-dot--amber { background: var(--amber); }
.signal-dot--red { background: var(--red); }
.account-list { padding: 0 21px 9px; }
.account-row { display: grid; grid-template-columns: 34px minmax(0,1fr) auto; gap: 11px; align-items: center; min-height: 58px; border-top: 1px solid rgba(222,217,207,.72); transition: background .14s ease; }
.account-row:first-child { border-top: 0; }
.account-row:hover { background: rgba(248,245,238,.7); }
.account-row__mark { display: grid; place-items: center; width: 31px; height: 31px; border-radius: 8px; background: var(--surface-3); color: var(--muted); }
.account-row__mark.tone-success { background: var(--green-soft); color: var(--green); }
.account-row__mark.tone-warning { background: var(--amber-soft); color: var(--amber); }
.account-row__mark.tone-danger { background: var(--red-soft); color: var(--red); }
.account-row__main { display: grid; min-width: 0; gap: 2px; }
.account-row__main strong { overflow: hidden; font-size: 11.5px; font-weight: 670; text-overflow: ellipsis; white-space: nowrap; }
.account-row__main small { overflow: hidden; color: var(--muted); font-size: 9.5px; text-overflow: ellipsis; white-space: nowrap; }
.account-row__meta { display: grid; justify-items: end; gap: 5px; }
.account-row__meta small { color: var(--muted-2); font-size: 9px; }
.focus-panel { display: flex; flex-direction: column; min-width: 0; overflow: hidden; border-radius: var(--radius); background: #171e1a; color: #f0ece3; box-shadow: var(--shadow-sm); }
.focus-panel__head { display: flex; align-items: flex-start; justify-content: space-between; gap: 18px; padding: 21px 21px 15px; border-bottom: 1px solid #2b342e; }
.focus-panel__head h2 { margin: 0; font-size: 17px; font-weight: 700; letter-spacing: -.025em; }
.focus-panel .eyebrow { margin-bottom: 4px; color: #86948b; font-size: 9px; }
.focus-count { display: grid; place-items: center; min-width: 29px; height: 29px; padding: 0 8px; border-radius: 8px; background: rgba(201,88,50,.18); color: #e79a7d; font-size: 12px; font-weight: 750; }
.focus-count--clear { background: rgba(104,164,131,.14); color: #8bc0a2; }
.attention-list { display: grid; }
.attention-item { display: block; padding: 14px 21px; border-bottom: 1px solid #2b342e; transition: background .14s ease; }
.attention-item:hover { background: #1c251f; }
.attention-item__top { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
.attention-item__top strong { overflow: hidden; font-size: 11.5px; font-weight: 650; text-overflow: ellipsis; white-space: nowrap; }
.attention-item p { display: -webkit-box; overflow: hidden; margin: 7px 0 8px; color: #9ba69f; font-size: 9.5px; line-height: 1.55; -webkit-box-orient: vertical; -webkit-line-clamp: 2; }
.attention-item__foot { display: flex; align-items: center; justify-content: space-between; color: #738078; font-size: 9px; }
.attention-more { display: flex; align-items: center; justify-content: space-between; padding: 12px 21px; color: #aeb8b1; font-size: 9.5px; }
.attention-more:hover { color: white; }
.focus-clear { display: grid; justify-items: center; padding: 35px 24px 28px; text-align: center; }
.focus-clear__icon { display: grid; place-items: center; width: 47px; height: 47px; margin-bottom: 13px; border: 1px solid #324038; border-radius: 14px; background: rgba(104,164,131,.08); color: #8bc0a2; }
.focus-clear strong { font-size: 12px; }
.focus-clear p { max-width: 250px; margin: 7px 0 0; color: #87958c; font-size: 9.5px; line-height: 1.65; }
.focus-panel__foot { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-top: auto; padding: 13px 21px; border-top: 1px solid #2b342e; color: #78857d; font-size: 9px; }
.focus-panel__foot span, .focus-panel__foot button { display: inline-flex; align-items: center; gap: 6px; }
.focus-panel__foot button { min-height: 44px; border: 0; background: transparent; color: #8b9990; font-size: 9px; }
.focus-panel__foot button:hover { color: #d9e0db; }
.live-dot { width: 5px; height: 5px; border-radius: 50%; background: #6eae89; box-shadow: 0 0 0 3px rgba(110,174,137,.12); }
.activity-panel { overflow: hidden; }
.activity-list { padding: 0 21px 7px; }
.activity-row { width: 100%; display: grid; grid-template-columns: 27px minmax(120px,.7fr) minmax(0,1.6fr) 92px 14px; gap: 11px; align-items: center; min-height: 54px; border: 0; border-top: 1px solid rgba(222,217,207,.72); background: transparent; color: var(--ink); text-align: left; }
.activity-row:first-child { border-top: 0; }
.activity-row:hover { background: rgba(248,245,238,.7); }
.activity-row__status { display: grid; place-items: center; width: 25px; height: 25px; border-radius: 7px; background: var(--green-soft); color: var(--green); }
.activity-row__status--failed { background: var(--red-soft); color: var(--red); }
.activity-row__action { display: grid; gap: 1px; }
.activity-row__action strong { font-size: 10.5px; font-weight: 650; }
.activity-row__action small { color: var(--muted); font-size: 9px; }
.activity-row__message { overflow: hidden; color: var(--muted); font-size: 10px; text-overflow: ellipsis; white-space: nowrap; }
.activity-row time { color: var(--muted-2); font-size: 9px; text-align: right; white-space: nowrap; }
.activity-row__arrow { color: var(--line-strong); }
.is-spinning { animation: spin .8s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
@media (max-width: 1000px) { .dashboard-grid { grid-template-columns: 1fr; } .focus-panel { min-height: 300px; } }
@media (max-width: 760px) {
  .text-link, .focus-panel__foot button { min-height: 44px; display: inline-flex; align-items: center; }
  .metric-strip { grid-template-columns: 1fr 1fr; }
  .metric-strip--loading { padding: 8px; }
  .metric-skeleton:nth-child(3) { border-left: 0; border-top: 1px solid var(--line); }
  .metric-skeleton:nth-child(4) { border-top: 1px solid var(--line); }
  .activity-row { grid-template-columns: 27px minmax(0,1fr) 14px; padding: 9px 0; }
  .activity-row__message { grid-column: 2; white-space: normal; }
  .activity-row time { display: none; }
  .activity-row__arrow { grid-column: 3; grid-row: 1; }
}
@media (max-width: 520px) {
  .pulse-summary { grid-template-columns: 94px 1fr; gap: 15px; padding: 17px; }
  .pulse-dial { width: 89px; height: 89px; }
  .panel__head, .focus-panel__head { padding-left: 17px; padding-right: 17px; }
  .account-list, .activity-list { padding-left: 17px; padding-right: 17px; }
  .account-row__meta .status-badge { font-size: 9px; }
  .account-row { grid-template-columns: 32px minmax(0,1fr); }
  .account-row__meta { grid-column: 2; display: flex; align-items: center; justify-content: space-between; }
}
</style>
