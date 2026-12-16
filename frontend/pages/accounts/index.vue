<script setup lang="ts">
import type { CloudAccount, Tenant } from '~/types/api'

definePageMeta({ title: '云账号' })
useHead({ title: '云账号' })

const route = useRoute()
const router = useRouter()
const { request } = useApi()
const auth = useAuth()
const toast = useToast()
const { relativeTime, maskIdentity, statusMeta, modeLabel, accountAttention, accountOnline, loginPaused, exchangeNotice, safeText, safeDisplay } = useFormatters()

type FilterKey = 'all' | 'online' | 'attention' | 'disabled'

const accounts = ref<CloudAccount[]>([])
const tenants = ref<Tenant[]>([])
const loading = ref(true)
const refreshing = ref(false)
const errorMessage = ref('')
const searchTerm = ref('')
const filter = ref<FilterKey>('all')
const sortBy = ref<'recent' | 'name'>('recent')
const createOpen = ref(false)
const busyIds = ref<string[]>([])

const filters: Array<{ key: FilterKey; label: string }> = [
  { key: 'all', label: '全部' },
  { key: 'online', label: '运行正常' },
  { key: 'attention', label: '待处理' },
  { key: 'disabled', label: '已停用' }
]

const tenantMap = computed(() => new Map(tenants.value.map((tenant) => [tenant.id, tenant])))
const filterCounts = computed<Record<FilterKey, number>>(() => ({
  all: accounts.value.length,
  online: accounts.value.filter(accountOnline).length,
  attention: accounts.value.filter(accountAttention).length,
  disabled: accounts.value.filter((account) => !account.enabled).length
}))

const filteredAccounts = computed(() => {
  const term = searchTerm.value.trim().toLowerCase()
  const next = accounts.value.filter((account) => {
    if (filter.value === 'online' && !accountOnline(account)) return false
    if (filter.value === 'attention' && !accountAttention(account)) return false
    if (filter.value === 'disabled' && account.enabled) return false
    if (!term) return true
    return [account.label, account.username, account.machine_name, account.status, account.last_error]
      .filter(Boolean).some((value) => String(value).toLowerCase().includes(term))
  })
  return next.sort((a, b) => {
    if (sortBy.value === 'name') return a.label.localeCompare(b.label, 'zh-CN')
    return new Date(b.last_run_at || b.updated_at).getTime() - new Date(a.last_run_at || a.updated_at).getTime()
  })
})

function setFilter(next: FilterKey) {
  filter.value = next
  if (import.meta.client) window.localStorage.setItem('yd:accounts-filter', next)
  void router.replace({ query: { ...route.query, filter: next === 'all' ? undefined : next } })
}

function updateCreateQuery(open: boolean) {
  if (!open && route.query.create) {
    const query = { ...route.query }
    delete query.create
    void router.replace({ query })
  }
}

function closeCreate() {
  createOpen.value = false
  updateCreateQuery(false)
}

function isBusy(id: string) { return busyIds.value.includes(id) }
function setBusy(id: string, busy: boolean) {
  busyIds.value = busy ? [...busyIds.value, id] : busyIds.value.filter((value) => value !== id)
}

function tenantName(account: CloudAccount) {
  return safeDisplay(tenantMap.value.get(account.tenant_id)?.display_name || '未知租户')
}

function accountNote(account: CloudAccount) {
  return account.status === 'ticket_pending' ? exchangeNotice(account) : safeText(account.last_error)
}

async function load(initial = false) {
  if (initial) loading.value = true
  else refreshing.value = true
  try {
    const [accountResult, tenantResult] = await Promise.allSettled([
      request<CloudAccount[]>('/api/accounts'),
      auth.isAdmin.value ? request<Tenant[]>('/api/tenants') : Promise.resolve([])
    ])
    if (accountResult.status === 'rejected') throw accountResult.reason
    accounts.value = accountResult.value
    tenants.value = tenantResult.status === 'fulfilled' ? tenantResult.value : []
    errorMessage.value = ''
  } catch (error: unknown) {
    errorMessage.value = error instanceof Error ? error.message : '云账号列表加载失败'
  } finally {
    loading.value = false
    refreshing.value = false
  }
}

async function connectNow(account: CloudAccount) {
  if (isBusy(account.id)) return
  setBusy(account.id, true)
  try {
    const updated = await request<CloudAccount>(`/api/accounts/${account.id}/connect-now`, { method: 'POST' })
    accounts.value = accounts.value.map((item) => item.id === updated.id ? updated : item)
    if (updated.status === 'ticket_pending') toast.info(statusMeta(updated.status).label, exchangeNotice(updated))
    else if (updated.status === 'power_starting') toast.info('云桌面正在启动', '开机不代表已连接，请等待云端就绪。')
    else if (updated.status === 'control_error') toast.info('状态上报异常', safeText(updated.last_error))
    else if (['logged_in', 'ready'].includes(updated.status)) toast.info('已登录', '等待下次守护确认桌面连接')
    else toast.success('保活已执行', `${safeDisplay(account.label)} 的运行状态已更新`)
  } catch (error: unknown) {
    toast.error('保活未完成', error instanceof Error ? error.message : '请稍后重试')
    await load(false)
  } finally {
    setBusy(account.id, false)
  }
}

async function enableAccount(account: CloudAccount) {
  if (isBusy(account.id)) return
  setBusy(account.id, true)
  try {
    const updated = await request<CloudAccount>(`/api/accounts/${account.id}/enable`, { method: 'POST', body: { enabled: true } })
    accounts.value = accounts.value.map((item) => item.id === updated.id ? updated : item)
    if (updated.status === 'ticket_pending') toast.info(statusMeta(updated.status).label, exchangeNotice(updated))
    else if (loginPaused(updated.status)) toast.info(statusMeta(updated.status).label, '请进入账号详情完成登录验证。')
    else toast.success('已开启守护', safeDisplay(account.label))
  } catch (error: unknown) {
    toast.error('启用失败', error instanceof Error ? error.message : '请稍后重试')
  } finally {
    setBusy(account.id, false)
  }
}

function handleSaved(account: CloudAccount) {
  closeCreate()
  if (account.status === 'ticket_pending') toast.info(statusMeta(account.status).label, exchangeNotice(account))
  else toast.success('云账号已接入', '正在同步账号运行状态')
  void load(false)
}

function hydrateViewState() {
  const queryFilter = typeof route.query.filter === 'string' ? route.query.filter : ''
  if (['all', 'online', 'attention', 'disabled'].includes(queryFilter)) {
    filter.value = queryFilter as FilterKey
  } else if (import.meta.client) {
    const stored = window.localStorage.getItem('yd:accounts-filter')
    if (stored && ['all', 'online', 'attention', 'disabled'].includes(stored)) filter.value = stored as FilterKey
  }
  if (import.meta.client) {
    searchTerm.value = window.localStorage.getItem('yd:accounts-search') || ''
    const storedSort = window.localStorage.getItem('yd:accounts-sort')
    if (storedSort === 'name' || storedSort === 'recent') sortBy.value = storedSort
  }
  createOpen.value = route.query.create === '1'
}

onMounted(() => {
  hydrateViewState()
  void load(true)
})

watch(() => route.query.filter, (value) => {
  if (typeof value === 'string' && ['all', 'online', 'attention', 'disabled'].includes(value)) filter.value = value as FilterKey
})
watch(searchTerm, (value) => { if (import.meta.client) window.localStorage.setItem('yd:accounts-search', value) })
watch(sortBy, (value) => { if (import.meta.client) window.localStorage.setItem('yd:accounts-sort', value) })
watch(() => route.query.create, (value) => { if (value === '1') createOpen.value = true })

usePoll(() => load(false), 20_000)
</script>

<template>
  <div class="accounts-page">
    <PageHeader
      eyebrow="CLOUD ACCOUNTS"
      title="云账号"
      :description="auth.isAdmin.value ? '查看平台全部租户接入的云桌面账号，进入单个账号执行验证、发现与设备操作。' : '管理当前租户接入的云桌面账号、会话验证与保活策略。'"
    >
      <template #actions>
        <button class="btn btn--secondary" type="button" :disabled="refreshing || loading" @click="load(false)">
          <AppIcon name="refresh" :size="15" :class="{ 'is-spinning': refreshing }" />{{ refreshing ? '同步中' : '刷新' }}
        </button>
        <button class="btn btn--accent" type="button" @click="createOpen = true"><AppIcon name="plus" :size="16" />接入云账号</button>
      </template>
    </PageHeader>

    <section class="surface accounts-shell">
      <div class="accounts-toolbar">
        <div class="filter-tabs" role="tablist" aria-label="账号状态筛选">
          <button v-for="item in filters" :key="item.key" type="button" role="tab" :aria-selected="filter === item.key" :class="{ 'filter-tab--active': filter === item.key }" @click="setFilter(item.key)">
            {{ item.label }}<span>{{ filterCounts[item.key] }}</span>
          </button>
        </div>
        <div class="toolbar-actions">
          <div class="search-field">
            <AppIcon name="search" :size="15" />
            <input v-model="searchTerm" type="search" name="account_search" placeholder="搜索名称、账号或云桌面" aria-label="搜索云账号">
            <button v-if="searchTerm" type="button" aria-label="清空搜索" @click="searchTerm = ''"><AppIcon name="close" :size="13" /></button>
          </div>
          <select v-model="sortBy" class="sort-select" name="account_sort" aria-label="排序方式">
            <option value="recent">最近运行</option>
            <option value="name">按名称</option>
          </select>
        </div>
      </div>

      <div v-if="errorMessage && accounts.length" class="inline-error" role="status">
        <AppIcon name="alert" :size="16" /><span>{{ errorMessage }}。当前展示上一次同步结果。</span><button type="button" @click="load(false)">重试</button>
      </div>

      <div v-if="loading" class="table-skeleton">
        <div v-for="n in 6" :key="n" class="table-skeleton__row">
          <SkeletonBlock width="28px" height="28px" radius="8px" /><SkeletonBlock width="24%" height="12px" /><SkeletonBlock width="12%" height="22px" radius="99px" /><SkeletonBlock width="14%" height="11px" /><SkeletonBlock width="16%" height="11px" /><SkeletonBlock width="9%" height="11px" />
        </div>
      </div>

      <ErrorState v-else-if="errorMessage && !accounts.length" :message="errorMessage" title="无法加载云账号" class="state-space" @retry="load(true)" />

      <template v-else-if="filteredAccounts.length">
        <div class="table-shell desktop-table">
          <table class="data-table accounts-table">
            <thead>
              <tr>
                <th>云账号</th>
                <th>运行状态</th>
                <th>守护策略</th>
                <th>连接目标</th>
                <th>最近运行</th>
                <th><span class="sr-only">操作</span></th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="account in filteredAccounts" :key="account.id">
                <td>
                  <NuxtLink :to="`/accounts/${account.id}`" class="identity-cell">
                    <span class="identity-mark" :class="`tone-${statusMeta(account.status).tone}`"><AppIcon name="monitor" :size="17" /></span>
                    <span class="identity-copy">
                      <strong>{{ safeDisplay(account.label) }}</strong>
                      <small>{{ maskIdentity(account.username) }}<template v-if="auth.isAdmin.value"> · {{ tenantName(account) }}</template></small>
                    </span>
                  </NuxtLink>
                </td>
                <td>
                  <div class="status-cell">
                    <StatusBadge :status="account.status" />
                    <small v-if="account.status === 'ticket_pending' || account.last_error" :title="accountNote(account)">{{ accountNote(account) }}</small>
                  </div>
                </td>
                <td><div class="mode-cell"><strong>{{ modeLabel(account.mode) }}</strong><span>{{ account.interval_seconds }} 秒间隔</span></div></td>
                <td><div class="machine-cell"><span :class="{ 'machine-cell--empty': !account.machine_name }">{{ account.machine_name ? safeDisplay(account.machine_name) : '未选择云桌面' }}</span><small>{{ !account.enabled ? '守护未开启' : loginPaused(account.status) ? '守护已暂停' : '守护已开启' }}</small></div></td>
                <td><div class="run-cell"><span>{{ relativeTime(account.last_run_at) }}</span><small v-if="account.last_ok_at">成功 {{ relativeTime(account.last_ok_at) }}</small></div></td>
                <td>
                  <div class="row-actions">
                    <button v-if="!account.enabled" class="btn btn--secondary btn--sm" type="button" :disabled="isBusy(account.id)" @click="enableAccount(account)">
                      <span v-if="isBusy(account.id)" class="spinner" /><AppIcon v-else name="power" :size="14" />启用
                    </button>
                    <NuxtLink v-else-if="loginPaused(account.status)" class="btn btn--ghost btn--sm" :to="`/accounts/${account.id}`">登录验证</NuxtLink>
                    <button v-else class="btn btn--ghost btn--sm" type="button" :disabled="isBusy(account.id)" @click="connectNow(account)">
                      <span v-if="isBusy(account.id)" class="spinner spinner--dark" /><AppIcon v-else name="pulse" :size="14" />立即保活
                    </button>
                    <NuxtLink class="icon-action" :to="`/accounts/${account.id}`" aria-label="查看账号详情"><AppIcon name="chevron-right" :size="16" /></NuxtLink>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="mobile-cards">
          <article v-for="account in filteredAccounts" :key="account.id" class="account-card">
            <div class="account-card__head">
              <NuxtLink :to="`/accounts/${account.id}`" class="identity-cell">
                <span class="identity-mark" :class="`tone-${statusMeta(account.status).tone}`"><AppIcon name="monitor" :size="17" /></span>
                <span class="identity-copy"><strong>{{ safeDisplay(account.label) }}</strong><small>{{ maskIdentity(account.username) }}</small></span>
              </NuxtLink>
              <StatusBadge :status="account.status" />
            </div>
            <div class="account-card__grid">
              <div><span>连接目标</span><strong>{{ account.machine_name ? safeDisplay(account.machine_name) : '未选择云桌面' }}</strong></div>
              <div><span>守护策略</span><strong>{{ modeLabel(account.mode) }} · {{ account.interval_seconds }} 秒</strong></div>
              <div><span>最近运行</span><strong>{{ relativeTime(account.last_run_at) }}</strong></div>
              <div v-if="auth.isAdmin.value"><span>所属租户</span><strong>{{ tenantName(account) }}</strong></div>
            </div>
            <p v-if="account.status === 'ticket_pending' || account.last_error" class="account-card__error">{{ accountNote(account) }}</p>
            <div class="account-card__actions">
              <button v-if="!account.enabled" class="btn btn--secondary btn--sm" type="button" :disabled="isBusy(account.id)" @click="enableAccount(account)"><span v-if="isBusy(account.id)" class="spinner spinner--dark" /><AppIcon v-else name="power" :size="14" />启用守护</button>
              <NuxtLink v-else-if="loginPaused(account.status)" class="btn btn--secondary btn--sm" :to="`/accounts/${account.id}`">登录验证</NuxtLink>
              <button v-else class="btn btn--secondary btn--sm" type="button" :disabled="isBusy(account.id)" @click="connectNow(account)"><span v-if="isBusy(account.id)" class="spinner spinner--dark" /><AppIcon v-else name="pulse" :size="14" />立即保活</button>
              <NuxtLink class="btn btn--ghost btn--sm" :to="`/accounts/${account.id}`">账号详情<AppIcon name="arrow-right" :size="14" /></NuxtLink>
            </div>
          </article>
        </div>
      </template>

      <EmptyState
        v-else-if="!accounts.length"
        icon="servers"
        title="还没有接入云账号"
        description="接入账号后，可完成云端登录、可信设备验证、云桌面发现与自动保活。"
      >
        <button class="btn btn--accent" type="button" @click="createOpen = true"><AppIcon name="plus" :size="16" />接入第一个云账号</button>
      </EmptyState>

      <EmptyState
        v-else
        icon="search"
        title="没有匹配的云账号"
        description="当前搜索或筛选条件下没有结果。清除条件后可查看全部账号。"
      >
        <button class="btn btn--secondary" type="button" @click="searchTerm = ''; setFilter('all')">清除筛选</button>
      </EmptyState>

      <footer v-if="accounts.length" class="table-footer">
        <span>显示 {{ filteredAccounts.length }} / {{ accounts.length }} 个账号</span>
        <span><i class="sync-dot" />打开页面期间自动同步运行状态</span>
      </footer>
    </section>

    <AccountDrawer :open="createOpen" @close="closeCreate" @saved="handleSaved" @changed="load(false)" />
  </div>
</template>

<style scoped>
.accounts-page { display: grid; gap: 20px; }
.accounts-shell { overflow: hidden; }
.accounts-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 18px; padding: 14px 18px; border-bottom: 1px solid var(--line); }
.filter-tabs { display: flex; gap: 3px; overflow-x: auto; scrollbar-width: none; }
.filter-tabs::-webkit-scrollbar { display: none; }
.filter-tabs button { display: inline-flex; align-items: center; gap: 6px; min-height: 44px; padding: 0 10px; border: 0; border-radius: 7px; background: transparent; color: var(--muted); font-size: 10.5px; font-weight: 620; white-space: nowrap; }
.filter-tabs button:hover { background: var(--surface-2); color: var(--ink-2); }
.filter-tabs button span { display: grid; place-items: center; min-width: 18px; height: 17px; padding: 0 4px; border-radius: 5px; background: var(--surface-3); color: var(--muted); font-size: 8.5px; }
.filter-tabs .filter-tab--active { background: var(--ink); color: var(--surface); }
.filter-tabs .filter-tab--active span { background: rgba(255,255,255,.14); color: #f4f1e8; }
.toolbar-actions { display: flex; align-items: center; gap: 7px; flex: none; }
.search-field { display: flex; align-items: center; gap: 8px; width: min(230px, 100%); height: 46px; padding: 0 10px; border: 1px solid var(--line); border-radius: 8px; background: var(--surface); color: var(--muted); }
.search-field:focus-within { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(201,88,50,.1); }
.search-field input { min-width: 0; height: 44px; flex: 1; border: 0; outline: 0; background: transparent; color: var(--ink); font-size: 10.5px; }
.search-field button { display: grid; place-items: center; width: 44px; height: 44px; margin-right: -10px; border: 0; border-radius: 7px; background: transparent; color: var(--muted); }
.sort-select { height: 44px; border: 1px solid var(--line); border-radius: 8px; background: var(--surface); color: var(--ink-2); padding: 0 28px 0 9px; font-size: 10px; }
.inline-error { display: flex; gap: 8px; align-items: center; margin: 12px 18px; padding: 9px 11px; border: 1px solid #e7c9c5; border-radius: 8px; background: var(--red-soft); color: var(--red); font-size: 10px; }
.inline-error span { flex: 1; }
.inline-error button { border: 0; background: transparent; color: var(--red); font-size: 9.5px; font-weight: 700; text-decoration: underline; }
.table-skeleton { padding: 5px 0; }
.table-skeleton__row { display: grid; grid-template-columns: 28px 1.6fr .7fr 1fr 1fr .6fr; gap: 14px; align-items: center; min-height: 61px; padding: 0 18px; border-bottom: 1px solid var(--line); }
.table-skeleton__row:last-child { border-bottom: 0; }
.state-space { margin: 20px; }
.accounts-table th:first-child, .accounts-table td:first-child { padding-left: 20px; }
.accounts-table th:last-child, .accounts-table td:last-child { padding-right: 20px; }
.identity-cell { display: flex; align-items: center; gap: 10px; min-width: 0; }
.identity-cell { min-height: 44px; }
.identity-mark { display: grid; place-items: center; width: 32px; height: 32px; flex: none; border-radius: 8px; background: var(--surface-3); color: var(--muted); }
.identity-mark.tone-success { background: var(--green-soft); color: var(--green); }
.identity-mark.tone-warning { background: var(--amber-soft); color: var(--amber); }
.identity-mark.tone-danger { background: var(--red-soft); color: var(--red); }
.identity-copy { display: grid; min-width: 0; gap: 2px; }
.identity-copy strong { overflow: hidden; font-size: 11.5px; font-weight: 680; text-overflow: ellipsis; white-space: nowrap; }
.identity-copy small { overflow: hidden; color: var(--muted); font-size: 9.5px; text-overflow: ellipsis; white-space: nowrap; }
.status-cell { display: grid; justify-items: start; gap: 4px; max-width: 190px; }
.status-cell small { overflow: hidden; color: var(--red); font-size: 9px; text-overflow: ellipsis; white-space: nowrap; }
.mode-cell, .run-cell { display: grid; gap: 2px; }
.mode-cell strong { color: var(--ink-2); font-size: 10.5px; font-weight: 620; }
.mode-cell span, .run-cell small { color: var(--muted); font-size: 9px; }
.machine-cell { display: grid; gap: 2px; max-width: 180px; }
.machine-cell span { overflow: hidden; font-size: 10.5px; text-overflow: ellipsis; white-space: nowrap; }
.machine-cell span.machine-cell--empty { color: var(--muted-2); }
.machine-cell small { color: var(--muted); font-size: 9px; }
.run-cell span { color: var(--ink-2); font-size: 10.5px; }
.row-actions { display: flex; align-items: center; justify-content: flex-end; gap: 4px; }
.icon-action { display: grid; place-items: center; width: 44px; height: 44px; border-radius: 8px; color: var(--muted); }
.icon-action:hover { background: var(--surface-3); color: var(--ink); }
.spinner { width: 12px; height: 12px; border: 2px solid currentColor; border-right-color: transparent; border-radius: 50%; animation: spin .7s linear infinite; }
.spinner--dark { color: var(--muted); }
@keyframes spin { to { transform: rotate(360deg); } }
.mobile-cards { display: none; }
.table-footer { display: flex; justify-content: space-between; gap: 16px; padding: 12px 18px; border-top: 1px solid var(--line); background: var(--surface-2); color: var(--muted); font-size: 9px; }
.table-footer span:last-child { display: inline-flex; align-items: center; gap: 6px; }
.sync-dot { width: 5px; height: 5px; border-radius: 50%; background: var(--green); box-shadow: 0 0 0 3px var(--green-soft); }
@media (max-width: 900px) {
  .accounts-toolbar { align-items: stretch; flex-direction: column; gap: 10px; }
  .toolbar-actions { width: 100%; }
  .search-field { flex: 1; width: auto; }
}
@media (max-width: 1040px) {
}
@media (max-width: 760px) {
  .identity-cell { min-height: 44px; }
  .desktop-table { display: none; }
  .mobile-cards { display: grid; gap: 10px; padding: 12px; }
  .account-card { border: 1px solid var(--line); border-radius: 12px; background: var(--surface); overflow: hidden; }
  .account-card__head { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 13px 14px 11px; }
  .account-card__grid { display: grid; grid-template-columns: 1fr 1fr; gap: 1px; border-top: 1px solid var(--line); border-bottom: 1px solid var(--line); background: var(--line); }
  .account-card__grid > div { display: grid; gap: 3px; padding: 10px 13px; background: var(--surface-2); }
  .account-card__grid span { color: var(--muted); font-size: 8.5px; }
  .account-card__grid strong { overflow: hidden; font-size: 10px; font-weight: 620; text-overflow: ellipsis; white-space: nowrap; }
  .account-card__error { margin: 0; padding: 9px 13px; border-bottom: 1px solid var(--line); color: var(--red); background: var(--red-soft); font-size: 9.5px; }
  .account-card__actions { display: flex; justify-content: space-between; gap: 8px; padding: 9px 12px; }
  .table-footer { padding: 11px 14px; }
  .table-footer span:last-child { display: none; }
}
@media (max-width: 520px) {
  .filters { margin: 0 -3px; }
  .toolbar-actions { flex-wrap: wrap; }
  .search-field { flex-basis: 100%; }
  .sort-select { margin-left: auto; }
}
</style>
