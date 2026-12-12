<script setup lang="ts">
import type { CloudAccount, Tenant } from '~/types/api'

definePageMeta({ title: '租户管理', adminOnly: true })
useHead({ title: '租户管理' })

const { request } = useApi()
const auth = useAuth()
const toast = useToast()
const { formatDate, maskIdentity, statusMeta, safeDisplay } = useFormatters()

type TenantFilter = 'all' | 'active' | 'disabled' | 'admin'

const tenants = ref<Tenant[]>([])
const accounts = ref<CloudAccount[]>([])
const loading = ref(true)
const refreshing = ref(false)
const errorMessage = ref('')
const searchTerm = ref('')
const filter = ref<TenantFilter>('all')
const busyId = ref('')
const pendingTenant = ref<Tenant | null>(null)

const filters: Array<{ key: TenantFilter; label: string }> = [
  { key: 'all', label: '全部租户' }, { key: 'active', label: '正常' },
  { key: 'disabled', label: '已停用' }, { key: 'admin', label: '管理员' }
]

const accountStats = computed(() => {
  const map = new Map<string, { total: number; enabled: number; online: number }>()
  for (const account of accounts.value) {
    const current = map.get(account.tenant_id) || { total: 0, enabled: 0, online: 0 }
    current.total += 1
    if (account.enabled) current.enabled += 1
    if (['online', 'connected', 'heartbeat_ok'].includes(account.status)) current.online += 1
    map.set(account.tenant_id, current)
  }
  return map
})

const filterCounts = computed<Record<TenantFilter, number>>(() => ({
  all: tenants.value.length,
  active: tenants.value.filter((tenant) => tenant.status === 'active').length,
  disabled: tenants.value.filter((tenant) => tenant.status === 'disabled').length,
  admin: tenants.value.filter((tenant) => tenant.role === 'admin').length
}))

const filteredTenants = computed(() => {
  const term = searchTerm.value.trim().toLowerCase()
  return tenants.value.filter((tenant) => {
    if (filter.value === 'active' && tenant.status !== 'active') return false
    if (filter.value === 'disabled' && tenant.status !== 'disabled') return false
    if (filter.value === 'admin' && tenant.role !== 'admin') return false
    if (!term) return true
    return [tenant.display_name, tenant.username, tenant.role, tenant.status]
      .some((value) => String(value).toLowerCase().includes(term))
  }).sort((a, b) => {
    if (a.status !== b.status) return a.status === 'disabled' ? 1 : -1
    return new Date(b.created_at).getTime() - new Date(a.created_at).getTime()
  })
})

function statsFor(tenant: Tenant) {
  return accountStats.value.get(tenant.id) || { total: 0, enabled: 0, online: 0 }
}

function isSelf(tenant: Tenant) { return tenant.id === auth.user.value?.id }

async function load(initial = false) {
  if (initial) loading.value = true
  else refreshing.value = true
  try {
    const [tenantList, accountList] = await Promise.all([
      request<Tenant[]>('/api/tenants'),
      request<CloudAccount[]>('/api/accounts')
    ])
    tenants.value = tenantList
    accounts.value = accountList
    errorMessage.value = ''
  } catch (error: unknown) {
    errorMessage.value = error instanceof Error ? error.message : '租户列表加载失败'
  } finally {
    loading.value = false
    refreshing.value = false
  }
}

async function setStatus(tenant: Tenant, status: 'active' | 'disabled') {
  if (busyId.value || isSelf(tenant)) return
  if (status === 'disabled') {
    pendingTenant.value = tenant
    return
  }
  busyId.value = tenant.id
  try {
    await request<{ id: string; status: string }>(`/api/tenants/${tenant.id}/status`, { method: 'POST', body: { status } })
    tenants.value = tenants.value.map((item) => item.id === tenant.id ? { ...item, status } : item)
    toast.success('租户已启用', safeDisplay(tenant.display_name))
  } catch (error: unknown) {
    toast.error('状态更新失败', error instanceof Error ? error.message : '请稍后重试')
  } finally {
    busyId.value = ''
  }
}

async function confirmDisable() {
  const tenant = pendingTenant.value
  if (!tenant || busyId.value) return
  busyId.value = tenant.id
  try {
    await request<{ id: string; status: string }>(`/api/tenants/${tenant.id}/status`, { method: 'POST', body: { status: 'disabled' } })
    tenants.value = tenants.value.map((item) => item.id === tenant.id ? { ...item, status: 'disabled' } : item)
    toast.success('租户已停用', '该租户现有会话将立即失效')
    pendingTenant.value = null
  } catch (error: unknown) {
    toast.error('停用失败', error instanceof Error ? error.message : '请稍后重试')
  } finally {
    busyId.value = ''
  }
}

async function manualRefresh() {
  await load(false)
  if (!errorMessage.value) toast.success('租户数据已同步')
}

onMounted(() => {
  if (import.meta.client) {
    const storedFilter = window.localStorage.getItem('yd:tenants-filter')
    if (storedFilter && ['all', 'active', 'disabled', 'admin'].includes(storedFilter)) filter.value = storedFilter as TenantFilter
    searchTerm.value = window.localStorage.getItem('yd:tenants-search') || ''
  }
  void load(true)
})
watch(filter, (value) => { if (import.meta.client) window.localStorage.setItem('yd:tenants-filter', value) })
watch(searchTerm, (value) => { if (import.meta.client) window.localStorage.setItem('yd:tenants-search', value) })
usePoll(() => load(false), 25_000)
</script>

<template>
  <div class="tenants-page">
    <PageHeader
      eyebrow="TENANT DIRECTORY"
      title="租户管理"
      description="平台管理员可查看租户范围、账号接入规模与启用状态。停用租户会立即阻断其登录与受保护请求。"
    >
      <template #actions>
        <button class="btn btn--secondary" type="button" :disabled="refreshing || loading" @click="manualRefresh"><AppIcon name="refresh" :size="15" :class="{ 'is-spinning': refreshing }" />{{ refreshing ? '同步中' : '刷新' }}</button>
      </template>
    </PageHeader>

    <section class="tenant-metrics">
      <div class="surface tenant-metric"><span class="tenant-metric__icon"><AppIcon name="users" :size="18" /></span><div><span>租户总数</span><strong>{{ filterCounts.all }}</strong><small>包含平台管理员</small></div></div>
      <div class="surface tenant-metric"><span class="tenant-metric__icon tenant-metric__icon--green"><AppIcon name="check" :size="18" /></span><div><span>正常租户</span><strong>{{ filterCounts.active }}</strong><small>可正常登录与操作</small></div></div>
      <div class="surface tenant-metric"><span class="tenant-metric__icon tenant-metric__icon--red"><AppIcon name="pause" :size="18" /></span><div><span>已停用</span><strong>{{ filterCounts.disabled }}</strong><small>受保护请求已被阻断</small></div></div>
      <div class="surface tenant-metric"><span class="tenant-metric__icon tenant-metric__icon--amber"><AppIcon name="shield" :size="18" /></span><div><span>管理员账号</span><strong>{{ filterCounts.admin }}</strong><small>拥有平台全域视图</small></div></div>
    </section>

    <section class="surface tenants-shell">
      <div class="tenants-toolbar">
        <div class="filter-tabs" role="tablist" aria-label="租户筛选">
          <button v-for="item in filters" :key="item.key" type="button" role="tab" :aria-selected="filter === item.key" :class="{ 'filter-tab--active': filter === item.key }" @click="filter = item.key">{{ item.label }}<span>{{ filterCounts[item.key] }}</span></button>
        </div>
        <div class="search-field"><AppIcon name="search" :size="15" /><input v-model="searchTerm" type="search" name="tenant_search" placeholder="搜索租户名称或登录身份" aria-label="搜索租户"><button v-if="searchTerm" type="button" aria-label="清空搜索" @click="searchTerm = ''"><AppIcon name="close" :size="13" /></button></div>
      </div>

      <div v-if="errorMessage && tenants.length" class="inline-error" role="status"><AppIcon name="alert" :size="16" /><span>{{ errorMessage }}。当前展示上一次同步结果。</span><button type="button" @click="load(false)">重试</button></div>

      <div v-if="loading" class="tenant-skeleton"><SkeletonBlock v-for="n in 6" :key="n" height="65px" radius="9px" /></div>
      <ErrorState v-else-if="errorMessage && !tenants.length" :message="errorMessage" title="无法加载租户目录" class="state-space" @retry="load(true)" />

      <template v-else-if="filteredTenants.length">
        <div class="table-shell desktop-table">
          <table class="data-table tenant-table">
            <thead><tr><th>租户</th><th>账号规模</th><th>状态</th><th>角色</th><th>创建时间</th><th><span class="sr-only">操作</span></th></tr></thead>
            <tbody>
              <tr v-for="tenant in filteredTenants" :key="tenant.id">
                <td><div class="tenant-identity"><span class="tenant-avatar" :class="{ 'tenant-avatar--self': isSelf(tenant) }">{{ safeDisplay(tenant.display_name).slice(0,1).toUpperCase() }}</span><div><strong>{{ safeDisplay(tenant.display_name) }}<span v-if="isSelf(tenant)" class="self-tag">当前登录</span></strong><small>{{ maskIdentity(tenant.username) }}</small></div></div></td>
                <td><div class="tenant-usage"><strong>{{ statsFor(tenant).total }}</strong><span>账号 · {{ statsFor(tenant).enabled }} 守护 · {{ statsFor(tenant).online }} 在线</span></div></td>
                <td><StatusBadge :status="tenant.status" /></td>
                <td><span class="role-badge" :class="{ 'role-badge--admin': tenant.role === 'admin' }"><AppIcon :name="tenant.role === 'admin' ? 'shield' : 'users'" :size="12" />{{ tenant.role === 'admin' ? '平台管理员' : '租户成员' }}</span></td>
                <td><span class="date-cell">{{ formatDate(tenant.created_at, false) }}</span></td>
                <td><div class="tenant-actions"><button v-if="tenant.status === 'active'" class="btn btn--ghost btn--sm" type="button" :disabled="busyId === tenant.id || isSelf(tenant)" :title="isSelf(tenant) ? '不能停用当前登录的管理员账号' : '停用租户'" @click="setStatus(tenant, 'disabled')"><span v-if="busyId === tenant.id" class="spinner spinner--dark" /><AppIcon v-else name="pause" :size="14" />{{ isSelf(tenant) ? '当前账号' : '停用' }}</button><button v-else class="btn btn--secondary btn--sm" type="button" :disabled="busyId === tenant.id" @click="setStatus(tenant, 'active')"><span v-if="busyId === tenant.id" class="spinner spinner--dark" /><AppIcon v-else name="power" :size="14" />启用</button></div></td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="mobile-tenant-list">
          <article v-for="tenant in filteredTenants" :key="tenant.id" class="mobile-tenant">
            <div class="mobile-tenant__head"><div class="tenant-identity"><span class="tenant-avatar">{{ safeDisplay(tenant.display_name).slice(0,1).toUpperCase() }}</span><div><strong>{{ safeDisplay(tenant.display_name) }}<span v-if="isSelf(tenant)" class="self-tag">当前登录</span></strong><small>{{ maskIdentity(tenant.username) }}</small></div></div><StatusBadge :status="tenant.status" /></div>
            <div class="mobile-tenant__stats"><div><span>云账号</span><strong>{{ statsFor(tenant).total }}</strong></div><div><span>守护中</span><strong>{{ statsFor(tenant).enabled }}</strong></div><div><span>在线</span><strong>{{ statsFor(tenant).online }}</strong></div></div>
            <div class="mobile-tenant__meta"><span class="role-badge" :class="{ 'role-badge--admin': tenant.role === 'admin' }">{{ tenant.role === 'admin' ? '平台管理员' : '租户成员' }}</span><span>{{ formatDate(tenant.created_at, false) }}</span></div>
            <div class="mobile-tenant__actions"><button v-if="tenant.status === 'active'" class="btn btn--secondary btn--sm" type="button" :disabled="busyId === tenant.id || isSelf(tenant)" @click="setStatus(tenant, 'disabled')">{{ isSelf(tenant) ? '当前登录账号' : '停用租户' }}</button><button v-else class="btn btn--secondary btn--sm" type="button" :disabled="busyId === tenant.id" @click="setStatus(tenant, 'active')">启用租户</button></div>
          </article>
        </div>
      </template>

      <EmptyState v-else icon="users" title="没有匹配的租户" :description="tenants.length ? '当前搜索或筛选条件没有结果。' : '新租户可通过登录页的“创建新租户”自助注册。'">
        <button v-if="tenants.length" class="btn btn--secondary" type="button" @click="searchTerm = ''; filter = 'all'">清除筛选</button>
      </EmptyState>

      <footer class="tenant-footer"><span>显示 {{ filteredTenants.length }} / {{ tenants.length }} 个租户</span><span><AppIcon name="shield" :size="12" />租户状态变更立即生效</span></footer>
    </section>

    <ConfirmDialog
      :open="Boolean(pendingTenant)"
      title="停用租户"
      :message="`停用 ${safeDisplay(pendingTenant?.display_name)} 后，该租户将无法继续登录，现有会话也会立即失效。云账号与历史运行记录会被保留，重新启用后可恢复访问。`"
      confirm-label="确认停用"
      tone="danger"
      :busy="Boolean(busyId)"
      @close="!busyId && (pendingTenant = null)"
      @confirm="confirmDisable"
    />
  </div>
</template>

<style scoped>
.tenants-page { display: grid; gap: 20px; }
.tenant-metrics { display: grid; grid-template-columns: repeat(4,1fr); gap: 10px; }
.tenant-metric { display: flex; gap: 12px; align-items: flex-start; padding: 15px; }
.tenant-metric__icon { display: grid; place-items: center; width: 35px; height: 35px; flex: none; border-radius: 9px; background: var(--surface-3); color: var(--muted); }
.tenant-metric__icon--green { background: var(--green-soft); color: var(--green); }
.tenant-metric__icon--red { background: var(--red-soft); color: var(--red); }
.tenant-metric__icon--amber { background: var(--amber-soft); color: var(--amber); }
.tenant-metric > div { display: grid; gap: 1px; }
.tenant-metric span:not(.tenant-metric__icon) { color: var(--muted); font-size: 9px; }
.tenant-metric strong { font-size: 23px; font-weight: 740; line-height: 1.15; letter-spacing: -.045em; }
.tenant-metric small { color: var(--muted-2); font-size: 8px; }
.tenants-shell { overflow: hidden; }
.tenants-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 14px 18px; border-bottom: 1px solid var(--line); }
.filter-tabs { display: flex; gap: 3px; overflow-x: auto; }
.filter-tabs button { display: inline-flex; align-items: center; gap: 6px; min-height: 44px; padding: 0 10px; border: 0; border-radius: 7px; background: transparent; color: var(--muted); font-size: 10px; font-weight: 620; white-space: nowrap; }
.filter-tabs button:hover { background: var(--surface-2); color: var(--ink-2); }
.filter-tabs button span { display: grid; place-items: center; min-width: 18px; height: 17px; padding: 0 4px; border-radius: 5px; background: var(--surface-3); font-size: 8px; }
.filter-tabs .filter-tab--active { background: var(--ink); color: var(--surface); }
.filter-tabs .filter-tab--active span { background: rgba(255,255,255,.14); color: #f4f1e8; }
.search-field { display: flex; align-items: center; gap: 8px; width: min(245px, 100%); height: 46px; padding: 0 10px; border: 1px solid var(--line); border-radius: 8px; background: var(--surface); color: var(--muted); }
.search-field:focus-within { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(201,88,50,.1); }
.search-field input { min-width: 0; height: 44px; flex: 1; border: 0; outline: 0; background: transparent; color: var(--ink); font-size: 10px; }
.search-field button { display: grid; place-items: center; width: 44px; height: 44px; margin-right: -10px; border: 0; border-radius: 7px; background: transparent; color: var(--muted); }
.inline-error { display: flex; gap: 8px; align-items: center; margin: 11px 18px; padding: 9px 11px; border: 1px solid #e7c9c5; border-radius: 8px; background: var(--red-soft); color: var(--red); font-size: 10px; }
.inline-error span { flex: 1; }
.inline-error button { border: 0; background: transparent; color: var(--red); font-size: 9px; text-decoration: underline; }
.tenant-skeleton { display: grid; gap: 8px; padding: 17px; }
.state-space { margin: 18px; }
.tenant-table th:first-child, .tenant-table td:first-child { padding-left: 20px; }
.tenant-table th:last-child, .tenant-table td:last-child { padding-right: 20px; }
.tenant-identity { display: flex; align-items: center; gap: 10px; min-width: 0; }
.tenant-avatar { display: grid; place-items: center; width: 34px; height: 34px; flex: none; border-radius: 9px; background: var(--surface-3); color: var(--ink-2); font-size: 12px; font-weight: 750; }
.tenant-avatar--self { background: var(--accent-soft); color: var(--accent-strong); }
.tenant-identity > div { display: grid; min-width: 0; gap: 2px; }
.tenant-identity strong { display: flex; align-items: center; gap: 6px; overflow: hidden; font-size: 11px; font-weight: 680; text-overflow: ellipsis; white-space: nowrap; }
.tenant-identity small { color: var(--muted); font-size: 9px; }
.self-tag { padding: 1px 4px; border-radius: 3px; background: var(--accent-soft); color: var(--accent-strong); font-size: 7px; font-weight: 700; }
.tenant-usage { display: flex; align-items: baseline; gap: 7px; }
.tenant-usage strong { font-size: 15px; font-weight: 720; }
.tenant-usage span { color: var(--muted); font-size: 8.5px; }
.role-badge { display: inline-flex; align-items: center; gap: 5px; padding: 3px 7px; border-radius: 5px; background: var(--surface-3); color: var(--muted); font-size: 8.5px; font-weight: 620; white-space: nowrap; }
.role-badge--admin { background: var(--amber-soft); color: var(--amber); }
.date-cell { color: var(--muted); font-size: 9.5px; }
.tenant-actions { display: flex; justify-content: flex-end; }
.spinner { width: 12px; height: 12px; border: 2px solid currentColor; border-right-color: transparent; border-radius: 50%; animation: spin .7s linear infinite; }
.spinner--dark { color: var(--muted); }
@keyframes spin { to { transform: rotate(360deg); } }
.mobile-tenant-list { display: none; }
.tenant-footer { display: flex; justify-content: space-between; gap: 14px; padding: 11px 18px; border-top: 1px solid var(--line); background: var(--surface-2); color: var(--muted); font-size: 8.5px; }
.tenant-footer span:last-child { display: inline-flex; align-items: center; gap: 5px; }
@media (max-width: 1000px) { .tenant-metrics { grid-template-columns: 1fr 1fr; } }
@media (max-width: 1040px) {
}
@media (max-width: 760px) {
  .tenant-identity { min-height: 44px; }
  .tenants-toolbar { align-items: stretch; flex-direction: column; }
  .search-field { width: 100%; }
  .desktop-table { display: none; }
  .mobile-tenant-list { display: grid; gap: 10px; padding: 12px; }
  .mobile-tenant { overflow: hidden; border: 1px solid var(--line); border-radius: 12px; background: var(--surface); }
  .mobile-tenant__head { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 13px; }
  .mobile-tenant__stats { display: grid; grid-template-columns: repeat(3,1fr); gap: 1px; border-top: 1px solid var(--line); border-bottom: 1px solid var(--line); background: var(--line); }
  .mobile-tenant__stats div { display: grid; gap: 2px; padding: 9px 11px; background: var(--surface-2); }
  .mobile-tenant__stats span { color: var(--muted); font-size: 8px; }
  .mobile-tenant__stats strong { font-size: 15px; font-weight: 720; }
  .mobile-tenant__meta { display: flex; align-items: center; justify-content: space-between; padding: 10px 13px 0; color: var(--muted); font-size: 8.5px; }
  .mobile-tenant__actions { display: flex; justify-content: flex-end; padding: 9px 12px; }
}
@media (max-width: 500px) { .tenant-metrics { grid-template-columns: 1fr; } .tenant-footer span:last-child { display: none; } }
</style>
