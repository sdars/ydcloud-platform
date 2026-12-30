<script setup lang="ts">
import type {
  AccountDetailPayload, CloudAccount, DiscoverPayload, JobLog, MachineCandidate,
  ProtocolDesktopStatus, Tenant, TrustDevice, TrustDeviceList
} from '~/types/api'

definePageMeta({ title: '云账号详情' })
useHead({ title: '云账号详情' })

type TabKey = 'overview' | 'session' | 'diagnostics'
type VerifyMode = 'sms' | 'trust' | 'two-factor'
type ConfirmKey = 'enableBoot' | 'disableBoot' | 'disable' | 'delete' | 'shutdown' | 'restart' | 'reload'
type OperationKey = 'available' | 'shutdown' | 'restart' | 'reload' | 'connect' | 'checkDetail' | 'practicalFunction'

const route = useRoute()
const router = useRouter()
const { request } = useApi()
const auth = useAuth()
const toast = useToast()
const {
  formatDate, relativeTime, statusMeta, modeLabel, authTypeLabel, maskIdentity,
  loginPaused, cloudLoginState, ticketRotationLabel, exchangeNotice, refreshOutcome, closeKind, maskIdentifier, maskPhone, formatBytes, channelLabel, desktopStage, actionLabel, logSummary, safeText, safeDisplay
} = useFormatters()

const accountId = computed(() => String(route.params.id || ''))
const detail = ref<AccountDetailPayload | null>(null)
const logs = ref<JobLog[]>([])
const tenants = ref<Tenant[]>([])
const loading = ref(true)
const refreshing = ref(false)
const logsLoading = ref(false)
const errorMessage = ref('')
const logsError = ref('')
const actionBusy = ref('')
const activeTab = ref<TabKey>('overview')

const editOpen = ref(false)
const passwordOpen = ref(false)
const passwordValue = ref('')
const showPassword = ref(false)
const passwordError = ref('')
const verificationOpen = ref(false)
const verificationMode = ref<VerifyMode>('sms')
const machinePickerOpen = ref(false)
const machines = ref<MachineCandidate[]>([])
const machineLoading = ref(false)
const logDrawerOpen = ref(false)
const selectedLog = ref<JobLog | null>(null)
const menuOpen = ref(false)
const menuRoot = ref<HTMLElement | null>(null)
const pendingConfirm = ref<{ key: ConfirmKey; accountId: string; target: ReturnType<typeof operationTarget>; title: string; message: string; label: string } | null>(null)
const confirmBusy = ref(false)

const tabs: Array<{ key: TabKey; label: string; icon: string }> = [
  { key: 'overview', label: '账号概览', icon: 'grid' },
  { key: 'session', label: '会话状态', icon: 'monitor' },
  { key: 'diagnostics', label: '协议诊断', icon: 'terminal' }
]

const operations: Array<{ key: OperationKey; label: string; description: string; icon: string; danger?: boolean }> = [
  { key: 'connect', label: '连接桌面', description: '发起或恢复云桌面连接', icon: 'plug' },
  { key: 'available', label: '开机', description: '请求云桌面电源启动', icon: 'power' },
  { key: 'shutdown', label: '关机', description: '向云桌面发送关机请求', icon: 'power', danger: true },
  { key: 'restart', label: '重启', description: '重启当前云桌面实例', icon: 'refresh', danger: true },
  { key: 'reload', label: '系统重装', description: '触发云端系统重装操作', icon: 'database', danger: true },
  { key: 'checkDetail', label: '刷新详情', description: '重新读取设备与实例详情', icon: 'search' },
  { key: 'practicalFunction', label: '实用功能', description: '调用设备侧实用功能接口', icon: 'sliders' }
]

const account = computed(() => detail.value?.account || null)
const protocol = computed(() => detail.value?.protocol || null)
const protocolData = computed(() => protocol.value?.data || null)
const runtimeIncomplete = computed(() => protocolData.value?.auth_reason === 'runtime_incomplete')
const desktop = computed<ProtocolDesktopStatus | null>(() => protocolData.value?.desktop || null)
const protocolState = computed(() => protocolData.value?.state || null)
const rotationLabel = computed(() => ticketRotationLabel(protocolState.value?.ticket_rotation))
const trustDevices = ref<TrustDeviceList | null>(null)
const trustLoading = ref(false)
const trustError = ref('')
const trustRemoving = ref('')
const tokenClaims = computed(() => protocolState.value?.token_claims || {})
const ticketClaims = computed(() => protocolState.value?.ticket_claims || {})
const authMetaEntries = computed(() => Object.entries(protocolState.value?.auth_meta || {}))
const trustRows = computed<TrustDevice[]>(() => trustDevices.value?.devices || [])
const tenantName = computed(() => {
  if (!account.value || !auth.isAdmin.value) return ''
  return safeDisplay(tenants.value.find((tenant) => tenant.id === account.value?.tenant_id)?.display_name || '未知租户')
})
const accountStatusTone = computed(() => statusMeta(account.value?.status).tone)
const recommendedVerify = computed<VerifyMode | 'password' | ''>(() => {
  if (!account.value || account.value.status === 'ticket_pending') return ''
  if (account.value.status === 'need_trust') return 'trust'
  if (account.value.status === 'need_sms') return 'two-factor'
  const state = protocolState.value
  if (loginPaused(account.value.status) || state?.auth_required || (state?.has_token === false && state.has_ticket === false)) {
    return account.value.auth_type === 'sms' ? 'sms' : 'password'
  }
  return ''
})
const hasMachine = computed(() => Boolean(account.value?.machine_id))

const gateItems = computed(() => [
  { label: '访问凭据', ok: Boolean(protocolState.value?.has_token) },
  { label: '登录票据', ok: Boolean(protocolState.value?.has_ticket) },
  { label: '永久可信设备', ok: Boolean(protocolState.value?.device_trusted) },
  { label: '双向流通道', ok: Boolean(protocolState.value?.double_stream_ok) },
  { label: '安全通道', ok: Boolean(desktop.value?.tls) },
  { label: '主链路', ok: Boolean(desktop.value?.main_linked) },
  { label: '认证完成', ok: Boolean(desktop.value?.auth_complete) },
  { label: '通道清单', ok: Boolean(desktop.value?.channels_list_seen) }
])

const channelRows = computed(() => {
  const values = desktop.value?.channel_rx_counts || {}
  return Object.entries(values).flatMap(([channel, metrics]) => {
    const entries = Object.entries(metrics || {})
    return entries.map(([metric, value]) => ({
      channel: channelDisplay(channel),
      metric: metricDisplay(metric),
      value: new Intl.NumberFormat('zh-CN').format(Number(value || 0))
    }))
  })
})

function channelDisplay(value: string) {
  const numeric = Number(value)
  if (Number.isFinite(numeric) && numeric > 0) return channelLabel(numeric)
  return '数据通道'
}

function metricDisplay(value: string) {
  const normalized = value.replace(/[_-]/g, '').toLowerCase()
  const map: Record<string, string> = {
    rxbytes: '接收字节', txbytes: '发送字节', rxpackets: '接收包数', txpackets: '发送包数',
    bytes: '字节数', packets: '包数', frames: '画面帧', messages: '消息数', errors: '错误数'
  }
  return map[normalized] || '接收统计'
}

function setBusy(key: string) { actionBusy.value = key }
function clearBusy() { actionBusy.value = '' }

function claimValue(value: unknown): string {
  if (value === null || value === undefined || value === '') return '未返回'
  if (typeof value === 'number') {
    if (value > 1_000_000_000) return formatDate(value * 1000)
    return String(value)
  }
  if (typeof value === 'object') return JSON.stringify(value)
  return safeText(String(value))
}

function claimSeconds(value: unknown): string {
  const n = Number(value)
  if (!Number.isFinite(n) || n <= 0) return '未返回'
  return Math.floor(n / 60) + ' 分钟'
}

async function loadTrustDevices() {
  if (!account.value) return
  if (!protocolState.value?.has_token) { trustDevices.value = null; trustError.value = ''; return }
  trustLoading.value = true
  try {
    trustDevices.value = await request<TrustDeviceList>('/api/accounts/' + account.value.id + '/trust-devices')
    trustError.value = ''
  } catch (error: unknown) {
    trustError.value = error instanceof Error ? error.message : '可信设备列表加载失败'
    trustDevices.value = null
  } finally {
    trustLoading.value = false
  }
}

async function removeTrustDevice(device: TrustDevice) {
  if (!account.value || trustRemoving.value) return
  const uid = String(device.device_uid || '')
  if (!uid) return
  if (device.is_current_device) {
    toast.error('当前设备受保护', '当前设备正在用于保活，不能直接移除。请先停止当前设备或人工确认。')
    return
  }
  trustRemoving.value = uid
  try {
    await request('/api/accounts/' + account.value.id + '/trust-devices/delete', {
      method: 'POST', body: { device_uid: uid }
    })
    toast.success('可信设备已移除', device.device_name ? safeDisplay(device.device_name) : '列表已更新')
    await load()
    await loadTrustDevices()
  } catch (error: unknown) {
    toast.error('移除可信设备失败', error instanceof Error ? error.message : '请稍后重试')
  } finally {
    trustRemoving.value = ''
  }
}

function selectTab(tab: TabKey) {
  activeTab.value = tab
  if (import.meta.client && account.value) window.localStorage.setItem(`yd:account-tab:${account.value.id}`, tab)
  void router.replace({ query: { ...route.query, tab } })
}

function hydrateTab() {
  const queryTab = typeof route.query.tab === 'string' ? route.query.tab : ''
  if (['overview', 'session', 'diagnostics'].includes(queryTab)) {
    activeTab.value = queryTab as TabKey
    return
  }
  if (import.meta.client && account.value) {
    const stored = window.localStorage.getItem(`yd:account-tab:${account.value.id}`)
    if (stored && ['overview', 'session', 'diagnostics'].includes(stored)) activeTab.value = stored as TabKey
  }
}

async function load(initial = false) {
  if (!accountId.value) return
  if (initial) loading.value = true
  else refreshing.value = true
  try {
    const [accountResult, tenantResult] = await Promise.allSettled([
      request<AccountDetailPayload>(`/api/accounts/${accountId.value}`),
      auth.isAdmin.value ? request<Tenant[]>('/api/tenants') : Promise.resolve([] as Tenant[])
    ])
    if (accountResult.status === 'rejected') throw accountResult.reason
    detail.value = accountResult.value
    if (tenantResult.status === 'fulfilled') tenants.value = tenantResult.value
    errorMessage.value = ''
    hydrateTab()
  } catch (error: unknown) {
    errorMessage.value = error instanceof Error ? error.message : '账号详情加载失败'
  } finally {
    loading.value = false
    refreshing.value = false
  }
}

async function loadLogs() {
  if (!accountId.value) return
  logsLoading.value = true
  try {
    logs.value = await request<JobLog[]>('/api/logs', { query: { account_id: accountId.value, limit: 20 } })
    logsError.value = ''
  } catch (error: unknown) {
    logsError.value = error instanceof Error ? error.message : '运行记录加载失败'
  } finally {
    logsLoading.value = false
  }
}

async function refreshAll(initial = false) {
  await Promise.all([load(initial), loadLogs()])
}

async function refreshSession() {
  if (!account.value || actionBusy.value) return
  setBusy('refresh-session')
  try {
    const res = await request<CloudAccount | { account: CloudAccount; result?: Record<string, unknown> }>(
      `/api/accounts/${account.value.id}/refresh-session`,
      { method: 'POST' }
    )
    // HTTP 202 returns the waiting account itself, not a confirmed result.
    const updated = 'account' in res ? res.account : res
    const result = 'account' in res ? res.result : undefined
    if (detail.value) detail.value.account = updated
    const outcome = refreshOutcome(updated.status, result)
    if (outcome === 'pending') toast.info(statusMeta(updated.status).label, exchangeNotice(updated))
    else if (outcome === 'confirmed') toast.success('访问凭据已更新', ticketRotationLabel(result?.ticket_rotation) || '登录状态上报已确认')
    else toast.info('刷新结果待确认', '尚未收到有效的登录状态回执。')
    await refreshAll(false)
  } catch (error: unknown) {
    toast.error('凭据刷新未完成', error instanceof Error ? error.message : '请稍后重试')
    await load(false)
  } finally {
    clearBusy()
  }
}

async function connectNow() {
  if (!account.value || actionBusy.value) return
  setBusy('connect-now')
  try {
    const updated = await request<CloudAccount>(`/api/accounts/${account.value.id}/connect-now`, { method: 'POST' })
    if (detail.value) detail.value.account = updated
    if (updated.status === 'ticket_pending') toast.info(statusMeta(updated.status).label, exchangeNotice(updated))
    else if (updated.status === 'power_starting') toast.info('云桌面正在启动', '开机不代表已连接，请等待云端就绪。')
    else if (updated.status === 'control_error') toast.info('状态上报异常', safeText(updated.last_error))
    else if (['logged_in', 'ready'].includes(updated.status)) toast.info('已登录', '等待下次守护确认桌面连接')
    else toast.success('保活已执行', '账号运行状态已同步')
    await refreshAll(false)
  } catch (error: unknown) {
    toast.error('保活未完成', error instanceof Error ? error.message : '请稍后重试')
    await load(false)
  } finally {
    clearBusy()
  }
}

function openPasswordLogin() {
  passwordValue.value = ''
  passwordError.value = ''
  showPassword.value = false
  passwordOpen.value = true
}

async function submitPasswordLogin() {
  if (!account.value || actionBusy.value) return
  if (!account.value.has_password && !passwordValue.value) { passwordError.value = '该账号尚未保存密码，请输入密码后登录'; return }
  passwordError.value = ''
  setBusy('password-login')
  try {
    const body: Record<string, string> = {}
    if (passwordValue.value) body.password = passwordValue.value
    const updated = await request<CloudAccount>(`/api/accounts/${account.value.id}/password-login`, { method: 'POST', body })
    if (detail.value) detail.value.account = updated
    passwordOpen.value = false
    passwordValue.value = ''
    if (updated.status === 'ticket_pending') {
      toast.info(statusMeta(updated.status).label, exchangeNotice(updated))
    } else if (updated.status === 'need_trust' || updated.status === 'need_sms') {
      toast.info(statusMeta(updated.status).label, '请手动发送并填写验证码')
      openVerification(updated.status === 'need_trust' ? 'trust' : 'two-factor')
    } else if (['logged_in', 'ready'].includes(updated.status)) {
      toast.success('密码登录成功')
    } else {
      toast.error('密码登录未完成', safeText(updated.last_error || statusMeta(updated.status).label))
    }
    await refreshAll(false)
  } catch (error: unknown) {
    passwordError.value = error instanceof Error ? error.message : '密码登录未完成'
    await load(false)
  } finally {
    clearBusy()
  }
}

function resumeLogin() {
  const mode = recommendedVerify.value
  if (mode && mode !== 'password') openVerification(mode)
  else openPasswordLogin()
}

function openVerification(mode: VerifyMode) {
  verificationMode.value = mode
  verificationOpen.value = true
}

async function discoverMachines() {
  if (!account.value || machineLoading.value) return
  machineLoading.value = true
  setBusy('discover')
  try {
    const data = await request<DiscoverPayload>(`/api/accounts/${account.value.id}/discover`, { method: 'POST' })
    machines.value = Array.isArray(data.machines) ? data.machines : []
    machinePickerOpen.value = true
    toast.success('云桌面资源已同步', `发现 ${machines.value.length} 个候选目标`)
    await load(false)
  } catch (error: unknown) {
    toast.error('发现云桌面失败', error instanceof Error ? error.message : '请确认账号已登录后重试')
    await load(false)
  } finally {
    machineLoading.value = false
    clearBusy()
  }
}

async function handleMachineSelected() {
  await refreshAll(false)
}

function operationTarget(current: CloudAccount) {
  return {
    machine_id: current.machine_id ?? '',
    instance_id: current.instance_id ?? '',
    resource_pool_uid: current.resource_pool_uid ?? ''
  }
}

function askConfirmation(key: ConfirmKey) {
  if (!account.value) return
  menuOpen.value = false
  const map: Record<ConfirmKey, { title: string; message: string; label: string }> = {
    enableBoot: { title: '允许自动开机？', message: '守护开启时，云端确认该桌面已关机就会尝试开机，可能产生费用。通过其他客户端关机也可能被唤醒。平台内手动关机会取消此设置。', label: '允许自动开机' },
    disableBoot: { title: '关闭自动开机？', message: '不会关闭当前桌面。下次关机后需手动开机。', label: '关闭自动开机' },
    disable: { title: '停用账号守护', message: '停用后，调度器将不再为该账号执行自动保活，并会断开当前桌面会话。可随时重新开启。', label: '停用守护' },
    delete: { title: '删除云账号', message: '删除会停止桌面会话、注销协议运行环境并移除本地运行目录。该操作不可撤销，账号需重新接入才能恢复。', label: '确认删除' },
    shutdown: { title: '确认关闭云桌面', message: '关机请求将直接发送到当前云桌面实例，正在运行的任务可能中断。请先保存工作。提交关机时会关闭该桌面的自动开机设置。', label: '确认关机' },
    restart: { title: '确认重启云桌面', message: '重启会中断当前桌面会话与运行中的任务，随后由云端重新启动实例。', label: '确认重启' },
    reload: { title: '确认系统重装', message: '系统重装会重建云桌面系统环境，本机数据可能被清除且无法撤销。请确认已完成必要备份。', label: '确认重装' }
  }
  pendingConfirm.value = { key, accountId: account.value.id, target: operationTarget(account.value), ...map[key] }
}

async function executeConfirmed() {
  if (!account.value || !pendingConfirm.value || confirmBusy.value) return
  const { key, target, accountId: originalId } = pendingConfirm.value
  if (originalId !== account.value.id || originalId !== accountId.value) {
    pendingConfirm.value = null
    toast.error('账号已变化', '请重新确认操作目标。')
    return
  }
  confirmBusy.value = true
  try {
    if (key === 'delete') {
      await request<{ deleted: boolean }>(`/api/accounts/${account.value.id}`, { method: 'DELETE' })
      toast.success('云账号已删除')
      pendingConfirm.value = null
      await router.replace('/accounts')
      return
    }
    if (key === 'enableBoot' || key === 'disableBoot') {
      const updated = await request<CloudAccount>(`/api/accounts/${account.value.id}/auto-power-on`, {
        method: 'POST', body: { ...target, enabled: key === 'enableBoot' }
      })
      if (detail.value) detail.value.account = updated
      toast.success(updated.auto_power_on ? '已开启自动开机' : '已关闭自动开机', updated.enabled ? '' : '守护停用期间不会自动开机')
    } else if (key === 'disable') {
      const updated = await request<CloudAccount>(`/api/accounts/${account.value.id}/enable`, { method: 'POST', body: { enabled: false } })
      if (detail.value) detail.value.account = updated
      toast.success('守护已停用')
    } else {
      await request<unknown>(`/api/accounts/${account.value.id}/operate`, { method: 'POST', body: { operate: key, target } })
      toast.success('设备操作已执行', operationLabel(key))
      await refreshAll(false)
    }
    pendingConfirm.value = null
  } catch (error: unknown) {
    toast.error('操作未完成', error instanceof Error ? error.message : '请稍后重试')
    if (key !== 'delete' && key !== 'disable') {
      pendingConfirm.value = null
      await load(false)
    }
  } finally {
    confirmBusy.value = false
  }
}

async function enableAccount() {
  if (!account.value || actionBusy.value) return
  menuOpen.value = false
  setBusy('enable')
  try {
    const updated = await request<CloudAccount>(`/api/accounts/${account.value.id}/enable`, { method: 'POST', body: { enabled: true } })
    if (detail.value) detail.value.account = updated
    if (updated.status === 'ticket_pending') toast.info(statusMeta(updated.status).label, exchangeNotice(updated))
    else if (loginPaused(updated.status)) toast.info(statusMeta(updated.status).label, '完成登录验证后，守护才会继续。')
    else toast.success('守护已开启')
  } catch (error: unknown) {
    toast.error('启用失败', error instanceof Error ? error.message : '请稍后重试')
  } finally {
    clearBusy()
  }
}

function operationLabel(key: OperationKey) {
  return operations.find((operation) => operation.key === key)?.label || '设备操作'
}

async function runOperation(operation: OperationKey) {
  if (!account.value || actionBusy.value) return
  if (!hasMachine.value) { toast.info('请先选择云桌面', '完成资源发现并设定连接目标后再执行设备操作'); return }
  if (['shutdown', 'restart', 'reload'].includes(operation)) {
    askConfirmation(operation as 'shutdown' | 'restart' | 'reload')
    return
  }
  setBusy(`operate:${operation}`)
  try {
    await request<unknown>(`/api/accounts/${account.value.id}/operate`, { method: 'POST', body: { operate: operation, target: operationTarget(account.value) } })
    if (operation === 'available') toast.info('已请求开机', '请等待云端确认桌面就绪。')
    else toast.success('设备操作已执行', operationLabel(operation))
    await refreshAll(false)
  } catch (error: unknown) {
    toast.error(`${operationLabel(operation)}未完成`, error instanceof Error ? error.message : '请稍后重试')
  } finally {
    clearBusy()
  }
}

async function handleVerificationChange(updated: CloudAccount) {
  if (detail.value) detail.value.account = updated
  await refreshAll(false)
}

async function checkVerificationResult() {
  // A lost response can follow a successful verification. Read status once;
  // never resend input or report success based on an older login.
  const before = account.value?.status
  await load(false)
  if (runtimeIncomplete.value || (account.value && account.value.status !== before)) {
    verificationOpen.value = false
  }
}

function handleAccountSaved() {
  editOpen.value = false
  toast.success('账号设置已保存')
  void load(false)
}

function openLog(log: JobLog) {
  selectedLog.value = log
  logDrawerOpen.value = true
}

function handleOutside(event: PointerEvent) {
  if (menuOpen.value && menuRoot.value && !menuRoot.value.contains(event.target as Node)) menuOpen.value = false
}

onMounted(async () => {
  document.addEventListener('pointerdown', handleOutside)
  await refreshAll(true)
  hydrateTab()
})

onBeforeUnmount(() => document.removeEventListener('pointerdown', handleOutside))

watch(() => route.query.tab, (value) => {
  if (typeof value === 'string' && ['overview', 'session', 'diagnostics'].includes(value)) activeTab.value = value as TabKey
})

watch([() => protocolState.value?.has_token, activeTab], ([hasToken, tab]) => {
  if (hasToken && tab === 'overview' && !trustDevices.value && !trustLoading.value) void loadTrustDevices()
}, { immediate: true })

usePoll(() => {
  if (actionBusy.value || confirmBusy.value || passwordOpen.value || verificationOpen.value) return
  return Promise.all([load(false), loadLogs()])
}, 15_000)
</script>

<template>
  <div class="account-detail-page">
    <div class="detail-back">
      <NuxtLink to="/accounts"><AppIcon name="arrow-left" :size="14" />返回云账号</NuxtLink>
    </div>

    <div v-if="loading" class="detail-loading">
      <section class="surface detail-hero-skeleton"><SkeletonBlock width="55%" height="28px" /><SkeletonBlock width="72%" height="12px" /><div class="skeleton-actions"><SkeletonBlock width="100px" height="40px" /><SkeletonBlock width="100px" height="40px" /></div></section>
      <div class="detail-grid"><SkeletonBlock height="340px" radius="15px" /><SkeletonBlock height="340px" radius="15px" /></div>
    </div>

    <ErrorState v-else-if="errorMessage && !account" :message="errorMessage" title="无法加载账号详情" @retry="refreshAll(true)" />

    <template v-else-if="account">
      <section class="surface detail-hero">
        <div class="detail-hero__identity">
          <span class="detail-mark" :class="`tone-${accountStatusTone}`"><AppIcon name="monitor" :size="23" /></span>
          <div class="detail-hero__copy">
            <div class="detail-title-row"><h1>{{ safeDisplay(account.label) }}</h1><StatusBadge :status="account.status" /></div>
            <p>{{ maskIdentity(account.username) }}<span v-if="tenantName"> · {{ tenantName }}</span><span> · {{ authTypeLabel(account.auth_type) }}</span></p>
            <div class="detail-meta">
              <span><AppIcon name="pulse" :size="13" />{{ modeLabel(account.mode) }} · {{ account.interval_seconds }} 秒</span>
              <span><AppIcon name="clock" :size="13" />最近运行 {{ relativeTime(account.last_run_at) }}</span>
              <span :class="{ 'meta-warning': !account.enabled }"><AppIcon name="shield" :size="13" />{{ !account.enabled ? '守护已停用' : loginPaused(account.status) ? '守护已暂停' : '守护已开启' }}</span>
            </div>
          </div>
        </div>
        <div class="detail-hero__actions">
          <button v-if="runtimeIncomplete" class="btn btn--secondary" type="button" :disabled="refreshing" @click="load(false)">重新读取状态</button>
          <button v-else-if="loginPaused(account.status)" class="btn btn--accent" type="button" :disabled="Boolean(actionBusy) || refreshing" @click="resumeLogin">
            <AppIcon name="shield" :size="15" />{{ recommendedVerify === 'password' ? '重新登录' : '完成验证' }}
          </button>
          <button v-else class="btn btn--secondary" type="button" :disabled="Boolean(actionBusy) || refreshing" @click="connectNow">
            <span v-if="actionBusy === 'connect-now'" class="spinner spinner--dark" /><AppIcon v-else name="pulse" :size="15" />立即保活
          </button>
          <button class="btn btn--secondary detail-edit" type="button" @click="editOpen = true"><AppIcon name="edit" :size="15" />编辑</button>
          <div ref="menuRoot" class="detail-menu">
            <button class="btn btn--ghost btn--icon" type="button" aria-label="更多账号操作" :aria-expanded="menuOpen" @click="menuOpen = !menuOpen"><AppIcon name="more" :size="18" /></button>
            <Transition name="menu">
              <div v-if="menuOpen" class="detail-menu__popover">
                <button v-if="account.enabled" type="button" @click="askConfirmation('disable')"><AppIcon name="pause" :size="15" />停用守护</button>
                <button v-else type="button" @click="enableAccount"><AppIcon name="power" :size="15" />开启守护</button>
                <button class="detail-menu__danger" type="button" @click="askConfirmation('delete')"><AppIcon name="trash" :size="15" />删除账号</button>
              </div>
            </Transition>
          </div>
        </div>
      </section>

      <div v-if="errorMessage" class="inline-error" role="status"><AppIcon name="alert" :size="16" /><span>{{ errorMessage }}</span><button type="button" @click="refreshAll(false)">重试</button></div>
      <div v-if="runtimeIncomplete" class="account-error-note" role="status">
        <AppIcon name="alert" :size="16" />
        <div><strong>本地账号数据不完整</strong><p>请先检查运行目录、数据挂载和文件完整性。系统不会据此重建设备或发起登录。</p></div>
      </div>
      <div v-else-if="account.status === 'ticket_pending'" class="account-error-note" role="status">
        <AppIcon name="clock" :size="16" />
        <div>
          <strong>待换取访问凭据</strong>
          <p>{{ exchangeNotice(account) }}</p>
          <p v-if="protocolState?.ticket_retry_at">最早重试时间：{{ formatDate(protocolState.ticket_retry_at * 1000) }}</p>
        </div>
      </div>
      <div v-else-if="loginPaused(account.status) || account.last_error" class="account-error-note" role="status">
        <AppIcon name="alert" :size="16" />
        <div>
          <strong>{{ loginPaused(account.status) ? '登录待确认，暂时无法查询电源状态' : account.status.startsWith('power') ? statusMeta(account.status).label : '最近一次运行未完成' }}</strong>
          <p v-if="account.last_error">{{ safeText(account.last_error) }}</p>
          <p v-if="account.status === 'need_trust'">
            <template v-if="detail?.last_trust_login_at">上次完成可信验证并取得登录凭据：{{ formatDate(detail.last_trust_login_at) }}。</template>
            之前通过验证不代表永久免验，再次验证也不一定是更换了设备。
          </p>
          <p v-if="loginPaused(account.status) && account.enabled">登录中断不代表已关机。完成登录验证后，守护会自动继续。</p>
          <p v-if="desktop?.last_close_at">最近一次断开：{{ formatDate(desktop.last_close_at * 1000) }} · {{ closeKind(desktop.last_close_kind) }} · 此前心跳 {{ desktop.last_close_heartbeats }} 次</p>
        </div>
      </div>

      <nav class="detail-tabs" role="tablist" aria-label="账号详情分区">
        <button v-for="tab in tabs" :key="tab.key" type="button" role="tab" :aria-selected="activeTab === tab.key" :class="{ 'detail-tab--active': activeTab === tab.key }" @click="selectTab(tab.key)">
          <AppIcon :name="tab.icon" :size="15" />{{ tab.label }}
        </button>
      </nav>

      <div v-if="activeTab === 'overview'" class="tab-panel">
        <div class="overview-grid">
          <section class="surface section-card auth-section">
            <header class="section-card__head"><div><p class="eyebrow">AUTHENTICATION</p><h2>登录与验证</h2></div><span class="section-meta">凭据保存：{{ account.has_password ? '已保存' : '未保存' }}</span></header>
            <p class="section-intro">云账号：{{ cloudLoginState(account.status, protocolState) }}。桌面断开不代表登录失效。</p>
            <p v-if="runtimeIncomplete">请先修复本地数据，再确认账号状态。</p>
            <p v-else-if="account.status === 'ticket_pending'">请等待换票结果，不需要再次验证。</p>
            <div v-else class="auth-action-grid">
              <button class="auth-action" :class="{ 'auth-action--recommended': recommendedVerify === 'password' }" type="button" @click="openPasswordLogin">
                <span class="auth-action__icon"><AppIcon name="key" :size="18" /></span>
                <span class="auth-action__copy"><strong>密码登录<span v-if="recommendedVerify === 'password'" class="recommend-badge">建议</span></strong><small>{{ account.has_password ? '使用已保存密码，也可临时覆盖' : '输入云端账号密码' }}</small></span>
                <AppIcon name="chevron-right" :size="14" />
              </button>
              <button class="auth-action" :class="{ 'auth-action--recommended': recommendedVerify === 'sms' }" type="button" @click="openVerification('sms')">
                <span class="auth-action__icon"><AppIcon name="smartphone" :size="18" /></span>
                <span class="auth-action__copy"><strong>短信登录</strong><small>发送登录验证码并建立会话</small></span>
                <AppIcon name="chevron-right" :size="14" />
              </button>
              <button v-if="account.status === 'need_trust'" class="auth-action auth-action--recommended" type="button" @click="openVerification('trust')">
                <span class="auth-action__icon"><AppIcon name="shield" :size="18" /></span>
                <span class="auth-action__copy"><strong>可信设备<span class="recommend-badge">建议</span></strong><small>完成本次登录的可信设备验证</small></span>
                <AppIcon name="chevron-right" :size="14" />
              </button>
              <button v-if="account.status === 'need_sms'" class="auth-action auth-action--recommended" type="button" @click="openVerification('two-factor')">
                <span class="auth-action__icon"><AppIcon name="lock" :size="18" /></span>
                <span class="auth-action__copy"><strong>双因子验证<span v-if="recommendedVerify === 'two-factor'" class="recommend-badge">建议</span></strong><small>验证双因子短信并完成登录</small></span>
                <AppIcon name="chevron-right" :size="14" />
              </button>
              <button v-if="protocolState?.has_ticket && !loginPaused(account.status)" class="auth-action" type="button" :disabled="Boolean(actionBusy)" @click="refreshSession">
                <span class="auth-action__icon"><span v-if="actionBusy === 'refresh-session'" class="spinner spinner--dark" /><AppIcon v-else name="refresh" :size="18" /></span>
                <span class="auth-action__copy"><strong>刷新访问凭据</strong><small>以现有登录票据换取新访问凭据并上报登录态</small></span>
                <AppIcon name="chevron-right" :size="14" />
              </button>
            </div>
          </section>

          <section class="surface section-card target-section">
            <header class="section-card__head"><div><p class="eyebrow">CONNECTION TARGET</p><h2>连接目标</h2></div><span class="target-state" :class="{ 'target-state--empty': !hasMachine }">{{ hasMachine ? '已设定' : '未选择' }}</span></header>
            <div class="target-visual">
              <span class="target-visual__icon"><AppIcon name="monitor" :size="24" /></span>
              <div><strong>{{ account.machine_name ? safeDisplay(account.machine_name) : '尚未选择云桌面' }}</strong><p>{{ hasMachine ? '自动保活与设备操作将作用于这台云桌面。' : '完成账号登录后，发现可用资源并设定连接目标。' }}</p></div>
            </div>
            <div class="target-details">
              <div><span>桌面标识</span><strong class="mono">{{ hasMachine ? maskIdentifier(account.machine_id) : '—' }}</strong></div>
              <div><span>最近同步</span><strong>{{ relativeTime(account.last_ok_at) }}</strong></div>
            </div>
            <div v-if="hasMachine && !account.resource_pool_uid" class="boot-policy">
              <div><strong>自动开机</strong><small>{{ !account.auto_power_on ? '关闭 · 关机后需手动开机' : account.enabled ? '已开启 · 确认关机后尝试一次' : '守护已停用 · 暂不执行' }}</small></div>
              <button type="button" class="btn btn--secondary btn--sm" :disabled="Boolean(actionBusy) || confirmBusy"
                @click="askConfirmation(account.auto_power_on ? 'disableBoot' : 'enableBoot')">
                {{ account.auto_power_on ? '关闭自动开机' : '开启自动开机' }}
              </button>
            </div>
            <button class="btn btn--secondary target-button" type="button" :disabled="machineLoading || Boolean(actionBusy)" @click="discoverMachines">
              <span v-if="machineLoading" class="spinner spinner--dark" /><AppIcon v-else name="search" :size="15" />{{ hasMachine ? '重新发现并更换' : '发现云桌面' }}
            </button>
          </section>
        </div>

        <section class="surface section-card operations-section">
          <header class="section-card__head"><div><p class="eyebrow">DEVICE OPERATIONS</p><h2>设备操作</h2></div><span class="section-meta">{{ hasMachine ? '真实下发到当前云桌面' : '选择云桌面后可用' }}</span></header>
          <div class="operation-grid">
            <button v-for="operation in operations" :key="operation.key" class="operation-button" :class="{ 'operation-button--danger': operation.danger }" type="button" :disabled="!hasMachine || loginPaused(account.status) || account.status === 'ticket_pending' || (operation.key === 'available' && account.status === 'power_starting') || Boolean(actionBusy)" @click="runOperation(operation.key)">
              <span class="operation-button__icon"><span v-if="actionBusy === `operate:${operation.key}`" class="spinner" /><AppIcon v-else :name="operation.icon" :size="17" /></span>
              <span><strong>{{ operation.label }}</strong><small>{{ operation.description }}</small></span>
            </button>
          </div>
        </section>

        <div class="overview-grid overview-grid--bottom">
          <section class="surface section-card config-section">
            <header class="section-card__head"><div><p class="eyebrow">ACCOUNT CONFIG</p><h2>账号配置</h2></div><button class="text-button" type="button" @click="editOpen = true">编辑设置</button></header>
            <dl class="config-list">
              <div><dt>账号名称</dt><dd>{{ safeDisplay(account.label) }}</dd></div>
              <div><dt>云端身份</dt><dd>{{ maskIdentity(account.username) }}</dd></div>
              <div><dt>接入方式</dt><dd>{{ authTypeLabel(account.auth_type) }}</dd></div>
              <div><dt>保活策略</dt><dd>{{ modeLabel(account.mode) }} · {{ account.interval_seconds }} 秒</dd></div>
              <div><dt>守护状态</dt><dd>{{ account.enabled ? '已开启' : '已停用' }}</dd></div>
              <div><dt>创建时间</dt><dd>{{ formatDate(account.created_at) }}</dd></div>
            </dl>
          </section>

          <section class="surface section-card logs-section">
            <header class="section-card__head"><div><p class="eyebrow">ACCOUNT ACTIVITY</p><h2>最近运行</h2></div><NuxtLink class="text-button" :to="`/activity?account=${account.id}`">全部记录</NuxtLink></header>
            <div v-if="logsLoading && !logs.length" class="mini-log-skeleton"><SkeletonBlock v-for="n in 4" :key="n" height="42px" radius="8px" /></div>
            <div v-else-if="logs.length" class="mini-log-list task-list">
              <button v-for="log in logs.slice(0, 5)" :key="log.id" type="button" class="mini-log" @click="openLog(log)">
                <span class="mini-log__status" :class="{ 'mini-log__status--failed': !log.ok }"><AppIcon :name="log.ok ? 'check' : 'alert'" :size="12" /></span>
                <span class="mini-log__copy"><strong>{{ actionLabel(log.action) }}</strong><small>{{ safeText(log.message) || logSummary(log) }}</small></span>
                <time>{{ relativeTime(log.created_at) }}</time>
              </button>
            </div>
            <div v-else class="mini-empty"><AppIcon name="activity" :size="19" /><span>{{ logsError || '该账号还没有运行记录。' }}</span></div>
          </section>
        </div>
        <div class="overview-grid overview-grid--bottom">
          <section class="surface section-card">
            <header class="section-card__head"><div><p class="eyebrow">TOKEN SHAPE</p><h2>访问凭据内容</h2></div><span class="section-meta">仅展示非密摘要</span></header>
            <dl class="telemetry-list">
              <div><dt>凭据方案</dt><dd class="mono">{{ protocolState?.token_scheme || (protocolState?.has_token ? 'opaque' : '未返回') }}</dd></div>
              <div><dt>签发主体 UID</dt><dd class="mono">{{ protocolState?.token_uid || '未返回' }}</dd></div>
              <div><dt>凭据指纹</dt><dd class="mono">{{ protocolState?.token_fingerprint || '未返回' }}</dd></div>
              <div><dt>票据指纹</dt><dd class="mono">{{ protocolState?.ticket_fingerprint || '未返回' }}</dd></div>
              <div><dt>签发时间</dt><dd>{{ protocolState?.token_issued_at ? formatDate(protocolState.token_issued_at * 1000) : '未返回' }}</dd></div>
              <div v-if="tokenClaims.iss"><dt>JWT iss</dt><dd class="mono">{{ claimValue(tokenClaims.iss) }}</dd></div>
              <div v-if="tokenClaims.uid || tokenClaims.userId"><dt>JWT 用户</dt><dd class="mono">{{ claimValue(tokenClaims.uid || tokenClaims.userId) }}</dd></div>
              <div v-if="tokenClaims.iat"><dt>JWT iat</dt><dd>{{ claimValue(tokenClaims.iat) }}</dd></div>
              <div v-if="tokenClaims.exp"><dt>JWT exp</dt><dd>{{ claimValue(tokenClaims.exp) }}</dd></div>
              <div v-if="tokenClaims.lifetime_sec"><dt>JWT 有效期</dt><dd>{{ claimSeconds(tokenClaims.lifetime_sec) }}</dd></div>
              <div v-if="ticketClaims.exp"><dt>票据 exp</dt><dd>{{ claimValue(ticketClaims.exp) }}</dd></div>
              <div v-if="ticketClaims.lifetime_sec"><dt>票据有效期</dt><dd>{{ claimSeconds(ticketClaims.lifetime_sec) }}</dd></div>
              <div v-if="authMetaEntries.length"><dt>登录返回字段</dt><dd>{{ authMetaEntries.map(([key, value]) => key + ': ' + claimValue(value)).join(' · ') }}</dd></div>
            </dl>
          </section>

          <section class="surface section-card">
            <header class="section-card__head">
              <div><p class="eyebrow">TRUSTED DEVICES</p><h2>可信设备</h2></div>
              <button v-if="protocolState?.has_token" class="text-button" type="button" :disabled="trustLoading" @click="loadTrustDevices">{{ trustLoading ? '读取中' : '刷新列表' }}</button>
            </header>
            <dl class="telemetry-list">
              <div><dt>当前设备已绑定</dt><dd>{{ protocolState?.trust_current_device_seen || protocolState?.device_trusted ? '是' : '未确认' }}</dd></div>
              <div><dt>可信设备数</dt><dd>{{ protocolState?.trust_device_count ?? trustDevices?.device_count ?? 0 }}</dd></div>
              <div v-if="protocolState?.trust_checked_at"><dt>最近核对</dt><dd>{{ formatDate(protocolState.trust_checked_at * 1000) }}</dd></div>
              <div v-if="protocolState?.trust_last_error"><dt>最近错误</dt><dd>{{ safeText(protocolState.trust_last_error) }}</dd></div>
              <div v-if="protocolState?.ticket_invalid_at"><dt>票据失效事件</dt><dd>{{ formatDate(protocolState.ticket_invalid_at * 1000) }}</dd></div>
              <div v-if="protocolState?.ticket_recovery_count"><dt>票据恢复次数</dt><dd>{{ protocolState.ticket_recovery_count }}</dd></div>
            </dl>
            <div v-if="!protocolState?.has_token" class="mini-empty"><AppIcon name="shield" :size="19" /><span>登录后可读取云端可信设备列表。</span></div>
            <div v-else-if="trustError" class="inline-error"><AppIcon name="alert" :size="16" /><span>{{ trustError }}</span></div>
            <div v-else-if="trustRows.length" class="mini-log-list">
              <div v-for="device in trustRows" :key="device.device_uid || device.device_name" class="mini-log">
                <span class="mini-log__status" :class="{ 'mini-log__status--failed': !device.is_current_device }"><AppIcon :name="device.is_current_device ? 'check' : 'shield'" :size="12" /></span>
                <span class="mini-log__copy">
                  <strong>{{ safeDisplay(device.device_name) || '未命名设备' }}<span v-if="device.is_current_device" class="recommend-badge">当前设备</span></strong>
                  <small>{{ [device.device_type_translate || device.device_type, device.device_system, device.device_model, device.client_version].filter(Boolean).join(' · ') }}</small>
                  <small v-if="device.recent_login_time">最近登录：{{ formatDate(Number(device.recent_login_time) > 1e12 ? Number(device.recent_login_time) : Number(device.recent_login_time) * 1000) }}</small>
                </span>
                <button class="text-button" type="button" :disabled="Boolean(trustRemoving) || device.is_current_device" @click="removeTrustDevice(device)">{{ trustRemoving === device.device_uid ? '移除中' : '移除' }}</button>
              </div>
            </div>
            <div v-else class="mini-empty"><AppIcon name="shield" :size="19" /><span>{{ trustLoading ? '正在读取可信设备…' : '云端暂未返回可信设备列表。' }}</span></div>
          </section>
        </div>
      </div>

      <div v-else-if="activeTab === 'session'" class="tab-panel">
        <section class="session-hero" :class="{ 'session-hero--offline': !desktop?.connected || !(desktop?.auth_complete || desktop?.main_linked) }">
          <div class="session-hero__main">
            <span class="session-pulse"><i /></span>
            <div><p class="eyebrow">DESKTOP SESSION</p><h2>{{ desktopStage(desktop) }}</h2><p>{{ desktop?.auth_stage ? `当前认证阶段：${desktop.auth_stage}` : '会话运行数据来自协议运行时的真实状态。' }}</p></div>
          </div>
          <div class="session-hero__stats">
            <div><span>画面帧</span><strong>{{ desktop?.display_frames || 0 }}</strong></div>
            <div><span>视频流量</span><strong>{{ formatBytes(desktop?.display_video_bytes) }}</strong></div>
            <div><span>辅助通道</span><strong>{{ desktop?.secondary_channels?.length || 0 }}</strong></div>
          </div>
        </section>

        <div v-if="!desktop" class="surface session-empty"><EmptyState icon="monitor" title="尚无可用的会话遥测" description="账号完成登录并执行保活后，协议运行时会返回桌面连接阶段、通道与媒体状态。" /></div>
        <template v-else>
          <section class="surface section-card gate-section">
            <header class="section-card__head"><div><p class="eyebrow">SESSION GATES</p><h2>会话建立进度</h2></div><span class="section-meta">按真实协议阶段判定</span></header>
            <div class="gate-grid">
              <div v-for="gate in gateItems" :key="gate.label" class="gate-item" :class="{ 'gate-item--ok': gate.ok }">
                <span class="gate-item__icon"><AppIcon :name="gate.ok ? 'check' : 'minus'" :size="14" /></span>
                <span>{{ gate.label }}</span><strong>{{ gate.ok ? '已就绪' : '未就绪' }}</strong>
              </div>
            </div>
          </section>

          <section class="stats-grid">
            <MetricStat label="显示帧" :value="desktop.display_frames || 0" hint="已接收画面帧" icon="monitor" />
            <MetricStat label="视频流量" :value="formatBytes(desktop.display_video_bytes)" :hint="`${desktop.display_video_packets || 0} 个视频包`" icon="activity" />
            <MetricStat label="音频流量" :value="formatBytes(desktop.audio_bytes)" :hint="desktop.audio_mute ? '远端已静音' : `音量 ${Array.isArray(desktop.audio_volume) ? desktop.audio_volume.length : 0} 级`" icon="pulse" />
            <MetricStat label="文件传输" :value="desktop.file_xfer_tasks || 0" :hint="`接收 ${formatBytes(desktop.file_xfer_bytes_in)} · 发送 ${formatBytes(desktop.file_xfer_bytes_out)}`" icon="database" />
          </section>

          <div class="session-grid">
            <section class="surface section-card">
              <header class="section-card__head"><div><p class="eyebrow">MEDIA & CLIPBOARD</p><h2>媒体与剪贴板</h2></div></header>
              <dl class="telemetry-list">
                <div><dt>音频包数</dt><dd>{{ desktop.audio_packets || 0 }}</dd></div>
                <div><dt>音频延迟</dt><dd>{{ desktop.audio_latency_ms || 0 }} ms</dd></div>
                <div><dt>录像状态</dt><dd>{{ desktop.record_start ? '录制中' : '未录制' }}</dd></div>
                <div><dt>录像包数</dt><dd>{{ desktop.record_packets || 0 }}</dd></div>
                <div><dt>剪贴板文本</dt><dd>{{ formatBytes(desktop.clipboard_text_len) }}</dd></div>
                <div><dt>剪贴板图像</dt><dd>{{ formatBytes(desktop.clipboard_png_len) }}</dd></div>
                <div><dt>可粘贴文本</dt><dd>{{ formatBytes(desktop.clipboard_offer_text_len) }}</dd></div>
                <div><dt>剪贴板请求</dt><dd>{{ Array.isArray(desktop.clipboard_requests) ? desktop.clipboard_requests.length : 0 }}</dd></div>
              </dl>
            </section>
            <section class="surface section-card">
              <header class="section-card__head"><div><p class="eyebrow">CHANNEL TRAFFIC</p><h2>通道接收统计</h2></div></header>
              <div v-if="channelRows.length" class="channel-table">
                <div v-for="(row, index) in channelRows.slice(0, 12)" :key="`${row.channel}-${row.metric}-${index}`" class="channel-row"><span>{{ row.channel }}</span><span>{{ row.metric }}</span><strong>{{ row.value }}</strong></div>
              </div>
              <div v-else class="mini-empty"><AppIcon name="pulse" :size="19" /><span>本次会话尚未收到分通道统计。</span></div>
            </section>
          </div>

          <section v-if="desktop.secondary_channels?.length" class="surface section-card">
            <header class="section-card__head"><div><p class="eyebrow">SECONDARY CHANNELS</p><h2>辅助通道</h2></div><span class="section-meta">{{ desktop.secondary_channels.length }} 个</span></header>
            <div class="secondary-channel-list">
              <div v-for="(channel, index) in desktop.secondary_channels" :key="index" class="secondary-channel" :class="{ 'secondary-channel--ok': channel.ok }">
                <span class="secondary-channel__dot" /><strong>{{ channelLabel(channel.type) }}</strong><span>{{ channel.ok ? '已建立' : '未建立' }}</span>
              </div>
            </div>
          </section>
        </template>
      </div>

      <div v-else class="tab-panel">
        <div class="diagnostic-banner"><AppIcon name="shield" :size="18" /><div><strong>诊断视图已脱敏</strong><p>这里只展示身份闸门、连接阶段和通道计数；访问凭据、票据、密码、网络地址与完整设备标识不会出现在界面中。</p></div></div>

        <div class="diagnostic-grid">
          <section class="surface section-card">
            <header class="section-card__head"><div><p class="eyebrow">AUTH STATE</p><h2>认证状态</h2></div><StatusBadge :status="account.status" /></header>
            <dl class="telemetry-list">
              <div><dt>云账号登录</dt><dd>{{ cloudLoginState(account.status, protocolState) }}</dd></div>
              <div v-if="protocolState?.has_token && protocolState.token_age_sec != null"><dt>取得凭据至今</dt><dd>{{ Math.floor(protocolState.token_age_sec / 60) }} 分钟</dd></div>
              <div v-if="protocolState?.has_ticket && protocolState.ticket_age_sec != null"><dt>取得票据至今</dt><dd>{{ Math.floor(protocolState.ticket_age_sec / 60) }} 分钟</dd></div>
              <div><dt>访问凭据</dt><dd>{{ protocolState?.has_token ? '已获取' : '未获取' }}</dd></div>
              <div><dt>登录票据</dt><dd>{{ protocolState?.has_ticket ? '已获取' : '未获取' }}</dd></div>
              <div v-if="rotationLabel"><dt>最近一次换票</dt><dd>{{ rotationLabel }}</dd></div>
              <div v-if="protocolState?.proactive_refresh_at"><dt>下次主动刷新</dt><dd>{{ formatDate(protocolState.proactive_refresh_at * 1000) }}</dd></div>
              <div><dt>绑定手机</dt><dd>{{ protocolState?.mobile ? maskPhone(protocolState.mobile) : '未返回' }}</dd></div>
              <div><dt>最近连接</dt><dd>{{ account.connect_id ? maskIdentifier(account.connect_id) : '尚无连接' }}</dd></div>
              <div><dt>协议返回</dt><dd>{{ protocol?.ok ? '状态正常' : (safeText(protocol?.message) || '暂无协议响应') }}</dd></div>
              <div><dt>状态更新时间</dt><dd>{{ formatDate(account.updated_at) }}</dd></div>
            </dl>
          </section>

          <section class="surface section-card">
            <header class="section-card__head"><div><p class="eyebrow">TRANSPORT</p><h2>传输与会话</h2></div></header>
            <dl class="telemetry-list">
              <div><dt>会话阶段</dt><dd>{{ desktopStage(desktop) }}</dd></div>
              <div><dt>安全通道</dt><dd>{{ desktop?.tls ? '已建立' : '未建立' }}</dd></div>
              <div><dt>网络协商</dt><dd>{{ desktop?.ice_sent ? '已完成' : '未完成' }}</dd></div>
              <div><dt>主链路</dt><dd>{{ desktop?.main_linked ? '已连接' : '未连接' }}</dd></div>
              <div><dt>主通道初始化</dt><dd>{{ desktop?.main_init_seen ? '已收到' : '未收到' }}</dd></div>
              <div><dt>代理登录</dt><dd>{{ desktop?.agent_logon_sent ? '已发送' : '未发送' }}</dd></div>
            </dl>
          </section>

          <section class="surface section-card">
            <header class="section-card__head"><div><p class="eyebrow">INPUT & SYNC</p><h2>输入与同步</h2></div></header>
            <dl class="telemetry-list">
              <div><dt>鼠标反馈</dt><dd>{{ desktop?.mouse_motion_acks || 0 }}</dd></div>
              <div><dt>输入修饰键</dt><dd>{{ desktop?.input_modifiers || 0 }}</dd></div>
              <div><dt>剪贴板捕获</dt><dd>{{ desktop?.clipboard_grab_count || 0 }}</dd></div>
              <div><dt>远端剪贴板类型</dt><dd>{{ desktop?.remote_clipboard_types?.length || 0 }} 类</dd></div>
              <div><dt>文件状态</dt><dd>{{ Array.isArray(desktop?.file_xfer_statuses) ? desktop?.file_xfer_statuses?.length : 0 }} 项</dd></div>
              <div><dt>待接收文件</dt><dd>{{ Array.isArray(desktop?.file_xfer_incoming) ? desktop?.file_xfer_incoming?.length : 0 }} 项</dd></div>
            </dl>
          </section>

          <section class="surface section-card">
            <header class="section-card__head"><div><p class="eyebrow">ACCOUNT TRACE</p><h2>账号运行轨迹</h2></div></header>
            <dl class="telemetry-list">
              <div><dt>最近成功</dt><dd>{{ relativeTime(account.last_ok_at) }}</dd></div>
              <div><dt>最近运行</dt><dd>{{ relativeTime(account.last_run_at) }}</dd></div>
              <div><dt>守护启用</dt><dd>{{ account.enabled ? '是' : '否' }}</dd></div>
              <div><dt>已保存密码</dt><dd>{{ account.has_password ? '是' : '否' }}</dd></div>
              <div><dt>账号创建</dt><dd>{{ formatDate(account.created_at) }}</dd></div>
              <div><dt>配置更新</dt><dd>{{ formatDate(account.updated_at) }}</dd></div>
            </dl>
          </section>
        </div>
      </div>
    </template>

    <AccountDrawer :open="editOpen" :account="account" @close="editOpen = false" @saved="handleAccountSaved" @changed="load(false)" />

    <BaseModal :open="passwordOpen" title="密码登录" eyebrow="PASSWORD SIGN-IN" size="sm" :close-on-backdrop="!actionBusy" @close="!actionBusy && (passwordOpen = false)">
      <div class="password-modal-intro">
        <span><AppIcon name="key" :size="19" /></span>
        <p>{{ account?.has_password ? '该账号已有保存密码。留空将直接使用已保存密码；输入新密码可仅覆盖本次登录。' : '该账号尚未保存密码，请输入云端登录密码。密码不会在界面中回显。' }}</p>
      </div>
      <form id="password-login-form" class="password-form" @submit.prevent="submitPasswordLogin">
        <div class="field">
          <label for="login-password">云端密码 <span v-if="account?.has_password" class="label-optional">留空使用已保存密码</span></label>
          <div class="password-field">
            <input id="login-password" v-model="passwordValue" class="input" name="cloud_password" :type="showPassword ? 'text' : 'password'" autocomplete="current-password" :placeholder="account?.has_password ? '如无变化可留空' : '请输入账号密码'" data-autofocus>
            <button type="button" :aria-label="showPassword ? '隐藏密码' : '显示密码'" @click="showPassword = !showPassword"><AppIcon name="eye" :size="15" /></button>
          </div>
        </div>
        <div v-if="passwordError" class="form-error" role="alert"><AppIcon name="alert" :size="15" /><span>{{ passwordError }}</span></div>
      </form>
      <template #footer>
        <button class="btn btn--secondary" type="button" :disabled="Boolean(actionBusy)" @click="passwordOpen = false">取消</button>
        <button class="btn btn--accent" type="submit" form="password-login-form" :disabled="Boolean(actionBusy)"><span v-if="actionBusy === 'password-login'" class="spinner" />{{ actionBusy === 'password-login' ? '正在登录…' : '发起密码登录' }}</button>
      </template>
    </BaseModal>

    <VerificationDrawer
      v-if="account"
      :open="verificationOpen"
      :account="account"
      :mode="verificationMode"
      :bound-mobile="protocolState?.mobile"
      @close="verificationOpen = false"
      @changed="handleVerificationChange"
      @unconfirmed="checkVerificationResult"
    />

    <MachinePickerModal
      v-if="account"
      :open="machinePickerOpen"
      :account-id="account.id"
      :machines="machines"
      :selected-machine-id="account.machine_id"
      :loading="machineLoading"
      @close="machinePickerOpen = false"
      @selected="handleMachineSelected"
    />

    <LogDetailDrawer :open="logDrawerOpen" :log="selectedLog" :account-name="account?.label" @close="logDrawerOpen = false" />

    <ConfirmDialog
      :open="Boolean(pendingConfirm)"
      :title="pendingConfirm?.title || ''"
      :message="pendingConfirm?.message || ''"
      :confirm-label="pendingConfirm?.label || '确认'"
      :busy="confirmBusy"
      :tone="['disable', 'enableBoot', 'disableBoot'].includes(pendingConfirm?.key || '') ? 'primary' : 'danger'"
      @close="!confirmBusy && (pendingConfirm = null)"
      @confirm="executeConfirmed"
    />
  </div>
</template>

<style scoped>
.account-detail-page { display: grid; gap: 17px; }
.detail-back a { display: inline-flex; align-items: center; gap: 6px; min-height: 44px; color: var(--muted); font-size: 10.5px; font-weight: 620; }
.detail-back a:hover { color: var(--accent-strong); }
.detail-loading { display: grid; gap: 17px; }
.detail-hero-skeleton { display: grid; gap: 15px; padding: 25px; }
.skeleton-actions { display: flex; gap: 8px; }
.detail-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 17px; }
.detail-hero { display: flex; align-items: center; justify-content: space-between; gap: 24px; padding: 22px 24px; }
.detail-hero__identity { display: flex; align-items: center; gap: 16px; min-width: 0; }
.detail-mark { display: grid; place-items: center; width: 54px; height: 54px; flex: none; border-radius: 14px; background: var(--surface-3); color: var(--muted); }
.detail-mark.tone-success { background: var(--green-soft); color: var(--green); }
.detail-mark.tone-warning { background: var(--amber-soft); color: var(--amber); }
.detail-mark.tone-danger { background: var(--red-soft); color: var(--red); }
.detail-hero__copy { min-width: 0; }
.detail-title-row { display: flex; align-items: center; flex-wrap: wrap; gap: 10px; }
.detail-title-row h1 { margin: 0; font-size: clamp(25px, 3vw, 34px); font-weight: 750; line-height: 1.1; letter-spacing: -.045em; }
.detail-hero__copy > p { margin: 6px 0 0; color: var(--muted); font-size: 10.5px; }
.detail-meta { display: flex; flex-wrap: wrap; gap: 7px 16px; margin-top: 10px; color: var(--muted); font-size: 9.5px; }
.detail-meta span { display: inline-flex; align-items: center; gap: 5px; }
.detail-meta .meta-warning { color: var(--amber); }
.detail-hero__actions { display: flex; align-items: center; gap: 6px; flex: none; }
.detail-menu { position: relative; }
.detail-menu__popover { position: absolute; z-index: 20; top: calc(100% + 7px); right: 0; width: min(175px, calc(100vw - 32px)); padding: 6px; border: 1px solid var(--line); border-radius: 10px; background: var(--surface); box-shadow: var(--shadow-md); }
.detail-menu__popover button { width: 100%; display: flex; align-items: center; gap: 8px; padding: 9px 10px; border: 0; border-radius: 7px; background: transparent; color: var(--ink-2); font-size: 10.5px; text-align: left; }
.detail-menu__popover button:hover { background: var(--surface-2); color: var(--ink); }
.detail-menu__popover .detail-menu__danger { color: var(--red); }
.detail-menu__popover .detail-menu__danger:hover { background: var(--red-soft); }
.menu-enter-active, .menu-leave-active { transition: opacity .13s ease, transform .16s var(--ease-out); }
.menu-enter-from, .menu-leave-to { opacity: 0; transform: translateY(-4px); }
.inline-error, .account-error-note { display: flex; gap: 9px; align-items: flex-start; padding: 11px 13px; border: 1px solid #e7c9c5; border-radius: 10px; background: var(--red-soft); color: var(--red); font-size: 10.5px; }
.inline-error span { flex: 1; }
.inline-error button { border: 0; background: transparent; color: var(--red); font-size: 9.5px; font-weight: 700; text-decoration: underline; }
.account-error-note strong { display: block; font-size: 10.5px; }
.account-error-note p { margin: 2px 0 0; font-size: 10px; line-height: 1.55; }
.detail-tabs { display: flex; gap: 3px; border-bottom: 1px solid var(--line); }
.detail-tabs button { position: relative; display: inline-flex; align-items: center; gap: 7px; min-height: 44px; padding: 0 13px; border: 0; background: transparent; color: var(--muted); font-size: 10.5px; font-weight: 620; }
.detail-tabs button:hover { color: var(--ink-2); }
.detail-tab--active { color: var(--ink) !important; }
.detail-tab--active::after { content: ''; position: absolute; left: 12px; right: 12px; bottom: -1px; height: 2px; background: var(--accent); }
.tab-panel { display: grid; gap: 17px; animation: tab-enter .25s var(--ease-out); }
@keyframes tab-enter { from { opacity: 0; transform: translateY(4px); } }
.overview-grid { display: grid; grid-template-columns: minmax(0, 1.55fr) minmax(290px, .9fr); gap: 17px; }
.overview-grid--bottom { grid-template-columns: minmax(0, .83fr) minmax(0, 1.17fr); }
.section-card { overflow: hidden; }
.section-card__head { display: flex; align-items: flex-start; justify-content: space-between; gap: 18px; padding: 18px 20px 14px; border-bottom: 1px solid var(--line); }
.section-card__head h2 { margin: 0; font-size: 16px; font-weight: 720; letter-spacing: -.025em; }
.section-card__head .eyebrow { margin-bottom: 4px; font-size: 9px; }
.section-meta { margin-top: 3px; color: var(--muted); font-size: 9px; text-align: right; }
.section-intro { margin: 0; padding: 14px 20px 0; color: var(--muted); font-size: 10px; line-height: 1.65; }
.auth-action-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; padding: 14px 20px 20px; }
.auth-action { display: grid; grid-template-columns: 34px 1fr 14px; gap: 9px; align-items: center; padding: 11px; border: 1px solid var(--line); border-radius: 10px; background: var(--surface); color: var(--ink); text-align: left; transition: border-color .15s ease, background .15s ease, transform .15s var(--ease-out); }
.auth-action:hover { border-color: var(--line-strong); background: var(--surface-2); transform: translateY(-1px); }
.auth-action--recommended { border-color: #d6a895; background: #fdf7f2; }
.auth-action__icon { display: grid; place-items: center; width: 34px; height: 34px; border-radius: 8px; background: var(--surface-3); color: var(--muted); }
.auth-action--recommended .auth-action__icon { background: var(--accent-soft); color: var(--accent-strong); }
.auth-action__copy { display: grid; min-width: 0; gap: 2px; }
.auth-action__copy strong { display: flex; align-items: center; gap: 6px; font-size: 10.5px; font-weight: 680; }
.auth-action__copy small { color: var(--muted); font-size: 9px; line-height: 1.45; }
.auth-action > svg { color: var(--line-strong); }
.recommend-badge { padding: 1px 4px; border-radius: 4px; background: var(--accent); color: white; font-size: 7.5px; font-weight: 700; }
.target-state { padding: 2px 7px; border-radius: 5px; background: var(--green-soft); color: var(--green); font-size: 8.5px; font-weight: 700; }
.target-state--empty { background: var(--surface-3); color: var(--muted); }
.target-visual { display: flex; gap: 13px; align-items: flex-start; padding: 20px 20px 16px; }
.target-visual__icon { display: grid; place-items: center; width: 49px; height: 49px; flex: none; border: 1px solid var(--line); border-radius: 12px; background: var(--surface-2); color: var(--muted); }
.target-visual strong { display: block; font-size: 13px; letter-spacing: -.015em; }
.target-visual p { margin: 5px 0 0; color: var(--muted); font-size: 9.5px; line-height: 1.6; }
.target-details { display: grid; grid-template-columns: 1fr 1fr; gap: 1px; margin: 0 20px; border-top: 1px solid var(--line); border-bottom: 1px solid var(--line); background: var(--line); }
.target-details div { display: grid; gap: 4px; padding: 11px 2px; background: var(--surface); }
.target-details div:nth-child(2) { padding-left: 13px; }
.target-details span { color: var(--muted); font-size: 8.5px; }
.target-details strong { font-size: 9.5px; font-weight: 620; }
.boot-policy { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px; margin: 15px 20px 0; font-size: 12px; }
.boot-policy small { display: block; color: var(--muted); margin-top: 4px; line-height: 1.5; }
.target-button { width: calc(100% - 40px); margin: 15px 20px 20px; }
.operation-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 1px; background: var(--line); }
.operation-button { display: flex; align-items: flex-start; gap: 10px; min-height: 73px; padding: 15px 16px; border: 0; background: var(--surface); color: var(--ink); text-align: left; transition: background .15s ease; }
.operation-button:hover:not(:disabled) { background: var(--surface-2); }
.operation-button:last-child { grid-column: span 2; }
.operation-button:disabled { opacity: .45; cursor: not-allowed; }
.operation-button__icon { display: grid; place-items: center; width: 31px; height: 31px; flex: none; border-radius: 8px; background: var(--surface-3); color: var(--muted); }
.operation-button--danger .operation-button__icon { background: var(--red-soft); color: var(--red); }
.operation-button strong { display: block; font-size: 10.5px; font-weight: 670; }
.operation-button small { display: block; margin-top: 3px; color: var(--muted); font-size: 8.5px; line-height: 1.45; }
.text-button { padding: 0; border: 0; background: transparent; color: var(--muted); font-size: 9.5px; font-weight: 650; }
.text-button:hover { color: var(--accent-strong); }
.config-list, .telemetry-list { margin: 0; padding: 8px 20px 13px; }
.config-list > div, .telemetry-list > div { display: grid; grid-template-columns: minmax(90px,.8fr) 1.2fr; gap: 14px; padding: 8px 0; border-bottom: 1px solid rgba(222,217,207,.65); }
.config-list > div:last-child, .telemetry-list > div:last-child { border-bottom: 0; }
.config-list dt, .telemetry-list dt { color: var(--muted); font-size: 9.5px; }
.config-list dd, .telemetry-list dd { margin: 0; color: var(--ink-2); font-size: 10px; text-align: right; overflow-wrap: anywhere; }
.mini-log-skeleton { display: grid; gap: 7px; padding: 13px 20px 18px; }
.mini-log-list { padding: 3px 20px 12px; }
.mini-log { width: 100%; display: grid; grid-template-columns: 23px 1fr auto; gap: 9px; align-items: center; min-height: 44px; padding: 6px 0; border: 0; border-bottom: 1px solid rgba(222,217,207,.65); background: transparent; text-align: left; }
.mini-log:last-child { border-bottom: 0; }
.mini-log:hover .mini-log__copy strong { color: var(--accent-strong); }
.mini-log__status { display: grid; place-items: center; width: 22px; height: 22px; border-radius: 6px; background: var(--green-soft); color: var(--green); }
.mini-log__status--failed { background: var(--red-soft); color: var(--red); }
.mini-log__copy { display: grid; min-width: 0; gap: 1px; }
.mini-log__copy strong { font-size: 9.5px; font-weight: 650; }
.mini-log__copy small { overflow: hidden; color: var(--muted); font-size: 8.5px; text-overflow: ellipsis; white-space: nowrap; }
.mini-log time { color: var(--muted-2); font-size: 8.5px; white-space: nowrap; }
.mini-empty { display: flex; gap: 9px; align-items: flex-start; padding: 24px 20px; color: var(--muted); font-size: 9.5px; line-height: 1.6; }
.mini-empty svg { flex: none; }
.session-hero { display: flex; align-items: center; justify-content: space-between; gap: 30px; padding: 24px 26px; border-radius: var(--radius); background: #162019; color: #f1ede4; }
.session-hero__main { display: flex; align-items: flex-start; gap: 15px; }
.session-pulse { position: relative; display: grid; place-items: center; width: 40px; height: 40px; flex: none; border-radius: 12px; background: rgba(105,169,133,.12); }
.session-pulse i { width: 10px; height: 10px; border-radius: 50%; background: #6fba8f; box-shadow: 0 0 0 6px rgba(111,186,143,.1); }
.session-hero--offline .session-pulse { background: rgba(255,255,255,.05); }
.session-hero--offline .session-pulse i { background: #8d9891; box-shadow: none; }
.session-hero .eyebrow { margin-bottom: 3px; color: #819087; font-size: 8.5px; }
.session-hero h2 { margin: 0; font-size: 20px; font-weight: 680; letter-spacing: -.025em; }
.session-hero__main p:last-child { margin: 5px 0 0; color: #89978e; font-size: 9.5px; }
.session-hero__stats { display: flex; gap: 26px; }
.session-hero__stats div { display: grid; gap: 3px; }
.session-hero__stats span { color: #7e8b82; font-size: 8.5px; }
.session-hero__stats strong { font-size: 18px; font-weight: 680; letter-spacing: -.03em; }
.session-empty { padding: 12px; }
.gate-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 1px; background: var(--line); }
.gate-item { display: flex; align-items: center; gap: 7px; min-height: 46px; padding: 9px 13px; background: var(--surface); color: var(--muted); font-size: 9.5px; }
.gate-item__icon { display: grid; place-items: center; width: 21px; height: 21px; border-radius: 6px; background: var(--surface-3); color: var(--muted); }
.gate-item strong { margin-left: auto; font-size: 8.5px; font-weight: 620; }
.gate-item--ok { color: var(--ink-2); }
.gate-item--ok .gate-item__icon { background: var(--green-soft); color: var(--green); }
.gate-item--ok strong { color: var(--green); }
.stats-grid { display: grid; grid-template-columns: repeat(4, 1fr); overflow: hidden; border: 1px solid var(--line); border-radius: var(--radius); background: var(--surface); }
.session-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 17px; }
.channel-table { padding: 9px 20px 14px; }
.channel-row { display: grid; grid-template-columns: 1fr 1fr auto; gap: 14px; padding: 7px 0; border-bottom: 1px solid rgba(222,217,207,.65); font-size: 9.5px; }
.channel-row:last-child { border-bottom: 0; }
.channel-row span { color: var(--muted); }
.channel-row strong { color: var(--ink-2); text-align: right; font-variant-numeric: tabular-nums; }
.secondary-channel-list { display: grid; grid-template-columns: repeat(3, 1fr); gap: 1px; background: var(--line); }
.secondary-channel { display: grid; grid-template-columns: 7px 1fr auto; gap: 7px; align-items: center; padding: 11px 14px; background: var(--surface); font-size: 9.5px; }
.secondary-channel__dot { width: 6px; height: 6px; border-radius: 50%; background: var(--muted-2); }
.secondary-channel strong { font-weight: 620; }
.secondary-channel span:last-child { color: var(--muted); font-size: 8.5px; }
.secondary-channel--ok .secondary-channel__dot { background: var(--green); }
.secondary-channel--ok span:last-child { color: var(--green); }
.diagnostic-banner { display: flex; gap: 11px; align-items: flex-start; padding: 13px 15px; border: 1px solid #cfe0d6; border-radius: 11px; background: var(--green-soft); color: var(--green); }
.diagnostic-banner strong { display: block; font-size: 10.5px; }
.diagnostic-banner p { margin: 2px 0 0; color: #4d725f; font-size: 9.5px; line-height: 1.55; }
.diagnostic-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 17px; }
.password-modal-intro { display: flex; gap: 11px; align-items: flex-start; margin-bottom: 18px; padding: 12px 13px; border: 1px solid var(--line); border-radius: 10px; background: var(--surface-2); }
.password-modal-intro > span { display: grid; place-items: center; width: 34px; height: 34px; flex: none; border-radius: 8px; background: var(--surface); color: var(--accent); }
.password-modal-intro p { margin: 0; color: var(--muted); font-size: 10px; line-height: 1.6; }
.password-form { display: grid; gap: 13px; }
.label-optional { margin-left: 4px; color: var(--muted-2); font-size: 9px; font-weight: 500; }
.password-field { position: relative; }
.password-field .input { padding-right: 45px; }
.password-field button { position: absolute; top: 0; right: 0; display: grid; place-items: center; width: 44px; height: 44px; border: 0; border-radius: 8px; background: transparent; color: var(--muted); }
.form-error { display: flex; gap: 7px; align-items: flex-start; padding: 9px 11px; border: 1px solid #e7c9c5; border-radius: 8px; background: var(--red-soft); color: var(--red); font-size: 10px; line-height: 1.5; }
.spinner { width: 13px; height: 13px; border: 2px solid currentColor; border-right-color: transparent; border-radius: 50%; animation: spin .7s linear infinite; }
.spinner--dark { color: var(--muted); }
@keyframes spin { to { transform: rotate(360deg); } }
@media (max-width: 1040px) {
  .detail-back a { min-height: 44px; }
  .detail-tabs button { min-height: 44px; }
  .overview-grid, .overview-grid--bottom, .diagnostic-grid { grid-template-columns: 1fr; }
  .operation-grid { grid-template-columns: repeat(2, 1fr); }
  .stats-grid { grid-template-columns: 1fr 1fr; }
}
@media (max-width: 760px) {
  .detail-grid { grid-template-columns: 1fr; }
  .detail-hero { align-items: flex-start; flex-direction: column; padding: 18px; }
  .detail-hero__actions { width: 100%; }
  .detail-hero__actions > .btn:not(.btn--icon) { flex: 1; }
  .detail-tabs { overflow-x: auto; }
  .detail-tabs button { min-height: 44px; white-space: nowrap; }
  .text-button { min-height: 44px; }
  .section-card__head, .auth-action-grid, .section-intro { padding-left: 16px; padding-right: 16px; }
  .session-hero { align-items: flex-start; flex-direction: column; gap: 20px; padding: 20px; }
  .session-hero__stats { width: 100%; gap: 0; justify-content: space-between; padding-top: 16px; border-top: 1px solid #2b342e; }
  .session-grid { grid-template-columns: 1fr; }
  .gate-grid { grid-template-columns: 1fr 1fr; }
  .secondary-channel-list { grid-template-columns: 1fr 1fr; }
}
@media (max-width: 520px) {
  .detail-hero__actions > .btn { min-height: 44px; }
  .detail-title-row h1 { font-size: 24px; }
  .detail-mark { width: 45px; height: 45px; border-radius: 12px; }
  .detail-hero__identity { align-items: flex-start; }
  .detail-edit { width: 44px; min-width: 44px; padding: 0; font-size: 0; }
  .auth-action-grid, .operation-grid, .stats-grid, .diagnostic-grid, .gate-grid, .secondary-channel-list { grid-template-columns: 1fr; }
  .operation-button:last-child { grid-column: auto; }
  .stats-grid :deep(.reading-stat) { border-top: 1px solid var(--line); }
  .stats-grid :deep(.reading-stat:first-child) { border-top: 0; }
  .target-details { grid-template-columns: 1fr; }
  .target-details div:nth-child(2) { padding-left: 2px; border-top: 1px solid var(--line); }
  .config-list, .telemetry-list { padding-left: 16px; padding-right: 16px; }
  .mini-log-list { padding-left: 16px; padding-right: 16px; }
  .operation-button { min-height: 62px; }
}
</style>
