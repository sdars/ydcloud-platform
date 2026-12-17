<script setup lang="ts">
import { noteInteraction } from '../lib/consoleSession'

const route = useRoute()
const router = useRouter()
const auth = useAuth()
const toast = useToast()
const { safeDisplay, maskIdentity } = useFormatters()

const collapsed = ref(false)
const mobileOpen = ref(false)
const userMenuOpen = ref(false)
const sidebarPhase = ref<'settled' | 'collapsing' | 'expanding'>('settled')
const sidebarTransitioning = ref(false)
const menuRoot = ref<HTMLElement | null>(null)
const mobileMenuButton = ref<HTMLButtonElement | null>(null)
const loggingOut = ref(false)
const sessionExpired = ref(false)
const mobileViewport = ref(false)
const compactSidebar = computed(() => collapsed.value && !mobileViewport.value)
const now = ref(new Date())
let clockTimer: number | null = null
let sidebarMotionTimer: number | null = null

const navItems = computed(() => {
  const items = [
    { to: '/', label: '运营总览', icon: 'dashboard' },
    { to: '/accounts', label: '云账号', icon: 'servers' },
    { to: '/activity', label: '运行日志', icon: 'activity' },
    { to: '/tenants', label: '租户管理', icon: 'users', adminOnly: true }
  ]
  return items.filter((item) => !item.adminOnly || auth.isAdmin.value)
})

const pageTitle = computed(() => String(route.meta.title || '运营控制台'))
const displayName = computed(() => {
  const value = auth.user.value?.display_name || auth.user.value?.username || ''
  return value ? safeDisplay(value) : '当前用户'
})
const initial = computed(() => displayName.value.trim().slice(0, 1).toUpperCase() || '云')
const roleLabel = computed(() => auth.isAdmin.value ? '平台管理员' : '租户成员')
const loginIdentity = computed(() => maskIdentity(auth.user.value?.username))
const dateLabel = computed(() => new Intl.DateTimeFormat('zh-CN', {
  month: 'long', day: 'numeric', weekday: 'short'
}).format(now.value))

function isActive(path: string) {
  if (path === '/') return route.path === '/'
  return route.path === path || route.path.startsWith(`${path}/`)
}

function startSidebarMotion(nextCollapsed: boolean) {
  if (sidebarMotionTimer) window.clearTimeout(sidebarMotionTimer)
  sidebarTransitioning.value = true
  sidebarPhase.value = nextCollapsed ? 'collapsing' : 'expanding'
  sidebarMotionTimer = window.setTimeout(() => {
    sidebarTransitioning.value = false
    sidebarPhase.value = 'settled'
    sidebarMotionTimer = null
  }, 560)
}

function setSidebarCollapsed(nextCollapsed: boolean, persist = true) {
  if (mobileViewport.value) return
  if (collapsed.value === nextCollapsed) return
  startSidebarMotion(nextCollapsed)
  collapsed.value = nextCollapsed
  if (persist) window.localStorage.setItem('yd:sidebar-collapsed', nextCollapsed ? '1' : '0')
}

function toggleCollapsed() {
  if (mobileViewport.value) {
    mobileOpen.value = false
    return
  }
  setSidebarCollapsed(!collapsed.value)
}

function navigateHome() {
  void router.push('/')
}

function syncViewport() {
  mobileViewport.value = window.matchMedia('(max-width: 1040px)').matches
}

function handleGlobalKeydown(event: KeyboardEvent) {
  if (event.key === 'Escape') mobileOpen.value = false
}

function handleOutside(event: PointerEvent) {
  if (userMenuOpen.value && menuRoot.value && !menuRoot.value.contains(event.target as Node)) {
    userMenuOpen.value = false
  }
}

async function handleLogout() {
  if (loggingOut.value) return
  loggingOut.value = true
  userMenuOpen.value = false
  try {
    await auth.logout()
    await router.replace('/login')
  } catch (error: unknown) {
    toast.error('退出未完成', error instanceof Error ? error.message : '请稍后重试')
  } finally {
    loggingOut.value = false
  }
}

function handleUnauthorized() {
  if (loggingOut.value || sessionExpired.value) return
  sessionExpired.value = true
  auth.clearSession()
  toast.error('登录状态已失效', '请重新登录后继续操作')
  void router.replace({ path: '/login', query: { redirect: route.fullPath } })
    .finally(() => { sessionExpired.value = false })
}

onMounted(() => {
  collapsed.value = window.localStorage.getItem('yd:sidebar-collapsed') === '1'
  syncViewport()
  const shellWindow = window as Window & {
    setSidebarCollapsed?: (value: boolean) => void
    __syncSidebarMotion?: () => void
  }
  shellWindow.setSidebarCollapsed = (value: boolean) => setSidebarCollapsed(Boolean(value))
  shellWindow.__syncSidebarMotion = () => { void document.documentElement.offsetWidth }
  window.addEventListener('yd:unauthorized', handleUnauthorized)
  document.addEventListener('pointerdown', noteInteraction, true)
  document.addEventListener('keydown', noteInteraction, true)
  window.addEventListener('resize', syncViewport)
  window.addEventListener('keydown', handleGlobalKeydown)
  document.addEventListener('pointerdown', handleOutside)
  clockTimer = window.setInterval(() => { now.value = new Date() }, 60_000)
})

onBeforeUnmount(() => {
  window.removeEventListener('yd:unauthorized', handleUnauthorized)
  document.removeEventListener('pointerdown', noteInteraction, true)
  document.removeEventListener('keydown', noteInteraction, true)
  window.removeEventListener('resize', syncViewport)
  window.removeEventListener('keydown', handleGlobalKeydown)
  document.removeEventListener('pointerdown', handleOutside)
  if (clockTimer) window.clearInterval(clockTimer)
  if (sidebarMotionTimer) window.clearTimeout(sidebarMotionTimer)
  const shellWindow = window as Window & { setSidebarCollapsed?: unknown; __syncSidebarMotion?: unknown }
  delete shellWindow.setSidebarCollapsed
  delete shellWindow.__syncSidebarMotion
})

watch(() => route.fullPath, () => {
  mobileOpen.value = false
  userMenuOpen.value = false
})

watch(mobileOpen, async (open) => {
  if (!import.meta.client) return
  document.body.style.overflow = open ? 'hidden' : ''
  if (open) {
    await nextTick()
    document.querySelector<HTMLElement>('#sidebar .sidebar__nav-item')?.focus()
  } else {
    mobileMenuButton.value?.focus()
  }
})
</script>

<template>
  <div
    class="console-layout"
    :class="{ 'console-layout--collapsed': compactSidebar }"
    :data-sidebar-collapsed="compactSidebar ? 'true' : 'false'"
    :data-sidebar-transitioning="sidebarTransitioning ? 'true' : 'false'"
    :data-sidebar-motion-phase="sidebarPhase"
    :data-sidebar-visual="compactSidebar ? 'compact' : 'full'"
  >
    <a class="skip-link" href="#main">跳到主要内容</a>
    <Transition name="scrim">
      <div v-if="mobileOpen" class="sidebar-scrim" data-visible="true" aria-hidden="true" @click="mobileOpen = false" />
    </Transition>

    <aside id="sidebar" class="sidebar" :data-open="mobileOpen ? 'true' : 'false'" :class="{ 'sidebar--open': mobileOpen, 'sidebar--collapsed': compactSidebar }" :inert="mobileViewport && !mobileOpen" :aria-hidden="mobileViewport && !mobileOpen ? 'true' : undefined" aria-label="主导航">
      <div class="sidebar__brand">
        <button type="button" class="sidebar__brand-link" aria-label="回到运营总览" @click="navigateHome">
          <BrandMark light :compact="compactSidebar" />
        </button>
        <button id="collapseToggle" class="sidebar__collapse collapse-toggle" type="button" :aria-label="mobileViewport ? '关闭导航' : collapsed ? '展开侧边栏' : '收起侧边栏'" aria-controls="sidebar" :aria-expanded="mobileViewport ? mobileOpen : !compactSidebar" @click="toggleCollapsed">
          <AppIcon :name="mobileViewport ? 'close' : collapsed ? 'chevron-right' : 'arrow-left'" :size="16" />
        </button>
      </div>

      <div class="sidebar__context" :class="{ 'sidebar__context--hidden': compactSidebar }">
        <span>当前工作空间</span>
        <strong>{{ auth.isAdmin.value ? '平台全域' : displayName }}</strong>
      </div>

      <nav class="sidebar__nav">
        <p class="sidebar__nav-label nav-heading" :class="{ 'sr-only': compactSidebar }">工作台</p>
        <NuxtLink
          v-for="item in navItems"
          :key="item.to"
          :to="item.to"
          class="sidebar__nav-item"
          :class="{ 'sidebar__nav-item--active': isActive(item.to) }"
          :aria-current="isActive(item.to) ? 'page' : undefined"
          :title="compactSidebar ? item.label : undefined"
        >
          <i class="sidebar__nav-icon nav-icon" aria-hidden="true"><AppIcon :name="item.icon" :size="18" /></i>
          <span class="sidebar__nav-text nav-label">{{ item.label }}</span>
          <span v-if="isActive(item.to)" class="sidebar__nav-rail" />
        </NuxtLink>
      </nav>

      <div class="sidebar__spacer" />

      <div v-if="!compactSidebar" class="sidebar__principle">
        <span class="sidebar__principle-icon"><AppIcon name="shield" :size="15" /></span>
        <p><strong>按租户隔离</strong><br>账号与运行记录仅对授权范围可见。</p>
      </div>

      <div ref="menuRoot" class="sidebar__account">
        <Transition name="menu">
          <div v-if="userMenuOpen" id="account-menu" class="account-popover" :class="{ 'account-popover--collapsed': compactSidebar }">
            <div class="account-popover__head">
              <span class="account-avatar account-avatar--large">{{ initial }}</span>
              <div><strong>{{ displayName }}</strong><span>{{ roleLabel }}</span></div>
            </div>
            <div class="account-popover__detail">
              <span>登录身份</span><strong>{{ loginIdentity }}</strong>
            </div>
            <button class="account-popover__logout" type="button" :disabled="loggingOut" @click="handleLogout">
              <AppIcon name="logout" :size="16" />{{ loggingOut ? '正在退出…' : '退出登录' }}
            </button>
          </div>
        </Transition>

        <button class="account-trigger" type="button" :class="{ 'account-trigger--collapsed': compactSidebar }" aria-controls="account-menu" :aria-expanded="userMenuOpen" @click="userMenuOpen = !userMenuOpen">
          <span class="account-avatar">{{ initial }}</span>
          <span v-if="!compactSidebar" class="account-trigger__copy operator-meta"><strong>{{ displayName }}</strong><span>{{ roleLabel }}</span></span>
          <AppIcon v-if="!compactSidebar" name="chevron-down" :size="14" class="account-trigger__chevron" :class="{ 'is-open': userMenuOpen }" />
        </button>
      </div>
    </aside>

    <div class="console-main">
      <span class="content-rail" data-content-rail aria-hidden="true" />
      <header class="topbar">
        <div class="topbar__left">
          <button id="menuToggle" ref="mobileMenuButton" class="topbar__menu menu-toggle" type="button" aria-label="打开导航" aria-controls="sidebar" :aria-expanded="mobileOpen" @click="mobileOpen = true"><AppIcon name="menu" :size="20" /></button>
          <div class="breadcrumb" aria-label="面包屑">
            <span class="breadcrumb__root">云枢</span>
            <span class="breadcrumb__slash">/</span>
            <strong>{{ pageTitle }}</strong>
          </div>
        </div>
        <div class="topbar__right">
          <span class="topbar__date">{{ dateLabel }}</span>
          <NuxtLink class="btn btn--secondary btn--sm topbar__create" to="/accounts?create=1">
            <AppIcon name="plus" :size="14" />接入云账号
          </NuxtLink>
        </div>
      </header>

      <main id="main" class="console-content" tabindex="-1">
        <div class="app-container">
          <slot />
        </div>
      </main>
    </div>
  </div>
</template>

<style scoped>
.console-layout { --sidebar-w: 250px; --sidebar-duration: 560ms; min-height: 100dvh; background: var(--paper); }
.console-layout--collapsed { --sidebar-w: 82px; }
.sidebar { position: fixed; z-index: 50; inset: 0 auto 0 0; width: var(--sidebar-w); display: flex; flex-direction: column; padding: 18px 13px 14px; overflow: visible; background: var(--sidebar); color: var(--sidebar-text); transition: width var(--sidebar-duration) var(--ease-out), transform 300ms var(--ease-out); }
.sidebar::after { content: ''; position: absolute; inset: 0 0 0 auto; width: 1px; background: rgba(255,255,255,.06); }
.sidebar__brand { display: flex; align-items: center; justify-content: space-between; min-height: 52px; padding: 2px 0 0; }
.sidebar__brand-link { display: flex; align-items: center; min-width: 0; min-height: 44px; padding: 0; border: 0; border-radius: 9px; background: transparent; color: inherit; text-align: left; }
.sidebar__collapse { display: grid; place-items: center; width: 44px; height: 44px; flex: none; border: 1px solid var(--sidebar-line); border-radius: 10px; background: transparent; color: var(--sidebar-muted); transition: color .15s ease, background .15s ease, width var(--sidebar-duration) var(--ease-out), height var(--sidebar-duration) var(--ease-out), border-radius var(--sidebar-duration) var(--ease-out); }
.sidebar__collapse:hover { color: var(--sidebar-text); background: var(--sidebar-2); }
.sidebar--collapsed .sidebar__brand { justify-content: center; flex-direction: column; gap: 4px; }
.sidebar--collapsed .sidebar__brand-link { width: 56px; height: 52px; justify-content: center; }
.sidebar--collapsed .sidebar__collapse { position: static; width: 52px; height: 52px; border-radius: 9px; background: transparent; }
.sidebar__context { display: grid; gap: 4px; margin: 25px 7px 20px; padding: 12px 13px; border: 1px solid var(--sidebar-line); border-radius: 11px; background: rgba(255,255,255,.025); }
.sidebar__context span { color: var(--sidebar-muted); font-size: 10px; letter-spacing: .05em; }
.sidebar__context strong { overflow: hidden; font-size: 12px; font-weight: 650; text-overflow: ellipsis; white-space: nowrap; }
.sidebar__context--hidden { width: 0; height: 0; margin: 0; padding: 0; border: 0; overflow: hidden; }
.sidebar__nav { display: grid; gap: 4px; }
.sidebar__nav-label { margin: 0 10px 8px; color: #6f7b73; font-size: 9px; font-weight: 750; letter-spacing: .17em; text-transform: uppercase; }
.sidebar__nav-item { position: relative; display: flex; align-items: center; gap: 14px; min-height: 52px; padding: 0 12px; border-radius: 9px; color: #aeb8b1; font-size: 13px; font-weight: 590; transition: color .15s ease, background .15s ease, gap var(--sidebar-duration) var(--ease-out), padding var(--sidebar-duration) var(--ease-out); }
.sidebar__nav-item:hover { color: var(--sidebar-text); background: rgba(255,255,255,.045); }
.sidebar__nav-item--active { color: #fff9ef; background: rgba(201,88,50,.16); }
.sidebar__nav-item--active:hover { background: rgba(201,88,50,.2); }
.sidebar__nav-icon { display: grid; place-items: center; width: 22px; flex: none; transition: transform var(--sidebar-duration) var(--ease-out), opacity 220ms ease; }
.sidebar__nav-item--active .sidebar__nav-icon { color: #e88866; }
.sidebar__nav-text { max-width: 160px; overflow: hidden; opacity: 1; text-overflow: ellipsis; white-space: nowrap; transform: translateX(0); transition: max-width var(--sidebar-duration) var(--ease-out), opacity 180ms ease, transform var(--sidebar-duration) var(--ease-out); }
.sidebar__nav-rail { position: absolute; top: 12px; right: 0; bottom: 12px; width: 2px; border-radius: 2px; background: var(--accent); opacity: 1; transition: opacity 180ms ease; }
.sidebar--collapsed .sidebar__nav-item { justify-content: center; gap: 0; padding: 0; }
.sidebar--collapsed .sidebar__nav-text { max-width: 0; opacity: 0; transform: translateX(-6px); }
.sidebar--collapsed .sidebar__nav-rail { opacity: 0; }
.sidebar--collapsed .sidebar__nav-icon { transform: scale(1.05); }
.sidebar__spacer { flex: 1; min-height: 24px; }
.sidebar__principle { display: flex; gap: 9px; margin: 0 4px 13px; padding: 12px; border-top: 1px solid var(--sidebar-line); color: var(--sidebar-muted); }
.sidebar__principle-icon { flex: none; margin-top: 1px; }
.sidebar__principle p { margin: 0; font-size: 10px; line-height: 1.55; }
.sidebar__principle strong { color: #c6cec8; font-size: 10px; font-weight: 680; }
.sidebar__account { position: relative; }
.account-trigger { width: 100%; display: flex; align-items: center; gap: 10px; min-height: 54px; padding: 6px 8px; border: 1px solid transparent; border-radius: 11px; background: transparent; color: var(--sidebar-text); text-align: left; transition: background .15s ease, border-color .15s ease; }
.account-trigger:hover, .account-trigger[aria-expanded='true'] { background: var(--sidebar-2); border-color: var(--sidebar-line); }
.account-trigger--collapsed { justify-content: center; padding: 6px 0; }
.account-avatar { display: grid; place-items: center; width: 35px; height: 35px; flex: none; border-radius: 10px; background: #f0e7d8; color: #3c3026; font-size: 14px; font-weight: 780; }
.account-avatar--large { width: 42px; height: 42px; border-radius: 12px; font-size: 16px; }
.account-trigger__copy { display: grid; flex: 1; min-width: 0; gap: 2px; }
.account-trigger__copy strong { overflow: hidden; font-size: 12px; font-weight: 650; text-overflow: ellipsis; white-space: nowrap; }
.account-trigger__copy span { color: var(--sidebar-muted); font-size: 10px; }
.account-trigger__chevron { color: var(--sidebar-muted); transition: transform .18s ease; }
.account-trigger__chevron.is-open { transform: rotate(180deg); }
.account-popover { position: absolute; z-index: 20; left: 0; bottom: calc(100% + 9px); width: min(240px, calc(100vw - 28px)); padding: 12px; border: 1px solid #354039; border-radius: 13px; background: #1c251f; box-shadow: 0 22px 60px rgba(0,0,0,.36); }
.account-popover--collapsed { left: calc(100% + 10px); bottom: 0; }
.account-popover__head { display: flex; gap: 11px; align-items: center; padding: 2px 2px 13px; }
.account-popover__head div { min-width: 0; display: grid; gap: 2px; }
.account-popover__head strong { overflow: hidden; font-size: 13px; text-overflow: ellipsis; white-space: nowrap; }
.account-popover__head span { color: var(--sidebar-muted); font-size: 10px; }
.account-popover__detail { display: flex; justify-content: space-between; gap: 12px; padding: 10px 2px; border-top: 1px solid var(--sidebar-line); border-bottom: 1px solid var(--sidebar-line); font-size: 10px; }
.account-popover__detail span { color: var(--sidebar-muted); }
.account-popover__detail strong { overflow: hidden; font-weight: 650; text-overflow: ellipsis; white-space: nowrap; }
.account-popover__logout { width: 100%; display: flex; align-items: center; gap: 8px; margin-top: 8px; padding: 8px; border: 0; border-radius: 7px; background: transparent; color: #dca698; font-size: 11px; font-weight: 650; }
.account-popover__logout:hover { background: rgba(201,88,50,.12); color: #f0b8a9; }
.menu-enter-active, .menu-leave-active { transition: opacity .14s ease, transform .18s var(--ease-out); }
.menu-enter-from, .menu-leave-to { opacity: 0; transform: translateY(4px); }
.console-main { position: relative; min-height: 100dvh; margin-left: var(--sidebar-w); transition: margin-left var(--sidebar-duration) var(--ease-out); }
.content-rail { position: absolute; z-index: 25; top: 64px; bottom: 0; left: 0; width: 1px; pointer-events: none; background: linear-gradient(180deg, transparent, rgba(195,82,47,.3) 18%, rgba(195,82,47,.14) 76%, transparent); opacity: .7; transform: translate3d(0, 0, 0); transition: transform var(--sidebar-duration) var(--ease-out), opacity 240ms ease; }
.console-layout--collapsed .content-rail { opacity: .4; transform: translate3d(18px, 0, 0); }
.topbar { position: sticky; z-index: 30; top: 0; height: 64px; display: flex; align-items: center; justify-content: space-between; gap: 20px; padding: 0 clamp(18px, 3vw, 42px); border-bottom: 1px solid var(--line); background: rgba(243,240,233,.91); backdrop-filter: blur(12px); }
.topbar__left, .topbar__right { display: flex; align-items: center; gap: 15px; min-width: 0; }
.topbar__menu { display: none; width: 38px; height: 38px; place-items: center; border: 1px solid var(--line); border-radius: 9px; background: var(--surface); color: var(--ink); }
.breadcrumb { display: flex; align-items: center; gap: 8px; min-width: 0; color: var(--muted); font-size: 11px; }
.breadcrumb strong { overflow: hidden; color: var(--ink-2); font-weight: 650; text-overflow: ellipsis; white-space: nowrap; }
.breadcrumb__root { font-weight: 650; letter-spacing: .04em; }
.breadcrumb__slash { color: var(--line-strong); }
.topbar__date { color: var(--muted); font-size: 11px; white-space: nowrap; }
.console-content { padding: 34px 0 56px; }
.sidebar-scrim { display: none; }
.scrim-enter-active, .scrim-leave-active { transition: opacity 240ms ease; }
.scrim-enter-from, .scrim-leave-to { opacity: 0; }
@media (max-width: 1040px) {
  .console-layout { --sidebar-w: 0px; }
  .sidebar { transform: translateX(-100%); width: min(260px, 86vw); box-shadow: 20px 0 60px rgba(0,0,0,.25); }
  .sidebar--open { transform: translateX(0); }
  .sidebar--collapsed { width: min(260px, 86vw); }
  .sidebar--collapsed .sidebar__brand { justify-content: space-between; }
  .sidebar--collapsed .sidebar__brand-link { width: auto; height: auto; justify-content: flex-start; }
  .sidebar--collapsed .sidebar__collapse { position: static; width: 44px; height: 44px; border-radius: 10px; }
  .sidebar--collapsed .sidebar__context, .sidebar--collapsed .sidebar__nav-text, .sidebar--collapsed .sidebar__principle { display: initial; }
  .sidebar--collapsed .sidebar__nav-text { max-width: 160px; opacity: 1; transform: none; }
  .sidebar--collapsed .sidebar__nav-icon { transform: none; }
  .sidebar--collapsed .sidebar__context { display: grid; }
  .sidebar--collapsed .sidebar__nav-item { justify-content: flex-start; padding: 0 11px; }
  .sidebar--collapsed .sidebar__account .account-trigger { justify-content: flex-start; padding: 6px 8px; }
  .sidebar--collapsed .account-trigger__copy, .sidebar--collapsed .account-trigger__chevron { display: initial; }
  .sidebar--collapsed .account-popover { left: 0; bottom: calc(100% + 9px); }
  .sidebar--open + .console-main { pointer-events: none; }
  .console-main { margin-left: 0; }
  .sidebar-scrim { display: block; position: fixed; z-index: 40; inset: 0; background: rgba(15,20,17,.44); backdrop-filter: blur(2px); }
  .topbar__menu { display: grid; width: 44px; height: 44px; }
  .topbar__create { min-height: 44px; }
  .sidebar__collapse { width: 44px; height: 44px; }
  .account-popover__logout { min-height: 44px; }
}
@media (max-width: 620px) {
  .topbar { height: 64px; padding: 0 16px; }
  .topbar__date { display: none; }
  .topbar__create { width: 44px; min-height: 44px; padding: 0; font-size: 0; }
  .topbar__create :deep(svg) { width: 17px; height: 17px; }
  .console-content { padding: 24px 0 40px; }
}
</style>
