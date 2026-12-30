<script setup lang="ts">
definePageMeta({ layout: 'auth', title: '登录' })
useHead({ title: '登录' })

const auth = useAuth()
const route = useRoute()
const router = useRouter()
const toast = useToast()

const form = reactive({ username: '', password: '', remember: true })
const showPassword = ref(false)
const busy = ref(false)
const errorMessage = ref('')

onMounted(() => {
  const username = route.query.username
  if (typeof username === 'string') form.username = username
})

function safeRedirect(value: unknown): string {
  const path = typeof value === 'string' ? value : ''
  return path.startsWith('/') && !path.startsWith('//') && path !== '/login' && path !== '/register' ? path : '/'
}

async function retrySession() {
  if (busy.value || !auth.bootstrapError.value) return
  busy.value = true
  try {
    await auth.ensureUser(true)
    if (auth.user.value) await router.replace(safeRedirect(route.query.redirect))
  } finally {
    busy.value = false
  }
}

onMounted(() => window.addEventListener('online', retrySession))
onBeforeUnmount(() => window.removeEventListener('online', retrySession))

async function submit() {
  if (busy.value) return
  errorMessage.value = ''
  if (!form.username.trim()) { errorMessage.value = '请输入用户名'; return }
  if (!form.password) { errorMessage.value = '请输入密码'; return }
  busy.value = true
  try {
    await auth.login(form.username.trim(), form.password, form.remember)
    toast.success('登录成功', '正在进入你的工作空间')
    await router.replace(safeRedirect(route.query.redirect))
  } catch (error: unknown) {
    errorMessage.value = error instanceof Error ? error.message : '登录失败，请稍后重试'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="auth-form-page">
    <div class="auth-form-head">
      <p class="eyebrow">WELCOME BACK</p>
      <h1>登录运营控制台</h1>
      <p>使用租户账号进入云桌面接入、保活与运行审计工作空间。</p>
    </div>

    <div v-if="auth.bootstrapError.value" class="form-notice" role="status">
      <AppIcon name="alert" :size="16" />
      <span>暂时无法确认会话：{{ auth.bootstrapError.value }}。可先重试，无需重新输入密码。</span>
      <button type="button" :disabled="busy" @click="retrySession">重试</button>
    </div>

    <form class="auth-form" novalidate @submit.prevent="submit">
      <div class="field">
        <label for="login-username">用户名</label>
        <input id="login-username" v-model="form.username" class="input" name="username" autocomplete="username" placeholder="请输入租户用户名" autofocus>
      </div>
      <div class="field">
        <label for="login-password">密码</label>
        <div class="password-field">
          <input id="login-password" v-model="form.password" class="input" :type="showPassword ? 'text' : 'password'" name="password" autocomplete="current-password" placeholder="请输入密码">
          <button type="button" :aria-label="showPassword ? '隐藏密码' : '显示密码'" @click="showPassword = !showPassword"><AppIcon name="eye" :size="16" /></button>
        </div>
      </div>
      <label class="remember-row">
        <input v-model="form.remember" class="checkbox" type="checkbox" name="remember">
        <span>保持登录（活跃时续期 30 天，最长 90 天）</span>
      </label>

      <div v-if="errorMessage" class="form-error" role="alert"><AppIcon name="alert" :size="16" /><span>{{ errorMessage }}</span></div>

      <button class="btn btn--accent auth-submit" type="submit" :disabled="busy">
        <span v-if="busy" class="spinner" />
        {{ busy ? '正在验证…' : '登录' }}
        <AppIcon v-if="!busy" name="arrow-right" :size="16" />
      </button>
    </form>

    <p class="auth-switch">还没有租户账号？<NuxtLink to="/register">创建新租户</NuxtLink></p>
  </div>
</template>

<style scoped>
.auth-form-page { animation: enter 420ms var(--ease-out) both; }
.auth-form-head h1 { margin: 0; font-size: clamp(31px, 4vw, 43px); font-weight: 750; line-height: 1.08; letter-spacing: -.045em; }
.auth-form-head > p:last-child { max-width: 390px; margin: 12px 0 0; color: var(--muted); font-size: 12.5px; line-height: 1.75; }
.auth-form { display: grid; gap: 17px; margin-top: 32px; }
.password-field { position: relative; }
.password-field .input { padding-right: 46px; }
.password-field button { position: absolute; top: 0; right: 0; display: grid; place-items: center; width: 44px; height: 44px; border: 0; border-radius: 8px; background: transparent; color: var(--muted); }
.password-field button:hover { background: var(--surface-2); color: var(--ink); }
.remember-row { display: flex; align-items: center; gap: 9px; width: fit-content; color: var(--muted); font-size: 11.5px; cursor: pointer; }
.auth-submit { width: 100%; min-height: 48px; margin-top: 3px; justify-content: space-between; padding: 0 17px 0 19px; }
.auth-switch { margin: 24px 0 0; color: var(--muted); font-size: 11.5px; text-align: center; }
.auth-switch a { min-height: 44px; display: inline-flex; align-items: center; color: var(--accent-strong); font-weight: 680; text-decoration: underline; text-decoration-thickness: 1px; text-underline-offset: 3px; }
.form-notice { display: flex; gap: 8px; align-items: flex-start; margin-top: 20px; padding: 10px 12px; border: 1px solid #e1d3bd; border-radius: 9px; background: var(--amber-soft); color: var(--amber); font-size: 10.5px; line-height: 1.55; }
.form-notice svg { flex: none; margin-top: 1px; }
.form-error { display: flex; gap: 8px; align-items: flex-start; padding: 10px 12px; border: 1px solid #e7c9c5; border-radius: 9px; background: var(--red-soft); color: var(--red); font-size: 11px; line-height: 1.5; }
.form-error svg { flex: none; margin-top: 1px; }
.spinner { width: 15px; height: 15px; border: 2px solid currentColor; border-right-color: transparent; border-radius: 50%; animation: spin .7s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
@keyframes enter { from { opacity: 0; transform: translateY(10px); } }
@media (max-width: 1050px) {
  .password-field .input { padding-right: 52px; }
  .remember-row { min-height: 44px; }
  .auth-switch { display: flex; align-items: center; justify-content: center; gap: 4px; }
}
</style>
