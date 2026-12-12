<script setup lang="ts">
definePageMeta({ layout: 'auth', title: '注册租户' })
useHead({ title: '创建租户' })

const auth = useAuth()
const router = useRouter()
const toast = useToast()

const form = reactive({ display_name: '', username: '', password: '', confirmPassword: '' })
const showPassword = ref(false)
const busy = ref(false)
const errorMessage = ref('')

async function submit() {
  if (busy.value) return
  errorMessage.value = ''
  if (form.username.trim().length < 3) { errorMessage.value = '用户名至少需要 3 个字符'; return }
  if (form.password.length < 6) { errorMessage.value = '密码至少需要 6 个字符'; return }
  if (form.password !== form.confirmPassword) { errorMessage.value = '两次输入的密码不一致'; return }
  busy.value = true
  try {
    await auth.register({
      username: form.username.trim(),
      password: form.password,
      display_name: form.display_name.trim() || undefined
    })
    toast.success('租户已创建', '请使用新账号登录工作空间')
    await router.replace({ path: '/login', query: { username: form.username.trim() } })
  } catch (error: unknown) {
    errorMessage.value = error instanceof Error ? error.message : '注册失败，请稍后重试'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="auth-form-page">
    <div class="auth-form-head">
      <p class="eyebrow">NEW WORKSPACE</p>
      <h1>创建租户账号</h1>
      <p>每个租户拥有独立的云账号、运行状态与审计记录。创建后即可登录接入。</p>
    </div>

    <form class="auth-form" novalidate @submit.prevent="submit">
      <div class="field">
        <label for="register-display-name">工作空间名称 <span>选填</span></label>
        <input id="register-display-name" v-model="form.display_name" class="input" name="organization" autocomplete="organization" placeholder="例如：华东运营组">
      </div>
      <div class="field">
        <label for="register-username">用户名</label>
        <input id="register-username" v-model="form.username" class="input" name="username" autocomplete="username" placeholder="至少 3 个字符">
      </div>
      <div class="field">
        <label for="register-password">密码</label>
        <div class="password-field">
          <input id="register-password" v-model="form.password" class="input" :type="showPassword ? 'text' : 'password'" name="new-password" autocomplete="new-password" placeholder="至少 6 个字符">
          <button type="button" :aria-label="showPassword ? '隐藏密码' : '显示密码'" @click="showPassword = !showPassword"><AppIcon name="eye" :size="16" /></button>
        </div>
      </div>
      <div class="field">
        <label for="register-confirm">确认密码</label>
        <input id="register-confirm" v-model="form.confirmPassword" class="input" :type="showPassword ? 'text' : 'password'" name="confirm-password" autocomplete="new-password" placeholder="再次输入密码">
      </div>

      <div v-if="errorMessage" class="form-error" role="alert"><AppIcon name="alert" :size="16" /><span>{{ errorMessage }}</span></div>

      <button class="btn btn--accent auth-submit" type="submit" :disabled="busy">
        <span v-if="busy" class="spinner" />
        {{ busy ? '正在创建…' : '创建并继续' }}
        <AppIcon v-if="!busy" name="arrow-right" :size="16" />
      </button>
    </form>

    <p class="auth-switch">已有账号？<NuxtLink to="/login">返回登录</NuxtLink></p>
  </div>
</template>

<style scoped>
.auth-form-page { animation: enter 420ms var(--ease-out) both; }
.auth-form-head h1 { margin: 0; font-size: clamp(31px, 4vw, 43px); font-weight: 750; line-height: 1.08; letter-spacing: -.045em; }
.auth-form-head > p:last-child { max-width: 400px; margin: 12px 0 0; color: var(--muted); font-size: 12.5px; line-height: 1.75; }
.auth-form { display: grid; gap: 15px; margin-top: 28px; }
.field label span { color: var(--muted-2); font-size: 10px; font-weight: 500; }
.password-field { position: relative; }
.password-field .input { padding-right: 46px; }
.password-field button { position: absolute; top: 0; right: 0; display: grid; place-items: center; width: 44px; height: 44px; border: 0; border-radius: 8px; background: transparent; color: var(--muted); }
.password-field button:hover { background: var(--surface-2); color: var(--ink); }
.auth-submit { width: 100%; min-height: 48px; margin-top: 5px; justify-content: space-between; padding: 0 17px 0 19px; }
.auth-switch { margin: 22px 0 0; color: var(--muted); font-size: 11.5px; text-align: center; }
.auth-switch a { min-height: 44px; display: inline-flex; align-items: center; color: var(--accent-strong); font-weight: 680; text-decoration: underline; text-decoration-thickness: 1px; text-underline-offset: 3px; }
.form-error { display: flex; gap: 8px; align-items: flex-start; padding: 10px 12px; border: 1px solid #e7c9c5; border-radius: 9px; background: var(--red-soft); color: var(--red); font-size: 11px; line-height: 1.5; }
.form-error svg { flex: none; margin-top: 1px; }
.spinner { width: 15px; height: 15px; border: 2px solid currentColor; border-right-color: transparent; border-radius: 50%; animation: spin .7s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
@keyframes enter { from { opacity: 0; transform: translateY(10px); } }
@media (max-width: 1050px) {
  .password-field .input { padding-right: 52px; }
  .auth-switch { display: flex; align-items: center; justify-content: center; gap: 4px; }
}
</style>
