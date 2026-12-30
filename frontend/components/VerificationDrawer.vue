<script setup lang="ts">
import type { CloudAccount } from '~/types/api'

const props = withDefaults(defineProps<{
  open: boolean
  account: CloudAccount
  mode: 'sms' | 'trust' | 'two-factor'
  boundMobile?: string | null
}>(), { boundMobile: '' })
const emit = defineEmits<{ close: []; changed: [account: CloudAccount]; unconfirmed: [] }>()
const { request } = useApi()
const { maskPhone, maskIdentity, statusMeta, exchangeNotice, safeText } = useFormatters()
const toast = useToast()

const code = ref('')
const mobile = ref('')
const password = ref('')
const showAdvanced = ref(false)
const showPassword = ref(false)
const sending = ref(false)
const verifying = ref(false)
const errorMessage = ref('')
const countdown = ref(0)
let countdownTimer: ReturnType<typeof setInterval> | null = null

const modeMeta = computed(() => {
  if (props.mode === 'trust') return {
    title: '可信设备验证', eyebrow: 'TRUSTED DEVICE', codeType: 'trust', endpoint: 'trust-device',
    button: '完成本次验证', description: '请填写绑定手机收到的验证码。验证成功后还需取得登录凭据，不代表以后登录都能免验证。'
  }
  if (props.mode === 'two-factor') return {
    title: '双因子验证', eyebrow: 'TWO-FACTOR AUTH', codeType: 'twoFactorAuth', endpoint: 'two-factor',
    button: '完成双因子验证', description: '输入短信中的双因子验证码。验证通过后，账号将进入可连接状态。'
  }
  return {
    title: '短信登录', eyebrow: 'SMS SIGN-IN', codeType: 'login', endpoint: 'sms-login',
    button: '完成短信登录', description: '输入发送到绑定手机号的登录验证码。短信登录成功后，系统会同步该账号可用的云桌面。'
  }
})

const identityLabel = computed(() => maskIdentity(props.account.username))
const mobileLabel = computed(() => props.boundMobile ? maskPhone(props.boundMobile) : '绑定手机号')

function clearCountdown() {
  if (countdownTimer) { clearInterval(countdownTimer); countdownTimer = null }
}

function startCountdown() {
  clearCountdown()
  countdown.value = 60
  countdownTimer = setInterval(() => {
    countdown.value = Math.max(0, countdown.value - 1)
    if (countdown.value === 0) clearCountdown()
  }, 1000)
}

async function sendCode() {
  if (sending.value || verifying.value || countdown.value > 0) return
  errorMessage.value = ''
  sending.value = true
  try {
    const body: Record<string, string> = { code_type: modeMeta.value.codeType }
    if (props.mode !== 'sms') body.challenge_at = props.account.updated_at
    if (mobile.value.trim()) body.mobile = mobile.value.trim()
    await request<unknown>(`/api/accounts/${props.account.id}/send-sms`, { method: 'POST', body })
    toast.success('验证码已发送', `请检查 ${mobile.value.trim() ? maskPhone(mobile.value.trim()) : mobileLabel.value} 的短信`)
    startCountdown()
  } catch (error: unknown) {
    errorMessage.value = error instanceof Error ? error.message : '验证码发送失败'
    if ((error as { status?: number })?.status === 409) emit('unconfirmed')
  } finally {
    sending.value = false
  }
}

async function verify() {
  if (verifying.value || sending.value) return
  errorMessage.value = ''
  if (!code.value.trim()) { errorMessage.value = '请输入验证码'; return }
  if (props.mode === 'two-factor' && !props.account.has_password && !password.value) {
    errorMessage.value = '该账号尚未保存密码，请填写密码后继续'
    return
  }
  verifying.value = true
  try {
    const body: Record<string, string> = { code: code.value.trim() }
    if (props.mode !== 'sms') body.challenge_at = props.account.updated_at
    if (mobile.value.trim()) body.mobile = mobile.value.trim()
    if (props.mode === 'two-factor' && password.value) body.password = password.value
    const updated = await request<CloudAccount>(`/api/accounts/${props.account.id}/${modeMeta.value.endpoint}`, { method: 'POST', body })
    if (updated.status === 'ticket_pending') toast.info(statusMeta(updated.status).label, exchangeNotice(updated))
    else if (['logged_in', 'ready'].includes(updated.status)) toast.success('验证已完成', '账号状态已同步')
    else toast.info(statusMeta(updated.status).label, safeText(updated.last_error))
    emit('changed', updated)
    emit('close')
  } catch (error: unknown) {
    errorMessage.value = error instanceof Error ? error.message : '验证结果待确认'
    code.value = ''
    emit('unconfirmed')
  } finally {
    verifying.value = false
  }
}

watch(() => props.open, (open) => {
  clearCountdown()
  code.value = ''
  mobile.value = ''
  password.value = ''
  if (open) {
    showAdvanced.value = false
    showPassword.value = false
    errorMessage.value = ''
    countdown.value = 0
  }
})

onBeforeUnmount(clearCountdown)
</script>

<template>
  <SideDrawer
    :open="open"
    :title="modeMeta.title"
    :eyebrow="modeMeta.eyebrow"
    width="sm"
    :close-on-backdrop="!verifying && !sending"
    @close="!verifying && !sending && emit('close')"
  >
    <div class="verify-intro">
      <span class="verify-intro__icon"><AppIcon :name="mode === 'trust' ? 'shield' : 'smartphone'" :size="22" /></span>
      <div><strong>{{ identityLabel }}</strong><p>{{ modeMeta.description }}</p></div>
    </div>

    <form id="verification-form" class="verify-form" @submit.prevent="verify">
      <div class="field">
        <label for="verification-code">短信验证码</label>
        <div class="code-row">
          <input id="verification-code" v-model="code" class="input code-input" name="verification_code" inputmode="numeric" maxlength="10" autocomplete="one-time-code" placeholder="输入验证码" data-autofocus>
          <button class="btn btn--secondary code-send" type="button" :disabled="sending || verifying || countdown > 0" @click="sendCode">
            <span v-if="sending" class="spinner spinner--dark" />{{ sending ? '发送中…' : countdown > 0 ? `${countdown} 秒后重发` : '发送验证码' }}
          </button>
        </div>
        <span class="field-hint">验证码将发送至 {{ mobileLabel }}，请在有效期内完成验证。</span>
      </div>

      <div v-if="mode === 'two-factor'" class="field">
        <label for="verification-password">账号密码 <span class="label-optional">{{ account.has_password ? '留空使用已保存密码' : '尚未保存密码' }}</span></label>
        <div class="password-field">
          <input id="verification-password" v-model="password" class="input" name="cloud_password" :type="showPassword ? 'text' : 'password'" autocomplete="current-password" :placeholder="account.has_password ? '如无变化可留空' : '请输入该账号密码'">
          <button type="button" :aria-label="showPassword ? '隐藏密码' : '显示密码'" @click="showPassword = !showPassword"><AppIcon name="eye" :size="15" /></button>
        </div>
      </div>

      <div class="advanced">
        <button class="advanced__toggle" type="button" :aria-expanded="showAdvanced" @click="showAdvanced = !showAdvanced">
          <AppIcon name="sliders" :size="14" />验证码接收选项<AppIcon name="chevron-down" :size="13" :class="{ 'is-open': showAdvanced }" />
        </button>
        <div v-if="showAdvanced" class="field advanced__body">
          <label for="verification-mobile">接收手机号 <span class="label-optional">留空使用绑定号码</span></label>
          <input id="verification-mobile" v-model="mobile" class="input" name="mobile" inputmode="tel" autocomplete="tel" placeholder="仅在需要更换接收号码时填写">
          <span class="field-hint">该号码仅用于本次验证码发送，不会覆盖账号绑定关系。</span>
        </div>
      </div>

      <div v-if="errorMessage" class="form-error" role="alert"><AppIcon name="alert" :size="16" /><span>{{ errorMessage }}</span></div>

      <div class="verify-security"><AppIcon name="lock" :size="14" /><span>验证码与密码仅用于本次真实协议请求，不会在界面中回显。</span></div>
    </form>

    <template #footer>
      <button class="btn btn--secondary" type="button" :disabled="verifying || sending" @click="emit('close')">取消</button>
      <button class="btn btn--accent" type="submit" form="verification-form" :disabled="verifying || sending">
        <span v-if="verifying" class="spinner" />{{ verifying ? '正在验证…' : modeMeta.button }}
      </button>
    </template>
  </SideDrawer>
</template>

<style scoped>
.verify-intro { display: flex; gap: 13px; align-items: flex-start; margin-bottom: 24px; padding: 15px; border: 1px solid var(--line); border-radius: 12px; background: var(--surface-2); }
.verify-intro__icon { display: grid; place-items: center; width: 42px; height: 42px; flex: none; border-radius: 11px; background: var(--surface); color: var(--accent); }
.verify-intro strong { display: block; font-size: 12px; font-weight: 680; }
.verify-intro p { margin: 4px 0 0; color: var(--muted); font-size: 10.5px; line-height: 1.65; }
.verify-form { display: grid; gap: 20px; }
.code-row { display: flex; gap: 8px; }
.code-input { min-width: 0; flex: 1; font-family: var(--font-mono); font-size: 16px; letter-spacing: .18em; }
.code-send { min-width: 112px; white-space: nowrap; }
.label-optional { margin-left: 4px; color: var(--muted-2); font-size: 9.5px; font-weight: 500; }
.password-field { position: relative; }
.password-field .input { padding-right: 44px; }
.password-field button { position: absolute; top: 0; right: 0; display: grid; place-items: center; width: 44px; height: 44px; border: 0; border-radius: 8px; background: transparent; color: var(--muted); }
.password-field button:hover { background: var(--surface-2); color: var(--ink); }
.advanced { border-top: 1px solid var(--line); padding-top: 14px; }
.advanced__toggle { display: flex; align-items: center; gap: 7px; padding: 0; border: 0; background: transparent; color: var(--muted); font-size: 10.5px; font-weight: 620; }
.advanced__toggle svg:last-child { margin-left: 2px; transition: transform .16s ease; }
.advanced__toggle svg.is-open { transform: rotate(180deg); }
.advanced__body { margin-top: 12px; padding: 13px; border: 1px solid var(--line); border-radius: 10px; background: var(--surface-2); }
.verify-security { display: flex; align-items: flex-start; gap: 8px; padding: 11px 12px; border-radius: 9px; background: var(--green-soft); color: var(--green); font-size: 10px; line-height: 1.55; }
.verify-security svg { flex: none; margin-top: 1px; }
.form-error { display: flex; gap: 8px; align-items: flex-start; padding: 10px 12px; border: 1px solid #e7c9c5; border-radius: 9px; background: var(--red-soft); color: var(--red); font-size: 11px; line-height: 1.55; }
.form-error svg { flex: none; margin-top: 1px; }
.spinner { width: 14px; height: 14px; border: 2px solid currentColor; border-right-color: transparent; border-radius: 50%; animation: spin .7s linear infinite; }
.spinner--dark { width: 12px; height: 12px; }
@keyframes spin { to { transform: rotate(360deg); } }
@media (max-width: 420px) { .code-row { display: grid; grid-template-columns: 1fr; } .code-send { width: 100%; } }
@media (max-width: 1050px) { .advanced__toggle { min-height: 44px; } .password-field .input { padding-right: 52px; } }
</style>
