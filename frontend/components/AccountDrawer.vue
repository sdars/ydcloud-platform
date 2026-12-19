<script setup lang="ts">
import type { CloudAccount, CreateAccountPayload, UpdateAccountPayload } from '~/types/api'
import { ApiRequestError } from '~/composables/useApi'

const props = withDefaults(defineProps<{ open: boolean; account?: CloudAccount | null }>(), { account: null })
const emit = defineEmits<{ close: []; saved: [account: CloudAccount]; changed: [] }>()
const { request } = useApi()
const { maskIdentity } = useFormatters()

const form = reactive({
  label: '',
  username: '',
  auth_type: 'password',
  mode: 'periodic',
  interval_seconds: 30,
  password: '',
  auto_login: false
})
const showPassword = ref(false)
const busy = ref(false)
const errorMessage = ref('')
const isEdit = computed(() => Boolean(props.account))

function resetForm() {
  const account = props.account
  form.label = account?.label || ''
  form.username = account?.username || ''
  form.auth_type = account?.auth_type || 'password'
  form.mode = account?.mode || 'periodic'
  form.interval_seconds = account?.interval_seconds || 30
  form.password = ''
  form.auto_login = false
  showPassword.value = false
  errorMessage.value = ''
}

watch(() => props.open, (open) => { if (open) resetForm() }, { immediate: true })
watch(() => form.auth_type, (value) => { if (value !== 'password') form.auto_login = false })

function validate(): string {
  if (!form.label.trim()) return '请输入账号名称'
  if (!isEdit.value && !form.username.trim()) return '请输入云端登录账号'
  if (!['periodic', 'persistent', 'login_only'].includes(form.mode)) return '请选择运行模式'
  if (!Number.isFinite(Number(form.interval_seconds)) || Number(form.interval_seconds) < 5) return '保活间隔不能少于 5 秒'
  if (!isEdit.value && form.auth_type === 'password' && form.auto_login && !form.password) return '首次自动登录需要填写密码'
  return ''
}

async function submit() {
  if (busy.value) return
  errorMessage.value = validate()
  if (errorMessage.value) return
  busy.value = true
  try {
    let saved: CloudAccount
    if (isEdit.value && props.account) {
      const payload: UpdateAccountPayload = {
        label: form.label.trim(),
        mode: form.mode,
        interval_seconds: Number(form.interval_seconds)
      }
      if (form.password) payload.password = form.password
      saved = await request<CloudAccount>(`/api/accounts/${props.account.id}`, { method: 'PUT', body: payload })
    } else {
      const payload: CreateAccountPayload = {
        label: form.label.trim(),
        username: form.username.trim(),
        auth_type: form.auth_type,
        mode: form.mode,
        interval_seconds: Number(form.interval_seconds),
        auto_login: form.auth_type === 'password' ? form.auto_login : false
      }
      if (form.password) payload.password = form.password
      saved = await request<CloudAccount>('/api/accounts', { method: 'POST', body: payload })
    }
    emit('saved', saved)
    emit('close')
  } catch (error: unknown) {
    errorMessage.value = error instanceof Error ? error.message : '保存失败，请稍后重试'
    if (error instanceof ApiRequestError && error.status >= 500 && !isEdit.value) emit('changed')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <SideDrawer
    :open="open"
    :title="isEdit ? '编辑云账号' : '接入云账号'"
    :eyebrow="isEdit ? 'ACCOUNT SETTINGS' : 'NEW CLOUD ACCOUNT'"
    width="md"
    :close-on-backdrop="!busy"
    @close="!busy && emit('close')"
  >
    <div class="drawer-intro">
      <div class="drawer-intro__icon"><AppIcon :name="isEdit ? 'sliders' : 'plug'" :size="21" /></div>
      <p>{{ isEdit ? '调整账号的显示名称与保活策略。云端账号身份不可在此修改。' : '创建账号会初始化独立协议运行目录；如需自动登录，可在首次创建时一并完成验证。' }}</p>
    </div>

    <form id="account-form" class="drawer-form" @submit.prevent="submit">
      <div class="field">
        <label for="account-label">账号名称</label>
        <input id="account-label" v-model="form.label" class="input" name="account_label" placeholder="例如：华东设计工作站" data-autofocus>
        <span class="field-hint">用于控制台内识别，不会发送给云端。</span>
      </div>

      <div class="field">
        <label for="account-username">云端登录账号</label>
        <div v-if="isEdit" class="fixed-identity">{{ maskIdentity(account?.username) }}</div>
        <input v-else id="account-username" v-model="form.username" class="input" name="cloud_username" placeholder="手机号或平台登录账号" autocomplete="username">
        <span v-if="isEdit" class="field-hint">账号身份已固定。如需更换，请新建一个云账号。</span>
      </div>

      <div v-if="!isEdit" class="field">
        <label>接入方式</label>
        <div class="choice-grid">
          <button class="choice" :class="{ 'choice--selected': form.auth_type === 'password' }" type="button" @click="form.auth_type = 'password'">
            <span class="choice__icon"><AppIcon name="key" :size="17" /></span>
            <span><strong>账号密码</strong><small>密码登录并完成后续验证</small></span>
            <span class="choice__check"><AppIcon v-if="form.auth_type === 'password'" name="check" :size="13" /></span>
          </button>
          <button class="choice" :class="{ 'choice--selected': form.auth_type === 'sms' }" type="button" @click="form.auth_type = 'sms'">
            <span class="choice__icon"><AppIcon name="smartphone" :size="17" /></span>
            <span><strong>短信优先</strong><small>以绑定手机完成登录</small></span>
            <span class="choice__check"><AppIcon v-if="form.auth_type === 'sms'" name="check" :size="13" /></span>
          </button>
        </div>
      </div>

      <div class="field">
        <label for="account-password">{{ isEdit ? '更新密码' : '云端密码' }} <span v-if="isEdit" class="label-optional">留空则不修改</span></label>
        <div class="password-field">
          <input id="account-password" v-model="form.password" class="input" name="cloud_password" :type="showPassword ? 'text' : 'password'" :placeholder="isEdit ? '输入新密码以覆盖已保存密码' : '可稍后补充'" autocomplete="new-password">
          <button type="button" :aria-label="showPassword ? '隐藏密码' : '显示密码'" @click="showPassword = !showPassword"><AppIcon name="eye" :size="16" /></button>
        </div>
        <span class="field-hint">{{ isEdit && account?.has_password ? '该账号已有保存密码，更新后立即生效。' : '密码仅由后端持久保存，前端不会回显。' }}</span>
      </div>

      <div class="field">
        <label>运行模式</label>
        <div class="mode-options">
          <label class="mode-option" :class="{ 'mode-option--selected': form.mode === 'periodic' }">
            <input v-model="form.mode" type="radio" name="keepalive_mode" value="periodic">
            <span><strong>周期保活</strong><small>按设定间隔检查并建立会话，适合低频维护。</small></span>
          </label>
          <label class="mode-option" :class="{ 'mode-option--selected': form.mode === 'persistent' }">
            <input v-model="form.mode" type="radio" name="keepalive_mode" value="persistent">
            <span><strong>持续守护</strong><small>异常后快速重连，并保持活跃会话心跳。</small></span>
          </label>
          <label class="mode-option" :class="{ 'mode-option--selected': form.mode === 'login_only' }">
            <input v-model="form.mode" type="radio" name="keepalive_mode" value="login_only">
            <span><strong>登录态保活</strong><small>仅保持云账号登录态与双向流通道，不连接云桌面，无需绑定机器。</small></span>
          </label>
        </div>
      </div>

      <div class="form-row">
        <div class="field">
          <label for="account-interval">保活间隔</label>
          <div class="suffix-input">
          <input id="account-interval" v-model.number="form.interval_seconds" class="input" name="interval_seconds" type="number" min="5" step="5">
            <span>秒</span>
          </div>
        </div>
        <div v-if="!isEdit && form.auth_type === 'password'" class="field field--switch">
          <label>创建后立即登录</label>
          <label class="switch-row"><input v-model="form.auto_login" class="switch-input" type="checkbox" name="auto_login"><span class="switch" /><span>自动发起密码登录</span></label>
        </div>
      </div>

      <div v-if="errorMessage" class="form-error" role="alert"><AppIcon name="alert" :size="16" /><span>{{ errorMessage }}</span></div>
    </form>

    <template #footer>
      <button class="btn btn--secondary" type="button" :disabled="busy" @click="emit('close')">取消</button>
      <button class="btn btn--accent" type="submit" form="account-form" :disabled="busy">
        <span v-if="busy" class="spinner" />{{ busy ? (isEdit ? '正在保存…' : '正在接入…') : (isEdit ? '保存更改' : '创建云账号') }}
      </button>
    </template>
  </SideDrawer>
</template>

<style scoped>
.drawer-intro { display: flex; gap: 12px; align-items: flex-start; margin-bottom: 24px; padding: 14px; border: 1px solid var(--line); border-radius: 12px; background: var(--surface-2); }
.drawer-intro__icon { display: grid; place-items: center; width: 36px; height: 36px; flex: none; border-radius: 9px; background: var(--surface); color: var(--accent); }
.drawer-intro p { margin: 1px 0 0; color: var(--muted); font-size: 11.5px; line-height: 1.65; }
.drawer-form { display: grid; gap: 20px; }
.fixed-identity { display: flex; align-items: center; min-height: 44px; padding: 0 13px; border: 1px solid var(--line); border-radius: var(--radius-sm); background: var(--surface-3); color: var(--ink-2); font-size: 12px; font-family: var(--font-mono); }
.label-optional { margin-left: 5px; color: var(--muted-2); font-size: 10px; font-weight: 500; }
.choice-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
.choice { display: grid; grid-template-columns: 32px 1fr 18px; gap: 9px; align-items: center; padding: 11px; border: 1px solid var(--line); border-radius: 10px; background: var(--surface); color: var(--ink); text-align: left; transition: border-color .15s ease, background .15s ease; }
.choice:hover { border-color: var(--line-strong); }
.choice--selected { border-color: var(--accent); background: #fdf7f2; }
.choice__icon { display: grid; place-items: center; width: 32px; height: 32px; border-radius: 8px; background: var(--surface-3); color: var(--muted); }
.choice--selected .choice__icon { background: var(--accent-soft); color: var(--accent-strong); }
.choice strong { display: block; font-size: 11.5px; font-weight: 680; }
.choice small { display: block; margin-top: 2px; color: var(--muted); font-size: 9.5px; line-height: 1.4; }
.choice__check { display: grid; place-items: center; width: 17px; height: 17px; border: 1px solid var(--line); border-radius: 50%; color: white; }
.choice--selected .choice__check { border-color: var(--accent); background: var(--accent); }
.password-field { position: relative; }
.password-field .input { padding-right: 46px; }
.password-field button { position: absolute; top: 0; right: 0; display: grid; place-items: center; width: 44px; height: 44px; border: 0; border-radius: 8px; background: transparent; color: var(--muted); }
.password-field button:hover { background: var(--surface-2); color: var(--ink); }
.mode-options { display: grid; gap: 7px; }
.mode-option { display: flex; gap: 10px; align-items: flex-start; padding: 11px 12px; border: 1px solid var(--line); border-radius: 10px; cursor: pointer; }
.mode-option input { width: 15px; height: 15px; margin-top: 1px; accent-color: var(--accent); }
.mode-option--selected { border-color: #d6a895; background: #fcf6f1; }
.mode-option strong { display: block; font-size: 11.5px; }
.mode-option small { display: block; margin-top: 2px; color: var(--muted); font-size: 10px; line-height: 1.5; }
.form-row { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; align-items: start; }
.suffix-input { position: relative; }
.suffix-input .input { padding-right: 40px; }
.suffix-input span { position: absolute; top: 13px; right: 13px; color: var(--muted); font-size: 10px; }
.field--switch { padding-top: 1px; }
.switch-row { display: flex; align-items: center; gap: 8px; min-height: 44px; color: var(--muted); font-size: 10.5px; cursor: pointer; }
.switch-input { position: absolute; opacity: 0; pointer-events: none; }
.switch { position: relative; width: 34px; height: 20px; flex: none; border-radius: 999px; background: var(--line-strong); transition: background .18s ease; }
.switch::after { content: ''; position: absolute; top: 3px; left: 3px; width: 14px; height: 14px; border-radius: 50%; background: white; box-shadow: 0 1px 2px rgba(0,0,0,.2); transition: transform .18s var(--ease-out); }
.switch-input:checked + .switch { background: var(--green); }
.switch-input:checked + .switch::after { transform: translateX(14px); }
.switch-input:focus-visible + .switch { outline: 2px solid var(--accent); outline-offset: 2px; }
.form-error { display: flex; gap: 8px; align-items: flex-start; padding: 10px 12px; border: 1px solid #e7c9c5; border-radius: 9px; background: var(--red-soft); color: var(--red); font-size: 11px; line-height: 1.55; }
.form-error svg { flex: none; margin-top: 1px; }
.spinner { width: 14px; height: 14px; border: 2px solid currentColor; border-right-color: transparent; border-radius: 50%; animation: spin .7s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
@media (max-width: 480px) { .choice-grid, .form-row { grid-template-columns: 1fr; } }
@media (max-width: 1050px) { .password-field .input { padding-right: 52px; } }
</style>
