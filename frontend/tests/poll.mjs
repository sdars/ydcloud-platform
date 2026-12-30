// Run under Node 22 with --experimental-strip-types, without a browser.
import assert from 'node:assert/strict'
import { usePoll } from '../composables/usePoll.ts'
import { useFormatters } from '../composables/useFormatters.ts'
import { changeSession, sessionGeneration, sessionRejected, noteInteraction, takeActivityHint } from '../lib/consoleSession.ts'

const fmt = useFormatters()
for (const status of ['gateway_unavailable', 'power_unconfirmed', 'ticket_pending', 'auth_expired', 'auth_required', 'need_trust', 'need_sms', 'powered_off', 'machine_missing', 'control_error']) {
  assert.equal(fmt.accountAttention({ status }), true)
  assert.equal(fmt.accountOnline({ status, enabled: true }), false)
  assert.notEqual(fmt.statusMeta(status).label, status)
}
assert.equal(fmt.accountOnline({ status: 'online', enabled: false }), false)
assert.equal(fmt.accountOnline({ status: 'online', enabled: true }), true)
assert.equal(fmt.accountOnline({ status: 'login_online', enabled: true }), true)
assert.equal(fmt.accountOnline({ status: 'login_online', enabled: false }), false)
assert.equal(fmt.statusMeta('login_online').label, '登录态在线')
assert.equal(fmt.modeLabel('login_only'), '登录态保活')
assert.equal(fmt.actionLabel('refresh_session'), '刷新访问凭据')
assert.equal(fmt.accountOnline({ status: 'ok', enabled: true }), false)
assert.equal(fmt.desktopStage({ connected: false, auth_complete: true, main_linked: true }), '桌面会话已断开')
assert.equal(fmt.desktopStage({ connected: true, auth_stage: 'main_link_failed', tls: true }), '桌面主通道未建立')

for (const status of ['auth_required', 'need_trust', 'need_sms', 'login_failed', 'trusted_no_token']) {
  assert.equal(fmt.loginPaused(status), true)
}
for (const status of ['ticket_pending', 'auth_expired', 'auth_renewed', 'logged_in', 'powered_off']) {
  assert.equal(fmt.loginPaused(status), false)
  assert.equal(fmt.accountOnline({ status, enabled: true }), false)
}
assert.equal(fmt.statusMeta('ticket_pending').label, '待换取访问凭据')
assert.match(fmt.exchangeNotice({ enabled: true }), /无需重填密码或验证码.*重试/)
assert.match(fmt.exchangeNotice({ enabled: false }), /守护已停用.*手动发现/)
assert.doesNotMatch(fmt.exchangeNotice({ enabled: false }), /会.*重试/)
assert.equal(fmt.actionLabel('recover_login'), '守护恢复登录')
assert.equal(fmt.actionLabel('auto_power_on'), '自动开机设置')
assert.equal(fmt.accountOnline({ status: 'power_starting', enabled: true }), false)
assert.equal(fmt.loginPaused('power_unconfirmed'), false)
assert.equal(fmt.loginPaused('gateway_unavailable'), false)
assert.equal(fmt.cloudLoginState('gateway_unavailable', { has_token: true }), '已取得登录凭据')
assert.deepEqual(fmt.detailRows({ failure_kind: 'gateway_config_invalid' }), [{ label: '网关故障', value: '网关配置无效' }])
assert.deepEqual(fmt.detailRows({ failure_kind: 'gateway_not_listening' }), [{ label: '网关故障', value: '本机端口未监听' }])
assert.deepEqual(fmt.detailRows({ failure_kind: 'private' }), [])
assert.equal(fmt.refreshOutcome('ticket_pending'), 'pending')
assert.equal(fmt.refreshOutcome('login_online', { has_token: true, control_ok: true }), 'confirmed')
for (const result of [undefined, { has_token: true }, { control_ok: true }, { has_token: true, control_ok: false }]) {
  assert.equal(fmt.refreshOutcome('login_online', result), 'unconfirmed')
}
const evidence = fmt.detailRows({ last_close_kind: 'peer_closed', last_close_at: 1797393869 })
assert.equal(evidence[0].value, '对端关闭 TLS 连接')
assert.equal(evidence[1].value, fmt.formatDate(1797393869000))

const auth = fmt.detailRows({ auth_reason: 'token_invalid', ticket_result: 'unauthorized', ticket_age_sec: 98220 })
assert.deepEqual(auth.map(item => item.value), ['访问凭据失效', '云端拒绝（401，未说明原因）', '27 小时 17 分钟'])
assert.deepEqual(fmt.detailRows({ auth_reason: 'private', ticket_result: 'private', token_age_sec: 'private', accessToken: 'private' }), [])
assert.deepEqual(fmt.detailRows({ trust_source: 'code_30002009' }),
  [{ label: '可信验证依据', value: '云端明确要求验证（30002009）' }])
assert.deepEqual(fmt.detailRows({ trust_source: 'prior_status' }).map(item => item.value), ['登录前的设备状态'])
assert.deepEqual(fmt.detailRows({ auth_reason: 'runtime_incomplete' }).map(item => item.value), ['本地账号数据不完整，已停止自动登录'])
for (const bad of ['private', 'constructor', { message: 'private' }, null]) {
  assert.deepEqual(fmt.detailRows({ trust_source: bad }), [])
}

for (const [key, text] of [['rotated', '收到新登录票据'], ['unchanged', '返回原登录票据'], ['not_returned', '仅返回访问凭据']]) {
  assert.equal(fmt.ticketRotationLabel(key), text)
  assert.deepEqual(fmt.detailRows({ ticket_result: 'renewed', ticket_rotation: key }).map(row => row.value),
    ['已取得访问凭据', text])
}
for (const bad of [undefined, null, 'secret', 'constructor', { accessTicket: 'secret' }]) {
  assert.equal(fmt.ticketRotationLabel(bad), '')
  assert.deepEqual(fmt.detailRows({ ticket_rotation: bad }), [])
}

assert.equal(fmt.cloudLoginState('control_error', { has_token: true }), '保留登录凭据，上报暂不可用')
assert.equal(fmt.cloudLoginState('powered_off', { has_token: true }), '已取得登录凭据')
assert.equal(fmt.cloudLoginState('online', null), '暂时无法读取登录状态')
assert.equal(fmt.cloudLoginState('online', { auth_required: true }), '需要登录或验证')
assert.equal(fmt.cloudLoginState('control_error', { ticket_retry_at: 123 }), '等待换取访问凭据')
assert.equal(sessionRejected(401, { ok: false, code: 'session_invalid' }), true)
assert.equal(sessionRejected(401, { ok: false, message: '会话已失效' }), true)
assert.equal(sessionRejected(401, { ok: false, message: '用户名或密码错误' }), false)
assert.equal(sessionRejected(401, '<html>gateway</html>'), false)
for (const code of [0, 403, 429, 502, 503]) {
  assert.equal(sessionRejected(code, { ok: false, code: 'session_invalid' }), false)
}

let mount, unmount, callback, delay, release
let calls = 0
globalThis.onMounted = fn => { mount = fn }
globalThis.onBeforeUnmount = fn => { unmount = fn }
globalThis.window = new EventTarget()
globalThis.document = new EventTarget()
document.visibilityState = 'visible'
Object.defineProperty(globalThis, 'navigator', { value: { onLine: true }, configurable: true })
globalThis.setTimeout = (fn, ms) => { callback = fn; delay = ms; return 1 }
globalThis.clearTimeout = () => { callback = undefined }

const generation = sessionGeneration()
noteInteraction({ isTrusted: false })
assert.equal(takeActivityHint(Date.now(), true), false)
noteInteraction({ isTrusted: true })
assert.equal(takeActivityHint(Date.now(), false), false)
assert.equal(takeActivityHint(Date.now(), true), true)
assert.equal(takeActivityHint(Date.now(), true), false)
noteInteraction({ isTrusted: true })
assert.equal(takeActivityHint(Date.now(), true), false)
changeSession()
assert.notEqual(sessionGeneration(), generation)
assert.equal(takeActivityHint(Date.now(), true), false)
noteInteraction({ isTrusted: true })
assert.equal(takeActivityHint(Date.now() + 61_000, true), false)
assert.equal(callback, undefined)

usePoll(() => {
  calls++
  return new Promise(resolve => { release = resolve })
}, 15_000, true)
mount()
assert.equal(delay, 0)
document.visibilityState = 'hidden'
document.dispatchEvent(new Event('visibilitychange'))
assert.equal(callback, undefined)
document.visibilityState = 'visible'
document.dispatchEvent(new Event('visibilitychange'))
const pending = callback()
document.dispatchEvent(new Event('visibilitychange'))
assert.equal(callback, undefined)
assert.equal(calls, 1)
release()
await pending
assert(delay >= 14_900)
navigator.onLine = false
window.dispatchEvent(new Event('offline'))
assert.equal(callback, undefined)
navigator.onLine = true
window.dispatchEvent(new Event('online'))
assert.equal(typeof callback, 'function')
const last = callback()
unmount()
release()
await last
document.dispatchEvent(new Event('visibilitychange'))
assert.equal(callback, undefined)
