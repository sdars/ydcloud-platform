// Run under Node 22 with --experimental-strip-types, without a browser.
import assert from 'node:assert/strict'
import { usePoll } from '../composables/usePoll.ts'
import { useFormatters } from '../composables/useFormatters.ts'

const fmt = useFormatters()
for (const status of ['power_unconfirmed', 'ticket_pending', 'auth_expired', 'auth_required', 'need_trust', 'need_sms', 'powered_off', 'machine_missing', 'control_error']) {
  assert.equal(fmt.accountAttention({ status }), true)
  assert.equal(fmt.accountOnline({ status, enabled: true }), false)
  assert.notEqual(fmt.statusMeta(status).label, status)
}
assert.equal(fmt.accountOnline({ status: 'online', enabled: false }), false)
assert.equal(fmt.accountOnline({ status: 'online', enabled: true }), true)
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
const evidence = fmt.detailRows({ last_close_kind: 'peer_closed', last_close_at: 1797393869 })
assert.equal(evidence[0].value, '对端关闭 TLS 连接')
assert.equal(evidence[1].value, fmt.formatDate(1797393869000))

const auth = fmt.detailRows({ auth_reason: 'token_invalid', ticket_result: 'unauthorized', ticket_age_sec: 98220 })
assert.deepEqual(auth.map(item => item.value), ['访问凭据失效', '云端拒绝（401，未说明原因）', '27 小时 17 分钟'])
assert.deepEqual(fmt.detailRows({ auth_reason: 'private', ticket_result: 'private', token_age_sec: 'private', accessToken: 'private' }), [])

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
