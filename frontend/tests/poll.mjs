// Run under Node 22 with --experimental-strip-types, without a browser.
import assert from 'node:assert/strict'
import { usePoll } from '../composables/usePoll.ts'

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
