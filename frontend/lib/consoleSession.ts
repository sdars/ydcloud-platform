// Tab-local, non-secret coordination only. No storage, timers or background I/O.
let generation = 0
let activeAt = 0
let lastHint = 0

export function sessionGeneration() { return generation }

export function changeSession() {
  generation++
  activeAt = lastHint = 0
}

export function noteInteraction(event: Event) {
  if (event.isTrusted && document.visibilityState === 'visible') activeAt = Date.now()
}

export function takeActivityHint(now: number, visible: boolean) {
  if (!visible || !activeAt || now < activeAt || now - activeAt > 60_000) return false
  if (lastHint && now - lastHint < 10 * 60_000) return false
  activeAt = 0
  lastHint = now
  return true
}

export function sessionRejected(status: number, body: unknown) {
  if (status !== 401 || !body || typeof body !== 'object') return false
  const data = body as { ok?: boolean; code?: string; message?: string }
  // Also accept the two precise messages used by pre-upgrade controllers.
  return data.ok === false && (data.code === 'session_invalid' ||
    (data.code === undefined && (data.message === '未登录' || data.message === '会话已失效')))
}
