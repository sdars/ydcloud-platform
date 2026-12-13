export function usePoll(callback: () => unknown, intervalMs: number, immediate = false) {
  let timer: ReturnType<typeof setTimeout> | undefined
  let mounted = false
  let running = false
  let due = 0
  const interval = Number.isFinite(intervalMs) ? Math.max(1000, intervalMs) : 30_000

  function available() {
    return mounted && !running && document.visibilityState !== 'hidden' && navigator.onLine !== false
  }

  function schedule() {
    clearTimeout(timer)
    timer = undefined
    if (available()) timer = setTimeout(run, Math.max(0, due - Date.now()))
  }

  async function run() {
    if (!available()) return
    running = true
    try {
      await callback()
    } finally {
      running = false
      due = Date.now() + interval
      schedule()
    }
  }

  onMounted(() => {
    mounted = true
    document.addEventListener('visibilitychange', schedule)
    window.addEventListener('offline', schedule)
    window.addEventListener('online', schedule)
    due = Date.now() + (immediate ? 0 : interval)
    schedule()
  })
  onBeforeUnmount(() => {
    mounted = false
    clearTimeout(timer)
    document.removeEventListener('visibilitychange', schedule)
    window.removeEventListener('offline', schedule)
    window.removeEventListener('online', schedule)
  })

  return { run }
}
