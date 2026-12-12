export function usePoll(callback: () => unknown, intervalMs: number, immediate = false) {
  let timer: ReturnType<typeof setInterval> | null = null
  let running = false

  async function run() {
    if (running || !import.meta.client || document.visibilityState === 'hidden') return
    running = true
    try { await callback() } finally { running = false }
  }

  onMounted(() => {
    if (immediate) void run()
    timer = setInterval(run, intervalMs)
  })
  onBeforeUnmount(() => { if (timer) clearInterval(timer) })

  return { run }
}
