export interface ToastMessage {
  id: number
  title: string
  message?: string
  tone: 'success' | 'error' | 'info'
}

let nextToastId = 1

export function useToast() {
  const toasts = useState<ToastMessage[]>('yd:toasts', () => [])

  function dismiss(id: number) {
    toasts.value = toasts.value.filter((toast) => toast.id !== id)
  }

  function push(tone: ToastMessage['tone'], title: string, message = '', duration = 4200) {
    const id = nextToastId++
    toasts.value = [...toasts.value.slice(-3), { id, title, message, tone }]
    if (import.meta.client) window.setTimeout(() => dismiss(id), duration)
    return id
  }

  return {
    toasts,
    dismiss,
    success: (title: string, message = '') => push('success', title, message),
    error: (title: string, message = '') => push('error', title, message, 5600),
    info: (title: string, message = '') => push('info', title, message)
  }
}
