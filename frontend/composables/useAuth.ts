import type { Tenant } from '~/types/api'
import { ApiRequestError, useApi } from './useApi'

let bootstrapPromise: Promise<void> | null = null

export function useAuth() {
  const user = useState<Tenant | null>('yd:auth-user', () => null)
  const initialized = useState<boolean>('yd:auth-initialized', () => false)
  const bootstrapError = useState<string>('yd:auth-bootstrap-error', () => '')
  const { request } = useApi()

  async function ensureUser(force = false): Promise<void> {
    if (!import.meta.client) return
    if (initialized.value && !force) return
    if (bootstrapPromise && !force) return bootstrapPromise
    bootstrapPromise = (async () => {
      try {
        user.value = await request<Tenant>('/api/auth/me')
        bootstrapError.value = ''
      } catch (error: unknown) {
        user.value = null
        bootstrapError.value = error instanceof ApiRequestError && error.status === 401
          ? ''
          : (error instanceof Error ? error.message : '无法验证当前会话')
      } finally {
        initialized.value = true
        bootstrapPromise = null
      }
    })()
    return bootstrapPromise
  }

  async function login(username: string, password: string, remember: boolean) {
    const data = await request<{ tenant: Tenant }>('/api/auth/login', {
      method: 'POST',
      body: { username, password, remember }
    })
    user.value = data.tenant
    initialized.value = true
    bootstrapError.value = ''
    return data.tenant
  }

  async function register(payload: { username: string; password: string; display_name?: string }) {
    return request<Tenant>('/api/auth/register', { method: 'POST', body: payload })
  }

  async function logout() {
    try {
      await request<{ logged_out: boolean }>('/api/auth/logout', { method: 'POST' })
    } finally {
      user.value = null
      initialized.value = true
      bootstrapError.value = ''
    }
  }

  function clearSession() {
    user.value = null
    initialized.value = true
    bootstrapError.value = ''
  }

  const isAdmin = computed(() => user.value?.role === 'admin')

  return { user, initialized, bootstrapError, ensureUser, login, register, logout, clearSession, isAdmin }
}
