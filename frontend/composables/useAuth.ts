import type { Tenant } from '~/types/api'
import { ApiRequestError, useApi } from './useApi'
import { changeSession, sessionGeneration, sessionRejected } from '../lib/consoleSession'

let bootstrapPromise: Promise<void> | null = null

export function useAuth() {
  const user = useState<Tenant | null>('yd:auth-user', () => null)
  const initialized = useState<boolean>('yd:auth-initialized', () => false)
  const bootstrapError = useState<string>('yd:auth-bootstrap-error', () => '')
  const { request } = useApi()

  async function ensureUser(force = false): Promise<void> {
    if (!import.meta.client) return
    if (initialized.value && !force) return
    if (bootstrapPromise) return bootstrapPromise
    const generation = sessionGeneration()
    const pending = (async () => {
      try {
        const tenant = await request<Tenant>('/api/auth/me')
        if (generation !== sessionGeneration()) return
        user.value = tenant
        bootstrapError.value = ''
      } catch (error: unknown) {
        if (generation !== sessionGeneration()) return
        if (error instanceof ApiRequestError && sessionRejected(error.status, error.data)) {
          clearSession()
        } else {
          // A timeout or gateway error has no authority to log a user out.
          bootstrapError.value = error instanceof Error ? error.message : '无法验证当前会话'
        }
      } finally {
        if (generation === sessionGeneration()) initialized.value = true
      }
    })()
    bootstrapPromise = pending
    try { await pending } finally { if (bootstrapPromise === pending) bootstrapPromise = null }
  }

  async function login(username: string, password: string, remember: boolean) {
    const data = await request<{ tenant: Tenant }>('/api/auth/login', {
      method: 'POST',
      body: { username, password, remember, renew_on_use: remember }
    })
    changeSession()
    bootstrapPromise = null
    user.value = data.tenant
    initialized.value = true
    bootstrapError.value = ''
    return data.tenant
  }

  async function register(payload: { username: string; password: string; display_name?: string }) {
    return request<Tenant>('/api/auth/register', { method: 'POST', body: payload })
  }

  async function logout() {
    const generation = sessionGeneration()
    await request<{ logged_out: boolean }>('/api/auth/logout', { method: 'POST' })
    if (generation === sessionGeneration()) clearSession()
  }

  function clearSession() {
    changeSession()
    bootstrapPromise = null
    user.value = null
    initialized.value = true
    bootstrapError.value = ''
  }

  const isAdmin = computed(() => user.value?.role === 'admin')

  return { user, initialized, bootstrapError, ensureUser, login, register, logout, clearSession, isAdmin }
}
