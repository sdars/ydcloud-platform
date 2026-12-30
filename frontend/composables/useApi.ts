import type { ApiEnvelope } from '~/types/api'
import { humanizeBackendText } from './useFormatters'
import { sessionGeneration, sessionRejected, takeActivityHint } from '../lib/consoleSession'

export class ApiRequestError extends Error {
  status: number
  data: unknown

  constructor(message: string, status = 0, data: unknown = null) {
    super(message)
    this.name = 'ApiRequestError'
    this.status = status
    this.data = data
  }
}

export function useApi() {
  const config = useRuntimeConfig()
  const base = String(config.public.apiBase || '').replace(/\/$/, '')

  async function request<T>(
    path: string,
    options: {
      method?: 'GET' | 'POST' | 'PUT' | 'DELETE'
      body?: unknown
      query?: Record<string, unknown>
    } = {}
  ): Promise<T> {
    const initialGeneration = sessionGeneration()
    const params = new URLSearchParams()
    for (const [key, value] of Object.entries(options.query || {})) {
      if (value !== undefined && value !== null && value !== '') params.set(key, String(value))
    }
    const suffix = params.size ? `?${params.toString()}` : ''
    async function send(): Promise<T> {
      const headers: Record<string, string> = { Accept: 'application/json' }
      if (import.meta.client && (options.method || 'GET') === 'GET' &&
          new URL(base + path, window.location.href).origin === window.location.origin &&
          takeActivityHint(Date.now(), document.visibilityState === 'visible')) {
        headers['X-YD-Activity'] = 'foreground'
      }
      try {
        const response = await $fetch<ApiEnvelope<T>>(`${base}${path}${suffix}`, {
          method: options.method || 'GET',
          credentials: 'include',
          headers,
          body: options.body as Record<string, unknown> | undefined
        })
        if (!response?.ok) throw new ApiRequestError(humanizeBackendText(response?.message) || '请求未完成', 0, response)
        return response.data
      } catch (caught: unknown) {
        if (caught instanceof ApiRequestError) throw caught
        const error = caught as { status?: number; statusCode?: number; data?: { message?: string }; message?: string }
        const status = Number(error.statusCode || error.status || 0)
        const message = humanizeBackendText(error.data?.message || error.message || '网络请求失败，请稍后重试')
        throw new ApiRequestError(message, status, error.data)
      }
    }

    try {
      return await send()
    } catch (caught: unknown) {
      const error = caught as ApiRequestError
      if (import.meta.client && initialGeneration === sessionGeneration() &&
          !path.startsWith('/api/auth/') && sessionRejected(error.status, error.data)) {
        window.dispatchEvent(new CustomEvent('yd:unauthorized'))
      }
      throw error
    }
  }

  return { request }
}
