const devApiTarget = (process.env.NUXT_DEV_API_TARGET || 'http://127.0.0.1:55088').replace(/\/$/, '')

export default defineNuxtConfig({
  ssr: false,
  devtools: { enabled: false },
  compatibilityDate: '2026-01-01',
  css: ['~/assets/css/main.css'],
  runtimeConfig: {
    public: {
      apiBase: process.env.NUXT_PUBLIC_API_BASE || ''
    }
  },
  nitro: {
    devProxy: {
      '/api': {
        target: devApiTarget.endsWith('/api') ? devApiTarget : `${devApiTarget}/api`,
        changeOrigin: true
      }
    }
  },
  app: {
    pageTransition: { name: 'page', mode: 'out-in' },
    layoutTransition: { name: 'layout', mode: 'out-in' },
    head: {
      htmlAttrs: { lang: 'zh-CN' },
      title: '运营控制台',
      titleTemplate: '%s · 云枢',
      meta: [
        { charset: 'utf-8' },
        { name: 'viewport', content: 'width=device-width, initial-scale=1, viewport-fit=cover' },
        { name: 'theme-color', content: '#f3f0e9' },
        { name: 'description', content: '多租户云桌面账号接入、会话保活与运营审计控制台' }
      ],
      link: [{ rel: 'icon', type: 'image/svg+xml', href: '/favicon.svg' }]
    }
  },
  experimental: {
    payloadExtraction: false
  },
  typescript: {
    strict: true,
    typeCheck: false
  }
})
