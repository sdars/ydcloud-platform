<script setup lang="ts">
const steps = [
  { number: '01', title: '账号接入', description: '以协议身份接入云桌面账号，保留完整会话上下文。', icon: 'key' },
  { number: '02', title: '验证闭环', description: '可信设备、短信与双因子验证在同一流程内完成。', icon: 'shield' },
  { number: '03', title: '持续保活', description: '周期与持续两种策略，按账号独立调度和重连。', icon: 'pulse' },
  { number: '04', title: '运行留痕', description: '每次连接、操作与异常都进入可追溯的运行记录。', icon: 'clipboard' }
]
const { request } = useApi()
const serviceState = ref<'checking' | 'online' | 'offline'>('checking')

onMounted(async () => {
  try {
    await request<{ service: string; time: string }>('/api/health')
    serviceState.value = 'online'
  } catch {
    serviceState.value = 'offline'
  }
})
</script>

<template>
  <div class="auth-layout">
    <a class="skip-link" href="#main">跳到主要内容</a>
    <main id="main" class="auth-main" tabindex="-1">
      <header class="auth-topline"><BrandMark /></header>
      <div class="auth-slot"><slot /></div>
      <footer class="auth-footer">
        <span>云枢运营控制台</span>
        <span class="auth-footer__dot" />
        <span>多租户云桌面接入与保活</span>
        <span class="auth-service" :class="`auth-service--${serviceState}`"><i />{{ serviceState === 'online' ? '服务已连接' : serviceState === 'offline' ? '服务暂不可达' : '正在检查服务' }}</span>
      </footer>
    </main>

    <aside class="auth-story" aria-label="产品能力概览">
      <div class="auth-story__grain" aria-hidden="true" />
      <section class="auth-story__content" aria-label="产品能力与运行原则">
        <p class="auth-story__eyebrow">CLOUD DESKTOP OPERATIONS</p>
        <h2>把云桌面的接入、验证与保活，收束在一个运营面。</h2>
        <p class="auth-story__lead">面向多租户的协议级运营控制台。每个账号拥有独立运行上下文，每项操作都可审计。</p>
        <div class="auth-steps">
          <div v-for="step in steps" :key="step.number" class="auth-step">
            <span class="auth-step__number">{{ step.number }}</span>
            <span class="auth-step__icon"><AppIcon :name="step.icon" :size="18" /></span>
            <div><strong>{{ step.title }}</strong><p>{{ step.description }}</p></div>
          </div>
        </div>
        <div class="auth-story__foot">
          <span><AppIcon name="lock" :size="14" />租户数据隔离</span>
          <span><AppIcon name="activity" :size="14" />动作全程留痕</span>
          <span><AppIcon name="plug" :size="14" />真实协议状态</span>
        </div>
      </section>
    </aside>
  </div>
</template>

<style scoped>
.auth-layout { min-height: 100dvh; display: grid; grid-template-columns: minmax(480px, 1fr) minmax(460px, 1.06fr); background: var(--paper); }
.auth-main { display: flex; flex-direction: column; min-height: 100dvh; padding: 28px clamp(28px, 6vw, 92px) 22px; }
.auth-topline { display: flex; }
.auth-slot { width: min(100%, 430px); margin: auto; padding: 48px 0; }
.auth-footer { display: flex; align-items: center; gap: 9px; color: var(--muted-2); font-size: 10px; }
.auth-footer__dot { width: 3px; height: 3px; border-radius: 50%; background: var(--line-strong); }
.auth-service { display: inline-flex; align-items: center; gap: 4px; margin-left: auto; }
.auth-service i { width: 5px; height: 5px; border-radius: 50%; background: var(--muted-2); }
.auth-service--online { color: var(--green); }
.auth-service--online i { background: var(--green); }
.auth-service--offline { color: var(--red); }
.auth-service--offline i { background: var(--red); }
.auth-story { position: relative; display: flex; align-items: center; min-height: 100dvh; margin: 12px 12px 12px 0; padding: clamp(40px, 6vw, 90px); overflow: hidden; border-radius: 24px; background: #141a16; color: #f1ede4; }
.auth-story::before { content: ''; position: absolute; width: min(500px, 82vw); aspect-ratio: 1; right: -220px; top: -260px; border: 1px solid rgba(255,255,255,.08); border-radius: 50%; box-shadow: 0 0 0 70px rgba(255,255,255,.018), 0 0 0 140px rgba(255,255,255,.012); }
.auth-story::after { content: ''; position: absolute; left: 0; right: 0; bottom: 0; height: 42%; background: linear-gradient(180deg, transparent, rgba(201,88,50,.08)); pointer-events: none; }
.auth-story__grain { position: absolute; inset: 0; opacity: .22; background-image: radial-gradient(rgba(255,255,255,.11) .55px, transparent .7px); background-size: 5px 5px; mask-image: linear-gradient(130deg, black, transparent 58%); }
.auth-story__content { position: relative; z-index: 1; width: min(100%, 610px); }
.auth-story__eyebrow { margin: 0 0 24px; color: #aeb9b1; font-size: 9px; font-weight: 750; letter-spacing: .24em; }
.auth-story h2 { max-width: 570px; margin: 0; font-size: clamp(34px, 4.2vw, 58px); font-weight: 670; line-height: 1.13; letter-spacing: -.052em; }
.auth-story__lead { max-width: 470px; margin: 22px 0 38px; color: #aeb8b1; font-size: 13px; line-height: 1.82; }
.auth-steps { display: grid; grid-template-columns: 1fr 1fr; gap: 1px; overflow: hidden; border: 1px solid rgba(255,255,255,.1); border-radius: 15px; background: rgba(255,255,255,.1); }
.auth-step { position: relative; display: grid; grid-template-columns: 24px 1fr; gap: 10px; min-height: 134px; padding: 18px; background: #171e19; }
.auth-step__number { position: absolute; top: 13px; right: 14px; color: #5f6b63; font-family: var(--font-mono); font-size: 9px; }
.auth-step__icon { display: grid; place-items: center; width: 24px; height: 24px; color: #df8b6b; }
.auth-step strong { display: block; margin: 2px 0 6px; color: #eee9df; font-size: 12px; font-weight: 670; }
.auth-step p { margin: 0; color: #8f9c94; font-size: 10.5px; line-height: 1.65; }
.auth-story__foot { display: flex; flex-wrap: wrap; gap: 18px; margin-top: 25px; color: #8f9c94; font-size: 10px; }
.auth-story__foot span { display: inline-flex; align-items: center; gap: 6px; }
@media (max-width: 1050px) { .auth-layout { grid-template-columns: 1fr; } .auth-story { display: none; } .auth-main { padding: 24px clamp(20px, 8vw, 70px) 20px; } .auth-slot { padding: 54px 0; } }
@media (max-width: 520px) { .auth-main { padding: 21px 18px 18px; } .auth-slot { padding: 38px 0; } .auth-footer { flex-wrap: wrap; gap: 6px; } .auth-service { width: 100%; margin-left: 0; } }
</style>
