import type { CloudAccount, JobLog, ProtocolDesktopStatus, ProtocolState } from '~/types/api'

const dateFormatter = new Intl.DateTimeFormat('zh-CN', {
  month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false
})
const dateOnlyFormatter = new Intl.DateTimeFormat('zh-CN', {
  year: 'numeric', month: '2-digit', day: '2-digit'
})

export function redactSensitiveText(value: unknown): string {
  let text = String(value ?? '')
  if (!text) return ''
  text = text.replace(/(?<!\d)(1[3-9]\d{9})(?!\d)/g, (match) => `${match.slice(0, 3)}****${match.slice(-4)}`)
  text = text.replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, (match) => {
    const at = match.indexOf('@')
    return `${match.slice(0, 1)}***${match.slice(at)}`
  })
  text = text.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '••••')
  text = text.replace(/\bBearer\s+[A-Za-z0-9._~+\/=-]+/gi, '凭据已隐藏')
  text = text.replace(/\b[a-f0-9]{32,}\b/gi, '••••')
  return text
}

const MESSAGE_LABELS: Array<[RegExp, string]> = [
  [/desktop session not ready/gi, '云桌面会话尚未就绪'],
  [/session not ready/gi, '会话尚未就绪'],
  [/verification code (?:is )?(?:invalid|expired)/gi, '验证码无效或已过期'],
  [/invalid verification code/gi, '验证码无效'],
  [/code (?:is )?(?:invalid|expired)/gi, '验证码无效或已过期'],
  [/login failed/gi, '登录未成功'],
  [/request timed out|timed out|timeout/gi, '等待响应超时'],
  [/network error|connection refused/gi, '网络连接异常'],
  [/unauthorized/gi, '登录状态已失效'],
  [/forbidden/gi, '当前账号无权执行此操作'],
  [/not found/gi, '未找到对应资源']
]

export function humanizeBackendText(value: unknown): string {
  let text = redactSensitiveText(value)
  for (const [pattern, label] of MESSAGE_LABELS) text = text.replace(pattern, label)
  return text
}

export interface StatusMeta {
  label: string
  tone: 'success' | 'warning' | 'danger' | 'neutral' | 'info'
}

const STATUS_META: Record<string, StatusMeta> = {
  created: { label: '待接入', tone: 'neutral' },
  enabled: { label: '守护中', tone: 'info' },
  disabled: { label: '已停用', tone: 'neutral' },
  logged_in: { label: '已登录', tone: 'success' },
  ready: { label: '已就绪', tone: 'info' },
  online: { label: '在线', tone: 'success' },
  login_online: { label: '登录态在线', tone: 'success' },
  connected: { label: '已连接', tone: 'success' },
  heartbeat_ok: { label: '心跳正常', tone: 'success' },
  periodic_ok: { label: '周期连接正常', tone: 'success' },
  ok: { label: '运行正常', tone: 'success' },
  need_trust: { label: '待可信验证', tone: 'warning' },
  trusted_no_token: { label: '登录未完成', tone: 'warning' },
  auth_required: { label: '需重新登录', tone: 'danger' },
  auth_expired: { label: '登录已过期，待恢复', tone: 'warning' },
  auth_renewed: { label: '凭据已更新，待确认', tone: 'info' },
  ticket_pending: { label: '待换取访问凭据', tone: 'warning' },
  power_unconfirmed: { label: '开机待确认', tone: 'warning' },
  power_starting: { label: '开机中', tone: 'info' },
  power_stopping: { label: '关机中', tone: 'warning' },
  powered_off: { label: '已关机', tone: 'warning' },
  machine_missing: { label: '未找到绑定桌面', tone: 'danger' },
  settling: { label: '等待旧连接释放', tone: 'info' },
  control_error: { label: '云端状态同步异常', tone: 'warning' },
  gateway_unavailable: { label: '桌面网关不可用', tone: 'danger' },
  need_sms: { label: '待短信验证', tone: 'warning' },
  login_failed: { label: '登录失败', tone: 'danger' },
  error: { label: '运行异常', tone: 'danger' },
  active: { label: '正常', tone: 'success' },
  pending: { label: '处理中', tone: 'info' },
  running: { label: '执行中', tone: 'info' }
}

const ACTION_LABELS: Record<string, string> = {
  create: '创建云账号',
  init: '初始化运行环境',
  password_login: '密码登录',
  recover_login: '守护恢复登录',
  sms_login: '短信登录',
  send_sms: '发送验证码',
  auto_send_trust_sms: '发送可信验证码',
  trust_device: '可信设备验证',
  two_factor: '双因子验证',
  discover: '发现云桌面',
  select_machine: '选择云桌面',
  auto_power_on: '自动开机设置',
  operate: '执行设备操作',
  enable: '启用账号',
  disable: '停用账号',
  delete: '删除账号',
  keepalive: '会话保活',
  login_heartbeat: '登录态保活',
  refresh_session: '刷新访问凭据',
  trust_devices: '查询可信设备',
  connect: '建立会话',
  heartbeat: '会话心跳',
  connect_hold: '建立并保持会话',
  gateway_unavailable: '桌面网关不可用',
  error: '运行异常'
}

const CHANNEL_LABELS: Record<number, string> = {
  1: '主通道', 2: '显示', 3: '输入', 4: '光标', 5: '音频播放',
  6: '音频录制', 7: '隧道', 8: '智能卡', 9: 'USB', 10: '端口'
}

const AUTH_DIAGNOSTICS = new Map<string, string>([
  ['runtime_incomplete', '本地账号数据不完整，已停止自动登录'],
  ['token_invalid', '访问凭据失效'], ['ticket_invalid', '登录票据失效'], ['login_invalid', '登录状态失效'],
  ['unauthorized', '云端拒绝（401，未说明原因）'], ['blocked', '访问被拒绝，需人工确认'],
  ['trust', '需要可信设备验证'], ['sms', '需要短信验证'], ['login_required', '需要登录'],
  ['missing_ticket', '无可用票据'], ['missing_token', '未签发有效访问凭据'],
  ['unconfirmed', '请求结果未确认'], ['unconfirmed_rejected', '新凭据未通过首次确认'],
  ['renewed', '已取得访问凭据'], ['rejected', '换票被拒绝'], ['skipped', '未尝试'],
  ['rate_limited', '云端限流'], ['provider_error', '云端暂不可用'], ['backoff', '等待重试时间']
])

const TRUST_SOURCES = new Map<string, string>([
  ['code_30002009', '云端明确要求验证（30002009）'], ['provider_flag', '云端要求验证'],
  ['prior_status', '登录前的设备状态'], ['message', '云端消息提示']
])

function ticketRotationLabel(value: unknown): string {
  if (value === 'rotated') return '收到新登录票据'
  if (value === 'unchanged') return '返回原登录票据'
  if (value === 'not_returned') return '仅返回访问凭据'
  return ''
}

const DETAIL_LABELS: Record<string, string> = {
  retry_after: '重试等待（秒）', control_ok: '状态上报已确认',
  last_close_kind: '最近断开原因', last_close_at: '最近断开时间', last_close_heartbeats: '断开前心跳数',
  need_sms: '需要短信验证', need_trust: '需要可信设备验证', has_token: '访问凭据',
  has_ticket: '登录票据', mobile: '绑定手机', verify: '票据换取', raw: '上游响应',
  connect_id: '连接标识', desktop: '桌面会话', desktop_start: '桌面启动',
  action: '执行动作', mode: '运行模式', preconnect: '预连接', selected: '已选云桌面',
  machines: '可选云桌面', machine_id: '云桌面标识', machine_name: '云桌面名称',
  instance_id: '实例标识', resource_pool_uid: '资源池标识', operate: '操作类型',
  connected: '连接状态', auth_stage: '认证阶段', display_frames: '已收画面帧',
  secondary_channels: '辅助通道', error: '错误', message: '说明', state: '会话状态',
  account: '账号状态', device: '设备信息', ok: '结果', trace: '诊断轨迹',
  reused: '复用已有会话', starting: '正在启动', timeout: '等待结果',
  status: '运行状态', reason: '原因', detail: '详细说明', phase: '阶段',
  has_token_text: '凭据状态', step2_code: '安全握手状态', tls: '加密通道',
  ice_sent: '网络协商', proxy_mode: '代理模式', main_linked: '主链路',
  ticket_ok: '桌面通道认证', main_init_seen: '主通道初始化', agent_logon_sent: '代理登录已发送',
  agent_logon_state: '代理登录状态', channels_list_seen: '通道清单',
  auth_complete: '认证完成', display_mode: '画面模式', display_video_bytes: '视频流量',
  display_video_packets: '视频包数', cursor: '光标通道', input_modifiers: '输入状态',
  mouse_motion_acks: '鼠标反馈', audio_mode: '音频模式', audio_start: '音频启动',
  audio_packets: '音频包数', audio_bytes: '音频流量', audio_payload_len: '音频负载',
  audio_volume: '音量状态', audio_mute: '静音状态', audio_latency_ms: '音频延迟',
  record_start: '录制启动', record_packets: '录制包数', file_xfer_tasks: '传输任务',
  file_xfer_statuses: '传输状态', file_xfer_incoming: '待接收文件',
  file_xfer_bytes_out: '发送流量', file_xfer_bytes_in: '接收流量',
  clipboard_text_len: '剪贴板文本', clipboard_png_len: '剪贴板图像',
  clipboard_offer_text_len: '可粘贴文本', clipboard_offer_png_len: '可粘贴图像',
  remote_clipboard_types: '远端剪贴板类型', clipboard_requests: '剪贴板请求',
  clipboard_grab_count: '剪贴板捕获', agent_caps_words: '代理能力',
  channel_rx_counts: '通道接收统计', logon_type: '登录类型',
  last_ok: '最近成功', last_error: '最近错误', interval_seconds: '运行间隔',
  enabled: '守护状态', selected_machine: '连接目标', machines_found: '发现数量',
  connected_count: '在线数量', elapsed_ms: '耗时', duration_ms: '耗时',
  initializing: '正在初始化', queued: '排队中', retry: '重试',
  connect_state: '连接状态', session_state: '会话状态', protocol_ready: '协议就绪',
  device_trusted: '设备已永久信任', trust_bind_ok: '可信设备登记', double_stream: '双向流通道',
  double_stream_ok: '双向流通道', session_interval_sec: '云端建议间隔',
  user_confirmed: '用户确认', needs_user: '需要人工处理'
}

export function useFormatters() {
  function formatDate(value?: string | number | null, withTime = true): string {
    if (!value) return '—'
    const parsed = new Date(value)
    if (Number.isNaN(parsed.getTime())) return '—'
    return (withTime ? dateFormatter : dateOnlyFormatter).format(parsed)
  }

  function relativeTime(value?: string | null): string {
    if (!value) return '尚未运行'
    const then = new Date(value).getTime()
    if (!Number.isFinite(then)) return '—'
    const delta = Math.round((then - Date.now()) / 1000)
    const formatter = new Intl.RelativeTimeFormat('zh-CN', { numeric: 'auto' })
    if (Math.abs(delta) < 60) return formatter.format(delta, 'second')
    if (Math.abs(delta) < 3600) return formatter.format(Math.round(delta / 60), 'minute')
    if (Math.abs(delta) < 86400) return formatter.format(Math.round(delta / 3600), 'hour')
    return formatter.format(Math.round(delta / 86400), 'day')
  }

  function statusMeta(status?: string | null): StatusMeta {
    const raw = String(status || '')
    const mapped = STATUS_META[raw.toLowerCase()]
    if (mapped) return mapped
    return /[\u4e00-\u9fff]/.test(raw)
      ? { label: raw, tone: 'neutral' }
      : { label: '状态待确认', tone: 'neutral' }
  }

  function actionLabel(action?: string | null): string {
    return ACTION_LABELS[String(action || '')] || '运行记录'
  }

  function channelLabel(type?: number): string {
    return type ? (CHANNEL_LABELS[type] || `通道 ${type}`) : '辅助通道'
  }

  function modeLabel(mode?: string | null): string {
    if (mode === 'login_only') return '登录态保活'
    return mode === 'persistent' ? '持续守护' : mode === 'periodic' ? '周期保活' : '自定义策略'
  }

  function authTypeLabel(type?: string | null): string {
    return type === 'password' ? '账号密码' : type === 'sms' ? '短信验证' : '其他接入方式'
  }

  function maskPhone(value?: string | null): string {
    const text = String(value || '')
    if (!text) return '未绑定'
    if (text.length >= 7) return `${text.slice(0, 3)}****${text.slice(-4)}`
    return text.length > 2 ? `${text[0]}***${text.at(-1)}` : '***'
  }

  function safeText(value?: string | null): string {
    return humanizeBackendText(value)
  }

  function safeDisplay(value?: string | null): string {
    const text = String(value || '').trim()
    if (!text) return '—'
    if (/^1[3-9]\d{9}$/.test(text)) return maskPhone(text)
    if (/^[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}$/i.test(text)) return maskIdentity(text)
    return redactSensitiveText(text)
  }

  function maskIdentity(value?: string | null): string {
    const text = String(value || '')
    if (!text) return '—'
    if (/^1\d{10}$/.test(text)) return maskPhone(text)
    if (text.includes('@')) {
      const [name, domain] = text.split('@')
      return `${name.slice(0, 1)}***@${domain}`
    }
    if (text.length <= 2) return `${text[0] || ''}***`
    return `${text.slice(0, 1)}***${text.slice(-1)}`
  }

  function maskIdentifier(value?: string | null): string {
    const text = String(value || '')
    if (!text) return '—'
    if (text.length <= 8) return `${text.slice(0, 2)}••••`
    return `${text.slice(0, 4)}••••${text.slice(-4)}`
  }

  function formatBytes(value?: number | null): string {
    const bytes = Number(value || 0)
    if (!bytes) return '0 B'
    const units = ['B', 'KB', 'MB', 'GB', 'TB']
    const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1)
    const amount = bytes / 1024 ** index
    return `${amount >= 10 || index === 0 ? amount.toFixed(0) : amount.toFixed(1)} ${units[index]}`
  }

  function accountAttention(account: CloudAccount): boolean {
    return loginPaused(account.status) || ['error', 'auth_expired', 'ticket_pending', 'control_error', 'powered_off',
      'gateway_unavailable', 'power_stopping', 'power_unconfirmed', 'machine_missing'].includes(account.status)
  }

  function cloudLoginState(status: string, state?: ProtocolState | null): string {
    if (loginPaused(status) || state?.auth_required) return '需要登录或验证'
    if (status === 'ticket_pending' || state?.ticket_retry_at) return '等待换取访问凭据'
    if (!state) return '暂时无法读取登录状态'
    if (state.login_pending && state.has_token) return '已取得凭据，等待云端确认'
    if (state.has_token) return status === 'control_error' ? '保留登录凭据，上报暂不可用' : '已取得登录凭据'
    if (state.has_ticket) return '已取得登录票据'
    return '尚未取得登录凭据'
  }

  function exchangeNotice(account: Pick<CloudAccount, 'enabled'>): string {
    const next = account.enabled ? '守护会在等待期结束后重试。' : '守护已停用，请开启守护或稍后手动发现云桌面。'
    return '云端已签发票据，登录尚未完成。无需重填密码或验证码。' + next
  }

  function refreshOutcome(status: string, result?: Record<string, unknown>) {
    if (status === 'ticket_pending') return 'pending'
    return result?.control_ok === true && result.has_token === true ? 'confirmed' : 'unconfirmed'
  }

  function loginPaused(status?: string): boolean {
    return ['login_failed', 'need_trust', 'need_sms', 'trusted_no_token', 'auth_required'].includes(status || '')
  }

  function closeKind(kind?: string): string {
    return kind === 'peer_closed' ? '对端关闭 TLS 连接' : '桌面连接中断'
  }

  function accountOnline(account: CloudAccount): boolean {
    return account.enabled && ['online', 'connected', 'heartbeat_ok', 'login_online'].includes(String(account.status))
  }

  function desktopStage(status?: ProtocolDesktopStatus | null): string {
    if (!status) return '尚未建立运行数据'
    if (status.auth_stage === 'main_link_failed') return '桌面主通道未建立'
    if (status.connected === false) return '桌面会话已断开'
    if (status.connected && (status.auth_complete || status.main_linked)) return '桌面会话在线'
    if (status.agent_logon_state === 1) return '桌面代理已登录'
    if (status.main_linked) return '主链路已建立'
    if (status.tls) return '安全通道已建立'
    const stages: Record<string, string> = {
      init: '正在初始化会话', preprobe: '正在探测网络', tcp: '网络连接已建立',
      step1: '正在完成第一段握手', step2: '正在完成安全握手', ice_port: '正在协商传输端口',
      tls: '正在建立安全通道', spice_link: '正在建立主链路', main_tunnel: '正在初始化主通道',
      holding: '会话保持中', holding_aux: '辅助通道保持中', holding_no_app: '等待应用通道',
      step2_failed: '安全握手未完成', error: '会话发生异常', closed: '会话已关闭'
    }
    return stages[String(status.auth_stage || '')] || '正在准备会话'
  }

  function detailRows(detail: unknown): Array<{ label: string; value: string }> {
    const rows: Array<{ label: string; value: string }> = []
    const sensitive = /token|ticket|password|secret|vmid|ip$|ip_|client_login_uid|server_login_uid|guest_user|guest_password|requestid|request_id|body/i

    function readable(value: unknown, key = ''): string {
      if (value === null || value === undefined || value === '') return '—'
      if (key === 'last_close_kind') return closeKind(String(value))
      if (key === 'action' && value === 'gateway_unavailable') return actionLabel(value)
      if (key === 'last_close_at') return formatDate(Number(value) * 1000)
      if (typeof value === 'boolean') return value ? '是' : '否'
      if (typeof value === 'number') return new Intl.NumberFormat('zh-CN').format(value)
      if (typeof value === 'string') {
        if (/mobile|phone/i.test(key)) return maskPhone(value)
        if (/connect_id|machine_id|instance_id|resource_pool_uid/i.test(key)) return maskIdentifier(value)
        return value.length > 120 ? `${value.slice(0, 117)}…` : value
      }
      if (Array.isArray(value)) return `${value.length} 项`
      if (typeof value === 'object') return `${Object.keys(value as Record<string, unknown>).length} 项`
      return String(value)
    }

    function walk(value: unknown, prefix = '', depth = 0) {
      if (rows.length >= 28 || depth > 2 || !value || typeof value !== 'object') return
      for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
        // Never exempt arbitrary token/ticket strings from redaction.
        if (!depth && key === 'failure_kind') {
          if (item === 'gateway_config_invalid') rows.push({ label: '网关故障', value: '网关配置无效' })
          if (item === 'gateway_not_listening') rows.push({ label: '网关故障', value: '本机端口未监听' })
          if (item === 'gateway_request_failed') rows.push({ label: '网关故障', value: '桌面网关请求未完成' })
          continue
        }
        if (!depth && key === 'trust_source') {
          const text = typeof item === 'string' && TRUST_SOURCES.get(item)
          if (text) rows.push({ label: '可信验证依据', value: text })
          continue
        }
        if (!depth && key === 'ticket_rotation') {
          const text = ticketRotationLabel(item)
          if (text) rows.push({ label: '登录票据轮换', value: text })
          continue
        }
        if (!depth && (key === 'auth_reason' || key === 'ticket_result')) {
          const text = typeof item === 'string' && AUTH_DIAGNOSTICS.get(item)
          if (text) rows.push({ label: key === 'auth_reason' ? '首次拒绝原因' : '换票结果', value: text })
          continue
        }
        if (!depth && (key === 'token_age_sec' || key === 'ticket_age_sec')) {
          if (typeof item === 'number' && Number.isSafeInteger(item) && item >= 0 && item < 315360000) {
            rows.push({ label: key === 'token_age_sec' ? '距收到访问凭据' : '距收到登录票据',
              value: `${Math.floor(item / 3600)} 小时 ${Math.floor(item % 3600 / 60)} 分钟` })
          }
          continue
        }
        if (sensitive.test(key) || key === 'trace' || key === 'raw') continue
        const mapped = DETAIL_LABELS[key]
        if (!mapped) continue
        const label = prefix ? `${prefix} · ${mapped}` : mapped
        if (item && typeof item === 'object' && !Array.isArray(item) && depth < 2) {
          walk(item, label, depth + 1)
        } else {
          rows.push({ label, value: readable(item, key) })
        }
      }
    }

    walk(detail)
    return rows
  }

  function logSummary(log: JobLog): string {
    if (log.message) return safeText(log.message)
    const rows = detailRows(log.detail)
    return rows.length ? rows.slice(0, 3).map((row) => `${row.label}：${row.value}`).join(' · ') : (log.ok ? '执行成功' : '执行未完成')
  }

  return {
    formatDate, relativeTime, statusMeta, actionLabel, channelLabel, modeLabel,
    authTypeLabel, maskPhone, maskIdentity, maskIdentifier, formatBytes, safeText, safeDisplay,
    accountAttention, accountOnline, loginPaused, cloudLoginState, ticketRotationLabel, exchangeNotice, refreshOutcome,
    closeKind, desktopStage, detailRows, logSummary
  }
}
