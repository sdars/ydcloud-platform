export interface ApiEnvelope<T> {
  ok: boolean
  data: T
  message: string
}

export interface Tenant {
  id: string
  username: string
  display_name: string
  role: 'admin' | 'tenant' | string
  status: 'active' | 'disabled' | string
  created_at: string
  updated_at: string
}

export interface CloudAccount {
  id: string
  tenant_id: string
  label: string
  username: string
  auth_type: string
  mode: string
  interval_seconds: number
  enabled: boolean
  auto_power_on: boolean
  machine_id: string | null
  machine_name: string | null
  instance_id: string | null
  resource_pool_uid: string | null
  status: string
  last_error: string | null
  last_ok_at: string | null
  last_run_at: string | null
  connect_id: string | null
  has_password: boolean
  created_at: string
  updated_at: string
}

export interface DashboardStats {
  total_accounts: number
  enabled_accounts: number
  online_accounts: number
  error_accounts: number
}

export interface JobLog {
  id: string
  tenant_id: string
  account_id: string
  action: string
  ok: boolean
  message: string
  detail: unknown
  created_at: string
}

export interface DashboardPayload {
  stats: DashboardStats
  accounts: CloudAccount[]
  recent_logs: JobLog[]
  role: string
}

export interface ProtocolSecondaryChannel {
  type?: number
  seq?: number
  ok?: boolean
  error_code?: number | string
}

export interface ProtocolDesktopStatus {
  connected?: boolean
  last_close_kind?: "peer_closed" | "transport_closed"
  last_close_at?: number
  last_close_heartbeats?: number
  auth_stage?: string
  step2_code?: number
  tls?: boolean
  ice_sent?: boolean
  proxy_mode?: boolean
  main_linked?: boolean
  ticket_ok?: boolean
  main_init_seen?: boolean
  agent_logon_sent?: boolean
  agent_logon_state?: number
  channels_list_seen?: boolean
  auth_complete?: boolean
  display_mode?: string | number
  display_frames?: number
  display_video_bytes?: number
  display_video_packets?: number
  cursor?: unknown
  input_modifiers?: number
  mouse_motion_acks?: number
  audio_mode?: string | number
  audio_start?: boolean
  audio_packets?: number
  audio_bytes?: number
  audio_payload_len?: number
  audio_volume?: number
  audio_mute?: boolean
  audio_latency_ms?: number
  record_start?: boolean
  record_packets?: number
  file_xfer_tasks?: number
  file_xfer_statuses?: unknown
  file_xfer_incoming?: number
  file_xfer_bytes_out?: number
  file_xfer_bytes_in?: number
  clipboard_text_len?: number
  clipboard_png_len?: number
  clipboard_offer_text_len?: number
  clipboard_offer_png_len?: number
  remote_clipboard_types?: string[]
  clipboard_requests?: number
  clipboard_grab_count?: number
  agent_caps_words?: number[]
  channel_rx_counts?: Record<string, Record<string, number>>
  logon_type?: number
  secondary_channels?: ProtocolSecondaryChannel[]
}

export interface ProtocolState {
  has_token?: boolean
  auth_required?: boolean
  login_pending?: boolean
  token_age_sec?: number
  ticket_age_sec?: number
  ticket_rotation?: 'rotated' | 'unchanged' | 'not_returned'
  proactive_refresh_at?: number
  token_scheme?: string
  token_uid?: string
  token_fingerprint?: string
  ticket_fingerprint?: string
  token_issued_at?: number
  token_claims?: TokenClaims
  ticket_claims?: TokenClaims
  auth_meta?: Record<string, unknown>
  trust_checked_at?: number
  trust_device_count?: number
  trust_current_device_seen?: boolean
  trust_last_error?: string
  ticket_invalid_at?: number
  ticket_recovery_at?: number
  ticket_recovery_count?: number
  ticket_retry_at?: number
  has_ticket?: boolean
  device_trusted?: boolean
  session_interval_sec?: number
  last_login_heartbeat_at?: number
  last_token_refresh_at?: number
  double_stream_ok?: boolean
  double_stream_last_ok_at?: number
  double_stream_last_event?: string
  mobile?: string | null
  server_login_uid?: string | null
  last_connect_id?: string | null
  client_login_uid?: string | null
}

export interface ProtocolData {
  auth_reason?: string
  account?: Record<string, unknown>
  device?: Record<string, unknown>
  state?: ProtocolState
  desktop?: ProtocolDesktopStatus
}

export interface ProtocolEnvelope {
  ok: boolean
  data: ProtocolData | null
  message: string
}

export interface TokenClaims {
  iss?: string
  sub?: string
  aud?: string | string[]
  exp?: number
  iat?: number
  nbf?: number
  jti?: string
  scope?: string | string[]
  client_id?: string
  token_type?: string
  uid?: string
  userId?: string
  tenantId?: string
  userName?: string
  mobile?: string
  lifetime_sec?: number
}

export interface TrustDevice {
  device_uid?: string
  device_name?: string
  device_type?: string
  device_type_translate?: string
  device_system?: string
  device_model?: string
  client_version?: string
  recent_login_time?: number | string | null
  is_current_device?: boolean
}

export interface TrustDeviceList {
  current_device_trusted?: boolean
  device_count?: number
  devices?: TrustDevice[]
}

export interface AccountDetailPayload {
  account: CloudAccount
  last_trust_login_at?: string | null
  protocol: ProtocolEnvelope | null
  trust_devices?: TrustDeviceList | null
}

export interface MachineCandidate {
  machineId: string
  machineName: string
  instanceId: string
  resourcePoolUid: string
  resourceStatus?: string
  machineStatus?: string
}

export interface DiscoverPayload {
  machines: MachineCandidate[]
  selected?: {
    machine_id?: string | null
    machine_name?: string | null
    instance_id?: string | null
    resource_pool_uid?: string | null
  } | null
}

export interface CreateAccountPayload {
  label: string
  username: string
  auth_type: string
  mode: string
  interval_seconds: number
  password?: string
  auto_login?: boolean
}

export interface UpdateAccountPayload {
  label?: string
  mode?: string
  interval_seconds?: number
  enabled?: boolean
  password?: string
  machine_id?: string
  machine_name?: string
  instance_id?: string
  resource_pool_uid?: string
}
