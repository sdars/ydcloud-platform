# Frontend API Contract

Derived exclusively from `backend/src/main.rs`, `backend/src/db.rs` and
`backend/src/protocol.rs`. The frontend must use these endpoints and must not
invent mock data or unsupported actions.

## Product classification

- Product: multi-tenant cloud-desktop operations and keepalive control plane.
- Primary users: tenant operators who own cloud-desktop accounts, and platform
  administrators who supervise all tenants and accounts.
- Core jobs: authenticate, add/keepalive cloud accounts, handle trust/SMS/2FA,
  discover and select a desktop, inspect protocol health, run machine actions,
  review job history, and administer tenant status.

## Authentication and authorization

- Login sets the HttpOnly `yd_session` cookie. Legacy clients receive `{token, tenant}`.
- Protected requests accept any one of:
  - Cookie `yd_session`
  - `Authorization: Bearer <token>`
  - `x-session-token: <token>`
- The SPA uses only HttpOnly cookies. It does not store access material in JS storage.
  With explicit `remember:true, renew_on_use:true` the login response is cookie-only
  (`{tenant}`) and allows sliding renewal on foreground use, at most once a day,
  for up to 90 days from sign-in. Existing sessions keep their original fixed expiry.
  A visible, trusted user interaction can mark the next normal same-origin read
  `X-YD-Activity: foreground`. No keepalive request or background timer is added.
  Health checks and explicit bearer/token authentication never renew sessions.
- `tenant.role` is `admin` or `tenant`.
- Admin: sees all accounts, all logs and the tenant directory; can activate or
  disable tenants.
- Tenant: sees only accounts and logs owned by its `tenant_id`; may perform
  account CRUD and account workflows.
- Session rejection is HTTP 401 with `{ok:false,data:null,code:"session_invalid",message}`.
  Login failure, gateway errors and provider account verification are separate.
- Disabled sessions become invalid immediately through `/api/auth/me` or any
  protected endpoint.

## Response envelope

Success:

```json
{"ok": true, "data": {}, "message": ""}
```

Failure uses a non-2xx HTTP status and:

```json
{"ok": false, "data": null, "message": "readable Chinese error"}
```

## Endpoints

### Public

| Method | Path | Request | Data |
|---|---|---|---|
| GET | `/api/health` | none | `{service,time,desktops_ready}`; process liveness |
| GET | `/api/ready` | none | `{desktops_ready:true}` or HTTP 503; alert only, not a restart probe |
| POST | `/api/auth/register` | `{username,password,display_name?}` | `Tenant` |
| POST | `/api/auth/login` | `{username,password,remember?,renew_on_use?}` | `{tenant,token?}` + cookie |

Registration requires username length >= 3 and password length >= 6. It does
not create a session; the UI sends the user to login after success. The configured
admin username cannot be registered.

### Session

| Method | Path | Request | Data |
|---|---|---|---|
| GET | `/api/auth/me` | auth | `Tenant` |
| POST | `/api/auth/logout` | auth | `{logged_out:true}` |

### Dashboard and logs

| Method | Path | Request | Data |
|---|---|---|---|
| GET | `/api/dashboard` | auth | `{stats,accounts,recent_logs,role}` |
| GET | `/api/logs?account_id=&limit=` | auth | `JobLog[]` |

`stats` contains `total_accounts`, `enabled_accounts`, `online_accounts` and
`error_accounts`. `limit` is clamped by the backend to 1..500.

### Cloud accounts

| Method | Path | Request | Data |
|---|---|---|---|
| GET | `/api/accounts` | auth | `CloudAccount[]` |
| POST | `/api/accounts` | see below | `CloudAccount` |
| GET | `/api/accounts/:id` | auth | `{account,protocol,last_trust_login_at}` |
| PUT | `/api/accounts/:id` | partial update | `CloudAccount` |
| DELETE | `/api/accounts/:id` | auth | `{deleted:true}` |

Create request:

```json
{
  "label": "string",
  "username": "string",
  "auth_type": "password",
  "mode": "periodic|persistent",
  "interval_seconds": 30,
  "password": "optional string",
  "auto_login": false
}
```

Update request supports any subset of:

```json
{
  "label": "string",
  "mode": "periodic|persistent",
  "interval_seconds": 30,
  "enabled": true,
  "password": "string",
  "machine_id": "string",
  "machine_name": "string",
  "instance_id": "string",
  "resource_pool_uid": "string"
}
```

Deletion stops the desktop session, logs out the protocol runtime and removes
the account runtime directory. The UI must require explicit confirmation.

### Account workflow

| Method | Path | Request | Data |
|---|---|---|---|
| POST | `/api/accounts/:id/password-login` | `{password?}` | `CloudAccount` |
| POST | `/api/accounts/:id/send-sms` | `{code_type?,mobile?,challenge_at?}` | protocol response data |
| POST | `/api/accounts/:id/sms-login` | `{code,mobile?}` | `CloudAccount` |
| POST | `/api/accounts/:id/trust-device` | `{code,mobile?,challenge_at?}` | `CloudAccount` |
| POST | `/api/accounts/:id/two-factor` | `{code,password?,mobile?,challenge_at?}` | `CloudAccount` |
| POST | `/api/accounts/:id/discover` | none | `{machines,selected}` |
| POST | `/api/accounts/:id/select-machine` | `{machine_id,machine_name?,instance_id?,resource_pool_uid?}` | selected machine object |
| POST | `/api/accounts/:id/auto-power-on` | `{machine_id,instance_id?,resource_pool_uid?,enabled:boolean}` | updated `CloudAccount`, HTTP 409 on stale binding or unsupported target |
| POST | `/api/accounts/:id/operate` | `{operate,target?:{machine_id,instance_id?,resource_pool_uid?}}` | protocol data, HTTP 409 on stale target |
| POST | `/api/accounts/:id/connect-now` | none | updated `CloudAccount` |
| POST | `/api/accounts/:id/enable` | `{enabled:boolean}` | updated `CloudAccount` |

Supported SMS `code_type` values come from the protocol layer and include
`login`, `trust`, `twoFactorAuth`, `reload`, `transfer`, `active`, `forget`,
`changeCheck`, `change` and `unbind`. The normal operator flows expose only the
relevant types for the current authentication stage.

`trust` and `twoFactorAuth` sends and submissions require `need_trust` and
`need_sms`, respectively. Send the displayed account's `updated_at` unchanged
as `challenge_at` for both calls. A different step or a stale timestamp returns
HTTP 409 without contacting the provider. Refresh the detail; never replay input.
Normal SMS sign-in does not require an existing challenge.

`last_trust_login_at` is the latest recorded successful trust login with an
access credential for this account and tenant, or null if unavailable or not
in `need_trust`. It is not proof of ongoing trust. Login job details may contain
`trust_source` (`code_30002009`, `provider_flag`, `prior_status`, `message`).
`protocol.data.auth_reason=runtime_incomplete` indicates a local data problem,
not a cloud login denial. Do not prompt for an OTP until the files are checked.

Supported machine operations are `available`, `shutdown`, `restart`, `reload`,
`connect`, `checkDetail` and `practicalFunction`. Destructive actions require a
second confirmation in the UI. The console snapshots the target at confirmation time,
sending absent instance and pool as empty strings. These fields are preconditions,
never overrides. A stale confirmation cannot change the power policy or issue a command.

### Administration

| Method | Path | Request | Data |
|---|---|---|---|
| GET | `/api/tenants` | admin auth | `Tenant[]` |
| POST | `/api/tenants/:id/status` | `{status:"active"|"disabled"}` | `{id,status}` |

Only `admin` may call tenant administration endpoints.

## Data models

### Tenant

```text
id, username, display_name, role, status, created_at, updated_at
```

### CloudAccount

```text
id, tenant_id, label, username, auth_type, mode, interval_seconds, enabled, auto_power_on,
machine_id, machine_name, instance_id, resource_pool_uid, status, last_error,
last_ok_at, last_run_at, connect_id, has_password, created_at, updated_at
```

### JobLog

```text
id, tenant_id, account_id, action, ok, message, detail, created_at
```

### Account detail protocol payload

`protocol.data` can contain:

```text
account, device, state {has_token,has_ticket,auth_required,login_pending,token_age_sec?,ticket_age_sec?,ticket_rotation?,ticket_retry_at?,mobile,server_login_uid,
last_connect_id,client_login_uid,token_scheme?,token_uid?,token_fingerprint?,ticket_fingerprint?,token_issued_at?,token_claims?,ticket_claims?,auth_meta?,proactive_refresh_at?,trust_checked_at?,trust_device_count?,trust_current_device_seen?,trust_last_error?,ticket_invalid_at?,ticket_recovery_at?,ticket_recovery_count?}, desktop {connected,auth_stage,step2_code,
tls,ice_sent,proxy_mode,main_linked,ticket_ok,main_init_seen,agent_logon_sent,
agent_logon_state,channels_list_seen,auth_complete,display_mode,
display_frames,display_video_bytes,display_video_packets,cursor,
input_modifiers,mouse_motion_acks,audio_mode,audio_start,audio_packets,
audio_bytes,audio_payload_len,audio_volume,audio_mute,audio_latency_ms,
record_start,record_packets,file_xfer_tasks,file_xfer_statuses,
file_xfer_incoming,file_xfer_bytes_out,file_xfer_bytes_in,
clipboard_text_len,clipboard_png_len,clipboard_offer_text_len,
clipboard_offer_png_len,remote_clipboard_types,clipboard_requests,
clipboard_grab_count,agent_caps_words,channel_rx_counts,logon_type,
secondary_channels,last_close_kind,last_close_at,last_close_heartbeats}
```

## Account and job states

Account state values seen in backend/bridge code include:

`created`, `logged_in`, `need_trust`, `trusted_no_token`, `need_sms`,
`login_failed`, `ready`, `enabled`, `disabled`, `online`, `connected`,
`periodic_ok`, `heartbeat_ok`, `ok`, `error`, `auth_expired`, `auth_required`,
`auth_renewed`, `ticket_pending`, `power_starting`, `power_stopping`, `power_unconfirmed`, `powered_off`, `machine_missing`,
`settling`, `control_error`.

`last_close_at` is a Unix timestamp in seconds for the most recent recorded transport
disconnect, not a power event. `need_trust`, `need_sms`, `auth_required` and login
failures suspend scheduling until interactive login. `auth_expired` may be recovered
once with a configured password (`recover_login`). `logged_in` and `auth_renewed`
do not mean the desktop is online. The scheduler does not send SMS or restart a desktop.

`auto_power_on` defaults to false and is bound to a specific desktop. Only active tenants
with an enabled account, explicit permission and a confirmed powered-off target can boot.
Switching targets or manually shutting down cancels permission. A power request is not
desktop readiness. `connect-now` may return HTTP 202 and `power_starting` during boot;
`power_unconfirmed` requires checking the target rather than repeating the command.

`password-login`, `sms-login`, `trust-device`, `two-factor` and `connect-now` can
return HTTP 202 with `ok:true` and a `CloudAccount` whose `status` is `ticket_pending`.
This means the provider issued a ticket, not that the login or connection succeeded.
Show the pending state and optional `protocol.data.state.ticket_retry_at` (earliest
exchange time, Unix seconds). Do not prompt for new credentials, resend verification,
or poll faster. Enabled accounts use the normal scheduler. Disabled accounts require
enabling or an explicit discovery after the backoff. Machine actions are unavailable
while the account is waiting. Creation with `auto_login` returns the same account
state in its ordinary HTTP 200 response.

The frontend maps these to human-readable Chinese status labels without hiding
the underlying value in a debug details drawer.

When present, `detail.auth_reason` describes the first authentication rejection.
`detail.ticket_result` describes the separate ticket exchange (or why it was skipped).
`renewed` means an access credential was received, not that the ticket was extended.
Optional `detail.ticket_rotation` distinguishes `rotated` (different ticket), `unchanged`
(same ticket), and `not_returned` (no usable ticket in the exchange response).
`protocol.data.state.ticket_rotation` reports that observation for the currently held
credentials only. Omit unknown values. `desktop.ticket_ok` concerns a different channel.
`detail.token_age_sec` and `detail.ticket_age_sec` are optional ages since receipt,
not TTLs. Use only known diagnostic labels and numeric durations; never render raw
credential fields or service responses. The current account status remains authoritative.

## Scheduling semantics

- `interval_seconds` is clamped to a minimum of 5 seconds.
- `enabled=false` removes the account from scheduler ticks.
- `periodic` reports connect/keepalive results at the configured interval.
- Both modes hold the live desktop when possible and share the same durable
  failure streak/retry deadline. A short interval cannot bypass protocol
  backoff; `persistent` only changes the normal keepalive cadence.
- `connect-now` requests one tick, subject to login, teardown and recovery gates.

## Frontend state requirements

- Hydrate `/api/auth/me`, `/api/dashboard`, `/api/accounts` and `/api/logs` on
  authenticated route entry without requiring a manual refresh trigger.
- Represent every pending operation with a local action key so duplicate
  submissions are blocked while the real request is in flight.
- Surface backend `message` values directly for request errors; never replace
  them with fake success states.
- Keep account IDs out of primary visual surfaces. Use account labels and masked
  login identities; expose raw identifiers only in a deliberate diagnostic
  details section.
- Never render `detail` JSON as a primary result. Convert it to readable
  timeline/status rows.
