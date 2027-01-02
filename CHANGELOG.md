# Changelog

## v1.0.12 — 2027-01-02

- Route CAG/CSAP `connectStr` requests through a dedicated direct HTTP session
  instead of inheriting `HTTP(S)_PROXY`; keep the configured proxy for the CEM
  control API and add regression coverage that does not depend on gateway IPs.

## v1.0.11 — 2026-12-30

- Persist non-secret token/ticket claims and trusted-device observations. Add
  explicit trusted-device removal with current-device protection, and arm one
  bounded password recovery only after the provider declares a ticket invalid
  (DoubleStream cmd=18 included), while keeping SMS/verification un-replayed.
- Add proactive access-token renewal on the existing keepalive tick. Protocol
  logs show every issued token is rejected at 30.8-31.5 minutes; renew at 25
  minutes (`YD_TOKEN_REFRESH_AFTER_SECS`, default 1500), preserve ticket
  rotation semantics, keep the old token through transient exchange failures,
  and expose `proactive_refresh_at` without network I/O or a new timer.
- Fix inverted CEM `LoginStatusType` wire values (`"0"` = online/login, `"1"` = logout, `"3"` = silent),
  inject full `device.common_params()` on all CEM requests, and call `/login/logout` + DoubleStream disconnect on explicit logout.
- Bind permanent trusted devices via `/login/trustOrTemporaryDevice` (`isTemporary=0`) after SMS/trust
  verification before `verifyAccessTicket`, and add `/user/getTrustDeviceList` inspection (`GET /api/accounts/:id/trust-devices`).
- Add non-desktop `login_only` keepalive mode (`recordDeviceInfo` + `updateSessionStatus(loginStatus="0", connectList=[])`
  + bounded DoubleStream TCP `0x12345678` check on port `8090` with `cmd=18`/`cmd=29` push handling)
  and explicit credential refresh (`POST /api/accounts/:id/refresh-session`), without adding extra polling loops,
  child processes, or bypassing backoff.
- Distinguish access credential exchange from observed cloud login ticket rotation.
  Preserve the original receipt time for echoes, reject negative acknowledgements
  and keep exchange events separate from routine heartbeat summaries.

## v1.0.10 — 2026-12-17

- Resume partial TLS reads after timeouts without losing record boundaries or consuming the next record.
- Reject invalid headers before reading the body. Stop using a failed stream, even during optional channel setup, and never report it as a live desktop or clean teardown.
- Persist a TLS failure observed between scheduler ticks once, respecting both the original backoff and the teardown deadline without changing login or power state.

## v1.0.9 — 2026-12-17

- Distinguish cloud login, desktop transport and first-party browser sessions. Keep the previous login state on transient interactive errors and honor the exchange deadline for existing as well as newly verified accounts.
- Confirm cloud login separately from desktop start. Display credential ages without inferring provider expiry or adding traffic.
- Add bounded, foreground-only renewal for new opt-in browser logins. Preserve legacy expiry, reject late unauthorized events, and revoke sessions on logout or tenant suspension.

## v1.0.8 — 2026-12-17

- Reject stale console confirmations and newly pooled targets. Use the current database binding for device operations via the same worker; clear stale pool and instance data on selection.
- Respect negative resource acknowledgements and require a fully initialized desktop with a successful status report before allowing a future automatic boot.
- Schedule only the later of the existing teardown and failure deadlines. Do not create a hold thread on failed negotiation. Preserve final uptime and distinguish main-channel failures from power loss.

## v1.0.7 — 2026-12-17

- Add per-desktop, opt-in power-on for enabled accounts in both keepalive modes. An authenticated, unambiguous off state is required; transport loss never triggers a restart.
- Persist the attempt before sending, reuse the next scheduled tick to check readiness, and do not replay uncertain commands. A platform shutdown or binding change revokes the grant.
- Show boot progress separately from connectivity, and distinguish pending approval, waiting for power and unconfirmed power requests.

## v1.0.6 — 2026-12-16

- Preserve the ticket exchange deadline when verification succeeds but the first access-token request is throttled, unavailable or times out. Retry only the exchange on the existing schedule.
- Return `202` and show `ticket_pending` instead of reporting a completed login or prompting for another code. Disabled accounts do not schedule work.
- Keep refusals and verification challenges paused. Never register a missing target, repeat an interrupted operation or treat a pending login as desktop readiness.

## v1.0.5 — 2026-12-16

- Separate provider rejection, invalid token, invalid ticket, verification challenge and temporary exchange errors in account diagnostics. Do not infer a ticket lifetime from a successful heartbeat.
- Persist ticket backoff across restarts and honor Retry-After. Retain the desktop registration on failed reports. A successful outer envelope cannot override an explicit nested error.
- Limit credential changes to successful login and ticket issuance. Record disconnect vs logout acknowledgements without recording raw authentication data or routine successful heartbeats.

## v1.0.4 — 2026-12-16

- Separate transport disconnects from account logout and cloud power state. Check the bound desktop before retiring a stale registration, and retain the registration on unconfirmed release.
- For an expired session, allow one normal saved-password login for eligible accounts after ticket recovery is exhausted. Never replay the interrupted operation. Stop on verification, unknown outcomes, or policy denial.
- Expose `/api/ready` separately from liveness, show the most recent disconnect in the console, and direct paused accounts to manual verification.

## v1.0.3 — 2026-12-15

- Separate provider login denial, power transitions and desktop failure recovery. Pause for user verification without background SMS or repeated registration.
- Require fresh login results and pin discovery to the selected desktop. Reuse live registrations in both modes; keep the worker available during teardown.
- Report enabled desktop readiness separately from process liveness. Use private login input, restrict database permissions and check builder-supplied codecs before packaging.

## v1.0.2 — 2026-12-13

### Fixed

- Keep a confirmed desktop registration when a status report times out.
  Record a warning and let the next scheduled heartbeat retry the report.
- Recheck the holder after a transport error. If the desktop disconnected,
  observe the recovery delay and release the stale registration before reconnecting.

## v1.0.1 — 2026-12-13

### Fixed

- Share one Python worker across scheduled checks and read-only status requests.
  Retire it after 90 idle seconds and discard interrupted requests.
- Schedule checks from completion time and wake on configuration changes.
  Stop the desktop holder when an account is disabled.
- Reduce status writes, group consecutive successful heartbeats and keep
  individual warnings and failures. Stop polling hidden or offline pages.
- Replace Python container health probes with the Rust health check.

### Release automation

- Run Rust, protocol and frontend checks on the dedicated builder. Clean up
  temporary build resources and publish versioned and latest tags to the
  designated private Docker Hub repository.

## v1.0.0 — 2026-12-12

### Fixed

- Corrected CAG outband proxy heartbeat to the native 4-byte `0a 00 00 00`
  frame after 30 seconds of write idle.
- Removed every automatic cloud-desktop restart path from scheduler and bridge
  recovery. `resourceOperate=restart` remains an explicit operator-only action.
- Removed holder in-process reconnect storms; one holder now owns one live
  session and returns failures to the shared persisted backoff.
- Fixed stale retry deadlines captured before slow handshakes.
- Enforced persisted recovery deadlines in both persistent and periodic modes.
- Added durable clean/faulted/orphaned teardown markers with 120/150 second
  reconnect quiet periods.
- Raised the desktop handshake ceiling from the accidental 12-second default to
  a bounded 45-second holder timeout.
- Added TLS record framing fail-fast, KeyUpdate-aware decryption and stream
  desync classification/backoff.
- Preserved the real holder failure reason instead of masking it with
  `holder process not running`.

### Security

- Removed hard-coded administrator credentials from Dockerfile, compose and
  backend defaults.
- Removed real CEM credential seeding from the image build.
- Added `.gitignore`, `.dockerignore`, local secret scanning and an image ENV
  credential gate.

### Documentation and automation

- Added the complete pure-protocol closure chain and lessons document.
- Added release, rollback, health-check and CI workflows.
