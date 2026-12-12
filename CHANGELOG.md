# Changelog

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
