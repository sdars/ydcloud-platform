from __future__ import annotations

from dataclasses import dataclass, asdict, field
from typing import Any
import hashlib
import uuid


@dataclass
class DeviceProfile:
    client_type: str = "mobile_android"
    device_uid: str = ""
    device_name: str = "M2011K2C"
    company_code: str = "ECloud"
    client_version: str = "V3.5.8.v2"
    device_type: str = "mobile"
    device_model: str = "M2011K2C"
    device_company: str = "Xiaomi"
    ip_address: str = "10.0.2.15"
    mac_address: str = "02:00:00:00:00:00"
    operating_system: str = "Android"
    operating_version: str = "14"
    processor: str = "arm64-v8a"
    ram: str = "8192"
    disk_used: str = "0"
    disk_total: str = "128000"
    device_system: str = ""
    client_profile: str = "android"

    @staticmethod
    def stable_for_account(account_id: str) -> "DeviceProfile":
        h = hashlib.sha256(account_id.encode("utf-8")).hexdigest()
        mac = ":".join(["02", h[0:2], h[2:4], h[4:6], h[6:8], h[8:10]])
        return DeviceProfile(
            device_uid=str(uuid.UUID(h[:32])),
            device_name=f"M2011K2C-{h[:6]}",
            mac_address=mac,
            ip_address=f"10.{int(h[10:12],16)}.{int(h[12:14],16)}.{max(2,int(h[14:16],16))}",
            device_system="Android_14",
            client_profile="android",
        )

    def common_params(self) -> dict[str, Any]:
        return {
            "clientType": self.client_type,
            "deviceUid": self.device_uid,
            "deviceName": self.device_name,
            "companyCode": self.company_code,
            "clientVersion": self.client_version,
            "deviceType": self.device_type,
            "deviceModel": self.device_model,
            "deviceCompany": self.device_company,
            "ipAddress": self.ip_address,
            "macAddress": self.mac_address,
            "operatingSystem": self.operating_system,
            "operatingVersion": self.operating_version,
            "processor": self.processor,
            "ram": self.ram,
            "diskUsed": self.disk_used,
            "diskTotal": self.disk_total,
            "deviceSystem": self.device_system or f"{self.operating_system}_{self.operating_version}",
        }

    def to_json(self) -> dict[str, Any]:
        return asdict(self)

    @staticmethod
    def from_json(data: dict[str, Any]) -> "DeviceProfile":
        # Accept files written by older builds as well as future additive
        # fields without turning a harmless schema upgrade into a bad login.
        allowed = set(DeviceProfile.__dataclass_fields__)
        clean = {k: v for k, v in data.items() if k in allowed}
        return DeviceProfile(**clean)


@dataclass
class AccountConfig:
    account_id: str
    username: str
    auth_type: str = "password"
    password_ref: str | None = None
    interval_seconds: int = 30
    mode: str = "periodic"
    machine_id: str | None = None
    machine_name: str | None = None
    instance_id: str | None = None
    resource_pool_uid: str | None = None


@dataclass
class SessionState:
    access_token: str | None = None
    access_ticket: str | None = None
    code: str | None = None
    refresh_code: str | None = None
    mobile: str | None = None
    client_login_uid: str = field(default_factory=lambda: str(uuid.uuid4()))
    server_login_uid: str | None = None
    client_connect_id: str | None = None
    last_connect_id: str | None = None
    last_login_response: dict[str, Any] | None = None
    # Local receipt times, not server expiry times. Zero denotes a legacy/unknown age.
    token_received_at: int = 0
    ticket_received_at: int = 0
    # A transient exchange failure must survive worker and container restarts.
    ticket_retry_at: float = 0.0
    ticket_fail_streak: int = 0
    # Durable desktop data-plane recovery state.  These fields deliberately
    # live beside the protocol session state so a process restart cannot reset
    # a failure streak and immediately hammer the CAG with another handshake.
    desktop_fail_streak: int = 0
    desktop_retry_at: float = 0.0
    desktop_last_failure_at: float = 0.0
    desktop_last_failure_kind: str = ""
    desktop_last_error: str = ""
    desktop_last_restart_at: float = 0.0
    desktop_restart_count: int = 0
    # One boot request per outage, including a lost reply or worker exit.
    power_target: str | None = None
    power_attempt_at: float = 0.0
    power_result: str = ""
    # A new access credential must be accepted before another automatic exchange.
    auth_refresh_pending: bool = False
    auth_required: bool = False
    # Only a confirmed expiry can arm a single, normal password sign-in.
    password_recovery_allowed: bool = False
    last_password_recovery_at: float = 0.0
    # What the issuer returned alongside the current access credential. Never a TTL.
    ticket_rotation: str = ""
    # Non-secret shape/metadata of the current credentials. Raw values never
    # live here; only scheme, issuer uid, suffix and a short fingerprint.
    token_scheme: str = ""
    token_uid: str = ""
    token_fingerprint: str = ""
    ticket_fingerprint: str = ""
    token_issued_at: float = 0.0
    token_claims: dict[str, Any] = field(default_factory=dict)
    ticket_claims: dict[str, Any] = field(default_factory=dict)
    auth_meta: dict[str, Any] = field(default_factory=dict)
    # Trusted-device observation (list/delete and 30002009 evidence).
    trust_checked_at: float = 0.0
    trust_device_count: int = 0
    trust_current_device_seen: bool = False
    trust_last_error: str = ""
    # Ticket-invalid recovery is bounded: one attempt per incident window.
    ticket_invalid_at: float = 0.0
    ticket_recovery_at: float = 0.0
    ticket_recovery_count: int = 0
    # Official CEM login-session & device-trust state (additive, backwards-compatible).
    session_interval_sec: int = 0
    device_trusted: bool = False
    last_login_heartbeat_at: float = 0.0
    last_token_refresh_at: float = 0.0
    double_stream_ok: bool = False
    double_stream_last_ok_at: float = 0.0
    double_stream_last_event: str = ""

    def clear_credentials(self) -> None:
        self.access_token = self.access_ticket = None
        self.token_received_at = self.ticket_received_at = 0
        self.ticket_rotation = ""
        self.last_login_response = None
        self.double_stream_ok = False
        self.double_stream_last_event = ""
        self.token_scheme = self.token_uid = ""
        self.token_fingerprint = self.ticket_fingerprint = ""
        self.token_issued_at = 0.0
        self.token_claims = {}
        self.ticket_claims = {}
        self.auth_meta = {}

    def to_json(self) -> dict[str, Any]:
        return asdict(self)

    @staticmethod
    def from_json(data: dict[str, Any]) -> "SessionState":
        # Older state files predate the recovery fields.  Ignore unknown keys
        # so an additive schema change can never break login/session recovery.
        allowed = set(SessionState.__dataclass_fields__)
        return SessionState(**{k: v for k, v in data.items() if k in allowed})
