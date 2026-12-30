"""Pure failure classification and recovery policy for desktop sessions.

The CAG step2/ICE handshake and the guest SPICE TLS endpoint are two
independent layers.  A TLS EOF/timeout *before* ServerHello means the CAG
accepted our credentials but the target desktop did not answer; treating that
as a local TLS bug causes pointless retries and CEM session churn.
"""

from __future__ import annotations

from ipaddress import ip_address
from pathlib import Path
import sys
from typing import Any, Mapping


DATAPLANE_UNREACHABLE = "datapath_unreachable"
CAG_AUTH_FAILED = "cag_auth_failed"
TLS_LOCAL_FAILURE = "tls_local_failure"
TLS_RECORD_AUTH_FAILED = "tls_record_auth_failed"
TLS_STREAM_DESYNC = "tls_stream_desync"
DESKTOP_SESSION_FAILED = "desktop_session_failed"
UNKNOWN_FAILURE = "unknown"

_UPSTREAM_TLS_KINDS = frozenset(
    {
        "peer_closed_before_server_hello",
        "timeout_before_server_hello",
        "tls_alert_before_server_hello",
        "tls_error_before_server_hello",
    }
)


def local_gateway_listening(host: str, port: str, *, proc_net: Path = Path("/proc/net")) -> bool | None:
    """Passive check for an explicit loopback override in this network namespace.

    Only a definite absence may suppress a reconnect. Never resolve hostnames,
    open probe sockets or mistake an unreadable table for an outage.
    """
    try:
        literal = host.strip().strip("[]")
        localhost = literal.removesuffix(".").lower() == "localhost"
        targets = (ip_address("127.0.0.1"), ip_address("::1")) if localhost else (ip_address(literal),)
        number = int(port)
        if not targets[0].is_loopback or not 1 <= number <= 65535:
            return None
        for name in (("tcp", "tcp6") if targets[0].version == 4 else ("tcp6",)):
            with (proc_net / name).open(encoding="ascii") as table:
                if "local_address" not in next(table, ""):
                    return None
                for row in table:
                    fields = row.split(None, 4)
                    if len(fields) < 4:
                        return None
                    if fields[3] != "0A":  # TCP_LISTEN
                        continue
                    address, raw_port = fields[1].split(":")
                    if len(address) != (8 if name == "tcp" else 32):
                        return None
                    if int(raw_port, 16) != number:
                        continue
                    # Linux prints each 32-bit word in host byte order.
                    packed = b"".join(int(address[i:i + 8], 16).to_bytes(4, sys.byteorder)
                                      for i in range(0, len(address), 8))
                    bound = ip_address(packed)
                    if bound in targets or (bound.is_unspecified and (localhost or bound.version == targets[0].version)):
                        return True
                    if bound.version == 6 and targets[0].version == 4:
                        if bound.ipv4_mapped in targets:
                            return True
                        if bound.is_unspecified:
                            return None  # /proc does not expose IPV6_V6ONLY
        return False
    except (OSError, ValueError, OverflowError):
        return None


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def classify_desktop_failure(status: Mapping[str, Any] | None, message: str = "") -> str:
    """Classify a failed desktop connection without assuming a local fault.

    ``step2_code == 200`` proves the CAG accepted the VM/guest credentials and
    ``ice_sent`` proves we reached the data-plane stage.  If TLS then ends
    before a ServerHello, the remaining fault is at the guest/CAG-to-guest
    path.  That distinction is durable and is used to gate automatic recovery.
    """
    st: Mapping[str, Any] = status if isinstance(status, Mapping) else {}
    step2 = _as_int(st.get("step2_code"), 0)
    ice_sent = bool(st.get("ice_sent"))
    tls_ok = bool(st.get("tls"))
    hello = bool(st.get("tls_server_hello_seen"))
    error_kind = str(st.get("tls_error_kind") or "").strip()
    failure_text = " ".join(
        str(value or "")
        for value in (st.get("close_reason"), st.get("last_error"), message)
    ).lower()

    # Record framing and integrity failures are distinct from a normal drop.
    # The first observed framing error takes priority over any later error.
    # Use the longer, persisted recovery deadline to avoid reconnect storms.
    if st.get("tls_stream_desync") or "tls record stream desynchronized" in failure_text:
        return TLS_STREAM_DESYNC
    if "tls record authentication failed" in failure_text:
        return TLS_RECORD_AUTH_FAILED

    if step2 == 200 and ice_sent and not tls_ok and not hello:
        # Be strict when the TLS telemetry is available.  Older persisted
        # statuses lack the kind field; their EOF/timeout text is still enough
        # to avoid misdiagnosing a local ClientHello construction error.
        if not error_kind or error_kind in _UPSTREAM_TLS_KINDS:
            return DATAPLANE_UNREACHABLE
        if error_kind in {"peer_closed", "timeout", "tls_timeout"}:
            return DATAPLANE_UNREACHABLE

    if step2 and step2 != 200:
        return CAG_AUTH_FAILED
    if st.get("last_error") or message:
        if st.get("tls_error_kind") or "tls" in str(message).lower():
            return TLS_LOCAL_FAILURE
        return DESKTOP_SESSION_FAILED
    return UNKNOWN_FAILURE


def is_datapath_unreachable(status: Mapping[str, Any] | None) -> bool:
    return classify_desktop_failure(status) == DATAPLANE_UNREACHABLE


def backoff_seconds(
    fail_streak: int,
    *,
    base: int = 30,
    cap: int = 600,
) -> int:
    """Bounded exponential retry delay for repeated data-plane failures."""
    streak = max(1, _as_int(fail_streak, 1))
    base = max(1, _as_int(base, 30))
    cap = max(base, _as_int(cap, 600))
    return min(cap, base * (2 ** min(10, streak - 1)))


