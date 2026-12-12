from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass, replace
from typing import Any, Iterable

from .models import DeviceProfile


def _stable_hex(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ClientProfile:
    """Identity and capability defaults for one released Ecloud client.

    The platform HTTP identity and the CMSS/SPICE link identity are separate
    concerns.  Keeping both in one immutable profile avoids accidentally
    sending an Android clientType with a desktop clientVersion (or vice versa).
    """

    key: str
    display_name: str
    client_type: str
    client_version: str
    device_type: str
    device_model: str
    device_company: str
    operating_system: str
    operating_version: str
    processor: str
    device_system: str
    common_caps: tuple[int, ...]
    link_caps: tuple[int, ...]
    agent_caps_words: tuple[int, ...]
    features: frozenset[str]
    redirect_features: frozenset[str]
    supports_touch: bool = False
    supports_android_clipboard: bool = False
    supports_watch_mode: bool = False

    def http_params(self) -> dict[str, Any]:
        return {
            "clientType": self.client_type,
            "clientVersion": self.client_version,
            "deviceType": self.device_type,
            "operatingSystem": self.operating_system,
            "operatingVersion": self.operating_version,
            "deviceSystem": self.device_system,
            "processor": self.processor,
        }

    def build_device(
        self,
        seed: str,
        *,
        device_uid: str | None = None,
        device_name: str | None = None,
        mac_address: str | None = None,
        ip_address: str | None = None,
    ) -> DeviceProfile:
        h = _stable_hex(f"{self.key}:{seed}")
        uid = device_uid or str(uuid.UUID(h[:32]))
        mac = mac_address or ":".join(["02", h[0:2], h[2:4], h[4:6], h[6:8], h[8:10]])
        ip = ip_address or f"10.{int(h[10:12], 16)}.{int(h[12:14], 16)}.{max(2, int(h[14:16], 16))}"
        suffix = h[:6]
        return DeviceProfile(
            client_type=self.client_type,
            device_uid=uid,
            device_name=device_name or f"{self.device_model}-{suffix}",
            company_code="ECloud",
            client_version=self.client_version,
            device_type=self.device_type,
            device_model=self.device_model,
            device_company=self.device_company,
            ip_address=ip,
            mac_address=mac,
            operating_system=self.operating_system,
            operating_version=self.operating_version,
            processor=self.processor,
            ram="8192",
            disk_used="0",
            disk_total="128000",
            device_system=self.device_system,
            client_profile=self.key,
        )

    def apply_to_device(self, device: DeviceProfile, *, preserve_identity: bool = True) -> DeviceProfile:
        """Apply protocol/HTTP identity fields without needlessly rotating IDs."""
        return replace(
            device,
            client_type=self.client_type,
            client_version=self.client_version,
            device_type=self.device_type,
            device_model=self.device_model,
            device_company=self.device_company,
            operating_system=self.operating_system,
            operating_version=self.operating_version,
            processor=self.processor,
            device_system=self.device_system,
            client_profile=self.key,
            device_uid=device.device_uid if preserve_identity else self.build_device(device.device_uid or "profile").device_uid,
            device_name=device.device_name if preserve_identity else f"{self.device_model}-{_stable_hex(device.device_uid)[:6]}",
            mac_address=device.mac_address if preserve_identity else self.build_device(device.device_uid or "profile").mac_address,
            ip_address=device.ip_address if preserve_identity else self.build_device(device.device_uid or "profile").ip_address,
        )

    def summary(self) -> dict[str, Any]:
        return {
            "profile": self.key,
            "displayName": self.display_name,
            "clientType": self.client_type,
            "clientVersion": self.client_version,
            "deviceType": self.device_type,
            "operatingSystem": self.operating_system,
            "operatingVersion": self.operating_version,
            "processor": self.processor,
            "commonCaps": [hex(x) for x in self.common_caps],
            "linkCaps": [hex(x) for x in self.link_caps],
            "agentCaps": [hex(x) for x in self.agent_caps_words],
            "featureCount": len(self.features),
            "features": sorted(self.features),
            "redirectFeatures": sorted(self.redirect_features),
            "supportsTouch": self.supports_touch,
            "supportsAndroidClipboard": self.supports_android_clipboard,
            "supportsWatchMode": self.supports_watch_mode,
        }


_CORE_FEATURES = frozenset(
    {
        "platform.login",
        "platform.session",
        "platform.desktop.discover",
        "desktop.cag",
        "desktop.main",
        "desktop.display",
        "desktop.input.mouse",
        "desktop.input.keyboard",
        "desktop.clipboard.text",
        "desktop.clipboard.image",
        "desktop.file.download",
        "desktop.file.upload",
        "desktop.audio.playback",
        "desktop.audio.record",
        "desktop.monitors",
        "desktop.display.tuning",
        "desktop.agent.heartbeat",
        "desktop.agent.telemetry",
        "desktop.launch.application",
        "desktop.lock",
    }
)


ANDROID_V358V2 = ClientProfile(
    key="android_v358v2",
    display_name="Android 客户端 V3.5.8.v2",
    client_type="mobile_android",
    client_version="V3.5.8.v2",
    device_type="mobile",
    device_model="M2011K2C",
    device_company="Xiaomi",
    operating_system="Android",
    operating_version="14",
    processor="arm64-v8a",
    device_system="Android_14",
    common_caps=(0x0B, 0x800, 0x2000),
    link_caps=(0x3E900,),
    agent_caps_words=(0x0A008037, 0x800),
    features=_CORE_FEATURES
    | frozenset(
        {
            "desktop.input.touch",
            "desktop.clipboard.android",
            "desktop.display.hardware_decode",
            "desktop.power.reboot",
            "desktop.power.shutdown",
            "platform.device.management",
            "platform.password.reset",
            "platform.notifications",
        }
    ),
    redirect_features=frozenset(
        {
            "redirect.usb",
            "redirect.disk",
            "redirect.camera",
            "redirect.printer",
            "redirect.serial",
            "redirect.parallel",
            "redirect.scanner",
            "redirect.smartcard",
            "redirect.network_disk",
        }
    ),
    supports_touch=True,
    supports_android_clipboard=True,
    supports_watch_mode=False,
)


UOS_X86_V376 = ClientProfile(
    key="uos_x86_v376",
    display_name="UOS x86 客户端 V3.7.6",
    client_type="linux_x86-64_ce",
    client_version="3.7.6",
    device_type="pc",
    device_model="UOS-PC",
    device_company="UnionTech",
    operating_system="UOS",
    operating_version="20",
    processor="x86_64",
    device_system="UOS_20",
    common_caps=(0x0B, 0x800, 0x2000),
    link_caps=(0x3E900,),
    agent_caps_words=(0x0A008037, 0x800),
    features=_CORE_FEATURES
    | frozenset(
        {
            "desktop.display.hardware_decode",
            "desktop.display.hdr",
            "desktop.watermark",
            "desktop.appv",
            "desktop.watch_mode",
            "desktop.shortcuts",
            "desktop.multi_desktop",
            "desktop.audio.3a",
            "desktop.audio.noise_reduction",
            "desktop.peripheral.management",
            "platform.device.management",
            "platform.password.reset",
            "platform.notifications",
            "platform.roaming",
        }
    ),
    redirect_features=frozenset(
        {
            "redirect.usb",
            "redirect.disk",
            "redirect.camera",
            "redirect.printer",
            "redirect.serial",
            "redirect.parallel",
            "redirect.scanner",
            "redirect.smartcard",
            "redirect.network_disk",
            "redirect.wireless",
        }
    ),
    supports_touch=False,
    supports_android_clipboard=False,
    supports_watch_mode=True,
)


PROFILES: dict[str, ClientProfile] = {
    "android": ANDROID_V358V2,
    "android_v358v2": ANDROID_V358V2,
    "uos": UOS_X86_V376,
    "uos_x86": UOS_X86_V376,
    "uos_x86_v376": UOS_X86_V376,
}


PROFILE_ALIASES = {
    "3.5.8": "android",
    "v3.5.8.v2": "android",
    "mobile": "android",
    "android": "android",
    "3.7.6": "uos",
    "v3.7.6": "uos",
    "uos": "uos",
    "linux": "uos",
    "desktop": "uos",
}


def resolve_profile(value: str | ClientProfile | None) -> ClientProfile:
    if isinstance(value, ClientProfile):
        return value
    key = str(value or "android").strip().lower()
    key = PROFILE_ALIASES.get(key, key)
    try:
        return PROFILES[key]
    except KeyError as exc:
        raise ValueError(f"未知客户端 profile: {value!r}；可选 android 或 uos") from exc


def profile_for_device(device: DeviceProfile) -> ClientProfile:
    requested = getattr(device, "client_profile", "") or ""
    if requested:
        try:
            return resolve_profile(requested)
        except ValueError:
            pass
    ct = (device.client_type or "").lower()
    if ct.startswith("linux_") or "kylin_" in ct:
        return UOS_X86_V376
    return ANDROID_V358V2


def list_profiles() -> Iterable[dict[str, Any]]:
    seen: set[str] = set()
    for profile in (ANDROID_V358V2, UOS_X86_V376):
        if profile.key in seen:
            continue
        seen.add(profile.key)
        yield profile.summary()
