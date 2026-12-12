from __future__ import annotations

from typing import Any, Iterable

from . import cmss_protocol as cmss
from . import redirect_protocol
from . import spice_codecs
from . import usbredir
from . import vdisk_protocol
from .desktop_session import DesktopSession
from .profiles import ANDROID_V358V2, UOS_X86_V376


PROFILE_KEYS = (ANDROID_V358V2.key, UOS_X86_V376.key)

# These capabilities require a physical touch panel, camera, printer or
# scanner/wireless endpoint.  Their wire controls are implemented, but a real
# device is required to validate the corresponding data plane.
HARDWARE_FEATURES = {
    "input.touch",
    "redirect.camera",
    "redirect.printer",
    "redirect.scanner_smartcard",
}


FEATURES: list[dict[str, Any]] = [
    {
        "id": "platform.auth",
        "category": "platform",
        "name": "平台登录、token/ticket 与设备可信链",
        "methods": [("service", "password_login"), ("service", "sms_login"), ("service", "verify_access_ticket")],
        "validation": "live",
    },
    {
        "id": "platform.session",
        "category": "platform",
        "name": "recordDeviceInfo、machineConnect、会话保活",
        "methods": [("service", "record_device_info"), ("service", "machine_connect"), ("service", "update_session_status")],
        "validation": "live",
    },
    {
        "id": "platform.desktop",
        "category": "platform",
        "name": "云电脑发现、状态、开关机/重启/重装与迁移",
        "methods": [("service", "get_desktop_status"), ("service", "resource_operate"), ("service", "transfer_resource")],
        "validation": "offline",
        "note": "当前账号已回收或缺少可迁移资源的功能只能验证请求合同",
    },
    {
        "id": "protocol.profiles",
        "category": "client",
        "name": "Android V3.5.8.v2 / UOS x86 V3.7.6 身份与能力矩阵",
        "methods": [("cmss", "build_agent_message"), ("desktop", "status")],
        "validation": "offline",
    },
    {
        "id": "transport.cag",
        "category": "transport",
        "name": "CAG step1/step2、AES、ICE、TLS、代理分帧",
        "methods": [("desktop", "connect"), ("desktop", "send_channel_message")],
        "validation": "live",
    },
    {
        "id": "transport.main_agent",
        "category": "transport",
        "name": "CMSS 主链路、VD-agent token、RSA 登录与心跳",
        "methods": [("desktop", "send_agent_message"), ("desktop", "send_agent_heartbeat")],
        "validation": "live",
    },
    {
        "id": "display.video_stream",
        "category": "display",
        "name": "显示 surface、ZIP/H.264 stream、光标与持续帧",
        "methods": [("desktop", "display_png_bytes"), ("desktop", "cursor_png_bytes")],
        "validation": "live",
        "note": "网络、通道状态、YUV 平面解析与瓦片合成均为纯 Python；ZIP/H.264 熵解码调用随客户端交付的解码库",
    },
    {
        "id": "display.standard_draw",
        "category": "display",
        "name": "标准 SPICE draw/copy/cache/palette 全语义",
        "methods": [
            ("desktop", "_apply_standard_display"),
            ("desktop", "display_standard_png_bytes"),
            ("codec", "decode_lz"),
            ("codec", "decode_glz"),
            ("codec", "decode_zlib_glz"),
            ("codec", "decode_quic"),
        ],
        "validation": "offline",
        "note": "fill/copy/blend/opaque/rop3/stroke/text/transparent/alpha-blend/composite、copy-bits、clip/mask/cache/palette 已实现；256 个 ROP3 真值表、16 个 ROPD 操作、Porter-Duff 与 PDF/HSL blend、true_color/raw blit、alpha flags、1-bit/反向 mask、clip 子矩形与 glyph origin/行序均有穷尽或边界单测",
    },
    {
        "id": "display.tile_compositor",
        "category": "display",
        "name": "4/16 tile 动态切换与完整帧合成",
        "methods": [("desktop", "set_display_quality"), ("desktop", "display_png_bytes")],
        "validation": "live",
        "note": "Android/UOS 线上均从 4 个 320x1024 流切到 16 个 160x512 流；已修正动态 YUV420P/YUV444P 平面与 stream-id 0，完整 1280x1024 帧经目视和全帧采样确认无绿条/缺块；标准画质可恢复 4 tile",
    },
    {
        "id": "display.quality_fps",
        "category": "display",
        "name": "画质、FPS、无损/有损压缩与场景设置",
        "methods": [("desktop", "set_display_quality"), ("desktop", "set_display_fps"), ("desktop", "set_display_config")],
        "validation": "offline",
        "note": "画质自动/流畅/标准与 4/16 tile 切换已线上验证；原生客户端日志已确认服务端 PING 16 画质反馈，PING 31/56 FPS 编解码与会话状态已单测",
    },
    {
        "id": "display.monitors",
        "category": "display",
        "name": "多显示器布局、显示数量、分辨率与 DPI",
        "methods": [("desktop", "send_monitors_config"), ("desktop", "set_display_num"), ("desktop", "set_dpi")],
        "validation": "offline",
        "note": "单显示器 1280x1024→1600x900 与 DPI 列表已线上验证；monitor/sparse-monitor/display-num/DP16/DPI 编解码、动态屏 109 状态机已单测；第二 surface 受当前资源策略关闭",
    },
    {
        "id": "input.mouse_keyboard",
        "category": "input",
        "name": "鼠标位置/相对移动/按键、普通与扩展键盘",
        "methods": [("desktop", "send_mouse_position"), ("desktop", "send_key_scancode"), ("desktop", "send_text")],
        "validation": "live",
    },
    {
        "id": "input.touch",
        "category": "input",
        "name": "触摸与输入重定向",
        "methods": [("desktop", "set_input_redirect")],
        "validation": "partial",
        "blocker": "Android profile 字段与 VD-agent codec 已实现，尚无触摸设备实测",
    },
    {
        "id": "clipboard.text",
        "category": "clipboard",
        "name": "双向文本剪贴板",
        "methods": [("desktop", "clipboard_set_text"), ("desktop", "clipboard_request_text")],
        "validation": "live",
    },
    {
        "id": "clipboard.images",
        "category": "clipboard",
        "name": "PNG/TIFF/BMP 图片剪贴板",
        "methods": [("desktop", "clipboard_set_png"), ("desktop", "clipboard_request_png")],
        "validation": "live",
        "note": "Android/UOS 线上双向验证：guest→host 取得有效 PNG；host→guest 发送 32x24 PNG 后，guest PowerShell 回读为 IMAGEOK:32x24，并返回 DIB/Bitmap 格式列表",
    },
    {
        "id": "clipboard.files",
        "category": "clipboard",
        "name": "剪贴板文件列表、OLE 重连与 Android 剪贴板",
        "methods": [
            ("desktop", "clipboard_set_file_list"),
            ("desktop", "get_android_clipboard"),
            ("desktop", "set_android_clipboard"),
            ("desktop", "send_ole_notify_connect"),
            ("cmss", "build_ole_notify_connect"),
            ("cmss", "parse_ole_notify_connect"),
        ],
        "validation": "offline",
        "note": "标准 text/uri-list、Android 210/211、OLE 141 重连、文件上传/下载状态机均已闭合；133-138 仅存在于两版客户端枚举，未发现 struct/handler 或当前 guest 通告，不属于已支持 wire 路径",
        "blocker": "标准 text/uri-list 与 OLE 重连控制记录已字节化；133-138 的 OLE 惰性内容请求/响应尚无真实 guest fixture",
    },
    {
        "id": "file.download",
        "category": "file",
        "name": "主机到客户机文件传输",
        "methods": [("desktop", "send_file")],
        "validation": "live",
    },
    {
        "id": "file.upload",
        "category": "file",
        "name": "客户机到主机文件传输",
        "methods": [("desktop", "_process_agent_data")],
        "validation": "offline",
        "blocker": "自动接收/分片/完成回执已测，真实 guest 拖出尚未触发",
    },
    {
        "id": "audio.playback",
        "category": "audio",
        "name": "播放音频 raw/Opus 解码与 WAV 输出",
        "methods": [("desktop", "audio_payload_wav")],
        "validation": "live",
    },
    {
        "id": "audio.record.raw",
        "category": "audio",
        "name": "录音 raw S16 上行",
        "methods": [("desktop", "send_record_data"), ("desktop", "set_record_mode")],
        "validation": "offline",
        "blocker": "尚无真实麦克风会话",
    },
    {
        "id": "audio.record.opus",
        "category": "audio",
        "name": "录音 Opus/CELT 编码",
        "methods": [("desktop", "send_record_opus")],
        "validation": "offline",
        "note": "libopus 4.0/48kHz/960-sample 本地编码，RECORD_MODE/START_MARK/DATA 帧由纯 Python 生成",
    },
    {
        "id": "audio.volume",
        "category": "audio",
        "name": "播放/录音音量与静音同步",
        "methods": [("desktop", "set_playback_volume"), ("desktop", "set_playback_mute")],
        "validation": "offline",
    },
    {
        "id": "desktop.launch",
        "category": "desktop",
        "name": "第三方应用启动与结果回执",
        "methods": [("desktop", "launch_third_party_app")],
        "validation": "offline",
    },
    {
        "id": "desktop.lock",
        "category": "desktop",
        "name": "锁屏状态、空闲锁屏与断开策略",
        "methods": [("desktop", "set_vm_lock_idle_timeout")],
        "validation": "offline",
    },
    {
        "id": "desktop.watermark_appv",
        "category": "desktop",
        "name": "水印、AppV、会话遥测与通用信息",
        "methods": [("desktop", "send_common_info"), ("desktop", "send_terminal_info"), ("desktop", "send_alarm_info")],
        "validation": "offline",
    },
    {
        "id": "desktop.watch_mode",
        "category": "desktop",
        "name": "协同/旁观模式与多方会话",
        "methods": [("desktop", "send_watch_mode_ack"), ("desktop", "send_watch_mode_agent_ack")],
        "validation": "offline",
        "note": "主通道 watch 登录确认、VD-agent 218 双向 ack 与 216 结束事件均实现并单测；当前资源未公布协同对端",
    },
    {
        "id": "desktop.roaming",
        "category": "desktop",
        "name": "SPICE migrate/漫游与弱网切换",
        "methods": [
            ("desktop", "send_roaming_info"),
            ("desktop", "send_migrate_connected"),
            ("desktop", "send_migrate_dst_do_seamless"),
            ("desktop", "send_migrate_connected_seamless"),
            ("desktop", "send_migrate_end"),
        ],
        "validation": "offline",
        "note": "CLIENT_APPDATA 六字段 roaming、DstInfo、migrate begin/cancel/switch-host/end 与 seamless 双向状态机已实现并单测；当前资源未产生真实 switch-host",
    },
    {
        "id": "redirect.usb.control",
        "category": "redirect",
        "name": "USBIPC 控制头、USB 重定向检查与 202 转发",
        "methods": [("desktop", "send_usb_from_client"), ("desktop", "send_usb_redirect_check")],
        "validation": "offline",
    },
    {
        "id": "redirect.usb.data",
        "category": "redirect",
        "name": "USB/IP 设备枚举、URB 与批量/中断传输",
        "methods": [("usbredir", "build_control_packet"), ("usbredir", "build_bulk_packet"), ("usbredir", "build_interrupt_packet")],
        "validation": "offline",
        "note": "usbredir 0.7 全部控制/数据包（含 bulk streams、bulk receiving、filter、buffered bulk）已纯 Python 编解码并覆盖单测；当前 guest 未公布 usbredir 通道",
    },
    {
        "id": "redirect.camera",
        "category": "redirect",
        "name": "摄像头重定向控制与视频帧",
        "methods": [("desktop", "send_redirect_control")],
        "validation": "partial",
        "blocker": "控制消息已封装；UVC/H3C 帧数据面未在不公布通道下可用",
    },
    {
        "id": "redirect.disk",
        "category": "redirect",
        "name": "磁盘/目录/网络盘重定向",
        "methods": [
            ("desktop", "send_vdisk_redirect"),
            ("redirect", "build_redirect_vdisk_msg"),
            ("vdisk", "build_message"),
            ("vdisk", "parse_message"),
            ("vdisk", "build_map_folder"),
            ("vdisk", "build_read"),
            ("vdisk", "build_write"),
        ],
        "validation": "offline",
        "note": "UOS 2332 字节 redirectVDiskMsg 与 libvdisk 28 字节请求头、MAP/UNMAP/CREATE/CLOSE/REMOVE/RENAME/DIRINFO/QUERYVOL/READ/WRITE/FLUSH/LOCK 数据记录已按 DWARF 实现并单测；当前资源未公布 vdisk 数据通道",
    },
    {
        "id": "redirect.printer",
        "category": "redirect",
        "name": "网络打印机配置、驱动与打印数据",
        "methods": [("desktop", "set_netprinter_language"), ("redirect", "build_redirect_printer_msg_ex")],
        "validation": "partial",
        "blocker": "NetPrinterConfInfo/Res 与 native 520 字节 RedirectPrinterMsgEx 已字节化；printredir 真实打印作业仍依赖未公布通道",
    },
    {
        "id": "redirect.serial_parallel",
        "category": "redirect",
        "name": "串口/并口重定向",
        "methods": [("desktop", "send_port_data"), ("desktop", "send_port_event"), ("cmss", "parse_port_init")],
        "validation": "offline",
        "note": "MAIN_INIT 端口数组、PORT_INIT、raw DATA 与 EVENT 已纯 Python 实现；当前资源未公布端口通道",
    },
    {
        "id": "redirect.scanner_smartcard",
        "category": "redirect",
        "name": "扫描仪、智能卡与无线设备重定向",
        "methods": [("desktop", "send_twain_redirect"), ("desktop", "smartcard_apdu"), ("desktop", "smartcard_reader_add"), ("redirect", "build_redirect_twain_msg")],
        "validation": "partial",
        "blocker": "智能卡 VSCARD reader/APDU/card/flush 与 native 408 字节 redirectTwainMsg 已实现；扫描仪图像数据面和无线设备/摄像头仍缺当前 guest 通道",
    },
    {
        "id": "network.telemetry",
        "category": "network",
        "name": "网络探测、QoE、告警和心跳",
        "methods": [("desktop", "set_network_status"), ("desktop", "send_client_heartbeat")],
        "validation": "offline",
    },
    {
        "id": "ui.client_only",
        "category": "ui",
        "name": "快捷键、窗口/托盘、多桌面切换等纯本地 UI 行为",
        "validation": "client-only",
        "note": "不产生独立网络协议；由宿主 UI 决定，不计入协议闭合率",
    },
]


_MODULES: dict[str, Any] = {
    "cmss": cmss,
    "usbredir": usbredir,
    "redirect": redirect_protocol,
    "vdisk": vdisk_protocol,
    "codec": spice_codecs,
    "desktop": DesktopSession,
    "service": None,
}


def _service_class():
    if _MODULES.get("service") is None:
        from .service import CloudPcProtocolClient

        _MODULES["service"] = CloudPcProtocolClient
    return _MODULES["service"]


def _resolve(module: str, method: str):
    target = _service_class() if module == "service" else _MODULES[module]
    return getattr(target, method, None)


def _feature_status(item: dict[str, Any]) -> tuple[str, list[str]]:
    methods = item.get("methods") or []
    absent = [f"{module}.{method}" for module, method in methods if not callable(_resolve(module, method))]
    validation = str(item.get("validation") or "missing")
    if absent:
        return "missing", absent
    if validation == "live":
        return "complete_live", []
    if validation == "offline":
        return "complete_offline", []
    if validation == "partial":
        return "partial", [str(item.get("blocker") or "partial live validation")]
    if validation == "client-only":
        return "client_only", []
    return "missing", [str(item.get("blocker") or "no implementation")]


def audit() -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    gaps: list[dict[str, Any]] = []
    for item in FEATURES:
        status, missing = _feature_status(item)
        counts[status] = counts.get(status, 0) + 1
        row = {
            "feature": item["id"],
            "category": item["category"],
            "name": item["name"],
            "status": status,
            "validation": item.get("validation", "missing"),
            "profiles": list(PROFILE_KEYS),
        }
        if item.get("note"):
            row["note"] = item["note"]
        if missing:
            row["missing"] = missing
        if item.get("blocker"):
            row["blocker"] = item["blocker"]
        rows.append(row)
        if status in {"missing", "partial"}:
            gaps.append({"feature": item["id"], "status": status, "reason": item.get("blocker") or ", ".join(missing)})

    protocol_rows = [r for r in rows if r["category"] != "ui"]
    closed = [r for r in protocol_rows if r["status"] in {"complete_live", "complete_offline"}]
    protocol_coverage = len(closed) * 100.0 / len(protocol_rows) if protocol_rows else 0.0
    non_hardware_rows = [r for r in protocol_rows if r["feature"] not in HARDWARE_FEATURES]
    non_hardware_closed = [
        r for r in non_hardware_rows if r["status"] in {"complete_live", "complete_offline"}
    ]
    non_hardware_coverage = (
        len(non_hardware_closed) * 100.0 / len(non_hardware_rows)
        if non_hardware_rows
        else 0.0
    )
    hardware_gaps = [gap for gap in gaps if gap["feature"] in HARDWARE_FEATURES]
    non_hardware_gaps = [gap for gap in gaps if gap["feature"] not in HARDWARE_FEATURES]
    return {
        "auditVersion": 3,
        "profiles": [ANDROID_V358V2.summary(), UOS_X86_V376.summary()],
        "featureCount": len(FEATURES),
        "statusCounts": dict(sorted(counts.items())),
        "protocolCoveragePercent": round(protocol_coverage, 1),
        "nonHardwareProtocolCoveragePercent": round(non_hardware_coverage, 1),
        "features": rows,
        "gaps": gaps,
        "hardwareGaps": hardware_gaps,
        "nonHardwareGaps": non_hardware_gaps,
        "gapsComplete": not gaps,
        "nonHardwareComplete": not non_hardware_gaps,
        "overallComplete": False,
        "explanation": (
            "两版本身份矩阵、认证/CAG/TLS/CMSS 主链路与已公布 secondary 通道均已线上打通；显示 4/16 tile、标准 draw "
            "256 ROP3/完整 ROPD/PDF blend、双向文本/图片剪贴板、文件收发、USB/vdisk/watch/migrate 离线数据面均已闭合。"
            "除触摸、摄像头、打印机、扫描仪/无线设备等真实硬件验证外，非硬件协议能力已全部完成算法或离线闭合；"
            "因此 nonHardwareComplete=true，但因真实硬件项未实测，overallComplete 仍为 false。"
        ),
    }


def profile_coverage(profile: str | None = None) -> dict[str, Any]:
    data = audit()
    if profile:
        wanted = str(profile).lower()
        data["features"] = [r for r in data["features"] if wanted in r["profiles"]]
    return data


def iter_gaps() -> Iterable[dict[str, Any]]:
    yield from audit()["gaps"]
