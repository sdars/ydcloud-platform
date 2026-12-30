from __future__ import annotations

import argparse
from dataclasses import replace
import getpass
import json
import os
import time
from pathlib import Path
from typing import Any

from .builders import connect_item, normalize_code_type, normalize_machine_operate, password_login_payload, send_verify_sms_payload, sms_login_payload
from .config_store import ConfigStore
from .csap import extract_csap_targets, fetch_connect_str
from .env_config import default_reverse_asm_path, extract_env_from_asm, load_env, save_env
from .models import AccountConfig
from .offline_transport import DryRunTransport
from .real_transport import CemHttpTransport
from .redaction import redact
from .scheduler import CloudPcRunner
from .service import (AuthenticationRequired, CloudPcProtocolClient, ProtocolError, acknowledged, check_desktop_ready,
                      is_ok, require_authorized, selected_machine)
from .coverage import audit as protocol_audit
from .desktop_session import (
    DesktopSession,
    desktop_session_status,
    extract_session_params_from_csap_result,
    stop_desktop_session,
)
from .profiles import list_profiles, resolve_profile

DEFAULT_LOG_DIR = "tmp/测试记录/2026-07-07/协议登录"


def print_json(obj: Any) -> None:
    print(json.dumps(redact(obj), ensure_ascii=False, indent=2))


def load_bundle(args):
    store = ConfigStore(args.root)
    cfg = store.load_account(args.account_id)
    dev = store.load_or_create_device(args.account_id)
    state = store.load_state(args.account_id)
    return store, cfg, dev, state


def resolve_password(store: ConfigStore, account_id: str, args) -> str:
    if getattr(args, "password", None):
        return args.password
    env_name = getattr(args, "password_env", None)
    if env_name and os.getenv(env_name):
        return os.environ[env_name]
    stored = store.load_account_secret(account_id, "password")
    if stored:
        return stored
    if os.isatty(0):
        return getpass.getpass("密码（不回显）：")
    raise SystemExit("缺少密码：使用 --password-env 指向环境变量，或先 set-password")


def make_real_client(args, cfg, dev, state) -> CloudPcProtocolClient:
    env = load_env(args.root, project_root=Path.cwd())
    tr = CemHttpTransport(
        env,
        log_dir=getattr(args, "log_dir", DEFAULT_LOG_DIR),
        timeout=getattr(args, "timeout", 20.0),
        retries=getattr(args, "retries", 2),
    )
    return CloudPcProtocolClient(tr, cfg, dev, state)


def _require_saved_session(client: CloudPcProtocolClient, store: ConfigStore, account_id: str) -> None:
    if client.state.access_token:
        return
    try:
        client.require_session()
    finally:
        # Persist rotation or denial before the next network or desktop step.
        store.save_state(account_id, client.state)


def fetch_csap_for_account(client: CloudPcProtocolClient, cfg: AccountConfig, args):
    device_info = client.get_device_info()
    check_desktop_ready(device_info, cfg.machine_id)
    targets = [t for t in extract_csap_targets(device_info) if t.machine_id == str(cfg.machine_id)]
    if not targets:
        raise SystemExit("未从 getDeviceInfo/customLoginParams 发现可用 CAG/CSAP 目标")
    index = getattr(args, "cag_index", 0)
    if index < 0 or index >= len(targets):
        raise SystemExit(f"--cag-index 超出范围：0..{len(targets)-1}")
    target = targets[index]
    csap_host = str(getattr(args, "csap_cag_host", "") or "")
    csap_port = int(getattr(args, "csap_cag_port", 0) or 0)
    if csap_host or csap_port:
        target = replace(
            target,
            cag_addr=csap_host or target.cag_addr,
            cag_port=csap_port or target.cag_port,
        )
    return fetch_connect_str(
        target,
        log_dir=getattr(args, "log_dir", "tmp/测试记录/2026-07-07/csap"),
        timeout=getattr(args, "timeout", 20.0),
        retries=getattr(args, "retries", 1),
    )

def main() -> None:
    ap = argparse.ArgumentParser(description="移动云电脑协议化客户端（逆向实现）")
    ap.add_argument("--root", default="protocol_client/runtime", help="配置/状态目录")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_profiles = sub.add_parser("profiles", help="列出 Android V3.5.8.v2 / UOS x86 V3.7.6 能力矩阵")
    p_profiles.add_argument("--json", action="store_true", default=True)

    p_coverage = sub.add_parser("coverage", help="检查两版本纯协议功能覆盖与未闭合项")
    p_coverage.add_argument("--profile", default=None, help="android 或 uos；省略则审计两个版本")
    p_coverage.add_argument("--gaps-only", action="store_true")

    p_apply_profile = sub.add_parser("apply-profile", help="把指定客户端版本的身份字段应用到账号设备配置")
    p_apply_profile.add_argument("account_id")
    p_apply_profile.add_argument("profile")
    p_apply_profile.add_argument("--new-device", action="store_true", help="轮换 deviceUid/MAC/IP，而不保留现有设备身份")

    p_dstatus = sub.add_parser("desktop-status", help="读取当前桌面 holder 的纯协议状态")
    p_dstatus.add_argument("account_id")

    p_dstop = sub.add_parser("desktop-stop", help="停止当前桌面 holder")
    p_dstop.add_argument("account_id")

    p_dprobe = sub.add_parser("desktop-probe", help="单实例纯协议探测：CAG/TLS/主链路/显示/画质/多屏/音频")
    p_dprobe.add_argument("account_id")
    p_dprobe.add_argument("--profile", choices=["android", "uos"], default=None)
    p_dprobe.add_argument("--cag-index", type=int, default=0)
    p_dprobe.add_argument(
        "--csap-cag-host",
        default="",
        help="仅覆盖 CSAP HTTPS 连接地址（保留 --cag-index 的 CAG 身份）",
    )
    p_dprobe.add_argument(
        "--csap-cag-port",
        type=int,
        default=0,
        help="仅覆盖 CSAP HTTPS 连接端口",
    )
    p_dprobe.add_argument(
        "--data-cag-host",
        default="",
        help="仅覆盖 CAG/SPICE 数据面地址（CSAP 仍使用 --cag-index 对应目标）",
    )
    p_dprobe.add_argument(
        "--data-cag-port",
        type=int,
        default=0,
        help="仅覆盖 CAG/SPICE 数据面端口",
    )
    p_dprobe.add_argument("--timeout", type=float, default=20.0)
    p_dprobe.add_argument("--wait", type=float, default=8.0)
    p_dprobe.add_argument("--actions", default="status,display,quality,fps,volume,monitors,dpi")
    p_dprobe.add_argument("--screenshot", default="")
    p_dprobe.add_argument("--log-dir", default="tmp/测试记录/2026-12-09/desktop_probe")
    p_dprobe.add_argument("--retries", type=int, default=0)

    p_env = sub.add_parser("init-env-from-reverse", help="从 blutter asm 提取 CEM 环境常量到 runtime/secrets")
    p_env.add_argument("--asm", default=None)
    p_env.add_argument("--project-root", default=".")

    p_init = sub.add_parser("init-account")
    p_init.add_argument("account_id")
    p_init.add_argument("username")
    p_init.add_argument("--mode", default="periodic", choices=["periodic", "persistent"])
    p_init.add_argument("--interval", type=int, default=30)
    p_init.add_argument("--machine-id")
    p_init.add_argument("--machine-name")
    p_init.add_argument("--instance-id")
    p_init.add_argument("--resource-pool-uid")

    p_secret = sub.add_parser("set-password")
    p_secret.add_argument("account_id")
    p_secret.add_argument("--password")
    p_secret.add_argument("--password-env")

    p_select = sub.add_parser("select-machine")
    p_select.add_argument("account_id")
    p_select.add_argument("--machine-id")
    p_select.add_argument("--machine-name")
    p_select.add_argument("--instance-id")
    p_select.add_argument("--resource-pool-uid")

    p_pwd = sub.add_parser("password-login")
    p_pwd.add_argument("account_id")
    p_pwd.add_argument("--password")
    p_pwd.add_argument("--password-env")
    p_pwd.add_argument("--log-dir", default=DEFAULT_LOG_DIR)
    p_pwd.add_argument("--timeout", type=float, default=20.0)
    p_pwd.add_argument("--retries", type=int, default=2)

    p_send = sub.add_parser("send-sms")
    p_send.add_argument("account_id")
    p_send.add_argument("--code-type", default="login")
    p_send.add_argument("--mobile")
    p_send.add_argument("--log-dir", default=DEFAULT_LOG_DIR)
    p_send.add_argument("--timeout", type=float, default=20.0)
    p_send.add_argument("--retries", type=int, default=2)

    p_sms = sub.add_parser("sms-login")
    p_sms.add_argument("account_id")
    p_sms.add_argument("--code", required=True)
    p_sms.add_argument("--mobile")
    p_sms.add_argument("--log-dir", default=DEFAULT_LOG_DIR)
    p_sms.add_argument("--timeout", type=float, default=20.0)
    p_sms.add_argument("--retries", type=int, default=2)

    p_2fa = sub.add_parser("two-factor")
    p_2fa.add_argument("account_id")
    p_2fa.add_argument("--code", required=True)
    p_2fa.add_argument("--mobile")
    p_2fa.add_argument("--password")
    p_2fa.add_argument("--password-env")
    p_2fa.add_argument("--log-dir", default=DEFAULT_LOG_DIR)
    p_2fa.add_argument("--timeout", type=float, default=20.0)
    p_2fa.add_argument("--retries", type=int, default=2)

    p_trust = sub.add_parser("trust-device")
    p_trust.add_argument("account_id")
    p_trust.add_argument("--code", required=True)
    p_trust.add_argument("--mobile")
    p_trust.add_argument("--log-dir", default=DEFAULT_LOG_DIR)
    p_trust.add_argument("--timeout", type=float, default=20.0)
    p_trust.add_argument("--retries", type=int, default=2)

    p_ticket = sub.add_parser("verify-ticket")
    p_ticket.add_argument("account_id")
    p_ticket.add_argument("--log-dir", default=DEFAULT_LOG_DIR)
    p_ticket.add_argument("--timeout", type=float, default=20.0)
    p_ticket.add_argument("--retries", type=int, default=2)

    p_devices = sub.add_parser("trust-devices", help="读取 CEM 可信设备列表并标记当前设备")
    p_devices.add_argument("account_id")
    p_devices.add_argument("--log-dir", default=DEFAULT_LOG_DIR)
    p_devices.add_argument("--timeout", type=float, default=20.0)
    p_devices.add_argument("--retries", type=int, default=2)

    p_device_delete = sub.add_parser("trust-device-delete", help="删除一个可信设备，当前设备默认受保护")
    p_device_delete.add_argument("account_id")
    p_device_delete.add_argument("--device-uid", required=True)
    p_device_delete.add_argument("--allow-current", action="store_true")
    p_device_delete.add_argument("--log-dir", default=DEFAULT_LOG_DIR)
    p_device_delete.add_argument("--timeout", type=float, default=20.0)
    p_device_delete.add_argument("--retries", type=int, default=2)

    p_disc = sub.add_parser("discover-machines")
    p_disc.add_argument("account_id")
    p_disc.add_argument("--log-dir", default="tmp/测试记录/2026-07-07/协议机器列表")
    p_disc.add_argument("--timeout", type=float, default=20.0)
    p_disc.add_argument("--retries", type=int, default=2)
    p_disc.add_argument("--save-first", action="store_true", help="将发现到的第一台云电脑写入账号配置")

    p_operate = sub.add_parser("operate-machine", help="调用 resource/operate；支持 shutdown/available/restart/reload/connect/checkDetail/practicalFunction 及中文别名")
    p_operate.add_argument("account_id")
    p_operate.add_argument("--operate", required=True, help="操作：关机/开机/重启/重装/连接/详情/实用功能等")
    p_operate.add_argument("--sdk-version", default="3.5.4")
    p_operate.add_argument("--log-dir", default="tmp/测试记录/2026-07-07/协议机器操作")
    p_operate.add_argument("--timeout", type=float, default=20.0)
    p_operate.add_argument("--retries", type=int, default=2)

    p_check_pw = sub.add_parser("check-password", help="敏感操作前二次密码认证（重装等流程使用）")
    p_check_pw.add_argument("account_id")
    p_check_pw.add_argument("--password")
    p_check_pw.add_argument("--password-env")
    p_check_pw.add_argument("--log-dir", default="tmp/测试记录/2026-07-07/checkUserPassword")
    p_check_pw.add_argument("--timeout", type=float, default=20.0)
    p_check_pw.add_argument("--retries", type=int, default=2)

    p_check_code = sub.add_parser("check-verification-code", help="敏感操作前二次短信认证；code-type 可用 reload/transfer")
    p_check_code.add_argument("account_id")
    p_check_code.add_argument("--code", required=True)
    p_check_code.add_argument("--code-type", default="reload")
    p_check_code.add_argument("--mobile")
    p_check_code.add_argument("--log-dir", default="tmp/测试记录/2026-07-07/checkVerificationCode")
    p_check_code.add_argument("--timeout", type=float, default=20.0)
    p_check_code.add_argument("--retries", type=int, default=2)

    p_reload_pw = sub.add_parser("reload-auth-password", help="重装流程：密码二次认证（不执行重装）")
    p_reload_pw.add_argument("account_id")
    p_reload_pw.add_argument("--password")
    p_reload_pw.add_argument("--password-env")
    p_reload_pw.add_argument("--log-dir", default="tmp/测试记录/2026-07-07/reloadAuthPassword")
    p_reload_pw.add_argument("--timeout", type=float, default=20.0)
    p_reload_pw.add_argument("--retries", type=int, default=2)

    p_reload_sms = sub.add_parser("reload-auth-sms", help="重装流程：短信二次认证（不执行重装）")
    p_reload_sms.add_argument("account_id")
    p_reload_sms.add_argument("--code", required=True)
    p_reload_sms.add_argument("--mobile")
    p_reload_sms.add_argument("--log-dir", default="tmp/测试记录/2026-07-07/reloadAuthSms")
    p_reload_sms.add_argument("--timeout", type=float, default=20.0)
    p_reload_sms.add_argument("--retries", type=int, default=2)

    p_transfer_check = sub.add_parser("transfer-check", help="漫游迁移：检查当前云电脑是否可迁移")
    p_transfer_check.add_argument("account_id")
    p_transfer_check.add_argument("--instance-id")
    p_transfer_check.add_argument("--log-dir", default="tmp/测试记录/2026-07-07/transferCheck")
    p_transfer_check.add_argument("--timeout", type=float, default=20.0)
    p_transfer_check.add_argument("--retries", type=int, default=2)

    p_transfer_pools = sub.add_parser("transfer-pools", help="漫游迁移：获取可迁移资源池/地域列表")
    p_transfer_pools.add_argument("account_id")
    p_transfer_pools.add_argument("--instance-id")
    p_transfer_pools.add_argument("--log-dir", default="tmp/测试记录/2026-07-07/transferPools")
    p_transfer_pools.add_argument("--timeout", type=float, default=20.0)
    p_transfer_pools.add_argument("--retries", type=int, default=2)

    p_transfer_sms = sub.add_parser("transfer-auth-sms", help="漫游迁移：短信二次认证（不执行迁移）")
    p_transfer_sms.add_argument("account_id")
    p_transfer_sms.add_argument("--code", required=True)
    p_transfer_sms.add_argument("--mobile")
    p_transfer_sms.add_argument("--log-dir", default="tmp/测试记录/2026-07-07/transferAuthSms")
    p_transfer_sms.add_argument("--timeout", type=float, default=20.0)
    p_transfer_sms.add_argument("--retries", type=int, default=2)

    p_transfer = sub.add_parser("transfer-resource", help="漫游迁移：执行迁移到指定 region")
    p_transfer.add_argument("account_id")
    p_transfer.add_argument("--region", required=True)
    p_transfer.add_argument("--instance-id")
    p_transfer.add_argument("--log-dir", default="tmp/测试记录/2026-07-07/transferResource")
    p_transfer.add_argument("--timeout", type=float, default=20.0)
    p_transfer.add_argument("--retries", type=int, default=2)

    p_shutdown_time = sub.add_parser("set-shutdown-time", help="设置定时关机时间戳")
    p_shutdown_time.add_argument("account_id")
    p_shutdown_time.add_argument("--shutdown-time", type=int, required=True, help="服务端使用的时间戳，按 APK 原样传入")
    p_shutdown_time.add_argument("--instance-id")
    p_shutdown_time.add_argument("--log-dir", default="tmp/测试记录/2026-07-07/setShutdownTime")
    p_shutdown_time.add_argument("--timeout", type=float, default=20.0)
    p_shutdown_time.add_argument("--retries", type=int, default=2)


    p_csap = sub.add_parser("csap-connect-str", help="经 CAG/CSAP 获取并解密 native connectStr")
    p_csap.add_argument("account_id")
    p_csap.add_argument("--cag-index", type=int, default=0)
    p_csap.add_argument("--log-dir", default="tmp/测试记录/2026-07-07/csap")
    p_csap.add_argument("--timeout", type=float, default=20.0)
    p_csap.add_argument("--retries", type=int, default=1)


    p_record = sub.add_parser("record-device-info", help="按 APK recordDeviceInfo 上报终端信息并保存服务端 loginUid")
    p_record.add_argument("account_id")
    p_record.add_argument("--log-dir", default="tmp/测试记录/2026-07-07/recordDeviceInfo")
    p_record.add_argument("--timeout", type=float, default=20.0)
    p_record.add_argument("--retries", type=int, default=2)

    p_status = sub.add_parser("update-session-status", help="按 APK updateSessionStatus 上报登录/连接状态")
    p_status.add_argument("account_id")
    p_status.add_argument("--login-status", default="1", choices=["0", "1", "3", ""])
    p_status.add_argument("--connect-id")
    p_status.add_argument("--connect-status", default="true", choices=["true", "false", "1", "0", ""])
    p_status.add_argument("--log-dir", default="tmp/测试记录/2026-07-07/updateSessionStatus")
    p_status.add_argument("--timeout", type=float, default=20.0)
    p_status.add_argument("--retries", type=int, default=2)

    p_mconn = sub.add_parser("machine-connect", help="单独调用 machineConnect，用于协议验证")
    p_mconn.add_argument("account_id")
    p_mconn.add_argument("--status", default="success", choices=["success", "fail", ""])
    p_mconn.add_argument("--log-dir", default="tmp/测试记录/2026-07-07/machineConnect")
    p_mconn.add_argument("--timeout", type=float, default=20.0)
    p_mconn.add_argument("--retries", type=int, default=2)

    p_run_real = sub.add_parser("run")
    p_run_real.add_argument("account_id")
    p_run_real.add_argument("--loops", type=int, default=1, help="循环次数；0 表示一直运行")
    p_run_real.add_argument("--log-dir", default="tmp/测试记录/2026-07-07/协议连接")
    p_run_real.add_argument("--timeout", type=float, default=20.0)
    p_run_real.add_argument("--retries", type=int, default=2)

    p_ensure = sub.add_parser("ensure-connected", help="纯协议确保连接在线：等待可用、CSAP/guest 参数、machineConnect、保活；不依赖 ADB/App UI")
    p_ensure.add_argument("account_id")
    p_ensure.add_argument("--cag-index", type=int, default=0)
    p_ensure.add_argument("--max-wait", type=int, default=180, help="等待重启/开机恢复的最长秒数")
    p_ensure.add_argument("--poll-interval", type=int, default=10)
    p_ensure.add_argument("--log-dir", default="tmp/测试记录/2026-07-08/ensure_connected")
    p_ensure.add_argument("--timeout", type=float, default=20.0)
    p_ensure.add_argument("--retries", type=int, default=2)

    # 离线/构造命令保留，便于回归测试。
    p_dpwd = sub.add_parser("dry-password-login")
    p_dpwd.add_argument("account_id")
    p_dpwd.add_argument("--password", required=True)

    p_dsms = sub.add_parser("dry-sms-login")
    p_dsms.add_argument("account_id")
    p_dsms.add_argument("--code", required=True)

    p_dsend = sub.add_parser("dry-send-sms")
    p_dsend.add_argument("account_id")
    p_dsend.add_argument("--code-type", default="login")

    p_drun = sub.add_parser("dry-runner")
    p_drun.add_argument("account_id")
    p_drun.add_argument("--loops", type=int, default=1)
    p_drun.add_argument("--out", default="tmp/测试记录/2026-07-07/协议客户端/dryrun")

    args = ap.parse_args()
    store = ConfigStore(args.root)

    if args.cmd == "profiles":
        print_json({"profiles": list(list_profiles())})
        return

    if args.cmd == "coverage":
        report = protocol_audit()
        if getattr(args, "profile", None):
            wanted = resolve_profile(args.profile).key
            report["features"] = [f for f in report["features"] if wanted in f.get("profiles", [])]
            report["gaps"] = [g for g in report["gaps"] if any(f["feature"] == g["feature"] for f in report["features"])]
        if getattr(args, "gaps_only", False):
            print_json({"features": [], "gaps": report["gaps"], "statusCounts": report["statusCounts"], "overallComplete": report["overallComplete"]})
        else:
            print_json(report)
        return

    if args.cmd == "apply-profile":
        profile = resolve_profile(args.profile)
        dev = store.load_or_create_device(args.account_id)
        updated = profile.apply_to_device(dev, preserve_identity=not args.new_device)
        store.save_device(args.account_id, updated)
        print_json({"accountId": args.account_id, "profile": profile.summary(), "device": updated.to_json()})
        return

    if args.cmd == "desktop-status":
        print_json(desktop_session_status(args.account_id))
        return

    if args.cmd == "desktop-stop":
        print_json(stop_desktop_session(args.account_id))
        return

    if args.cmd == "init-env-from-reverse":
        asm = Path(args.asm) if args.asm else default_reverse_asm_path(args.project_root)
        env = extract_env_from_asm(asm)
        p = save_env(env, args.root)
        print_json({"saved": str(p), "baseUrl": env.base_url, "doubleStream": {"host": env.double_stream_host, "port": env.double_stream_port}, "keys": "已保存，不回显"})
        return

    if args.cmd == "init-account":
        cfg = AccountConfig(
            account_id=args.account_id,
            username=args.username,
            mode=args.mode,
            interval_seconds=args.interval,
            machine_id=args.machine_id,
            machine_name=args.machine_name,
            instance_id=args.instance_id,
            resource_pool_uid=args.resource_pool_uid,
        )
        store.save_account(cfg)
        dev = store.load_or_create_device(args.account_id)
        store.load_state(args.account_id)
        print_json({"account": cfg.__dict__, "device": dev.to_json()})
        return

    if args.cmd == "set-password":
        pw = args.password or (os.environ.get(args.password_env) if args.password_env else None)
        if not pw:
            if os.isatty(0):
                pw = getpass.getpass("密码（不回显）：")
            else:
                raise SystemExit("缺少密码：使用 --password-env 或交互输入")
        store.save_account_secret(args.account_id, "password", pw)
        print_json({"accountId": args.account_id, "password": "已设置"})
        return

    if args.cmd == "select-machine":
        cfg = store.load_account(args.account_id)
        for k in ("machine_id", "machine_name", "instance_id", "resource_pool_uid"):
            v = getattr(args, k)
            if v is not None:
                setattr(cfg, k, v)
        store.save_account(cfg)
        print_json({"account": cfg.__dict__})
        return

    cfg = store.load_account(args.account_id)
    dev = store.load_or_create_device(args.account_id)
    state = store.load_state(args.account_id)

    if args.cmd == "desktop-probe":
        profile = resolve_profile(args.profile or getattr(dev, "client_profile", "android") or "android")
        probe_dev = profile.apply_to_device(dev, preserve_identity=True)
        env = load_env(args.root, project_root=Path.cwd())
        tr = CemHttpTransport(
            env,
            log_dir=args.log_dir,
            timeout=args.timeout,
            retries=0,
        )
        client = CloudPcProtocolClient(tr, cfg, probe_dev, state)
        try:
            _require_saved_session(client, store, args.account_id)
        except (AuthenticationRequired, ProtocolError, OSError):
            print_json({"ok": False, "profile": profile.summary(), "stage": "login",
                        "result": client.ticket_result or "unconfirmed"})
            return
        try:
            csap = fetch_csap_for_account(client, cfg, args)
            params = extract_session_params_from_csap_result(csap)
        except Exception as exc:
            print_json({"ok": False, "profile": profile.summary(), "stage": "csap", "message": str(exc)})
            return
        if args.data_cag_host:
            params["ag_ip"] = args.data_cag_host
        if args.data_cag_port:
            params["ag_port"] = int(args.data_cag_port)
        params["mobile"] = state.mobile or cfg.username
        try:
            sess = DesktopSession(profile_name=profile.key, **params)
        except Exception as exc:
            print_json({"ok": False, "profile": profile.summary(), "stage": "session-init", "message": str(exc)})
            return
        actions = [x.strip().lower() for x in str(args.actions or "").split(",") if x.strip()]
        action_results: dict[str, Any] = {}
        connect_result: dict[str, Any] = {}
        screenshot_path = ""
        try:
            connect_result = sess.connect(timeout=max(5.0, float(args.timeout)))
            deadline = time.time() + max(0.0, float(args.wait))
            while time.time() < deadline and not sess.display_video_packets and sess.connected:
                time.sleep(0.25)
            for action in actions:
                if action in {"status", "all"}:
                    action_results["status"] = sess.status()
                elif action == "display":
                    png = sess.display_png_bytes()
                    action_results["display"] = {
                        "ok": bool(png),
                        "frames": sess.display_frames,
                        "streams": len(sess.display_streams),
                        "pngBytes": len(png or b""),
                        "cursorBytes": len(sess.cursor_png_bytes() or b""),
                    }
                    if png and args.screenshot:
                        path = Path(args.screenshot).expanduser()
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_bytes(png)
                        try:
                            path.chmod(0o600)
                        except OSError:
                            pass
                        screenshot_path = str(path)
                elif action == "quality":
                    action_results["quality"] = sess.set_display_quality("标准")
                elif action == "fps":
                    action_results["fps"] = sess.set_display_fps(30)
                elif action == "volume":
                    action_results["volume"] = sess.set_playback_volume(0x8000)
                elif action == "mute":
                    action_results["mute"] = sess.set_playback_mute(True)
                elif action == "monitors":
                    monitors = list(sess.server_monitors or [])
                    if not monitors:
                        monitors = [
                            {
                                "width": int(sess.display_width or 1280),
                                "height": int(sess.display_height or 1024),
                                "depth": int(sess.display_bits or 32),
                                "x": 0,
                                "y": 0,
                            }
                        ]
                    action_results["monitors"] = {
                        "sent": sess.send_monitors_config(monitors),
                        "count": len(monitors),
                    }
                elif action == "dpi":
                    action_results["dpi"] = sess.request_dpi_list()
                elif action == "clipboard":
                    action_results["clipboard"] = sess.clipboard_request_text()
                elif action == "heartbeat":
                    action_results["heartbeat"] = sess.send_agent_heartbeat()
                elif action == "record-mode":
                    action_results["recordMode"] = sess.set_record_mode(1)
                elif action == "terminal":
                    action_results["terminal"] = sess.send_terminal_info({"client": profile.key, "version": profile.client_version})
                elif action == "hdr":
                    action_results["hdr"] = sess.set_hdr_enabled(True)
                elif action == "refresh":
                    action_results["refresh"] = sess.set_screen_refresh_rate(60)
            time.sleep(0.5)
            final_status = sess.status()
        except Exception as exc:
            connect_result.setdefault("ok", False)
            connect_result.setdefault("message", f"desktop probe failed: {exc}")
            action_results["error"] = str(exc)
            final_status = sess.status()
        finally:
            sess.close()
        print_json(
            {
                "ok": bool(connect_result.get("ok")),
                "profile": profile.summary(),
                "stage": "desktop",
                "connect": {
                    k: connect_result.get(k)
                    for k in ("ok", "message", "step2_reply", "tls", "tls_error", "ice_sent", "ticket_sent")
                },
                "actions": action_results,
                "finalStatus": final_status,
                "screenshot": screenshot_path,
            }
        )
        return

    if args.cmd == "password-login":
        client = make_real_client(args, cfg, dev, state)
        result = client.password_login(resolve_password(store, args.account_id, args))
        store.save_state(args.account_id, state)
        print_json({"ok": result.ok, "needSms": result.need_sms, "needTrust": result.need_trust, "message": result.message, "state": state.to_json()})
    elif args.cmd == "send-sms":
        client = make_real_client(args, cfg, dev, state)
        resp = client.send_sms(args.code_type, args.mobile)
        store.save_state(args.account_id, state)
        print_json({"sent": True, "response": resp})
    elif args.cmd == "sms-login":
        client = make_real_client(args, cfg, dev, state)
        result = client.sms_login(args.code, args.mobile)
        store.save_state(args.account_id, state)
        print_json({"ok": result.ok, "message": result.message, "state": state.to_json()})
    elif args.cmd == "two-factor":
        client = make_real_client(args, cfg, dev, state)
        result = client.verify_two_factor_sms(args.code, resolve_password(store, args.account_id, args), args.mobile)
        store.save_state(args.account_id, state)
        print_json({"ok": result.ok, "message": result.message, "state": state.to_json()})
    elif args.cmd == "trust-device":
        client = make_real_client(args, cfg, dev, state)
        result = client.trust_device(args.code, args.mobile)
        store.save_state(args.account_id, state)
        print_json({"ok": result.ok, "message": result.message, "state": state.to_json()})
    elif args.cmd == "trust-devices":
        client = make_real_client(args, cfg, dev, state)
        resp = client.get_trust_device_list()
        store.save_state(args.account_id, state)
        print_json({"ok": is_ok(resp), "response": resp})
    elif args.cmd == "trust-device-delete":
        client = make_real_client(args, cfg, dev, state)
        if args.device_uid.strip().lower() == dev.device_uid.strip().lower() and not args.allow_current:
            print_json({"ok": False, "deleted": False, "current_device": True, "message": "当前设备受保护，使用 --allow-current 显式确认"})
        else:
            resp = client.delete_trust_device(args.device_uid.strip())
            store.save_state(args.account_id, state)
            print_json({"ok": is_ok(resp), "deleted": is_ok(resp), "response": resp})
    elif args.cmd == "verify-ticket":
        client = make_real_client(args, cfg, dev, state)
        try:
            client.verify_access_ticket()
        except (AuthenticationRequired, ProtocolError, OSError):
            pass  # emit only the bounded result below
        finally:
            store.save_state(args.account_id, state)
        print_json({"ok": client.ticket_result == "renewed", "result": client.ticket_result})
    elif args.cmd == "record-device-info":
        client = make_real_client(args, cfg, dev, state)
        resp = client.record_device_info()
        store.save_state(args.account_id, state)
        print_json({"response": resp, "state": state.to_json()})
    elif args.cmd == "update-session-status":
        client = make_real_client(args, cfg, dev, state)
        items = []
        if args.connect_id:
            cs = True if args.connect_status in {"true", "1"} else False if args.connect_status in {"false", "0"} else ""
            items.append({"connectId": args.connect_id, "connectStatus": cs})
        resp = client.update_session_status(login_status=args.login_status, connect_status_items=items)
        store.save_state(args.account_id, state)
        print_json({"response": resp, "state": state.to_json()})
    elif args.cmd == "machine-connect":
        client = make_real_client(args, cfg, dev, state)
        resp = client.machine_connect(status=args.status)
        store.save_state(args.account_id, state)
        print_json({"response": resp, "state": state.to_json()})
    elif args.cmd == "discover-machines":
        client = make_real_client(args, cfg, dev, state)
        machines = client.discover_machines()
        selected = None
        if args.save_first:
            selected = selected_machine(machines, cfg.machine_id)
        if selected:
            cfg.machine_id = selected.get("machineId") or cfg.machine_id
            cfg.machine_name = selected.get("machineName") or cfg.machine_name
            cfg.instance_id = selected.get("instanceId") or cfg.instance_id
            cfg.resource_pool_uid = selected.get("resourcePoolUid") or cfg.resource_pool_uid
            store.save_account(cfg)
        store.save_state(args.account_id, state)
        print_json({"count": len(machines), "savedFirst": bool(selected), "machines": machines, "account": cfg.__dict__ if selected else None})
    elif args.cmd == "operate-machine":
        client = make_real_client(args, cfg, dev, state)
        operate = normalize_machine_operate(args.operate)
        resp = client.resource_operate(operate, sdk_version=args.sdk_version)
        print_json({"operate": operate, "inputOperate": args.operate, "response": resp})
    elif args.cmd in {"check-password", "reload-auth-password"}:
        client = make_real_client(args, cfg, dev, state)
        resp = client.check_user_password(resolve_password(store, args.account_id, args))
        print_json({"ok": is_ok(resp), "flow": "reload" if args.cmd == "reload-auth-password" else "generic", "response": resp})
    elif args.cmd in {"check-verification-code", "reload-auth-sms", "transfer-auth-sms"}:
        client = make_real_client(args, cfg, dev, state)
        code_type = "reload" if args.cmd == "reload-auth-sms" else "transfer" if args.cmd == "transfer-auth-sms" else args.code_type
        resp = client.check_verification_code(args.code, code_type, args.mobile)
        print_json({"ok": is_ok(resp), "codeType": normalize_code_type(code_type), "response": resp})
    elif args.cmd == "transfer-check":
        client = make_real_client(args, cfg, dev, state)
        resp = client.check_transfer_resource(args.instance_id)
        print_json({"response": resp})
    elif args.cmd == "transfer-pools":
        client = make_real_client(args, cfg, dev, state)
        resp = client.get_transfer_pool_list(args.instance_id)
        print_json({"response": resp})
    elif args.cmd == "transfer-resource":
        client = make_real_client(args, cfg, dev, state)
        resp = client.transfer_resource(args.region, args.instance_id)
        print_json({"region": args.region, "response": resp})
    elif args.cmd == "set-shutdown-time":
        client = make_real_client(args, cfg, dev, state)
        resp = client.set_shutdown_time(args.shutdown_time, args.instance_id)
        print_json({"shutdownTime": args.shutdown_time, "response": resp})

    elif args.cmd == "csap-connect-str":
        client = make_real_client(args, cfg, dev, state)
        _require_saved_session(client, store, args.account_id)
        result = fetch_csap_for_account(client, cfg, args)
        store.save_state(args.account_id, state)
        print_json({"ok": True, "summary": result.summary()})
    elif args.cmd == "run":
        env = load_env(args.root, project_root=Path.cwd())
        tr = CemHttpTransport(env, log_dir=args.log_dir, timeout=args.timeout, retries=args.retries)
        client = CloudPcProtocolClient(tr, cfg, dev, state)

        _require_saved_session(client, store, args.account_id)

        def pre_connect():
            return fetch_csap_for_account(client, cfg, args).summary()

        runner = CloudPcRunner(tr, cfg, state, dev, pre_connect=pre_connect, require_connect_id=True)
        try:
            if cfg.mode == "persistent":
                runner.persistent(args.loops)
            else:
                runner.periodic(args.loops)
        finally:
            store.save_state(args.account_id, state)
        print_json({"mode": cfg.mode, "loops": args.loops, "lastPreconnect": runner.last_preconnect, "state": state.to_json()})
    elif args.cmd == "ensure-connected":
        env = load_env(args.root, project_root=Path.cwd())
        tr = CemHttpTransport(env, log_dir=args.log_dir, timeout=args.timeout, retries=args.retries)
        client = CloudPcProtocolClient(tr, cfg, dev, state)

        _require_saved_session(client, store, args.account_id)
        status_resp = None
        deadline = time.time() + max(0, args.max_wait)
        polls = 0
        while True:
            polls += 1
            status_resp = client.get_desktop_status(instance_ids=[cfg.instance_id] if cfg.instance_id else None)
            require_authorized(status_resp)
            status_dump = json.dumps(status_resp, ensure_ascii=False)
            # 重启中时服务端明确返回 onRestart；恢复 available 后再继续 CSAP/连接上报。
            if "onRestart" not in status_dump or time.time() >= deadline:
                break
            time.sleep(max(1, args.poll_interval))

        csap_result = None

        def pre_connect():
            nonlocal csap_result
            csap_result = fetch_csap_for_account(client, cfg, args)
            return csap_result.summary()

        runner = CloudPcRunner(tr, cfg, state, dev, pre_connect=pre_connect, require_connect_id=True)
        result = runner.connect_once()
        keepalive_resp = None
        if result.connect_id:
            keepalive_resp = client.update_session_status(connect_status_items=[connect_item(result.connect_id, True)])
        store.save_state(args.account_id, state)
        require_authorized(keepalive_resp)
        print_json({
            "ok": bool(result.connected and acknowledged(keepalive_resp)),
            "adbDependency": False,
            "polls": polls,
            "desktopStatus": status_resp,
            "preconnect": result.preconnect,
            "connectId": result.connect_id,
            "keepalive": keepalive_resp,
            "state": state.to_json(),
        })
    elif args.cmd == "dry-password-login":
        print_json(password_login_payload(cfg.username, args.password, dev))
    elif args.cmd == "dry-sms-login":
        print_json(sms_login_payload(cfg.username, args.code, dev))
    elif args.cmd == "dry-send-sms":
        print_json(send_verify_sms_payload(args.code_type, cfg.username, state))
    elif args.cmd == "dry-runner":
        tr = DryRunTransport(args.out)
        runner = CloudPcRunner(tr, cfg, state, dev)
        if cfg.mode == "persistent":
            runner.persistent(args.loops)
        else:
            runner.periodic(args.loops)
        store.save_state(args.account_id, state)
        print_json({"out": str(Path(args.out)), "state": state.to_json()})


if __name__ == "__main__":
    main()
