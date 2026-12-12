# 2026-12-11 云桌面数据面不可达复盘

## 现象

保活任务持续失败：

```text
云桌面会话尚未就绪: tls failed after step2/ice: TLS peer closed the connection
```

本地 holder 反复重连；CEM `machineConnect` 和 `updateSessionStatus` 仍能成功，获取
设备信息也显示资源为“运行中”。

## 分层定位

1. CAG step1/step2 成功，`step2=200`。
2. 116B ICE 控制帧发送成功。
3. 客户端随后发送的 TLS ClientHello 与历史成功抓包逐字节一致（仅随机数和
   X25519 公钥不同）。
4. 目标没有返回 TLS ServerHello。CAG2 在约 8.5 秒后主动 FIN；其余可用 CAG
   入口在相同步骤超时。
5. 使用同一份账号参数、同一个 ClientHello、关闭 preprobe 后结果不变；排除
   preprobe 抢占、TLS 版本/密码套件、SNI/ALPN 和本地 TLS 解析问题。
6. 通过 CEM 协议执行一次 `resourceOperate=restart`。资源完成重启后，使用同一
   客户端和同一 ClientHello 立即恢复：TLS 成功，main link、ticket、MAIN_INIT、
   agent logon state=1、5 个 secondary channel 全部建立。

## 根因

**CAG 认证层正常，而云电脑 guest 侧 SPICE/TLS 监听器或其到 CAG 的数据路径
失去响应。** 因此 CAG 可以完成 step2 并接受 ICE，但无法把 TLS 握手转发给
guest，最终表现为 ClientHello 后 FIN 或超时。

这不是 `tls13_client` 的 ClientHello 兼容性问题，也不是 CEM token/machineConnect
失效；继续重试 TLS 不会恢复，只有重启 guest 数据面后恢复。

进一步复现确认：容器重建/部署时如果 holder 没有完成 CMSS `DISCONNECT_VM` 就被
销毁，guest 侧 SPICE 监听器会保持挂起，之后所有新连接都在 TLS ServerHello 前
被关闭。该现象不是重启容器本身导致，而是 **holder 非优雅退出**导致。

## 后来定位到的真正周期性根因

上述“guest 挂起”只是结果，不是周期性断线的起点。对 `libspice-client-glib-elink`
的 `deal_outband_proxy_fd_session_heartbeat` 反汇编确认：原生客户端只在 outband
proxy 写入空闲 **30 秒**后发送 4 字节空 `0x0A` 帧：

```text
0a 00 00 00
```

旧实现却每 3.5 秒发送一次 108 字节 `0x1A` 链路请求。连续发 `0x1A` 会不断创建/
扰动代理链路，服务端约 10 分钟后关闭会话；随后新 CAG 握手在 ServerHello 前被
拒绝。自动 `resourceOperate=restart` 只是用重启掩盖这个协议错误。

修复后使用原生 4 字节 `0x0A` 心跳，移除所有自动云电脑重启路径，并增加
`session_events.jsonl` / `last_close.json` 生命周期诊断。

## 已落地的防复发措施

- TLS 遥测记录 `server_hello_seen`、`tls_error_kind` 和握手耗时。
- 将“step2=200 + ICE + 无 ServerHello”分类为 `datapath_unreachable`。
- holder 对数据面故障快速退出，不再在同一个故障上多次重连。
- 持续模式正常心跳不再每 tick 拉 CSAP；仅 holder 失效时重建。
- 数据面故障不再自动重启云电脑；只退避、上报并保留诊断。
- 失败计数和重试 deadline 持久化到运行时 state，bridge 重启后仍生效。
- Rust 调度器接受 bridge 的 `retry_after`，不再每 3 秒重复触发。
- Rust 控制面接收 SIGTERM/SIGINT 后先停止 HTTP、再对每个账号执行 `stop-session`：
  发送 `DISCONNECT_VM`、等待 holder 退出、上报 `connectStatus=false`，最后退出。
- holder 等待 40 秒、后端每账号停止预算 55 秒、`docker-compose.yml` 设置 300 秒
  stop grace period，覆盖多租户顺序退出。

## 验收

- 数据面恢复后，真实协议链路完成 TLS、main link、ticket、MAIN_INIT、agent logon
  state=1、channels list 和持续显示。
- 在 live 会话下执行一次完整容器重启：日志完成 `stop-session`，重启后同一账号
  重新完成 TLS/main/ticket/MAIN_INIT/agent/channels。
- `protocol/tests/test_recovery.py` 覆盖分类、退避、原生心跳和“无自动重启路径”
  断言。

## 后续复现与补充结论

修复 `0x1A` 心跳后进行受控部署，又暴露出两个独立的生命周期问题：

1. **12 秒硬编码握手上限过短。** 实测冷启动在 TLS ServerHello 后仍可能继续
   协商 MAIN_INIT/main-link；旧 holder 在 12 秒处主动放弃，随后只能重连。
   holder 现使用 `YD_DESKTOP_CONNECT_TIMEOUT=45`，且外层 readiness 预算保持
   75 秒，不再把正常慢握手当成认证失败。
2. **旧 guest 会话拆除时间大于 60 秒。** 干净关闭后只等 60 秒，曾再次出现
   `TLS record authentication failed`。失败前的记录边界是合法的 `23` 类型，
   随后同一序号上出现大量随机 record type，最后又重新“对齐”到一个看似合法
   但无法通过 AES-GCM 的记录。这不是 KeyUpdate 漏处理，而是新连接读到了旧
   会话残留或混合字节流。干净断开静默期改为 120 秒；TLS 已失步后补发的
   `DISCONNECT_VM` 不再算干净拆除，强制静默期为 150 秒。

另外，holder 退出后启动器现在优先读取本轮 `last_failure.json` 的真实协议
原因，避免用“holder process not running”覆盖 TLS/CAG 根因。TLS 故障使用
持久化退避，不会调用 `resourceOperate=restart`。
