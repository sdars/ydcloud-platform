# 纯协议闭合链路与经验教训

本文是 Ecloud/H3C CAG + CMSS 云桌面数据面的总览。实现范围仅限授权账号、
授权云电脑和自建控制面；不包含绕过授权、批量滥用或未披露凭据。

## 1. 分层模型

```text
账号密码 / 短信 / 可信设备 / 双因子
        ↓ accessTicket
verifyAccessTicket → accessToken
        ↓
recordDeviceInfo / updateSessionStatus / getDeviceInfo
        ↓ machineConnect + CSAP
CAG step1(KEX) → CAG step2(guest credential)
        ↓ ICE
TLS 1.3（guest SPICE 数据面）
        ↓
19B SpiceDataHeader + 0x0A proxy demux
        ↓
main link → ticket → MAIN_INIT → agent logon(state=1) → channels list
        ↓
display / inputs / cursor / playback / record / clipboard / file / USB / vdisk
```

这条链路不是“登录成功后随便发心跳”。认证、CAG、TLS、CMSS 主链路和
guest 数据面是五个独立状态层，任何一层失败都不能靠重启下一层来猜测。

## 2. 纯协议脚本调用链

### 2.1 控制面入口

```text
Rust scheduler / HTTP API
  → protocol_bridge.py <command>
  → CloudPcProtocolClient / CloudPcRunner
  → CemHttpTransport
```

控制面只负责租户隔离、账号 CRUD、调度和持久化。真实协议操作全部由 bridge
子进程执行，bridge 的 stdout 始终是单行 JSON，二进制和异常对象经过
`json_safe` 边界，禁止把 bytes 直接写入状态文件。

### 2.2 认证参数

```text
password-login / sms-login / trust-device / two-factor
  → accessTicket
  → verifyAccessTicket
  → accessToken
  → recordDeviceInfo
  → machine discovery / machineConnect
  → CSAP summary
```

`accessToken` 与“数据面是否可达”必须分开判断。不能因为 TLS 暂时未建立就
清除有效 token，也不能因为 token 有效就假定 guest SPICE 一定健康。

### 2.3 CAG 与 TLS

CAG step1/step2 使用 CMSS 的 KEX 与 guest credential；step2 返回 200 且 ICE
已发送后，客户端建立 TLS 1.3。该 TLS 客户端是为已验证 CAG 隧道定制的实现，
不是通用 HTTPS 客户端，不执行公网 CA 证书校验。

关键边界：

- ClientHello 必须保持原生客户端的扩展顺序和能力集合。
- TLS record 长度、序号、KeyUpdate 的发送/接收方向必须分开维护。
- 收到 KeyUpdate 后先更新接收密钥，再解析下一条记录。
- 非法 record type/version 立即 fail-fast，不能继续按伪长度读取。
- `TLS record authentication failed` 与“ServerHello 前 EOF”是两类不同故障。

### 2.4 CMSS 分路与主链路

TLS application data 内使用 4 字节 outband proxy 头：

```text
type:u8  seq:u8  length:u16le  payload[length]
```

主链路使用 seq=1，负载为 19 字节 `SpiceDataHeader` 和消息体。secondary
channel 按 seq 分流。主链路顺序为：

```text
main link / REDQ
  → ticket
  → MAIN_INIT
  → agent logon
  → agent logon state=1
  → channels list
```

### 2.5 心跳

原生 `libspice-client-glib-elink` 的 outband proxy 心跳不是 `0x1A` 链路请求，
而是在写空闲严格超过 30 秒后发送精确 4 字节：

```text
0a 00 00 00
```

反汇编 `deal_outband_proxy_fd_session_heartbeat` 可见：

- `cmp $0x7530`：30000ms，`jbe` 表示等于 30 秒时不发送；
- `movb $0xa`：type=0x0A；
- 写入长度为 4。

本项目将 30 秒设为运行下限，配置只能调大，不能把心跳配置得比原生客户端更频繁。

### 2.6 生命周期

```text
bridge keepalive-tick
  → 检查持久化 retry deadline
  → 检查 holder 是否 live
  → 必要时取 CSAP / machineConnect
  → start_desktop_session
  → 单会话 holder
  → 失败交回 bridge，不在 holder 内快速重连
```

优雅关闭顺序：

```text
SIGTERM → 停止调度 → stop-session
  → CMSS DISCONNECT_VM
  → 等 holder 退出
  → connectStatus=false
  → 写入 reconnect_marker
  → 退出
```

## 3. 恢复状态机

```text
healthy live
  ├─ CEM updateSessionStatus 临时失败 → 保留 live holder，仅重试上报
  ├─ holder 意外退出 → 释放旧 connectId，按持久化 backoff 重新 machineConnect
  ├─ step2 != 200 → cag_auth_failed
  ├─ step2=200 + ICE + 无 ServerHello → datapath_unreachable
  ├─ TLS record auth/desync → 长退避 + 强制 teardown settle
  └─ CEM sessionId 不可用但桌面 live → 只修控制面，不拆桌面
```

重试期限持久化在账号 state 中，bridge 或容器重启都不能清零。
`persistent` 与 `periodic` 都遵守期限，不能用较短 interval 绕过。

## 4. 复盘得到的教训

1. **协议心跳必须逐字节对照原生客户端。** “能保持连接”的自造帧可能只是延迟故障，
   不能把链路请求当心跳。
2. **自动重启是最危险的伪恢复。** 它会让表面恢复、真实根因和用户数据面同时被破坏。
   云电脑重启只能由操作者明确发起，调度和失败恢复不得调用。
3. **同一故障不能高频重建会话。** holder 内重连、同一 tick 多次重试、短 interval
   绕过 backoff，都会把局部错误放大成桌面挂起。
4. **握手超时必须覆盖真实最慢路径。** 12 秒硬上限曾把已完成 TLS ServerHello 的
   正常慢握手误判成认证失败；现在 holder 使用 45 秒受控上限。
5. **guest 拆除是协议状态，不是进程状态。** 容器停止、SIGKILL、TLS 失步后的
   DISCONNECT_VM 不能简单视为干净拆除。marker 必须区分 clean/faulted，并跨容器重启持久化。
6. **60 秒静默期不足以覆盖实测 guest 残留。** 当前干净断开等待 120 秒，故障/强制
   拆除等待 150 秒，外层 bridge timeout 300 秒。
7. **TLS 认证失败不一定是密码套件或 KeyUpdate。** 如果合法 record 之后出现同序号
   随机 record type，优先怀疑旧会话混合流或字节流边界污染，不要盲目改 crypto。
8. **失败原因不能被后续状态覆盖。** holder 已退出时仍要优先报告本轮
   `last_failure.json`，不能只显示 `holder process not running`。
9. **控制面状态上报失败不等于桌面失败。** CEM 是独立接口，live holder 是数据面权威。
10. **凭据不进入镜像、仓库、日志或浏览器状态。** 管理密码、CEM PEM、代理口令、
    token、ticket 和运行数据库都必须通过 0600 的挂载文件或环境注入。
11. **发布前必须做凭据扫描。** 构建上下文同时使用 `.gitignore` 与 `.dockerignore`，
    并检查镜像 ENV 是否意外包含 `ADMIN_PASSWORD`。
12. **验收必须看真实长稳。** 至少观察 15 分钟，检查心跳增长、主链路、agent 状态、
    显示帧、TLS desync、close_reason 和容器重启计数。

## 5. 可执行回归门禁

```bash
# 协议单测 + 编译检查
cd protocol && python3 -m unittest discover -s tests -p 'test_*.py'

# 前端类型检查与静态构建
cd frontend && npm ci && npm run typecheck && npm run generate

# 后端构建
cd backend && cargo build --release --locked

# 完整发布前检查
scripts/verify.sh

# 当前运行态健康检查
python3 scripts/protocol-healthcheck.py --min-uptime 600
```

关键断言：

- 心跳精确为 `0a 00 00 00`，30 秒下限，不允许 `0x1A` 心跳；
- 调度与 holder 代码不存在自动 `resourceOperate=restart`；
- holder 默认只建立一条 live 会话；
- 失败 deadline 使用失败发生时间；
- 两种调度模式都遵守持久化退避；
- 孤儿 TLS status 会生成 forced marker；
- TLS 失步不能被标记为 clean teardown；
- 启动失败优先保留真实 `last_failure` 原因。

## 6. 相关文档

- [协议覆盖审计](ecloud-protocol-coverage.md)
- [保活可靠性边界](keepalive-boundaries.md)
- [2026-12-11 数据面故障复盘](ecloud-dataplane-outage-2026-12-11.md)
- [前端 API 合同](frontend-api-contract.md)
- [发布流程](release-process.md)
