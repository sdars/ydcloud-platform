# 保活链路可靠性边界

## 曾经的根因

生产日志中 `desktop_holder.log` 出现：

```text
TypeError: Object of type bytes is not JSON serializable
```

协议状态里包含原始二进制帧、公钥 DER 和诊断字段。`desktop_holder` 在
`connect()` 返回后直接把结果写状态文件；只要某个字段是 `bytes`，第二次状态
写入就会崩溃。崩溃前留下的 `starting` 状态没有进程继续更新，调度器因此持续
报告 `desktop session not ready`。

## 修复的边界

1. `ydcloudpc.json_safe` 是所有动态协议载荷的统一 JSON 出口。`bytes`、
   `bytearray`、`memoryview` 只保留长度标记，不写入二进制内容；非有限浮点数、
   超大集合和递归对象也有明确的可序列化表示。
2. `desktop_holder.write_status()` 不再允许序列化异常杀死 holder；失败时写入
   最小可恢复状态。holder 状态、bridge stdout、诊断日志都经过安全出口。
3. holder 的存活判断使用 `/proc/<pid>/stat` 的启动 tick 和 `/proc/<pid>/cmdline`
   校验进程身份，不能只依赖 `kill -0`。旧 PID 在容器重启或 PID 复用后不会被
   误认成 holder，也不会被误杀。
4. `start_desktop_session()` 和 `stop_desktop_session()` 使用 per-account 文件锁；
   Rust 控制面的调度表使用同一把锁。调度器与手动 `connect-now` 不会再同时
   创建、停止同一个 holder。
5. 启动等待以“桌面实际 live”或“holder 进程退出”为结束条件，不能因为一次
   瞬时 `starting=false` 就提前判定失败。
6. CEM 的 `updateSessionStatus` 是独立的状态上报接口。它返回临时 5xx / `EXCEPTION`
   时会做短重试。在线上报遇到网络超时时，当前请求结束，等下一轮调度再上报。
   若桌面仍在线，保留连接标识并记录 `control_ok=false` 告警。若等待期间桌面
   已断开，则按已有退避规则恢复，下一次注册前先释放旧连接。
7. TLS 1.3 的 `KeyUpdate` 必须区分双向密钥。服务端发送
   `KeyUpdate(request_update=0)` 时也要更新客户端接收密钥；旧实现只处理
   `request_update=1`，会让下一条记录使用过期密钥并以 `TLS record
   authentication failed` 断开。
8. holder 已死亡时绝不能继续向 CEM 上报 `connectStatus=true`。否则远端会
   保留一个“占用中”的旧桌面会话，后续每次 CAG TLS 握手都会被直接关闭，
   形成永久 `TLS peer closed the connection` 循环。检测到 holder 不 live 时，
   先上报 `connectStatus=false`、清空本地 connectId，再重新 machineConnect。
9. TLS 故障必须区分本端握手错误和远端数据面不可达。CAG `step2=200` 且 ICE
   已发送，但目标没有返回任何 TLS ServerHello 时，根因在云电脑侧 SPICE
   监听器或其到 CAG 的路径。当前实现记录
   `tls_server_hello_seen/tls_error_kind/datapath_unavailable`，不会再把它误判成
   ClientHello 或本端密码套件问题。holder 遇到该分类会快速退出，避免在同一
   故障上反复执行 step1/step2/TLS。
10. **禁止把重启云电脑当作自动恢复手段。** 数据面故障只做持久化失败计数、
    指数退避和诊断；重启只能由操作者在明确知悉影响后手动触发。
    旧版本曾在连续失败后自动调用 `resourceOperate=restart`，这掩盖了心跳协议
    错误并反复打断用户桌面，已从调度链路彻底移除。
11. 持续模式的心跳不再每个 tick 重新拉 CSAP 和创建 holder。只有 holder 已
    不 live 时才释放旧 CEM connectId、重新取 CSAP 并 machineConnect；正常
    心跳只更新 CEM 状态。这样避免了高频探测干扰远端会话和 API 限流。
12. CAG outband proxy 的保活必须使用原生协议：写入空闲达到 30 秒时发送
    4 字节空 `0x0A` 帧（`0a 00 00 00`）。`0x1A` 是链路请求，不是心跳；旧实现
    每 3.5 秒重复发送 108 字节 `0x1A`，会在约 10 分钟后被服务端关闭，并留下
    无法立即重新握手的 guest 侧会话。
13. 容器/进程退出必须先优雅停止 holder。Rust 控制面捕获 SIGTERM/SIGINT 后，
    调用协议桥 `stop-session`：发送 CMSS DISCONNECT_VM、等待 holder 退出、
    上报 `connectStatus=false`，全部完成后再退出。直接 SIGKILL holder 会让
    guest SPICE 监听器挂起，之后每次 TLS 都在 ServerHello 前被关闭。
    holder 默认等待 40 秒；后端每账号停止预算 55 秒；
    `docker-compose.yml` 使用 300 秒 stop grace period，覆盖多租户顺序退出。
14. 一个 holder 只负责一条 live 会话，会话断开后必须把失败交还给协议桥；
    禁止 holder 在进程内每几秒自行重建 TLS。失败计数和指数退避由协议桥
    持久化，所有调度入口共享同一 deadline，避免重连风暴掩盖真实错误。
15. 优雅发送 `DISCONNECT_VM` 后，下一次 CAG/TLS 连接必须等待 guest 完成旧
    会话拆除。实测 60 秒仍可能让新 TLS 连接收到旧会话残留记录，因此优雅断开
    默认等待 120 秒；未确认断开、TLS 流失步或被迫 SIGKILL 时等待 150 秒。
    该边界持久化到 `reconnect_marker.json`，容器重启不能绕过。DISCONNECT_VM
    若是在 TLS 已经失步后补发，不能被算作干净拆除。
    TLS record AES-GCM 认证失败属于密钥代际/协议流故障，首次退避 120 秒，
    不在同一个故障上连续创建 3 条会话。
16. 恢复 deadline 对 `persistent` 和 `periodic` 两种模式都生效，不能因为调度
    模式或较短 interval 绕过退避。holder 若被 OOM/SIGKILL 杀死而来不及写
    marker，下一次启动会根据最后一份含 TLS 的 status 合成 forced marker，
    只补一次 150 秒静默期；已有 holder 自写 marker 不会被重复延长。
17. holder 已经退出时，启动器必须优先报告本轮 `last_failure.json` 中的真实
    协议原因，不能用最终的“holder process not running”覆盖 TLS/CAG 根因。
18. 桌面握手不能沿用 12 秒的旧默认上限。实测冷启动在 TLS ServerHello 后仍可
    需要更长时间完成 MAIN_INIT/main-link；holder 使用可配置的 45 秒上限，
    避免把正常慢握手误判为 `desktop auth not established` 后断开重连。
19. TLS 读取超时不等于记录结束。每条连接最多暂存一条未完成的记录（5 字节头和
    最多 16640 字节载荷），超时仍交还调用方，下一次读从原位置继续。只统计有部分
    数据时的 `tls_partial_record_timeouts`；该值增长本身不表示链路失败。
20. 遇到非法头、校验失败、EOF 或写入结果不确定时，停止使用该连接。即使主通道已
    建立，可选通道读取也不能吞掉错误后启动保活或登记在线。两轮调度间发生的 TLS
    失步或记录校验失败按断开时间只记一次，复用原有退避和拆除静默期，不能据此判定
    账号失效或云电脑关机。

## 桌面网关不可用

- 控制台监听 `55088`，与桌面网关无关。Compose 不再强制覆盖桌面网关；未配置隧道时，
  使用云端下发的连接目标，不检查本机 `18899`。`login_only` 不需要桌面网关。
- 使用独立隧道的部署需要在 `data/proxy.env` 中明确设置 `YD_CAG_HOST` 和 `YD_CAG_PORT`。
  两者必须同时设置或同时留空。端口范围为 1–65535，地址不含协议头、用户名或路径。
  不完整、非法或指向本机控制台的配置会报告 `gateway_config_invalid`，不尝试其他路由。
  旧版 Compose 在 `environment` 中强制设置了 `127.0.0.1:18899`，覆盖 `env_file`，
  升级前请核对是否确实依赖此隧道。如依赖，应先把这两项移至该配置文件。
- 仅在没有活跃桌面、已绑定目标、已过退避与静默期的重连轮次，检查明确指定的回环 IP
  或 `localhost` 和端口。只读取 `/proc/net/tcp{,6}`，不连接探测、不拉起进程、不另设定时器。
  非回环地址、无法读取监听表或无法判断双栈监听时，不判为缺失。监听存在也不证明转发健康。
- `gateway_unavailable / gateway_not_listening` 表示本轮未发现本地监听，不代表登录失效或
  资源关机。保留旧连接登记和开机防重复标记，不发起云端请求；至少等待 300 秒并遵守
  更长的退避时限。已连接的桌面和 `login_only` 不走此检查。
- `gateway_unavailable / gateway_request_failed` 表示网关请求发生网络异常，不推断故障位置。
  等下次调度重试，释放本次创建的 HTTP 连接池。网关诊断只记录时间、HTTP 状态码、
  是否拿到结果及异常类型，不保存连接参数、请求、响应或异常文本。
- `HTTP_PROXY` / `HTTPS_PROXY` 只作用于 CEM 控制面。`fetch_connect_str` 未接收外部
  Session 时使用 `trust_env=False` 的独立 Session，CAG/CSAP 始终直连，不因云端下发
  的网关地址变化而重新落入 HTTP 代理。不要用固定 CAG IP 的 `NO_PROXY` 清单代替这一边界。
  桌面 TLS 与 DoubleStream 使用原始 socket，不受 HTTP 代理环境变量影响；调用方显式注入
  Session 时，路由策略由该调用方负责。
- 仅当明确使用隧道时，才核对其监听、启动配置和退出日志。默认部署无需创建隧道。
  控制台健康不能替代桌面就绪检查；不要通过清空开机记录、重新登录或改道来消除告警。

## 登录、资源电源与桌面是三种状态

- 区分桌面断开、账号登出和资源关机。离线重连先用原有的一次 `getDeviceInfo`
  检查权限及绑定目标状态，复用结果取 CSAP。正常释放旧登记时只发 `connectStatus=false`、
  `loginStatus=0`（官方线缆值 `"0"` 为在线/登录中，`"1"` 为登出，`"3"` 为静默），仅显式
  登出才报告 `loginStatus=1` 并调用 `/login/logout` 及 DoubleStream 断连。释放未确认则保留登记并退避。
- 对凭据过期，已有票据时先按服务商流程换取一次。新凭据仍被拒绝时不再续期；
  HTTP 403、可信认证、短信或其他人工验证、策略拒绝不能触发自动凭据恢复。
  不重放被中断的保活、资源发现或电源操作。由用户在控制台主动完成验证。
- 启用守护、租户有效、已绑定目标并保存密码的密码账号，凭据确认过期且无可用票据时，
  允许由原工作进程执行一次正常密码登录。首次无登录态时仍支持原有的已保存密码登录。
  在请求前持久化消耗资格及尝试时间；一小时内不再尝试。失败、超时、验证要求或结果
  未知立即暂停，即使重启或冷却到期也不自动重试。成功只标记登录，下一轮再确认桌面。
  常规心跳不传密码；输入只走进程管道。守护不主动发送短信，不改变设备身份。
- 只处理绑定的 machineId；`onAvailable`/开机中优先于 `machineStatus=available`。
  启停过渡至少等 30 秒，已关机或未找到绑定目标至少等 300 秒（不短于账号间隔）。
  不启动 holder、不登记连接、不自动重启，也不增加桌面失败次数。默认不开机。人工开机后
  允许唤醒等待电源状态的账号，不绕过协议的退避与静默期。
- 周期与持续模式复用有效登记。预连接失败禁止提交成功登记；上报期间掉线进入已有恢复流程。
  调度退避与协议退避不叠加。旧连接释放的静默期由调度等待，不阻塞共享 Python 工作进程；
  holder 创建前仍会再次校验 marker。
- `/api/health` 的 HTTP 200 和 `ok` 表示控制面可访问，`data.desktops_ready` 表示至少
  启用一个账号且所有启用账号都有近期成功上报和就绪的桌面。云端异常不会触发容器重启。
  使用 `GET /api/ready` 做外部报警：全部就绪返回 200，否则 503；切勿用它自动重启服务。
  登录待验证时无法判断是否关机，界面显示的最近一次断开时间及心跳数仅描述传输事件。
  运行 `scripts/protocol-healthcheck.py` 可逐项检查所有启用账号，缺文件视为未就绪，
  已禁用账号的旧文件不参与统计。守护不保证云端永不撤销授权、关机或中断网络。

## 凭证元数据与可信设备（2026-12-30）

- 访问凭据和登录票据只保留非密摘要：类型、JWT 公共声明（iss/sub/exp/iat/scope 等）、
  短 SHA-256 指纹和取得时间；原始 token/ticket 不进入状态文件、接口或日志。
- 账号详情页展示 token 摘要、JWT 有效期和登录返回字段；`auth_meta` 只接受固定白名单
  键，避免把第三方响应原样回显。
- `getTrustDeviceList` 按真实字段投影（`trustDeviceList`、`deviceType`、
  `recentLoginTime` 等），查询后写入 `trust_checked_at` / `trust_device_count` /
  `trust_current_device_seen`。删除可信设备先确认云端已受理，再重新读取列表确认
  云端 truth；当前设备默认保护，只有显式 `allow_current` 才允许删除。
- 双向流 `cmd=18` 或换票明确返回 `ticket_invalid` 时，记录 `ticket_invalid_at`，
  由 Rust 控制面在存在保存密码时发起一次独立 `recover-login`；每次事件最多一次，
  不重放短信/双因子/可信验证挑战，普通 tick 本身不带密码。

## 访问凭据主动刷新（2026-12-30）

- 线上协议日志统计：3480 次 `verifyAccessTicket` 成功签发后，347 次可观测的
  `token_invalid` 401 全部落在签发后 **30.8–31.5 分钟**。服务端没有下发
  `expiresIn`/`expireTime`，但拒绝间隔高度稳定，可作为本部署的实测寿命，而不是
  猜测的固定 TTL。
- 现有 `verifyAccessTicket` 只换 `accessToken`，响应通常不回传 `accessTicket`
  （`ticket_rotation=not_returned`）。因此主动刷新只替换访问凭据，不重置票据
  取得时间，也不新增轮询：复用现有 keepalive tick，在 `token_received_at` 达到
  `YD_TOKEN_REFRESH_AFTER_SECS`（默认 **1500 秒**，即提前约 5 分钟；上限 1740 秒，保证早于实测 30.8 分钟的下限）时先换票，
  再做本轮首次已认证请求。
- 换票超时/429/5xx 保留旧 token 与票据，写入既有退避 deadline，本轮心跳照常
  执行；换票被明确拒绝时进入正常 `auth_required` 暂停路径，不用旧 token 继续
  请求。新 token 必须由同一轮后续心跳确认，确认前不会再次主动换票。
- 该策略只作用于已有 `accessToken`/`accessTicket` 且不在 `auth_refresh_pending`
  或退避中的会话；没有本地签发时间的旧状态继续走 reactive 401 路径。状态接口
  只读暴露 `proactive_refresh_at`，不发起网络请求。

## 凭据失效与换票的诊断边界

1. `updateSessionStatus` 是连接状态上报，不是续签接口。`verifyAccessTicket` 以已有登录票据
   换取访问凭据。若成功响应只含 `accessToken`，不能假设 `accessTicket` 也被续签。
   `machineList[].expireTime` 属于资源，不是账号或票据的到期时间。没有服务商给出的
   凭据有效期时，不猜测 24 小时失效、不定时提交密码、不新增轮询。
2. 只从登录或换票的成功响应接收非空字符串凭据，普通资料、设备登记不能改写。
   首个拒绝原因 `auth_reason` 与换票结果 `ticket_result` 分开记录；无明示原因的业务 401
   记为 `unauthorized`，不推断过期、异地登录或注销。已明确失效的票据不再拿去换票。
3. `token_age_sec` / `ticket_age_sec` 表示距本地收到凭据的秒数，不代表服务端剩余有效期。
   旧状态缺时间则不显示。若要区分服务端到期、撤销、设备信任策略，需核对服务商登录审计。
4. 限流、超时、网关 5xx 不作为凭据失效的证据。保留原票据，持久化 30/60/120/240/480/600 秒
   退避，取账号间隔和服务端 `Retry-After` 中更长者。工作进程不睡眠，不重放原操作。
   换票成功或明确拒绝后结束这组退避。连续上报失败即便桌面仍连接也不重置调度器失败计数。
5. 正常心跳仍不写单独协议文件。连接释放与明确登出分别记录 `disconnect` 和 `logout`，
   只留事件、成功标志、接口、时间与允许记录的状态码，不复制请求体、原始错误文本或授权材料。
6. `ticket_result=renewed` 为兼容旧版保留，仅表示取得访问凭据。`ticket_rotation` 单独记录
   本次成功换票时的观测：`rotated` 表示返回不同的登录票据，`unchanged` 表示回传同一张，
   `not_returned` 表示未返回可用票据。后两种不更新原票据的取得时间。登录时回传原票据
   也不重置时间；独立登录未下发票据时不沿用先前票据。不能从这些结果推断有效期。
7. 只读状态显示当前凭据对应的换票结果，历史状态缺少该字段时不猜测。成功换票与
   同轮心跳一起完成时单独保存事件，不被普通心跳汇总覆盖。不新增轮询或后台登录。
   `desktop.ticket_ok` 属于桌面通道认证，与云账号的票据轮换无关。
8. 状态上报、释放和登记均拒绝外层成功但内层 `success=false`、`state=FAILED` 或布尔
   `false` 等明确否定的回执。失败的上报不推进心跳成功时间；释放未确认时保留登记。
   账号刷新不更新桌面成功时间，也不消除网关故障。HTTP 202 表示等待，不能显示为已确认。
9. 登录态模式的就绪检查要求账号状态为 `login_online`，本地存在有效格式的访问凭据，
   没有待确认或待验证标记，并且最近确认的心跳距今不超过 `max(60 秒, 2 × 账号间隔)`。
   仅凭历史成功、凭据文件存在或近期调度执行过，不能判定在线。

## 绑定桌面的自动开机（默认关闭）

- 旧版本在发现 `powered_off` 时只提示手动开机，每 300 秒查一次电源。持续守护也只能重连，
  不能把已关机的实例变为运行中。验证完成与桌面已经开机是不同的条件。
- 在「云账号详情 → 连接目标」为当前独立绑定的桌面单独允许自动开机。设置只记录当前
  账号和机器的对应关系。更换机器、实例或资源池会撤销；守护或租户停用时不执行。
- 两种模式均复用离线重连原有的设备查询、调度锁和工作进程。不增加定时器，也不从日志
  推断电源状态。必须刚刚得到认证成功的答复、目标唯一、机器及已绑定实例匹配且状态一致。
  不允许对资源池、过渡状态、缺失目标、网络错误或未验证登录发起开机。
- 只允许 `available`。在请求前写入 `power_target/power_attempt_at/power_result`，同一故障
  最多自动发起一次。受理不代表在线：正常间隔与 30 秒取较长者，下一轮核实。受理 180 秒后
  仍关机、结果丢失或拒绝时提示检查，至少等 300 秒再核对，不重发命令。持久化标记在真正
  建立桌面及登记后才解除，另保留 15 分钟开机冷却，避免开关机循环。
- 通过本平台关机时先撤销自动开机，即使关机回执丢失也不反向拉起。通过其他客户端或
  客体系统主动关机前，请先关闭自动开机，否则下一次关机可能触发唤醒或产生费用。
  修改设置不会自动重启、关机或重装桌面。
- 确认框打开时记录账号、机器、实例和资源池，发送前在调度锁内核对。平台设备操作使用
  数据库当前绑定和已有工作进程，不复用本地残留的旧资源池。新查询出现资源池也拒绝
  自动开机；外层成功、内层明确失败不算受理。只有主通道、桌面代理和控制面上报均
  已确认后才解除本次开机标记。
- 冷启动进入运行中时桌面服务可能尚未就绪。主通道未建立记为 `main_link_failed`，
  不创建保活线程。`last_failure.json` 记录建连耗时 `connect_ms`，不复制握手帧。
  断开后保留截至断开时的在线时长。每次失败取指数退避和已有释放静默期中较长者，
  避免到较短期限时唤醒工作进程空跑；真实断连、控制面异常均不触发新的电源命令。

## 控制台登录和云账号登录

- 控制台只使用本平台的 HttpOnly Cookie。新登录时选择保持登录才启用按使用续期：
  30 天窗口，最长 90 天。仅同源、前台真实交互后 60 秒内的正常读取请求携带活动标记；
  最多每天更新一次数据库和 Cookie。旧会话、未勾选的登录、令牌 API、空闲轮询和
  健康检查不延长有效期。登出、到期和停用不可被续期恢复。旧会话迁移后保留原到期日。
- 控制台初始化超时或收到网关错误时允许重试，不清空已确认的用户。只有本平台返回的
  会话失效标记才触发全局退出。前一个登录周期迟到的请求不能清掉后一次登录。
- 云账号的交互登录超时、限流或服务异常记为 `login_unconfirmed`，仅记失败，不把本次
  操作当成成功，也不覆盖旧状态、验证要求或已有的调度退避。明确拒绝仍须停下处理。
  已有登录换票遇到临时故障与首次换票一样进入 `ticket_pending`，在原有调度中恢复；
  不重复发密码、验证码或被打断的业务请求。成功的云端设备查询可单独确认云账号登录，
  不依赖桌面启动成功。账号页只读展示取得凭据和票据的时长，不把它们当作剩余有效期。

## 重复可信验证与本地状态完整性

- 可信设备验证成功、取得访问凭据和云端持续信任设备是三件事。`30002009` 说明服务商要求
  **本次** 登录完成人工验证，不说明设备标识已更换、信任被撤销或票据具有固定有效期。
  账号详情的上次可信登录时间来自本租户、本账号的成功记录，要求 `has_token=true`。
  历史记录不参与登录判断，日志缺失时不猜测。核对云端原因需要服务商的登录与设备信任审计。
- 诊断字段 `trust_source` 区分明确业务码、云端标志、登录前的设备状态和消息提示。遇到
  408、429 或 5xx 时，旧设备状态本身不触发新验证或清除旧状态；明确验证与拒绝仍优先。
- 可信验证和双因子的短信及提交只允许当前步骤。控制台附带打开步骤时的 `updated_at`，
  服务端在调度锁内检查。不匹配返回 409，不发短信、不转发输入、不改变账号或调度时间。
- 仅新建账号时初始化平台运行目录。日常保存不再改写设备档案。账号、设备、登录状态
  有缺失、无法读取或缺关键字段时，`auth_reason=runtime_incomplete`，暂停守护，不自动
  补建文件、不自动登录，状态查询也不生成默认档案。先检查运行目录挂载、权限和数据完整性，
  确认同一账号的文件齐全后再从控制台按提示登录。不要复制其他账号的档案或以旧记录代表授权。
- 无论云端验证是否通过，本地停止与删除流程仍先尝试正常停止桌面持有进程。

## 登录验证后的首次换票

验证成功和获取访问凭据是两个步骤。旧逻辑在第二步暂时失败时将 `auth_required` 置为真，
调度器因而忽略已持久化的换票时间。用隔离的模拟服务返回成功签发票据，随后返回 429
（`Retry-After: 180`）、503 或读取超时即可复现；这不是云端要求可信验证的原因。

- 只有本次已通过验证、确实取得票据、没有访问凭据且换票遇到临时故障时才进入
  `ticket_pending`。`auth_refresh_pending` 在新凭据得到确认之前禁止重复密码恢复。
- 延迟时间沿用 `ticket_retry_at`，遇到桌面退避或释放静默期须同时满足两者。提前唤醒、
  重启或重复提交不会缩短退避。守护停用时不调度；需要时可在等待期后手动发现云桌面。
- 现有调度器到期只重试换票，不重发密码和验证码。成功后按当前绑定核对桌面；
  没有绑定时提示发现并选择桌面。拒绝、验证挑战及成功响应缺少有效凭据均暂停。
- `ticket_retry_at` 为最早可重试的 Unix 秒数，非票据有效期。等待时 `/api/ready` 不就绪；
  控制台状态读取不执行换票。模拟用例见 `test_auth_recovery.py` 和 `resource_tests.rs`。

## 数据面故障判定

```text
step2_code == 200
ice_sent == true
tls == false
tls_server_hello_seen == false
tls_error_kind in {peer_closed_before_server_hello,
                   timeout_before_server_hello,
                   tls_alert_before_server_hello}
=> datapath_unreachable
```

该分类之外的 TLS 错误仍按本端协议错误处理，不会触发任何远端重启。

可用环境变量调整恢复策略：

| 变量 | 默认值 | 含义 |
|---|---:|---|
| `YD_DATAPLANE_BACKOFF_BASE` | `30` | 失败退避基数（秒） |
| `YD_DATAPLANE_BACKOFF_MAX` | `600` | 失败退避上限（秒） |
| `YD_HOLD_HEARTBEAT_IDLE` | `30` | 原生 proxy 心跳空闲阈值（秒，运行时不接受低于 30） |
| `YD_DESKTOP_CONNECT_TIMEOUT` | `45` | holder 单次 CAG/TLS/main-link 握手上限（秒，范围 15–90） |
| `YD_HOLDER_STOP_GRACE` | `40` | holder 优雅退出等待（秒） |
| `YD_SHUTDOWN_STOP_TIMEOUT_SECS` | `55` | 后端每账号停止预算（秒） |
| `YD_RECONNECT_SETTLE_SECS` | `120` | 干净断开后的重连静默期（秒） |
| `YD_FORCED_RECONNECT_SETTLE_SECS` | `150` | 未确认断开/TLS 流失步/强制终止后的静默期（秒） |
| `YD_TLS_AUTH_BACKOFF_BASE` | `120` | TLS record 认证失败的首次退避（秒） |
| `YD_BRIDGE_TIMEOUT_SECS` | `300` | 单次协议桥调用的外层超时（秒） |

## 非云桌面登录态保活、可信设备绑定与双向流边界

- 修正 CEM `LoginStatusType` 线缆枚举值：在线心跳与仅释放桌面均发送 `loginStatus="0"`，
  显式登出发送 `loginStatus="1"` 并调用 `/login/logout`；所有 CEM 请求统一携带设备公共参数 `common_params`。
- 当短信登录或可信设备验证返回 `accessTicket` 且设备尚未永久信任时，在 `verifyAccessTicket`
  之前自动调用 `/login/trustOrTemporaryDevice`（`isTemporary=0` 永久可信设备）。若该步骤遇到
  临时网络错误，不丢弃已签发的 `accessTicket`；支持通过 `/user/getTrustDeviceList` 核查绑定状态。
- 新增 `login_only` 运行模式（仅登录态保活）：复用现有 Rust 调度器与共享 Python worker，
  不启动桌面 holder、不要求绑定 `machine_id`，通过 `recordDeviceInfo`（保存 `loginUid` 与
  `intervalTime`）、`updateSessionStatus(loginStatus="0", connectList=[])` 与有界超时的
  DoubleStream 双向流检查（`0x12345678` 帧、默认迁移至端口 `8090`、`cmd=3`/`cmd=1`）维持登录态。
- DoubleStream 收到 `cmd=18`（`AccessTicketInvalid`）时立即记为 `ticket_invalid` 并停止无效换票；
  收到 `cmd=29`（`AccountUpdate`）时在无退避约束下刷新一次访问凭据。DoubleStream 网络不可达
  只记录诊断字段，不中断健康的 HTTP 登录态或桌面连接，也不新增轮询定时器或后台子进程。
- 新增 `POST /api/accounts/:id/refresh-session` 与 `GET /api/accounts/:id/trust-devices`，
  显式刷新访问凭据并遵守 `ticket_retry_at` 退避。

## 回归门禁

`protocol/tests/test_protocol_boundaries.py` 与 `test_recovery.py` 覆盖二进制/非有限值、
holder 状态写入、bridge 输出、进程身份、状态上报重试、数据面分类、退避、
原生 4 字节心跳、单会话 holder、全模式退避、孤儿 TLS 会话静默期、断开静默期、
TLS 认证失败长退避和“无自动重启路径”断言。Dockerfile 在构建镜像时执行：

```text
cd /app/protocol && python -m unittest discover -s tests -p 'test_*.py'
```

`test_auth_recovery.py` 覆盖断线后凭据过期、验证挑战、旧连接释放、恢复冷却及断线证据。
`test_resource_usage.py` 覆盖只读状态查询、配置去重、工作进程退出和失败退避。
`backend/src/resource_tests.rs` 验证调度到期时间、进程复用、并发请求隔离、取消、
空闲回收及正常心跳的日志汇总。新增协议字段应保持 JSON 可序列化。
新增进程、锁或重连路径时应补充相应回归测试。
