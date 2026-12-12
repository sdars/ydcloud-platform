# Ecloud / CMSS 双版本纯协议覆盖审计

审计日期：2026-12-11。范围仅限授权账号及其云电脑；本文不记录手机号、密码、短信验证码、token、ticket、会话密钥、VMID、内网地址、CAG/CSAP 凭据或客户机账号密码。

## 结论先行

Android V3.5.8.v2 与 UOS x86 V3.7.6 的**非真实硬件协议能力已经全部完成线上、算法或离线闭合**：认证/CAG/TLS/CMSS/VD-agent 主链路、持续显示、标准 draw、画质/FPS、单/多屏记录、输入、文本/图片/文件剪贴板、文件收发、USB/IP、vdisk、watch、roaming/migrate 与串口/并口/智能卡等均已实现。

剩余 4 项只依赖真实外设：触摸屏、摄像头、打印机、扫描仪/无线设备。其控制记录已实现，但必须接入真实设备才能完成数据面验收。当前 guest 仍只公布 display、inputs、cursor、playback、record 五类 secondary channel；`nonHardwareComplete=true`，但因硬件验收未完成，`overallComplete` 保持 `false`。

本次复验沿用已保存的授权会话参数，没有重新登录，也没有请求新的短信验证码。2026-12-11 的 Android 与 UOS profile 复验均再次完成 TLS、step2=200、main link 和 agent logon state=1，说明当前登录态与数据面均有效。

## 覆盖对象

| Profile | 客户端 | 身份字段 | 已验证范围 |
|---|---|---|---|
| `android_v358v2` | Android V3.5.8.v2 | `mobile_android` / `V3.5.8.v2` / `Android_14` / `arm64-v8a` | 同一 CMSS/SPICE 协议族；验证 CAG、TLS、主链路、显示、输入、文本/图片剪贴板、文件下发、Opus 播放 |
| `uos_x86_v376` | UOS x86 V3.7.6 | `linux_x86-64_ce` / `3.7.6` / `UOS_20` / `x86_64` | 同一 CMSS/SPICE 协议族；验证相同核心链路，并覆盖 UOS watch、HDR、水印、AppV、Linux 重定向控制语义 |

两套 profile 的 HTTP 身份与能力矩阵、CMSS link 能力位、VD-agent 记录和外设控制结构均有离线字节级测试。

## 本轮线上闭包证据

| 链路 | Android V3.5.8.v2 | UOS x86 V3.7.6 |
|---|---|---|
| CAG / TLS / ICE | step2=200、原生 TLS 1.3、ICE 已发送 | step2=200、原生 TLS 1.3、ICE 已发送 |
| CMSS 主链路 | main init、agent logon state=1、RSA 登录成功 | main init、agent logon state=1、RSA 登录成功 |
| secondary channels | display/inputs/cursor/playback/record 五个通道 linked | 同左，五个通道 linked |
| 持续显示 | 987 帧、4 tile、1280x1024x32 | 923 帧、4 tile、1280x1024x32 |
| 4/16 tile 动态画质 | 16 tile 独立合成验证通过，PNG 156331B，1280x1024 | 16 tile 独立合成验证通过，PNG 156581B，1280x1024 |
| 鼠标/键盘 | 点击、移动、普通文本、Win+R 扩展键均送达 | 同左 |
| 文本剪贴板 | guest→host、host→guest、guest 回读均成功 | 同左 |
| 图片剪贴板 | guest→host 取得有效 PNG；host→guest 发送 32x24 PNG 后 guest 回读 `IMAGEOK:32x24` | 同左，guest 返回 DIB/System.Drawing.Bitmap/Bitmap/Format17 格式列表 |
| 主机→客户机文件 | 44B 文件，状态 `0 → 3` | 44B 文件，状态 `0 → 3` |
| 播放音频 | 独立 Opus 播放验证：48kHz、双声道、0.48 秒有效 WAV | 独立 Opus 播放验证：48kHz、双声道、0.48 秒有效 WAV |
| 单显示器重配置 | 1280x1024 → 1600x900 成功，服务端 monitor 配置同步 | 同左 |
| 关闭 | 发送 server disconnect 后保持协议状态可审计 | 同左 |

16-tile 证据已同时检查帧尺寸、瓦片数量、stream id 0 保留、YUV420P/YUV444P 平面格式，并对完整帧做非黑采样和目视检查；此前出现的绿色竖条/左侧缺块已由动态色度格式和 stream id 0 修复。

### 最新一次核心复验

在 1600x900、5 个 secondary channel 的同一资源上，Android 与 UOS profile 均重新执行了“先把输入重定向复位，再通过 host→guest 文本剪贴板粘贴 PowerShell 命令，由 guest 执行后写回新的文本剪贴板，host 再请求并校验唯一 marker”的闭环。两个 profile 的 marker 回读均成功，证明最新会话中主链路、输入通道、host→guest 文本剪贴板和 guest→host 文本剪贴板同时有效。

2026-12-11 的 Android 与 UOS 复验均使用 `raw TLS` 和已保存参数：TLS 与 step2=200 通过，main link 建立，agent logon state=1，分别收到 14/15 帧及 display/inputs/cursor/playback/record 五个通道。Android 会话随后发送标准画质与 30 FPS PING；画质/FPS 的服务端反馈已由原生客户端日志中的 PING 16 记录确认，发送与解析两侧均有字节级测试。

重复进行高频线上验证后，曾出现 TLS/step2 已通过但 main link 暂不建立的情况；未做连续重试，也没有把它解释为登录失效。当前登录 token 与数据面可达性必须分开判断。

## 纯协议算法实现

| 模块 | 内容 | 检验 |
|---|---|---|
| 标准 SPICE 图像 | LZ（PLT1/PLT4/PLT8/RGB16/RGB24/RGB32/RGBA/XXXA/A8）、GLZ（窗口字典与 alpha plane）、zlib+GLZ、QUIC helper、JPEG_ALPHA、palette cache | 已知向量、RGBA alpha、RGB16、PLT1、GLZ 同图引用、JPEG_ALPHA |
| 标准 draw 后端 | fill/copy/blend/opaque/rop3/stroke/text/transparent/alpha-blend/composite、copy-bits、clip、位置 mask、palette/image cache | 256 个 ROP3 真值表、16 个 ROPD 操作、Porter-Duff/disjoint/conjoint、PDF separable/HSL blend、1-bit/反向 mask、clip 子矩形采样、transparent `true_color`/raw blit、alpha flags、glyph origin/行序、虚线 stroke 均有测试 |
| ZIP/H.264 显示 | CMSS display stream 状态机、YUV 平面解析、4/16 tile 合成、动态分辨率 | 线上 4/16 tile 帧验证；熵解码调用随客户端交付的原生解码库，协议封装与合成为纯 Python |
| 桌面迁移 | `SpiceMigrationDstInfo`、migrate begin/cancel/switch/end、seamless begin/ack/nack、client migrate 帧 | DstInfo 编解码、状态机脱敏、main-channel 发送测试 |
| 外设控制与 vdisk | 440B `redirectMsg`、2332B `redirectVDiskMsg`、408B `redirectTwainMsg`、520B `RedirectPrinterMsgEx`；28B vdisk 请求头与 MAP/UNMAP/CREATE/CLOSE/REMOVE/RENAME/DIRINFO/QUERYVOL/READ/WRITE/FLUSH/LOCK | UOS `libvdisk` DWARF 的 offset/size 核对；全部核心 vdisk 记录编解码单测 |
| USB/IP | usbredir 0.7 全部控制/数据包、USBIPC 头、USB 重定向检查与 202 转发 | 纯 Python 编解码单测；当前 guest 未公布 usbredir 通道 |
| Android/OLE 剪贴板 | `text/uri-list` 文件列表、Android 210/211、`VDAgentOleNotfiyInfo` port/reconnect | 双向编解码与会话路由测试；133-138 仅在枚举中出现，两版客户端均无 struct/handler 或 guest 通告，不作为已支持 wire 路径 |
| 平台与传输 | 密码/SMS/trusted-device、ticket、deviceInfo、machineConnect、CSAP、CAG step1/step2、ICE、TLS、19B SpiceDataHeader、0x0A 分路 | 双版本线上实连与协议字节测试 |

## 自动检验

```text
PYTHONPATH=/root/cmccyun:/root/cmccyun/ydcloud-platform/protocol \
  /tmp/ydtest-venv/bin/python -m pytest -q protocol_client/tests
113 passed

compileall: OK
```

协议 coverage 当前结果：`complete_live=11`、`complete_offline=20`、`partial=4`、`client_only=1`，总协议覆盖率 `88.6%`，非硬件协议覆盖率 `100.0%`，`nonHardwareComplete=true`，`overallComplete=false`。

## 尚未闭合项

| 功能 | 仍缺什么 |
|---|---|
| 真实触摸屏 | 触摸编码、输入重定向和 `TOUCH_INJECT` 已实现；尚需物理触摸板验收 |
| 真实摄像头 | 控制记录已实现；UVC/H3C 帧数据面需真实 UVC 设备 |
| 真实打印机 | 配置/驱动与 520B 控制记录已实现；printredir 作业需真实打印机 |
| 真实扫描仪/无线设备 | 智能卡 VSCARD 与 TWAIN 408B 记录已实现；扫描图像和无线设备需真实硬件 |

多 surface 热插拔当前受资源策略关闭；monitor/动态屏 109/DP16/DPI 记录已离线闭合。USB/vdisk/打印/扫描通道当前未被 guest 公布，但其控制与数据编解码不作为真实硬件验收的替代证据。

## 结论

**除真实触摸屏、摄像头、打印机和扫描仪/无线设备外，两版本的纯协议能力已全部打通。** 核心链路已有双版本线上证据，本轮 Android 与 UOS 又各自完成一次 TLS/主链路复验；标准 draw、vdisk、USB、watch、migrate 等非硬件链路达到算法/离线闭合。为避免把控制记录误写成真实外设数据面，`overallComplete` 仍为 `false`，但 `nonHardwareComplete` 为 `true`。
