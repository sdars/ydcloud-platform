# Contributing

## 分支与 PR

- `main` 只接受通过 PR 的修改。
- 分支命名：`fix/...`、`feat/...`、`docs/...`、`release/vX.Y.Z`。
- PR 必须描述协议边界、失败模式和验证证据。
- 涉及心跳、TLS、holder、重连、拆除或凭据的修改必须补充回归测试。

## 必须保持的不变量

- outband proxy 心跳为精确 4 字节 `0a 00 00 00`，且不早于 30 秒空闲。
- 调度和失败恢复不得调用 `resourceOperate=restart`。
- 一个 holder 只持有一条 live 会话，不得进程内高速重连。
- bridge 的持久化 retry deadline 对全部调度模式生效。
- 优雅、故障、孤儿和强制拆除必须使用持久化 marker 区分。
- 所有二进制载荷经过 `json_safe` 边界。
- 凭据不得进入源码、镜像、日志、测试夹具或前端状态。

## 远程检查

将 `YD_BUILD_HOST` 设为专用编译机的 SSH 地址。部署机只导入通过验证的镜像。

```bash
scripts/remote-build.sh --verify-only
```
