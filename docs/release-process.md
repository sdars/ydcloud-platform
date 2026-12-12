# 发布与回滚流程

## 版本约定

- 后端 Cargo 版本、Docker tag 和 GitHub release tag 保持一致。
- 发布 tag 使用 `vMAJOR.MINOR.PATCH`，Docker 同时推送精确版本和 `latest`。
- Docker Hub 默认镜像：`sdars666/ydcloud-platform`。

## 发布前门禁

```bash
scripts/verify.sh
python3 scripts/protocol-healthcheck.py --min-uptime 600
```

`verify.sh` 覆盖：

1. 协议单元测试与 `compileall`；
2. 前端类型检查与静态生成；
3. Rust release 构建；
4. compose 配置校验；
5. 本地凭据泄漏扫描。

## 构建与发布

```bash
VERSION=1.0.0 PUSH=1 scripts/release.sh
```

脚本会拒绝以下情况：

- 版本号不是 `x.y.z`；
- 镜像 `/app/protocol` 内包含实际 `cem_env.json`；
- 镜像 `Config.Env` 包含 `ADMIN_PASSWORD`；
- 协议测试失败。

## GitHub 流程

```text
release/vX.Y.Z branch
  → pull request
  → CI: protocol / backend / frontend
  → merge to main
  → tag vX.Y.Z
  → GitHub release
```

不允许直接把协议修复绕过 PR 推到 `main`。紧急回滚也必须走可审计提交。

## 运行态验收

```bash
docker compose up -d --no-build
python3 scripts/protocol-healthcheck.py --min-uptime 60
docker inspect ydcloud-platform --format 'RestartCount={{.RestartCount}}'
```

至少观察 15 分钟，确认：

- `connected=true`、`auth_stage=holding`；
- `main_linked/ticket_ok/main_init_seen=true`；
- `agent_logon_state=1`；
- `hold_heartbeats` 持续增长；
- `tls_stream_desync=false`；
- `close_reason` 为空；
- 容器 `RestartCount=0`；
- 远端云电脑重启计数不增长。

## 回滚

回滚镜像必须使用已发布、已验收的精确版本 tag，不使用 `latest`。数据库和
`/data` 状态保持挂载，不删除运行目录。回滚后重新执行健康检查并保留日志。
