# 发布与回滚流程

## 版本约定

- Cargo 版本 `MAJOR.MINOR.PATCH` 对应 GitHub 标签 `vMAJOR.MINOR.PATCH`。
- Docker Hub 固定使用私有仓库 `docker.io/sdars666/aurora-vault`。
- 标签由原镜像名和原标签组成。本次使用 `ydcloud-platform-1.0.11` 和
  `ydcloud-platform-latest`，两者指向同一镜像摘要。

## 在专用编译机构建

部署机通过已有 SSH 身份连接编译机，主机密钥应已核对。设置 `YD_BUILD_HOST`
后运行 `scripts/remote-build.sh`。脚本通过 Git 文件清单同步构建输入，
新增源码应先加入 Git 文件清单。数据库、真实配置、运行库和日志留在部署机。
编译机需预置 `ydcloud-platform:buildmachine`。构建从该镜像的停止容器中只取编解码依赖，
逐文件核对 Git 索引中的对象 ID；缺失或不匹配会中止，不回退到上传本地运行库。

每次构建使用独立临时目录和 Buildx 构建器。镜像构建会执行 Rust 测试、
前端类型检查与静态生成、协议回归测试。脚本在禁用外部网络的临时容器中
验证 API 和前端入口，成功后才传回镜像并校验 SHA-256。退出时自动清理本次
构建器及缓存、临时容器、远程候选镜像、临时文件和 SSH 控制连接。
`--verify-only` 仅在编译机验证。脚本不会发布到镜像仓库或重启线上服务。

替换时记录脚本输出的候选镜像标签并保存正在运行的镜像，使用部署目录的
`YD_IMAGE` 指向候选镜像。确认备份后按下方运行态验收步骤切换。

## 发布前门禁

完整依赖检查在编译机执行，在线健康检查在部署机执行。

```bash
scripts/verify.sh  # 编译机
python3 scripts/protocol-healthcheck.py --min-uptime 600  # 部署机
```

`verify.sh` 覆盖：

1. 协议单元测试与 `compileall`；
2. 前端类型检查与静态生成；
3. Rust 调度、子进程与资源回收测试及 release 构建；
4. compose 配置校验；
5. 本地凭据泄漏扫描。

## 构建与发布

将 `YD_BUILD_HOST` 设为已验证的 SSH 编译机地址。使用已登录 Docker Hub
的本机客户端启动脚本，Docker 引擎在编译机上构建、验证并推送同一个候选镜像。
脚本从 Cargo 读取版本，将当前提交写入镜像标签，并在退出时清理本次临时标签。

```bash
VERSION=1.0.2 PUSH=1 scripts/release.sh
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
docker compose up -d --no-build --pull never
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

## 资源回归检查

- 调度器在到期或配置变更时才唤醒。账号停用应停止对应的桌面进程。
- 正常保活和详情页共用一个串行 Python 工作进程。每次请求结束关闭本次
  HTTP 连接，空闲 90 秒后回收工作进程。进程异常退出时不得重放未完成操作。
- 桌面状态每 5 秒落盘一次，断开时立即更新。Docker 每 60 秒使用 Rust
  二进制检查 API。后台标签页和离线页面不应继续轮询。
- 同一账号、同一连接的连续正常心跳按 5 分钟窗口汇总，详情中的
  `heartbeat_count` 为该窗口的次数。告警、失败、切换和历史记录独立保留。
  统计时不要把汇总行数当作心跳次数。

## 回滚

回滚镜像必须使用已发布、已验收的精确版本 tag，不使用 `latest`。数据库和
`/data` 状态保持挂载，不删除运行目录。回滚后重新执行健康检查并保留日志。
