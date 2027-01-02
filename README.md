# ydcloud-platform

移动云电脑（Ecloud/H3C CAG + CMSS）多租户控制面与纯协议保活平台。仅供授权账号和
授权云电脑使用。

- 后端：Rust / Axum / SQLite
- 前端：Nuxt 3 静态 SPA
- 协议：基于 Android V3.5.8.v2 与 UOS x86 V3.7.6 逆向边界的 Python bridge
- 默认端口：`55088`

## 能力边界

- 多租户注册、登录、管理员和租户隔离
- 密码、短信、可信设备、双因子认证链路
- 机器发现、绑定、CSAP、CAG step1/step2、ICE、TLS 1.3、CMSS 主链路
- 持续显示、输入、光标、剪贴板、文件、音频、USB/vdisk 等纯协议记录
- 持久化失败退避、单会话 holder、优雅拆除和原生心跳
- 除真实触摸屏、摄像头、打印机、扫描仪/无线设备外，两版客户端的非硬件协议已闭合

详细覆盖证据和未闭合项见 [Ecloud/CMSS 协议覆盖审计](docs/ecloud-protocol-coverage.md)。

## 纯协议链路

```text
账号认证 → ticket/token → CEM machineConnect → CSAP
  → CAG step1/step2 → ICE → TLS 1.3
  → CMSS 0x0A demux → main link/ticket/MAIN_INIT
  → agent logon(state=1) → secondary channels → desktop data plane
```

完整算法、状态机、心跳、失败分类和工程教训见
[纯协议闭合链路与经验教训](docs/pure-protocol-closure.md)。

## 安全部署

**仓库和镜像不包含任何管理员密码、CEM 密钥、代理口令或账号数据。** 首次部署必须
自行生成管理员密码并提供 CEM 环境。

```bash
mkdir -p data/secrets
cp protocol/secrets_seed/cem_env.example.json data/secrets/cem_env.json
cp examples/proxy.env.example data/proxy.env
chmod 600 data/proxy.env data/secrets/cem_env.json

# 编辑 data/proxy.env，设置 ADMIN_USERNAME / ADMIN_PASSWORD
# 编辑 data/secrets/cem_env.json，填入自己的 CEM 凭据

# 先导入编译机验证过的镜像，并将 YD_IMAGE 设为该镜像的标签
docker compose up -d --no-build --pull never
```

访问 `http://<host>:55088`。`ADMIN_PASSWORD` 未设置时后端会拒绝启动；管理密码、
代理口令和 CEM PEM 只通过 0600 挂载文件注入，不写入镜像层。

`HTTP_PROXY` / `HTTPS_PROXY` 只用于 CEM 控制 API。CAG/CSAP 桌面网关使用独立的
直连 HTTP 会话，不会继承代理变量，也不依赖 `NO_PROXY` 中预先写入网关 IP。

Compose 默认只监听控制台端口 `55088`。桌面连接使用云端下发的网关，不需要本机监听 `18899`。
只有已部署独立隧道时才在 `data/proxy.env` 同时填写 `YD_CAG_HOST` 和 `YD_CAG_PORT`。
升级旧版时，如需保留原有隧道，请在重建容器前显式填写这两项。不要将其指向控制台。
详见[桌面网关不可用](docs/keepalive-boundaries.md#桌面网关不可用)。

## Docker

部署机只运行已验证的镜像。设置 `YD_BUILD_HOST` 为专用编译机的 SSH 地址后，
可用 `scripts/remote-build.sh` 远程构建并导入候选镜像。脚本不会切换线上服务。
单独执行验证用 `scripts/remote-build.sh --verify-only`。参见
[部署与资源检查](docs/release-process.md)。

已有私有仓库读取权限时，可直接拉取固定版本。

```bash
export YD_IMAGE=docker.io/sdars666/aurora-vault:ydcloud-platform-1.0.2
docker pull "$YD_IMAGE"
```

运行镜像时仍需挂载 `/data`，其中至少包含：

```text
/data/secrets/cem_env.json
/data/proxy.env
/data/platform.db
```

## 发布

在与 `main` 同步的干净工作树中设置 `YD_BUILD_HOST`，并通过本机 Docker CLI
登录有推送权限的账号。构建、测试与镜像推送使用专用编译机。

```bash
VERSION=1.0.2 PUSH=1 scripts/release.sh
```

发布门禁会运行协议测试、前端类型检查与构建、Rust 测试与构建、Compose 校验、本地凭据扫描，
并检查镜像内没有 `cem_env.json` 或 `ADMIN_PASSWORD` 环境变量。详细步骤见
[发布与回滚流程](docs/release-process.md)。

## 运行检查

```bash
python3 scripts/protocol-healthcheck.py --min-uptime 600
curl -fsS http://127.0.0.1:55088/api/health
docker inspect ydcloud-platform --format 'RestartCount={{.RestartCount}}'
```

健康检查不输出账号、密码、token、ticket、VMID、云电脑 ID 或地址。

## 文档

- [纯协议闭合链路与经验教训](docs/pure-protocol-closure.md)
- [保活可靠性边界](docs/keepalive-boundaries.md)
- [数据面故障复盘](docs/ecloud-dataplane-outage-2026-12-11.md)
- [前端 API 合同](docs/frontend-api-contract.md)
- [发布与回滚流程](docs/release-process.md)

## 开发与测试（在编译机执行）

```bash
cd protocol && python3 -m unittest discover -s tests -p 'test_*.py'
cd frontend && npm ci && npm run typecheck && npm run generate
cd backend && cargo test --release --locked && cargo build --release --locked
```

GitHub Actions 对 PR 和 `main` 执行同样的三组门禁。
