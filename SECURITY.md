# Security Policy

## 凭据边界

- `data/proxy.env`、`data/secrets/cem_env.json`、运行数据库和协议日志永远不进入 Git。
- `protocol/secrets_seed/cem_env.json` 只用于本地操作，已被 Git 和 Docker 构建上下文同时排除。
- 镜像不设置 `ADMIN_PASSWORD`，也不包含实际 CEM 密钥。
- 健康检查和 bridge 公开输出不得包含账号、手机号、token、ticket、VMID、云电脑 ID、
  CAG 地址、connectStr 或客户机凭据。

## 报告问题

请通过 GitHub Security Advisory 私下报告凭据泄漏、鉴权绕过或跨租户访问问题，不要在
公开 issue 中粘贴可用于登录或连接云电脑的数据。

## 发布前检查

```bash
scripts/verify.sh
python3 scripts/check_repo_secrets.py
```

发布脚本还会检查镜像 ENV 中不存在 `ADMIN_PASSWORD`，并确认镜像内不存在实际
`cem_env.json`。
