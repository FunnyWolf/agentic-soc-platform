# ASP Docker Compose 部署

英文版本：[README.md](README.md)

该发布包用于在单台 Linux 主机上通过 Docker Compose 部署 ASP。

> 所有命令都在名为 `asp-compose` 的部署目录中执行。不要修改目录名，否则 Docker Compose project name 和 named volumes 名称会发生变化。

## 首次部署

初始化并启动：

```bash
./scripts/init.sh
```

`init.sh` 会创建运行目录、`compose.override.yaml` 和 `.env`，生成 Django、PostgreSQL、Redis、RustFS 随机凭据，拉取镜像、执行数据库迁移并启动服务。

检查部署：

```bash
./scripts/doctor.sh
```

创建管理员：

```bash
docker compose exec asp-web python manage.py createsuperuser
```

## 环境变量

部署配置保存在 `.env`。初始化生成的随机服务凭据无需手工修改；初始化后不要只修改 PostgreSQL、Redis 或 RustFS 密码，否则应用与服务端凭据会不一致。

设置 `WEBHOOK_SHARED_SECRET`（可用 `openssl rand -hex 32` 生成），并在 Splunk、Kibana 和 Wazuh 的 webhook 请求中添加 `X-Webhook-Secret` 请求头。未配置该密钥时，所有 webhook 请求都会被拒绝。配置发送端和 `.env` 后，重新启动应用服务。

修改其他 `.env` 配置后执行：

```bash
docker compose up -d
./scripts/doctor.sh
```

## 本地 Wazuh 演示

先启动 ASP Compose 并设置 `.env` 中的 `WEBHOOK_SHARED_SECRET`。然后在 `deploy/wazuh-lab` 目录启动本地 Wazuh Manager、Indexer 和 Dashboard：

```powershell
docker compose --env-file ..\asp-compose\.env --profile setup run --rm wazuh-certs-generator
docker compose --env-file ..\asp-compose\.env --profile setup run --rm --no-deps wazuh-certs-permissions
docker compose --env-file ..\asp-compose\.env up -d
.\configure-integration.ps1
```

首次启动时先生成证书；后续只需重启 Compose 服务时，可跳过前两条命令。该集成会将等级不低于 3 的 Wazuh 告警转发到 ASP。Wazuh Dashboard 使用 `https://localhost:8444`（演示账号 `admin` / `SecretPassword`），ASP 仍使用 `https://localhost:8443`。此密码仅供本机演示，不要将端口暴露到公网。要直接向 ASP webhook 发送一条模拟告警：

```powershell
$env:WEBHOOK_SHARED_SECRET = (Select-String '^WEBHOOK_SHARED_SECRET=' ..\asp-compose\.env).Line.Split('=', 2)[1]
python .\simulate_wazuh_alerts.py --scenario brute_force
Remove-Item Env:\WEBHOOK_SHARED_SECRET
```

该模拟器直接把 Wazuh 格式的告警发送到 ASP，不代表 Wazuh Agent 已经接入或产生了真实检测事件。发送端和 ASP 必须使用相同的 `WEBHOOK_SHARED_SECRET`。

## Elastic 告警与报表

在 ASP 的“系统设置 → SIEM → ELK”中配置 Elastic 主机地址和专用 API Key，先使用“检查”确认连接。开启“从 Index 处理告警”，并将“Index 行动”设为 Elastic Security 告警索引（例如 `.alerts-security.alerts-*`）；使用 Kibana Action Connector 时填写其对应索引。API Key 需要具备连接测试和读取目标索引所需的权限。

“检查”会同时验证 Index 行动能否搜索。若提示没有匹配索引，请先在 Elastic 中创建并填入实际告警索引；读取 `.alerts-*` 等受限索引时，API Key 还需要对应的受限索引读取权限。普通 `logs-*` 日志不会自动变成 ASP 告警，应配置 Elastic Security 告警索引或 Kibana Action Connector 的告警索引。

确认以下后台服务正在运行：

```bash
docker compose ps asp-worker-elk-action asp-worker-module asp-worker-case-analysis asp-worker-dashboard-cache
```

Module worker 只有在模块成功处理后才确认 Redis 消息；处理失败的消息会保留并在空闲 5 分钟后重新领取。无效 JSON 会写入对应的 `<stream>:dead-letter` stream。若 Redis 因 stream 长度限制删除了仍在 pending 的消息，`XAUTOCLAIM` 会把消息 ID 和原因写入 dead-letter，但原始内容无法恢复；排查时查看 worker 日志和 Redis 监控。

首次启用时，worker 默认从最近一次轮询间隔开始读取。若要回填历史告警，请先用较短时间范围试跑，再按需扩大；每条新告警都可能创建 Case 并排入 AI 调查，从而消耗已配置模型的额度。以下日期仅为示例，可替换成所需的 UTC 起始时间：

```bash
docker compose run --rm asp-worker-elk-action python manage.py run_elk_action_worker --once --start-time 2026-11-29T00:00:00Z
```

首次部署和升级脚本会执行数据库迁移。收到真实告警后，等待 ELK、Module、Case Analysis 和 Dashboard Cache worker 处理；Dashboard 可导出 24 小时、7 天或 30 天的汇总 CSV，单个 Case 页面展示 AI 调查报告。

AI 调查报告需要一个已启用且带有 `structured_output` 标签的 LLM。在“系统设置 → LLM 提供商”中添加自己的兼容服务商配置，选择该标签，先检查连接再保存。也可以把自己的 provider 环境变量保存在部署目录的 `.env` 中，然后运行 `docker compose run --rm asp-migrate` 同步配置并重启 Case Analysis worker。不要使用共享 API Key，也不要把真实密钥写入示例文件或提交到 Git。

在“系统设置 → 威胁情报”中可以配置 OTX、OpenCTI 和 AbuseIPDB。AbuseIPDB 仅查询公网 IP；请在 AbuseIPDB 注册自己的 API Key，然后在页面中保存并检查连接。不要把 API Key 写入代码或提交到 Git。

## HTTPS 证书

默认 HTTPS 入口为：

```text
https://<server>:443
```

如果 `certs/asp.crt` 和 `certs/asp.key` 不存在，前端首次启动时会生成自签名证书。正式环境请把证书放到：

```text
certs/asp.crt
certs/asp.key
```

替换证书后重启前端：

```bash
docker compose restart asp-frontend
```

## 管理界面

- Redis Stack UI：`http://<server>:8001`
- RustFS Console：`http://<server>:9001`

端口和绑定地址由 `.env` 中的 `ASP_MANAGEMENT_BIND`、`ASP_REDIS_UI_PORT`、`ASP_RUSTFS_CONSOLE_PORT` 控制。生产环境应通过防火墙或 VPN 限制访问。

## 定制内容

`init.sh` 会创建：

```text
custom/modules/
custom/playbooks/
custom/data/modules/
custom/data/siem/
custom/data/playbooks/
custom/requirements.txt
```

只修改 Module、Playbook 或 SIEM YAML 后，在 ASP 的 Custom Console 中执行 `Refresh / Validate`。

新增 Python 依赖时，写入 `custom/requirements.txt` 并执行：

```bash
docker compose run --rm asp-custom-deps
docker compose restart asp-web asp-worker-module asp-worker-playbook
./scripts/doctor.sh
```

## Compose 定制

已有配置优先写入 `.env`。需要增加 volume、环境变量、command 或其他服务级覆盖时，编辑 `compose.override.yaml`。

不要直接修改官方 `compose.yaml`；升级时最新发布包会覆盖该文件。发布包不包含 `.env`、`compose.override.yaml`、`custom/`、`certs/` 和 `logs/`。

## 运维

查看状态并运行完整诊断：

```bash
docker compose ps
./scripts/doctor.sh
```

查看服务日志：

```bash
docker compose logs --tail=100 <service>
docker compose logs -f <service>
```

Nginx 和后端进程日志也会写入 `logs/`。

重启、停止和启动：

```bash
docker compose restart
docker compose stop
docker compose up -d
```

不要执行 `docker compose down -v`，除非明确要删除全部持久化数据。

## 备份 & 恢复

创建停机全量备份：

```bash
./scripts/backup.sh
```

指定其他备份根目录：

```bash
./scripts/backup.sh /mnt/asp-backups
```

恢复全量备份：

```bash
./scripts/restore.sh /path/to/asp-full-backup
```

恢复会替换当前部署文件和 Docker named volumes。脚本会在停止服务前校验备份 manifest、SHA-256、归档文件和 Compose 配置。

## 升级

先在当前部署目录创建全量备份：

```bash
./scripts/backup.sh
```

返回父目录，下载并覆盖最新发布包，然后执行新包中的升级脚本：

```bash
cd ..
curl -fL -o asp-compose.tar.gz https://github.com/FunnyWolf/agentic-soc-platform/releases/latest/download/asp-compose.tar.gz &&
tar -xzf asp-compose.tar.gz &&
rm asp-compose.tar.gz &&
cd asp-compose &&
./scripts/upgrade.sh
```

升级脚本会更新镜像、停止旧版本应用服务、执行目标版本升级操作和数据库迁移、启动服务并运行 `doctor.sh`。升级不会自动回滚；需要完整恢复时使用升级前的全量备份。
