# CPAMP 个性化版 v2 升级与维护

本分支 `ip-stats-v2` 基于上游 `v2.0.4`，保留客户端 IP 统计、请求监控 IP 列、IP 数据库管理。原分支 `ip-stats` 保留 v1 代码。安全中心、审计和自动封禁不再提供，既有防火墙规则和外部任务请单独核对。

**已有 v1 实例先固定原镜像并暂停自动拉取。** 不要在旧 Compose 项目直接拉取新的 `latest`，也不要让 v2 直接挂载 v1 的数据目录。以下操作在 Linux Docker 宿主机用 Bash 执行。

## 1. 取得目标镜像

发布者将 `ip-stats-v2` 推送到 fork 后，在 Actions 的 Docker 手动发布工作流选择这个分支。工作流只允许该分支发布，支持 linux/amd64 和 linux/arm64。首次迁移从成功任务的摘要中复制完整 `ghcr.io/wordyuan/cpamp@sha256:…`。在发布成功前，仓库配置不会改变已有远端标签。

| 镜像标签 | 用途 |
| --- | --- |
| `ghcr.io/wordyuan/cpamp:v2` 和 `:latest` | 默认 full 镜像，沿用上游内置 CPA 8.1.29，亦可接外部 CPA |
| `ghcr.io/wordyuan/cpamp:v2-slim` | 轻量镜像，外接 CPA 时无需另外准备内置引擎 |
| `v2.0.4-wy.<构建序号>`、`sha-<提交前12位>` | 对应具体发布，slim 另带 `-slim` 后缀 |

避免再运行旧 `ip-stats` 分支的 v1 发布任务，它仍可覆盖同仓库的 `latest`。v2 部署优先固定摘要。新安装可用本分支的 `docker-compose.yml`，设置 `CPAMP_IMAGE` 后在全新项目执行 `docker compose -p cpamp-v2 up -d --no-build`。迁移旧数据时使用下一节的升级脚本。

也可以在本分支干净的 Linux 检出目录本地构建，使用本地不可变镜像 ID 完成迁移，无需等待远端发布。

```bash
docker build --target full --build-arg VERSION=v2.0.4 \
  --build-arg SOURCE_COMMIT="$(git rev-parse HEAD)" -t cpamp-ip:v2-local .
IMAGE=$(docker image inspect cpamp-ip:v2-local --format '{{.Id}}')
```

## 2. 备份与预检

- 确认旧 Manager 属于 v1.14.x。保存原镜像 ID、Compose、环境文件和管理员密钥，单独备份外部 CPA 配置和认证目录。安排停写窗口或使用一致性快照备份完整 Manager 数据目录，尤其是 `usage.sqlite`、`data.key`、`ipregion/` 和归档。不要只复制在线 SQLite 主文件。若为备份临时停机，先恢复原运行状态再执行脚本，便于回滚。
- 确认数据库与密钥位于同一精确挂载。保留旧容器、数据卷和原镜像。按全量历史迁移预留独立数据卷、运行卷、备份卷和临时空间。状态目录应独立于这些目录和 CPA 文件。
- 在与目标镜像相同提交的仓库根目录执行。选用外接模式时，原 CPA 继续运行，客户端沿用现有推理地址。示例中的容器名、网络和镜像须换成实际值。若使用上节本地镜像 ID，跳过远程 IMAGE 赋值。

```bash
docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Networks}}'
IMAGE='ghcr.io/wordyuan/cpamp@sha256:<发布摘要>'
MANAGER='原Manager容器名'
CPA='原CPA容器名'
NETWORK='原CPA所在网络'
STATE='/srv/cpamp-v2/upgrade-state'
args=(--image "$IMAGE" --manager "$MANAGER" --mode external
      --cpa "$CPA" --network "$NETWORK" --state-dir "$STATE")
bash bin/upgrade-cpamp-v2.sh "${args[@]}" --plan-only
```

若通过反向代理访问，在预览前给 `args` 追加 `--public-origin https://实际域名`。只有已确认版本时才传 `--source-version v1.14.x` 和 `--cpa-version v8.2.0`，替换为真实版本。不要把 fork 构建号当作上游补丁号。旧 Manager 明确配置过单层可信代理且仍适用时，预览前追加 `args+=(--inherit-env USAGE_TRUSTED_PROXY_IP)`。不确定时保持未配置。预览只读取部署元数据，实际迁移仍需验证数据库和历史。

## 3. 迁移与验收

核对计划中的源、目标、端口、网络和停止对象。确认仅停旧 Manager 后执行同一组参数，按提示输入 `UPGRADE`。

```bash
bash bin/upgrade-cpamp-v2.sh "${args[@]}"
```

1. 打开脚本打印的引导地址，使用原 Manager 管理员密钥登录。核对历史差异，已清理的原始事件无法从汇总恢复 IP。
2. 选择 **External CPA**，填写从新容器可访问的 CPA 地址和管理密钥。容器之间使用共享网络内的服务名。保存管理入口前缀，按提示验证、激活并重启。之后从管理前缀登录。反代需将引导和管理请求完整转发到 CPAMP，保留查询参数并允许所需上传大小。
3. 两个镜像都预置 IPv4 和 IPv6 官方 XDB。v1 自定义快照与显示配置单独保存在 `/data/ipregion/`。先检查「系统 → IP 数据库管理」，需要时从备份重新上传两族 XDB 并确认映射、切换和显示设置。要原样恢复整个目录，可在新容器停机且目标尚无该目录时，按下方示例复制。不要覆盖新目录或替换 v2 的数据库、密钥。
4. 发一笔已知来源的请求，在请求监控切换到完整显示，核对 IP 和客户端统计。用量分析选择客户端 IP，检查按费用排序、默认每页 10 条、20/50 条切换、搜索及明细跳转。只对本页非空地址查库，每批最多 50 个。未知来源单独分组。优先采用 CPA 给出的有效 `resolved_client_ip`；未提供时保留直连 IP。仅当存储的地址匹配配置的单层代理时，才采用转发链最末一项，末项无效时回退到存储地址。首次建索引可能延后采集启动。

可选的目录恢复示例适用于默认命名卷方案，`V2` 替换为脚本打印的新容器名。确认备份来自可信的原实例，且仅包含 IP 库目录内容。

```bash
V2='新Manager容器名'
IP_BACKUP='/srv/backup/cpamp/ipregion'
docker stop "$V2"
docker run --rm --volumes-from "$V2" --user 10002:10002 \
  --mount "type=bind,src=$IP_BACKUP,dst=/backup,readonly" \
  --entrypoint /bin/sh "$IMAGE" -ec \
  'test ! -e /data/ipregion && mkdir -m 700 /data/ipregion && cp -R /backup/. /data/ipregion/'
# 确认复制成功、权限正确后再启动
docker start "$V2"
```

若旧库目录限制读取权限，优先通过管理页面上传。不要修改整个数据卷的属主。

## 4. 恢复与回滚

以下命令按需单独执行。恢复和回滚都使用原状态目录。回滚前先备份 v2 新数据。脚本恢复原容器，v2 新写入不会反向写入 v1。若外部 CPA 已移除 v0，恢复 v1 管理能力还要恢复兼容的 CPA 版本及对应配置。

```bash
bash bin/upgrade-cpamp-v2.sh --state-dir "$STATE" --status
# 中断后继续
bash bin/upgrade-cpamp-v2.sh --state-dir "$STATE"
# 仅在决定回退时执行
bash bin/upgrade-cpamp-v2.sh --state-dir "$STATE" --rollback
```

日常备份同时覆盖新实例的 `/data` 和 `/runtime`。保留个性化功能时使用本分支镜像更新，官方控制面槽位更新会换掉定制代码。若明确改用不带 IP 函数的官方镜像，先停机备份，再用本分支的 `/usr/local/bin/cpamp cleanup-derived --drop-client-ip-index --db-path /data/usage.sqlite` 对要切换的数据库离线清理。本分支 v1 到 v2 的正常迁移无需执行该操作。

## 5. 同步上游

上游仓库为 `https://github.com/cpamp-hq/cpamp.git`。在 v2 工作目录合并已审阅的正式标签，保留 fork 提交。下面的版本号替换为目标版本。

```bash
git switch ip-stats-v2
TAG=v2.0.4
git fetch --no-tags upstream "refs/tags/$TAG:refs/tags/$TAG"
git merge --no-ff "$TAG"
```

同步时检查管理路由白名单、费用计算、SQLite 索引及授权，更新 Compose 构建版本、内嵌模板和 `bin/release/embedded-third-party-inventory.txt`。验证通过后推送分支并手动发布。Windows 本地验证建议用独立的 LF 检出目录，许可证、SVG 和部分 SQL 测试按字节比对。
