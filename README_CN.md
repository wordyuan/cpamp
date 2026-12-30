<!-- ip-stats:start -->
# CPAMP 个性化版 · `ip-stats`

[English](README.md) · [Docker 部署与升级](#docker-部署与升级) · [IP 库配置](#客户端-ip-归属地) · [切回上游](#客户端-ip-筛选与回退) · [上游 README 原文](#上游-readme-原文)

> [!IMPORTANT]
> 本分支的 Docker 镜像为 **`ghcr.io/wordyuan/cpamp:latest`**。下方上游原文中的安装脚本、镜像和在线演示面向上游版本。

## 个性化版增加了什么

以下差异以本分支合入的上游 `maint/1.14` 为基准。「新增」表示新入口或新分析页，「增强」表示在已有页面中增加的操作。

| 类型 | 面板入口 | 本分支提供的功能 |
| --- | --- | --- |
| **新增** | 用量分析 → 客户端 IP 分析 | 按费用查看 IP 排行，核对请求数、Token、模型明细、归属地和运营商，按 IP 查看相关请求。 |
| **新增** | [安全中心](deploy/security-center/README.md) | 分开查看安全事件和管理审计，折叠疑似转发后分页，按范围清理历史。可接入 Fail2ban 管理封禁。 |
| **新增** | [IP 数据库管理](#客户端-ip-归属地) | 分别为 IPv4 和 IPv6 选择官方库或自定义库，上传 XDB、映射字段、对比查询结果并热切换。 |
| **增强** | 请求监控 | 按客户端 IP 筛选，分列查看 IP 和会话 ID。实时请求显示 Fast 标记以及客户端、上游协议。 |
| **增强** | 凭证管理 | 在列表或卡片中直接修改权重，结合当前调度策略查看权重是否生效。 |
| **增强** | 系统信息 → [软件更新](docs/update-check.md) | 可检查个性化版或上游发行通道。切换通道只影响更新检查和提醒，部署的镜像保持不变。 |

### Docker 部署与升级

已有个性化版部署可沿用原端口、密钥和可写的 `/data` 挂载。使用仓库的 [Compose 示例](docker-compose.manager.yml) 或下方上游示例时，请将 **`cpa-manager-plus` 服务**的 `image` 改为 `ghcr.io/wordyuan/cpamp:latest`，保留 CPA 网关镜像。

<details>
<summary>展开查看更新命令、安全设置密码和代理配置</summary>

本分支通过 [GitHub Actions](.github/workflows/docker-publish.yml) 手动发布镜像。镜像发布后，在原部署目录执行以下命令。若原来使用 `-f` 指定文件，请沿用相同的主文件和覆盖文件。

```bash
docker compose up -d --pull always --no-build --no-deps cpa-manager-plus
```

- **安全中心**默认关闭。仅查看日志可先启用「仅观察」。升级会移除旧版独立采集策略，保留日志来源的启用状态和历史记录。宿主机封禁需要另行[部署 Fail2ban 桥接](deploy/security-center/README.md)。
- **安全设置密码**可选。仓库示例已在服务的 `environment` 中声明 `CPAMP_SECURITY_CLEANUP_PASSWORD: "${CPAMP_SECURITY_CLEANUP_PASSWORD:-}"`。旧版 Compose 如缺少该行，可按需补上。在部署目录的 `.env` 中设置同名变量并重建容器后，进入「安全设置」时验证密码，同一标签页内有效 8 小时。清理历史仅需预览并确认。未设置或留空时无需额外密码。
- **可信代理**按入口分别配置。用量分析和请求监控的 `USAGE_TRUSTED_PROXY_IP` 仅适用于单层专用可信代理，填写 CPA 实际看到的代理 IP。管理审计请在「安全设置 → 日志来源 → CPAMP」中[试读客户端 IP](deploy/security-center/README.md#面板客户端-ip)。

</details>

### 客户端 IP 归属地

用量分析和安全中心共用本机 [ip2region](https://github.com/lionsoul2014/ip2region) 数据。默认第一行显示到区县，第二行显示运营商和所属组织。悬停或点按省略的内容可查看全文。客户端 IP 排行超过 8 条时，仅查询当前可见行的归属地，搜索仍覆盖完整统计。地区排行按城市汇总。查询不会外发 IP 或改写历史记录。通过代理访问时，结果可能对应代理出口。

<details>
<summary>展开查看官方库更新、自定义 XDB 字段映射和持久化</summary>

从侧栏或客户端 IP 排行进入「IP 数据库管理」。在「归属地展示设置」中选择地名层级、网络字段、分隔符、去重和截断方式，并在紧凑双行、极简单行和完整展示之间切换。预览默认使用示例数据。在页面顶部查询 IP 后，预览会使用该 IP 的查询结果。同一文件的自定义映射下拉框也会显示查询到的列值。点击「保存并应用」后，展示设置对两种协议和所有面板用户生效。设置保存在数据目录的 `ipregion/display.json`，不会改变测试查询或城市汇总。

IPv4 和 IPv6 的数据源及字段映射分别配置。

- **官方库**优先使用已安装的快照，快照缺失或损坏时使用预置文件。点击「检查 IP 库更新」会按需访问 GitHub 官方仓库，不会定时检查 IP 库。「立即更新」只下载有变化的文件。请保持页面打开，等待服务端核验大小、Git 对象标识并试读。更新失败时继续使用原库，已启用的自定义库不受影响。
- **自定义库**每次上传一个 XDB，最大 512 MiB。反向代理也需允许相应大小。用同一公网 IP 对比官方库和自定义库。替换自定义库时，可对比「生效中」和「待应用」的结果。核对原始字段后点击「保存并应用」，无需重启。校验失败时保留原库。仅可删除未启用的文件。

上传时显示浏览器已发送的字节数、百分比和传输速度。达到 100% 后仍需等待服务端校验。服务端读取请求体的时限为 5 分钟。排查慢上传时，可在服务端日志中搜索 `ip2region upload`，对比 `receive`（接收、写入和计算摘要）、`sync_close`（同步并关闭文件）和 `validate_save`（试读并保存配置）的耗时。

| 字段格式 | 按 `\|` 分隔的列顺序 |
| --- | --- |
| 官方新版 · 5 段 | 国家、省份、城市、运营商、国家简称 |
| 旧版 · 5 段 | 国家、区域、省份、城市、运营商 |
| 增强版 · 6 段 | 国家、省份、城市、区县、乡镇、运营商 |
| ASN · 7 段 | 国家、省份、城市、区县、ISP（运营商）、ASN（自治系统号）、所属组织 |
| ASN · 8 段 | 国家、省份、城市、区县、ISP、ASN、所属组织、归属机构 |

五段默认按官方新版预览，六段按增强版预览，七段和八段按对应的 ASN 预设预览。其他段数或排列可选「自定义映射」。列号从 1 开始，空列占位，至少选一列，每列只能使用一次。测试查询还可展示乡镇、国家简称、ASN、所属组织、归属机构、货币和经纬度。

八段预设要求上传样本包含八列。使用该预设查询时，七列记录按末尾的归属机构为空处理。请保留中间空列的分隔符，避免字段错位。业务页面默认显示到区县、运营商和所属组织，ASN 与归属机构可在展示设置中开启。

例如 `中国|华东|山东省|济南市|历下区|泉城路街道|117.1|36.7|中国联通` 对应国家 1、省份 3、城市 4、区县 5、乡镇 6、经度 7、纬度 8、运营商 9。跳过第 2 列，国家简称和 ASN 留空。

配置、上传文件和官方快照保存在数据目录的 `ipregion/` 下，Docker 默认为 `/data/ipregion/`。每个协议保留最近上传的文件，替换时旧库保留到新库生效，请预留两个文件共存的空间。启动时无法恢复自定义库会回退到官方库并提示。

Docker 镜像已带预置文件。原生部署可将 `CPAMP_IP2REGION_DIR` 指向包含官方五段格式 `ip2region_v4.xdb` 和 `ip2region_v6.xdb` 的目录。缺少可用库时，对应公网地址显示未知，内网地址仍能识别。

</details>

### 客户端 IP 筛选与回退

降级到支持自定义库但不识别 `asn_8` 的旧版时，受影响的协议会在启动时回退到官方库，服务端记录警告，管理页提示回退。若该协议没有可用的官方库，公网归属地显示未知。降级前可先切换到官方库或旧版支持的预设。

> [!WARNING]
> **仅在切回上游镜像前执行清理。** 请先停止 Manager Server，备份数据目录，再使用个性化版镜像移除客户端 IP 索引。启用可信代理后，该索引依赖本分支的 SQLite 函数，上游版本可能无法写入事件。正常升级个性化版或合并上游代码无需清理。

<details>
<summary>展开查看索引说明和切回上游的命令</summary>

HTTP 开始监听后，服务按 `USAGE_TRUSTED_PROXY_IP` 的解析规则建立 SQLite 表达式索引。首次创建或更换、取消可信代理时，建索引会扫描历史记录并占用写锁，可能推迟采集器启动。配置不变时复用索引。建索引失败会记录日志，筛选仍按当前配置解析原始记录。

```bash
docker compose run --rm --no-deps cpa-manager-plus cleanup-derived --drop-client-ip-index --db-path /data/usage.sqlite
```

原生部署使用 `cpa-manager-plus cleanup-derived --drop-client-ip-index --db-path <数据库路径>`。该选项只移除本分支的 IP 索引。成功后直接切换版本，重新启动个性化版会自动重建索引。

</details>

---

## 上游 README 原文

以下保留上游 CPAMP 的说明。部署个性化版请使用[本分支的镜像和升级步骤](#docker-部署与升级)。

<!-- ip-stats:end -->

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="logo-white.svg">
  <img src="logo.svg" alt="CPAMP" width="480">
</picture>

[![Release](https://img.shields.io/github/v/release/seakee/CPA-Manager-Plus?style=flat-square)](https://github.com/seakee/CPA-Manager-Plus/releases/latest)
[![License](https://img.shields.io/github/license/seakee/CPA-Manager-Plus?style=flat-square&color=blue)](https://github.com/seakee/CPA-Manager-Plus/blob/main/LICENSE)
[![Docker Pulls](https://img.shields.io/docker/pulls/seakee/cpa-manager-plus?style=flat-square)](https://hub.docker.com/r/seakee/cpa-manager-plus)
[![Stars](https://img.shields.io/github/stars/seakee/CPA-Manager-Plus?style=flat-square&label=stars)](https://github.com/seakee/CPA-Manager-Plus/stargazers)

面向 CPA / CLIProxyAPI 的自托管管理面板与 AI Gateway 可观测性仪表盘，覆盖请求、用量、成本、配额、失败诊断和账号健康。

在一个本地面板中管理 Provider、认证文件、OAuth、插件和配置，并持久化请求历史、成本分析与账号自动化状态。

[English](README.md) ｜ [在线演示](https://cpamp-demo.seakee.dev/) ｜ [在线文档](https://cpamp-docs.seakee.dev/) ｜ [项目主页](https://cpamp.seakee.dev/) ｜ [快速安装](#快速开始)

</div>

> [!IMPORTANT]
> **1.x 维护分支（`maint/1.14`）— CPAMP v2.0.0 现已发布：** 当前分支对应 1.x 版本线，现已进入 **90 天有限维护期（至 2027-03-30）**。上游 CLIProxyAPI 将于 **2027-01-01 00:00 UTC** 移除 `/v0/management`，届时 1.x 将无法管理更新版本的 CPA。
>
> 请参阅 [v1 → v2 升级指南](https://cpamp-docs.seakee.dev/operations/update.html) 完成迁移，或查阅 [1.x 历史文档](https://cpamp-docs.seakee.dev/v1/)。

> **赞助合作：** 欢迎赞助支持 CPAMP，联系我们：[成为赞助商](mailto:seakee23@gmail.com?subject=CPAMP%20Sponsorship) · [Telegram](https://t.me/cpa_mp)

## CPAMP 可以帮你回答什么问题？

- **请求为什么失败？** 在持久化请求历史中查看失败率、状态码、受影响的模型/账号和脱敏证据。
- **成本花在哪里？** 按模型、Provider、账号、API Key、项目、渠道和时间范围拆解 Token 与预估成本。
- **账号和配额是否健康？** 查看凭证状态、配额窗口、reset 证据，以及 Codex 和 xAI 的受控自动化状态。

## 截图

<table>
  <tr>
    <td align="center">
      <strong>仪表盘</strong><br>
      <img src="img/dashboard-zh.png" alt="CPA CLIProxyAPI 管理与可观测性仪表盘" width="420">
    </td>
    <td align="center">
      <strong>请求监控</strong><br>
      <img src="img/monitoring-zh.png" alt="CPA 请求监控与失败诊断仪表盘" width="420">
    </td>
  </tr>
  <tr>
    <td align="center">
      <strong>用量分析</strong><br>
      <img src="img/usage-analytics-zh.png" alt="CPA 按模型和账号拆解用量与成本" width="420">
    </td>
    <td align="center">
      <strong>凭证列表</strong><br>
      <img src="img/credential-table-zh.png" alt="CPA 凭证列表、可用状态、用量、配额和操作" width="420">
    </td>
  </tr>
  <tr>
    <td align="center">
      <strong>凭证卡片</strong><br>
      <img src="img/credential-card-zh.png" alt="CPA 凭证卡片、健康状态、用量、配额和操作" width="420">
    </td>
    <td align="center">
      <strong>凭证详情</strong><br>
      <img src="img/credential-detail-zh.png" alt="CPA 凭证详情、可用状态、配额、状态和请求活动" width="420">
    </td>
  </tr>
  <tr>
    <td align="center">
      <strong>凭证健康巡检</strong><br>
      <img src="img/credential-health-zh.png" alt="CPA 凭证健康巡检状态、历史和结果" width="420">
    </td>
    <td align="center">
      <strong>凭证配额</strong><br>
      <img src="img/credential-quota-zh.png" alt="CPA 凭证配额窗口、用量、预测和重置证据" width="420">
    </td>
  </tr>
</table>

## 应该选择哪个 CPA 面板？

CPA / CLIProxyAPI 可以在 `:8317` 直接托管官方 Management Center，也可以换成 CPAMP 轻量面板。轻量面板不增加额外服务，只替换官方界面；需要持久化可观测性和长期运维时，再部署 CPAMP 完整模式。

| 选择                                                                                                     | 适合谁                                   | 入口                                    |
| -------------------------------------------------------------------------------------------------------- | ---------------------------------------- | --------------------------------------- |
| 官方 [CLI Proxy API Management Center](https://github.com/router-for-me/Cli-Proxy-API-Management-Center) | 希望继续使用 CPA 项目维护的上游原生 UI   | CPA `:8317/management.html`             |
| CPAMP 轻量面板                                                                                           | 只替换界面，不增加额外服务或数据库       | CPA `:8317/management.html`             |
| CPAMP 完整模式                                                                                           | 需要请求历史、成本分析、账号巡检和自动化 | Manager Server `:18317/management.html` |

详细区别见 [如何选择 CPA 面板](https://cpamp-docs.seakee.dev/guide/choosing-a-panel.html)，也可以直接查看 [CPAMP 轻量面板安装指南](https://cpamp-docs.seakee.dev/deployment/cpa-panel.html)。

## 核心能力

### CPA 网关管理

- 管理 CPA Provider 配置，包括 Gemini、Codex、Claude、Vertex、xAI、Devin、Muse / Meta 和 OpenAI-compatible Provider。
- 维护认证文件、OAuth 登录、API Key、模型别名、优先级、插件、日志和系统配置。Muse / Meta 的 Device Flow 凭证与 `meta-api-key` 推理 Provider 分离管理。
- 导入官方 Sub2API OpenAI OAuth 导出，并把多账号拆分为独立的 CPA Codex 认证文件。

### 请求监控与失败诊断

- 将 CPA usage queue 中的请求持久化到本地 SQLite，并按账号、调用方 API Key 查看实时请求。
- 查看状态、延迟、Token、缓存、Trace 和脱敏失败证据，不暴露原始失败体。
- 使用 JSONL 导入或导出请求历史。
- 打开 [请求监控演示](https://cpamp-demo.seakee.dev/#/demo/monitoring)。

### 成本与用量分析

- 按模型、Provider、账号、认证文件、API Key、项目、渠道和时间范围拆解请求、Token、成本、延迟和失败。
- 追踪 input、output、reasoning、cache、service tier 和长上下文计费语义。
- 从 LiteLLM 和 OpenRouter 同步模型价格，并为别名或内部模型保留本地覆盖。
- 打开 [用量分析演示](https://cpamp-demo.seakee.dev/#/demo/usage-analytics)。

### 账号健康、配额与自动化

- 在浏览器本地或 Manager Server 定时巡检 Codex 和 xAI 账号。
- 在 Provider 可提供信息时展示配额窗口、reset 证据、凭证状态、工作区状态和健康信号。
- 对明确额度耗尽执行受控冷却，并将认证故障汇总到账号处理队列，支持复核与恢复。
- 打开统一的 [凭证管理演示](https://cpamp-demo.seakee.dev/#/demo/accounts)。

### 生产运维

- 使用单 Docker 容器，或 Linux、macOS、Windows 的 amd64/arm64 原生包运行；完整栈可以与 CPA 一起部署。
- 请求历史、Manager 配置、账号自动化和模型价格都保存在本地文件，不需要注册账号，也不包含遥测 SDK。
- 备份 SQLite 时同时保存 `data.key`，才能恢复加密后的 CPA Management Key。
- 如果用只读根文件系统或非 root 用户加固运行环境，需要给 SQLite 提供可写的临时目录和可写的数据库文件；参见[只读根文件系统](https://cpamp-docs.seakee.dev/deployment/docker.html)。

想先了解界面？可以打开[在线演示](https://cpamp-demo.seakee.dev/)。演示站只使用虚构数据，不是部署或运行模式，不能连接、管理或监控真实 CPA。

CPAMP 管理和观测经过 CPA / CLIProxyAPI 的流量，本身不是模型代理，也不会独立转发模型请求。

## 快速开始

### 安装脚本

按向导执行完整安装或仅安装 CPAMP：

```bash
curl -fsSLO https://raw.githubusercontent.com/seakee/CPA-Manager-Plus/main/bin/install-cpamp.sh
bash install-cpamp.sh
```

只预览操作：

```bash
CPAMP_DRY_RUN=1 bash install-cpamp.sh
```

升级、修复和管理员密钥恢复行为见 [一键安装脚本](https://cpamp-docs.seakee.dev/deployment/installer.html)。

### CPA + CPAMP 一起部署

```yaml
services:
  cli-proxy-api:
    image: eceasy/cli-proxy-api:latest
    restart: unless-stopped
    ports:
      - '8317:8317'
    volumes:
      - cpa-data:/app/data

  cpa-manager-plus:
    image: seakee/cpa-manager-plus:latest
    restart: unless-stopped
    ports:
      - '18317:18317'
    volumes:
      - cpa-manager-plus-data:/data

volumes:
  cpa-data:
  cpa-manager-plus-data:
```

```bash
docker compose up -d
```

打开 `http://<host>:18317/management.html`，从 Manager Server 日志取得 CPAMP 管理员密钥，然后在 setup 填写 CPA 地址和 CPA Management Key。

### 仅部署 CPAMP

CPA 已经在运行时：

```bash
docker run -d \
  --name cpa-manager-plus \
  --restart unless-stopped \
  -p 18317:18317 \
  -v cpa-manager-plus-data:/data \
  seakee/cpa-manager-plus:latest
```

推荐 CPA 版本：`v7.3.4+`，以完整支持 Muse / Meta；HTTP usage queue 至少需要 `v6.10.8+`。

## 文档

| 任务                                  | 文档                                                                                                                                                                                                                                                    |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 选择面板和部署模式                    | [如何选择 CPA 面板](https://cpamp-docs.seakee.dev/guide/choosing-a-panel.html)                                                                                                                                                         |
| 不部署额外服务，直接替换官方 UI       | [CPAMP 轻量面板](https://cpamp-docs.seakee.dev/deployment/cpa-panel.html)                                                                                                                                                              |
| 安装并完成首次配置                    | [快速开始](https://cpamp-docs.seakee.dev/guide/getting-started.html)                                                                                                                                                                   |
| 查看功能、Provider 和模式边界         | [能力矩阵](https://cpamp-docs.seakee.dev/reference/capability-matrix.html)                                                                                                                                                             |
| 了解运行端口、密钥和请求流向          | [运行模型](https://cpamp-docs.seakee.dev/guide/runtime-model.html)                                                                                                                                                                     |
| 配置 Provider、凭证、配额和插件       | [AI Provider](https://cpamp-docs.seakee.dev/manual/ai-providers.html)、[凭证管理](https://cpamp-docs.seakee.dev/manual/accounts.html)、[插件管理](https://cpamp-docs.seakee.dev/manual/plugins.html) |
| 运维 Manager Server、备份、升级与迁移 | [Manager Server 指南](https://cpamp-docs.seakee.dev/operations/manager-server.html)                                                                                                                                                    |
| 备份数据或恢复丢失的管理员密钥        | [备份与恢复](https://cpamp-docs.seakee.dev/operations/backup.html)、[重置管理员密钥](https://cpamp-docs.seakee.dev/operations/reset-admin-key.html)                                                                   |
| 从旧版 CPA-Manager 迁移               | [CPA-Manager 迁移指南](https://cpamp-docs.seakee.dev/migration/from-cpa-manager.html)                                                                                                                                                  |
| 排查监控为空或队列问题                | [请求监控排障](https://cpamp-docs.seakee.dev/troubleshooting/request-monitoring.html)                                                                                                                                                  |

## 数据、隐私与安全

- CPAMP 不会回传遥测，不包含分析 SDK，也不要求注册账号。
- 外部请求只限于 CPA Gateway 及你明确配置或主动触发的 OAuth、Provider 检查、插件 Release 和模型价格同步。
- 请求历史、配置、模型价格、巡检历史和自动化状态都保存在本地文件。
- CPA Management Key 入库前会加密；备份需要同时保存 SQLite 文件和 `data.key`。
- 普通 API 和 JSONL 导出只暴露脱敏失败摘要，不返回原始失败体或保存的原始 JSON。
- CPAMP 只应用于你有权管理的流量和凭证。
- 发现疑似安全漏洞？请通过 [GitHub 私密报告](https://github.com/seakee/CPA-Manager-Plus/security/advisories/new) 提交，并参阅[安全政策](SECURITY.md)；不要在公开 Issue 中披露未修复漏洞的利用细节。

## 开发

```bash
npm install
npm run dev
npm run type-check
npm run lint
npm run test
npm run build
```

文档站位于 [`cpamp-hq/docs`](https://github.com/cpamp-hq/docs)（1.x 用 `main`，
v2 Beta 用 `next`），在那边用 `npm install && npm run docs:build` 构建。

Manager Server：

```bash
cd apps/manager-server
go test ./...
go test -race ./...
go vet ./...
go run ./cmd/cpa-manager-plus
```

本地构建 Docker stack：

```bash
docker compose -f docker-compose.manager.yml up --build
```

## 发布

- `npm run build` 生成单文件 `apps/web/dist/index.html`。
- `bin/release/package-native.sh` 将面板内置到原生包。
- 发布说明按 `release/<version> -> dev -> main` 流程合入，并从已验证的
  `main` promotion merge 推送严格的 `vX.Y.Z` 或预发布 tag。
- `npm run release:validate -- --tag <tag> --content-only` 会在创建 tag 前
  校验三个必需的发布文件。
- `.github/workflows/release.yml` 支持从 `main` 手动执行 dry-run，只做校验和
  构建，不发布 GitHub Release、容器镜像或 Telegram 消息。
- 发布产物包括 `management.html`、原生包及 `linux/amd64`、`linux/arm64` Docker 镜像。
- 发布任务串行执行，缺少或不匹配的说明文件会直接失败，不再自动回退到提交
  日志；恢复规则和远端保护要求见 [`docs/release.md`](docs/release.md)。

## 致谢

- 感谢 [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) 和官方 [CLI Proxy API Management Center](https://github.com/router-for-me/Cli-Proxy-API-Management-Center) 提供运行时与 WebUI 基础。
- 感谢 [Linux.do](https://linux.do/) 社区对项目推广与反馈的支持。

## 社区与反馈

- Telegram：https://t.me/cpa_mp

## 更多作品

<table>
  <tr>
    <td width="204" align="center" valign="middle">
      <a href="https://github.com/seakee/MaskRail">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/seakee/MaskRail/main/assets/readme/maskrail-logo-dark.svg">
          <img src="https://raw.githubusercontent.com/seakee/MaskRail/main/assets/readme/maskrail-logo.svg" alt="MaskRail" width="164">
        </picture>
      </a>
    </td>
    <td valign="middle">
      <p><strong><a href="https://github.com/seakee/MaskRail">MaskRail</a></strong> · <code>AGPL-3.0</code> · <a href="https://github.com/seakee/MaskRail">GitHub</a> · <a href="https://www.maskrail.com/zh-cn/">官网</a> · <a href="https://doc.maskrail.com/zh-CN/">文档</a></p>
      <p>本地优先的数据脱敏与隐私打码工具箱，支持日志、配置、W3C HAR 抓包、截图与 PDF 离线脱敏（0 上传，内置 20 组规则包 / 116 条规则，支持 Web / CLI / MCP）。与 <strong>CPAMP</strong> 搭配使用，可在分享排障日志、配置文件或发给 AI 前先在本地安全脱敏。</p>
    </td>
  </tr>
</table>

## 许可证

[MIT](https://github.com/seakee/CPA-Manager-Plus/blob/main/LICENSE) — Copyright 2026 Seakee。
