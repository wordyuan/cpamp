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

### 客户端 IP 筛选与回退

本分支在 HTTP 开始监听后，按 `USAGE_TRUSTED_PROXY_IP` 的解析规则为请求明细建立 SQLite 表达式索引。首次创建或更换、取消可信代理时，建索引会扫描历史记录并占用写锁，可能推迟采集器启动。配置不变时复用索引。建索引失败会记录日志，筛选仍按当前配置解析原始记录。

**切回上游镜像前**，请先停止 Manager Server，备份数据目录，再用本分支的镜像执行以下命令。启用可信代理时，索引依赖本分支的 SQLite 函数，缺少该函数的版本可能无法写入事件。普通合并上游代码并继续使用本分支时无需清理。

```bash
docker compose run --rm --no-deps cpa-manager-plus cleanup-derived --drop-client-ip-index --db-path /data/usage.sqlite
```

原生部署使用 `cpa-manager-plus cleanup-derived --drop-client-ip-index --db-path <数据库路径>`。该选项仅移除本分支的 IP 索引。成功后直接切换版本，重新启动本分支会自动重建索引。

### 客户端 IP 归属地

「用量分析 → 客户端 IP」按汇总后的地址在本机查询 [ip2region](https://github.com/lionsoul2014/ip2region) 的 IPv4 和 IPv6 数据。归属地旁的标签显示运营商，缺少运营商信息时隐藏。使用代理时，地名和运营商可能对应代理出口。查询不会向第三方发送 IP，也不会改写历史记录。

Docker 镜像内置一份固定版本的数据库。直接运行二进制时，可将 `CPAMP_IP2REGION_DIR` 指向包含官方五字段格式的 `ip2region_v4.xdb` 和 `ip2region_v6.xdb` 的目录。缺少某个库时，对应公网地址显示「未知」，内网地址仍显示「局域网」。

从侧栏或客户端 IP 排行进入「IP 数据库管理」。安全中心和用量分析共用配置，IPv4 和 IPv6 分别生效。

- **官方库**默认优先使用已安装的官方快照，快照缺失或损坏时使用预置目录。点击「检查 IP 库更新」访问 GitHub 官方仓库，「立即更新」仅下载变化的文件。请保持页面打开直到完成。服务端验证文件大小、Git 对象标识和可读性，失败时继续使用原库。程序不会定时检查更新。
- **自定义库**支持上传单个 IPv4 或 IPv6 XDB（每个文件最大 512 MiB，反向代理也需要允许该大小）。上传后可在顶部输入相同协议的公网 IP，对比官方库和自定义库。替换时可分别查询「生效中」和「待应用」的自定义库。确认格式后点击「保存并应用」，无需重启。校验失败保留原库。仅可删除未启用的文件。

| 自定义字段格式 | 按 `\|` 分隔的列顺序 |
| --- | --- |
| 官方新版 | 国家、省份、城市、运营商、国家简称 |
| 旧版 | 国家、区域、省份、城市、运营商 |
| 增强版 | 国家、省份、城市、区县、乡镇、运营商 |

上传后会试读原始样本。五段默认按官方新版预览，六段默认按增强版预览，请核对字段顺序。其他段数或不同排列的库可选「自定义映射」。按从 1 开始的列号指定国家、省份、城市、区县、乡镇、运营商、国家简称（如 `CN`）、经度、纬度和 ASN（如 `AS4134`），至少选择一列。空列占位，未选列忽略。用量分析和安全中心的单个 IP 归属地有区县时显示到区县，没有时省略。乡镇可在测试查询中查看，地区排行仍按城市汇总。

配置、上传文件和官方快照保存在数据目录下的 `ipregion/`（Docker 默认 `/data/ipregion/`）。请持久化该目录并预留新旧文件共存的空间。每个协议保留最近上传的文件，替换正在使用的自定义库时，原文件会保留到切换生效。启动时无法恢复所选库会回退到官方库并提示。

### 数据保护

- CPAMP 不会回传遥测，不包含分析 SDK，也不要求注册账号。
- 外部请求只限于 CPA Gateway 及你明确配置或主动触发的 OAuth、Provider 检查、插件 Release、模型价格同步和 IP 库更新。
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
