# 安全中心部署与回退

安全中心随 Manager 镜像发布，默认关闭。只查看 CPA 和面板事件时，不用安装桥接、挂载日志目录或开放端口。宿主机的 Fail2ban 桥接文件随源码提供，需要另行部署。

## 先观察

1. 在内嵌管理面板的「日志查看」下方的独立分组打开「安全中心 → 安全设置」，模式选「仅观察」。首次启用前可试读，面板展示匹配文件名、读取行数和匹配数。API 试读还返回地址摘要，供保存时校验。
2. 保留 CPA API 与 CPAMP 来源。CPA 时区填日志实际使用的 IANA 名称，如 `Asia/Shanghai`。面板只记录请求结束后的对端地址。需要历史数据时在首次读取前勾选导入。保存后在安全设置查看每个来源的最近状态。
3. 在「安全事件」按 IP、日志来源、路径、状态码或类型精确筛选。在「管理审计」查看管理 401/403、部分敏感读取、写请求和安全操作。概览按最近 24 小时、7 天或 30 天滚动统计，各来源独立计数。概览按时间范围缓存 30 秒，来源健康状态、队列和告警单独刷新。归属地来自本地 ip2region，地区分布只汇总排名前 50 的 IP。当前封禁按专属 Jail 中不同 IP 的并集统计，桥接最多缓存 3 秒，操作时立即失效，无法读取时显示横线。

可疑 IP、安全事件、封禁历史、管理审计和当前封禁默认每页 10 条，可选 20 或 50 条。当前封禁按 IP 和 Jail 分行，与封禁历史独立翻页。宿主机桥接仍需从 Fail2ban 读取三个 Jail 的完整名单，向面板仅返回当前页或指定地址的命中情况和去重总数。概览小卡片每页 5 项，来源和路径各取前 10 项。
4. 在可信网络做一次已知来源的正常管理读取，对照入口和 CPA 日志。先确认来源不会被客户端伪造，再允许该来源自动封禁。不要信任任意客户端传来的转发头。若只能识别网关、Cloudflare 节点、共享出口或代理，请保留观察模式。迁移前先关闭自动防护，重新核对端口、日志、网段和管理员出口。

## 可选文件采集

参考 [Compose 片段](compose.example.yml)，把需要的行合入现有 `cpa-manager-plus` 服务。保留原有镜像版本、端口限制、配置、密钥及 `/data` 挂载。仅用文件时去掉 `CPAMP_SECURITY_SOCKET`、`group_add` 和桥接挂载。仅用桥接时去掉日志目录挂载及 `CPAMP_SECURITY_LOG_ROOT`。所有 bind 源目录均需在创建容器前存在，缺失会导致 Docker 无法创建容器。

- 将 `NPM_LOG_DIR` 指向实际目录，如 `/docker/npm/data/logs`。容器内根目录为 `/security-logs`。点「+ NPM」，输入相对路径，每行一个，可按来源分开设置或合并。

```text
npm/proxy-host-11_access.log
npm/proxy-host-17_access.log
```

- 需要多台 CPA 的文件时，分别把各自的 **日志目录** 只读挂载到 `/security-logs/cpa-a`、`/security-logs/cpa-b`。点「+ CPA main.log」，可填 `cpa-a/main*.log`。不要挂载整个认证目录、其他敏感文件或可被不可信用户写入的目录。不要只挂载单个轮转文件。
- 仅支持 CPA Gin 访问行和现有 NPM 文本格式。最多 24 个来源，每个来源 16 个路径，最多匹配 64 个普通文件。文件名支持通配符，目录必须固定，仅接收 `.log` 结尾的文件。压缩包和 `.log.1` 不读取。Linux 按设备号、inode 和偏移指纹跟踪轮转，文件首次导入每批最多 500 行、1 MiB。轮转时如旧文件已移出匹配范围，末尾尚未轮询的记录可能丢失。
- CPA API 复用已绑定的管理连接，每批最多 500 行、2 MiB。超限时从同一游标依次缩减到 100、20、1 行。单条响应允许读取至 8 MiB，检查完整 JSON 和下一游标。超过 32 KiB 的日志行跳过解析并累计提示，保存设置后重新计数。单条仍超限或无法确定有效进度时保留原游标、告警，至少间隔 60 秒重试。若持续失败，请处理日志源或切换至文件采集。满页且游标前进时约每秒追读一页，读取和处理耗时会影响实际速度。安全设置中的延迟按本批最后一条匹配事件时间估算，无法代表完整积压量。首次历史导入仅处理接口首批返回的记录。游标重置时跳过该批并更新进度。认证被拒后暂停轮询，修正连接再保存设置。更换 CPA 地址后独立记录游标。已勾选验证的 API 如发现绑定地址变化会暂停，请核对新地址、重新试读、确认信任并保存。停用来源或关闭安全中心会撤销信任。升级时没有绑定摘要的旧 API 来源也需要重新验证。
- 同一 CPA 的 API 和文件请二选一，避免来源重复。不同来源不要配置相交的文件模式。NPM 默认只采集敏感路径探测。同一入口同时采集 CPA 和 NPM 时，在对应 CPA 来源勾选「排除探测事件」，让 NPM 负责探测统计。请先确认 NPM 覆盖对应入口。若启用全量模式，同一事件可能同时出现在应用和代理中。没有共同请求 ID 时不会按秒合并记录。
- 关闭期间不轮询，重新开启后从已保存的进度继续。过期历史、首次导入和游标重置不会触发追溯封禁。已读文件不会因重新勾选历史导入而回放。

## 在宿主机启用 Fail2ban

以下示例适用于宿主机已有 Fail2ban 1.0.2、systemd、Python 3.10+ 和 iptables 的 Linux 环境。先确认 `/usr/bin/fail2ban-client` 和 `/usr/sbin/ip` 存在。命令在本目录由具备管理权限的运维人员执行。首次部署前确认没有同名文件或 Jail，保留独立的控制台登录途径。

**影响范围**　示例在 INPUT 链封禁所有协议、所有端口。使用 host 网络的 NPM 上所有站点和宿主机 SSH 都会受影响。务必保护管理员 IP、必要的监控和健康检查节点、共享代理及回源地址。不把 Fail2ban 的原始 socket、Docker socket、宿主机防火墙权限或 Cloudflare Token 交给管理容器。

```sh
getent group cpamp-security || groupadd --system cpamp-security
install -d -o root -g root -m 0755 /opt/cpamp-security
install -d -o root -g cpamp-security -m 0750 /var/lib/cpamp-security
install -m 0644 bridge.py /opt/cpamp-security/bridge.py
install -m 0644 cpamp-control.conf /etc/fail2ban/filter.d/cpamp-control.conf
install -m 0644 cpamp-security.local.example /etc/fail2ban/jail.d/cpamp-security.local
touch /var/log/cpamp-control.log
install -m 0644 cpamp-security.service /etc/systemd/system/cpamp-security.service
install -m 0600 bridge.env.example /etc/cpamp-security.env
```

编辑 `/etc/cpamp-security.env` 的 `PROTECTED_NETWORKS`，双引号内用空格分隔真实地址或 CIDR，不能为空。这份保护名单独立于面板。桥接也拒绝本机接口地址、非公网地址和内置 Cloudflare 回源网段。回源范围是静态快照，请在部署和升级时核对最新网段，如有新增先补入保护名单。修改后重启桥接服务。

先单独运行 `fail2ban-client -t`，确认配置合法后再加载。空日志文件只是 Fail2ban 的占位输入，不匹配任何请求。不要让其他程序向其中写访问日志。模板不改动已有 SSH 等 Jail。

```sh
fail2ban-client reload
fail2ban-client status cpamp-security
fail2ban-client status cpamp-manual
fail2ban-client status cpamp-permanent
systemctl daemon-reload
systemctl enable --now cpamp-security.service
systemctl status cpamp-security.service
getent group cpamp-security
```

将组的数字 GID 写入 Compose 环境变量 `CPAMP_SECURITY_GID`。按片段只读挂载专属目录，重建管理容器后打开「IP 封禁管理」，核对三个 Jail 的名单。桥接只允许查询、封禁单个公网 IP、解除该 IP 在三个专属 Jail 中的封禁。桥接离线时面板显示状态未知。不要把挂载目录授权给其他容器。

### 检查 Fail2ban 状态

打开「安全设置」或点击「重新检测」可检查连接。保存自动防护时会再次检测。关闭和仅观察模式不依赖 Fail2ban，未安装时仍可采集和查询安全事件，但无法执行封禁或解禁。故障不会自动改写已保存的模式，已开启自动防护的实例仍按队列策略重试。

- **未配置桥接** 或 **桥接不可用** 时无法判断宿主机安装情况。检查 `CPAMP_SECURITY_SOCKET`、桥接服务、挂载目录、权限和版本。
- **未找到 Fail2ban 客户端** 时检查宿主机是否安装及 `/usr/bin/fail2ban-client` 是否存在。**服务不可达** 时检查服务和访问权限。**专属 Jail 异常** 时检查三个 Jail 的配置及启用状态。
- **服务正常** 表示服务可响应且三个专属 Jail 的封禁时长均可读取。实际流量拦截和 Cloudflare 规则仍需单独验证。

宿主机使用 Linux Unix Socket 提供的进程身份，将封禁和解禁的 PID、UID、GID、IP、Jail 与结果写入服务日志，可用 `journalctl -u cpamp-security.service` 查阅。身份指向连接进程，无法区分共用管理密钥的人员。日志中包含 IP，需限制访问和保留时间。`confirmed` 仅表示已核对 Jail 名单。桥接保留 root 身份访问受限 Socket，服务单元清空 Linux capabilities。请保留独立的宿主机保护网段，勿仅依赖 Jail 的 `ignoreip`。

升级时同步更新宿主机脚本和 systemd 服务单元。以下操作适用于使用默认安装路径和服务模板的实例，自定义服务请先对比本地修改。保留环境文件和 Jail 配置。

```sh
install -m 0644 bridge.py /opt/cpamp-security/bridge.py
install -m 0644 cpamp-security.service /etc/systemd/system/cpamp-security.service
systemctl daemon-reload
systemctl restart cpamp-security.service
```

### Docker 直接映射的服务

若公网仅由 host 模式的 NPM 接收，再经本地端口访问应用，先验证现有 INPUT 规则即可。迁移后重新检查实际入口和防火墙后端。INPUT 只处理进入宿主机的流量。通过桥接网络公开映射的容器端口还需要处理转发链。若 Docker 使用 iptables 后端且已确认对应 IPv4 和 IPv6 的 DOCKER-USER 链存在，可在各 Jail 的 action 下增加第二个独立动作，按 Jail 替换名字，避免不同动作共用同一个 f2b 链。示例用于自动封禁 Jail，手动和永久 Jail 可分别用 `cpamp-manual-d`、`cpamp-permanent-d`。如服务器同时承担其他路由转发，请先核对转发范围。原生 nftables 后端请按实际链定制。

```ini
action = iptables[name=cpamp-security, type=allports, protocol=all, chain=INPUT]
         iptables[actname=docker, name=cpamp-security-d, type=allports, protocol=all, chain=DOCKER-USER]
```

### 手动与批量封禁

在「仅观察」或「自动防护」模式下，打开「安全中心 → IP 封禁管理 → 添加封禁」。请先确认专属 Jail 名单可以正常读取。Demo 只展示表单。

1. 粘贴 1～50 个 IPv4 或 IPv6 地址，用换行、逗号或空格分隔。不支持 CIDR。填写本批共用的封禁原因（最多 120 字，请勿填写凭证），选择临时或永久。
2. 点击「检查 IP」，核对规范化后的列表。重复、格式无效、受保护或已在所选 Jail 内的地址会跳过。宿主机另有保护名单，仍可能拒绝操作。
3. 确认后面板逐条提交，每条独立记录结果。可以停止后续操作，已成功的封禁不会自动撤销。执行期间请保持页面打开，若中途断开，请核对当前名单和封禁历史后再操作。
4. 原因仅写入 `security.sqlite`，不发给宿主机或 Cloudflare。可在封禁历史及管理审计中按完整原因筛选。当前名单显示同一 IP、同一 Jail 在保留期内最近一次成功手动封禁的原因。宿主机直接操作、自然到期后外部重新封禁可能无法关联准确原因。通过面板解禁后不再沿用旧原因。

### 自动防护

- 新配置默认在 300 秒内累计 10 次管理密钥验证失败，已保存的阈值保持原值。仅 GET `/v0/management/config`、`/v8/management/config` 和 `/usage-service/config` 可触发认证封禁。按同一来源、IP 计数。嵌入式面板主验证 `/v0/management/config` 失败后 2 秒内紧邻的首次备用验证 `/usage-service/config` 失败合并计数。日志无法精确识别单次登录，统计卡片仍按原始 401 条数展示。其他管理 401 独立按同一阈值告警，不触发自动封禁。
- 上述配置读取返回 200 时重置同一来源、IP 的实时失败计数，撤销尚未开始的对应认证封禁，保留审计和成功前的风险提醒。已发出的桥接操作和已有封禁不会自动撤销。共享出口可能出现不同用户相互影响，务必加入保护名单。
- 敏感路径探测默认 60 秒内 10 次，模型 401 默认关闭。403 单独统计，普通 404 和 429 不封禁。模型 401 无法仅凭访问行区分上游和客户端，建议保持关闭。
- CPAMP 内部来源仅审计。保护面板登录时，单独添加面板站点的 NPM 日志来源，关闭「仅探测事件」，核实真实访客地址后再设为可信。不同入口分开建来源，避免认证窗口相互影响。安全设置显示表单中各规则的可用来源，无法推断挂载文件实际对应的站点。
- 先核实事件类型和客户端地址，在面板同时添加 IP/CIDR 保护名单。对 CPA API 先试读，再勾选对应来源「已验证真实来源 IP」，切换到「自动防护」并保存。CPAMP 内部队列只观察，不使用请求头判断来源。仅在本次启动或保存之后的新事件可触发自动封禁，允许延迟取 90 秒和来源轮询间隔加 30 秒中的较大值。防护模式下，超过该时限的本次启用后可信事件只记录，超时条数按进程累计。
- 任务和游标一起写入安全库。每个 IP 最多排队一次，每秒一轮，每轮最多执行 8 个任务，其余顺延。桥接失败后分别等待 5、30、90 秒再试。未完成任务重启后可恢复，入队超过 5 分钟不再补封。单次调用最长等待 5 秒，桥接繁忙可能延迟或漏封，请查看排队、重试和封禁历史。
- 成功封禁或解禁后有 60 秒冷却。成功解禁会清空该 IP 的待执行任务及规则窗口。改变规则、来源、保护名单或退出自动防护会取消旧任务。仅修改保留天数保留待执行任务。
- 模板的自动 Jail `cpamp-security` 封禁 1 小时，手动临时 Jail `cpamp-manual` 为 24 小时，`cpamp-permanent` 使用 `bantime = -1`。实际时长由宿主机 Jail 决定。跨重启恢复依赖 Fail2ban 数据库。请在隔离测试环境确认已启用持久化，再对非管理测试地址执行永久封禁。分别在重启 Fail2ban 前后核对名单和实际流量，最后解禁并验证恢复访问。
- 在独立、可恢复的测试环境中使用受控的非管理出口，逐项核对 IPv4/IPv6、本机端口和转发端口的封禁与解禁。面板确认的是 Jail 名单，无法证明每条网络路径均已拦截。

### 可选 Cloudflare 橙云

代理后，宿主机看到的连接地址可能属于 Cloudflare。仅在受信代理链正确恢复访客 IP 后，才可按该地址自动封禁。不能让公网请求自行指定访客地址。建议先限制直接回源路径，逐项核对 NPM 日志中的 Client。

1. 建立专用、空的 Cloudflare IP List，名称必须为 `cpamp_fail2ban`。在需要保护的每个区域启用 WAF Block 规则 `ip.src in $cpamp_fail2ban`。确认套餐和条目限额满足需求。
2. 在宿主机 `/etc/cpamp-security.env` 填写 `CF_ENABLED=1`、`CF_ACCOUNT_ID`、`CF_LIST_ID` 和只授权目标账户列表读写的 `CF_TOKEN`。重启桥接。**首次运行和后续同步会整体替换该专用名单，包括清空所有条目**。不要复用现有业务名单。
3. 同步内容来自三个专属 Jail 的并集。桥接操作后触发异步核对，约每分钟检查到期与外部解禁。启动及约每 10 分钟分页回读远端专用名单并修正差异。`off` 为未开启，`pending` 为待同步，`synced` 为上次同步成功，`error` 为同步异常。同步失败时边缘可能仍保留旧名单，需单独核对 WAF。名单同步状态不代表区域规则已生效。

## 数据边界与回退

- 数据在管理数据目录的 `security.sqlite`，独立于 `usage.sqlite`。默认保留 30 天，采集开启时每分钟检查容量并分批清理过期事件。主库上限 131072 页，按 4 KiB 页约 512 MiB，在用页达到 80% 时告警，达到 95% 时暂停采集，给设置及操作审计预留空间。不会提前删除保留期内的事件。可缩短保留天数，清理使在用页降至阈值以下后自动恢复。暂停期间的面板队列事件可能丢失，文件轮转或 CPA 游标重置也可能导致缺失。物理磁盘写满仍会使操作失败。WAL 和其他文件额外占用磁盘，告警不代表系统可用空间。面板采用 2048 条的非阻塞队列，队满会计入丢弃数。请监控磁盘容量、来源异常和丢弃数。安全中心只保存归类后的路径、方法、状态、IP、来源、时间、风险及操作结果。手动封禁、解禁和设置操作另外记录管理连接的直接对端，经过反代时可能是网关。原始访问行、查询参数、请求正文、Cookie、Authorization、User-Agent 和凭证内容均不写入安全库。数据库包含 IP 和白名单，备份时限制访问。
- 管理读取只选取部分敏感路径。监控分析、配额查询、归档预览、连接校验及更新检查等已知只读 POST 成功时不记作变更。2xx 写请求表示接口返回成功状态，不证明具体字段发生变化。已验证来源中，同一 IP 的当前实时窗口内五分钟至少三次管理 401 后出现被记录的成功管理读写会标记高风险，合并的备用验证不重复计入。共享密钥无法识别个人。不同日志源的时钟、轮转和记录顺序可能影响结果。
- 关闭总开关停止新采集与自动封禁，保留历史、查询及解禁能力。关闭不会自动清空已有 Jail，也不会停止宿主机的 Cloudflare 同步。需要解除时在面板按 IP 解禁，或通过独立控制台逐个执行 `fail2ban-client set <专属Jail> unbanip <IP>`，不要清空其他 Jail。
- 「紧急停用」不依赖概览查询。安全库无法写入时会先在当前进程停用，并尝试在数据目录写入 `security-center.stop` 防止重启后恢复旧设置。此时仍可通过桥接按 IP 解禁，可能缺少审计记录。若目录也不可写，重启保护无法保证，请先停用宿主机桥接，修复磁盘并重新保存设置。安全库启动失败时面板不可用，请直接用宿主机控制台解禁。
- 完全移除前，先确认专属 Jail 及 Cloudflare 名单已按预期清空，停用对应 WAF 规则。再移除 Compose 中新增的环境变量、组和挂载，停用桥接和三个专属 Jail。原有管理服务及上游镜像均无需读取安全库。必要时离线备份该库及其 WAL 文件。

## 参考

- [Fail2ban 1.0.2 iptables 动作](https://github.com/fail2ban/fail2ban/blob/1.0.2/config/action.d/iptables.conf)
- [Docker 转发链](https://docs.docker.com/engine/network/firewall-iptables/)
- [Cloudflare 回源地址](https://www.cloudflare.com/ips/) 与 [WAF 自定义列表](https://developers.cloudflare.com/waf/tools/lists/custom-lists/)
