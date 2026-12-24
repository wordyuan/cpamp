# 安全中心部署与回退

安全中心随 Manager 镜像发布，默认关闭。只查看 CPA 和面板事件时，不用安装桥接、挂载日志目录或开放端口。宿主机的 Fail2ban 桥接文件随源码提供，需要另行部署。

## 先观察

1. 在内嵌管理面板的「日志查看」下方的独立分组打开「安全中心 → 安全设置」，模式选「仅观察」。首次启用前可试读，面板展示匹配文件名、读取行数和匹配数。API 试读还返回地址摘要，供保存时校验。
2. 保留 CPA API 与 CPAMP 来源。CPA 时区填日志实际使用的 IANA 名称，如 `Asia/Shanghai`。面板只记录请求结束后的对端地址。需要历史数据时在首次读取前勾选导入。保存后在安全设置查看每个来源的最近状态。
3. 在「安全事件」按 IP、日志来源、路径、状态码或类型精确筛选。在「管理审计」查看管理 401/403、部分敏感读取、写请求和安全操作。概览按最近 24 小时、7 天或 30 天滚动统计，各来源独立计数。概览按时间范围缓存 30 秒，来源健康状态、队列和告警单独刷新。归属地来自本地 ip2region，地区分布只汇总排名前 50 的 IP。当前封禁按专属 Jail 中不同 IP 的并集统计，桥接最多缓存 3 秒，操作时立即失效，无法读取时显示横线。

可疑 IP、安全事件、封禁历史、管理审计和当前封禁默认每页 10 条，可选 20 或 50 条。「IP 封禁管理」默认打开「当前封禁」，按 IP 和 Jail 分行，标签数字为记录数。同一 IP 可能命中多个 Jail，概览按 IP 去重。切到「封禁历史」才查询操作记录，支持时间、来源、IP、操作结果和路径或原因筛选，两个列表独立翻页。宿主机桥接仍需从 Fail2ban 读取三个 Jail 的完整名单，向面板仅返回当前页或指定地址的命中情况和去重总数。概览小卡片每页 5 项，来源和路径各取前 10 项。
4. 在可信网络做一次已知来源的正常管理读取，对照入口和 CPA 日志。先确认来源不会被客户端伪造，再允许该来源自动封禁。不要信任任意客户端传来的转发头。若只能识别网关、Cloudflare 节点、共享出口或代理，请保留观察模式。迁移前先关闭自动防护，重新核对端口、日志、网段和管理员出口。

## 操作日志

在「安全设置 → 操作日志」勾选要记录的请求并保存，在「管理审计」按操作、来源、IP、时间、状态码或固定路径筛选。启用采集后默认勾选全部操作。设置只影响新采集的事件，停用某项不会删除历史，重新启用不会回放已跳过的日志。旧事件没有操作标识，保留原事件类型，不推断具体操作。

- 只按请求方法和固定接口识别操作。读取配置也可能来自自动刷新，不能据此认定有人登录。上传、下载、删除、刷新凭证各有独立接口，修改凭证状态和修改凭证属性只记录对应请求，不推断启用方向、权重或优先级。共享管理密钥不能识别具体人员。
- 记录 HTTP 状态码，已识别操作的 4xx、5xx 也可审查。即使关闭某项，管理 401、403 仍按安全事件保留，关闭的操作不再标注。安全设置、封禁和解禁仍按原规则审计。关闭「读取配置」后，成功验证仍会重置认证失败窗口，进程内短暂保留来源、IP 与重置时间，不写入成功读取记录。
- CPA 和 CPAMP 分别记录各自收到的请求。一次经面板转发的操作可能有两条记录，自动任务也可能调用同一接口。审查时请结合来源和状态，不能把条数当成人工操作次数。

## 从旧版升级

旧版「模型接口 401」自动封禁规则升级为「模型列表认证失败」，升级后关闭，需核实部署方式后自行开启。旧默认阈值 300 秒 30 次改为 300 秒 20 次，其他自定义阈值保留。旧模型任务无法确认请求路径，会从待执行队列移除。已有封禁和历史分类不变。

安全中心只采集 CPA 和 CPAMP 日志。首次启动时自动移除旧 NPM 来源和这些来源待执行的封禁任务。已有封禁仍由 Fail2ban 管理，历史事件按原保留期保存。若此前为避免重复统计而给 CPA 勾选了「排除探测事件」，该选项保留。需要恢复采集时取消勾选，重新确认来源信任后保存。反向代理或 WAF 在请求到达应用前拦截的事件无法在这里看到。

只使用 CPA API 与面板审计时无需修改 Compose。曾挂载代理日志的实例可以移除旧日志目录挂载及对应的环境变量，若仍采集 CPA 文件请保留其挂载和 `CPAMP_SECURITY_LOG_ROOT`。

## 可选 CPA 文件采集

[Compose 片段](compose.example.yml) 默认展示可选的 Fail2ban 桥接配置。仅使用文件采集时，只合并注释中的 `CPAMP_SECURITY_LOG_ROOT` 与 CPA 目录挂载，保留原有端口、密钥及 `/data` 挂载。将 `CPA_LOG_DIR` 指向已存在的 CPA 日志目录。点「+ CPA main.log」，填写相对路径 `cpa/main*.log`，每行一个。

- 需要多台 CPA 的文件时，分别把各自的 **日志目录** 只读挂载到 `/security-logs/cpa-a`、`/security-logs/cpa-b`。点「+ CPA main.log」，可填 `cpa-a/main*.log`。不要挂载整个认证目录、其他敏感文件或可被不可信用户写入的目录。不要只挂载单个轮转文件。
- 仅支持 CPA Gin 访问行。允许路径后附带 `[credits]` 标记及错误说明，附加内容不写入安全库。最多 24 个来源，每个来源 16 个路径，最多匹配 64 个普通文件。文件名支持通配符，目录必须固定，仅接收 `.log` 结尾的文件。压缩包和 `.log.1` 不读取。Linux 按设备号、inode 和偏移指纹跟踪轮转，文件首次导入每批最多 500 行、1 MiB。轮转时如旧文件已移出匹配范围，末尾尚未轮询的记录可能丢失。
- CPA API 复用已绑定的管理连接，每批最多 500 行、2 MiB。超限时从同一游标依次缩减到 100、20、1 行。单条响应允许读取至 8 MiB，检查完整 JSON 和下一游标。超过 32 KiB 的日志行跳过解析并累计提示，保存设置后重新计数。单条仍超限或无法确定有效进度时保留原游标、告警，至少间隔 60 秒重试。若持续失败，请处理日志源或切换至文件采集。满页且游标前进时约每秒追读一页，读取和处理耗时会影响实际速度。安全设置中的延迟按本批最后一条匹配事件时间估算，无法代表完整积压量。首次历史导入仅处理接口首批返回的记录。游标重置时跳过该批并更新进度。认证被拒后暂停轮询，修正连接再保存设置。更换 CPA 地址后独立记录游标。已勾选验证的 API 如发现绑定地址变化会暂停，请核对新地址、重新试读、确认信任并保存。停用来源或关闭安全中心会撤销信任。升级时没有绑定摘要的旧 API 来源也需要重新验证。
- 同一 CPA 的 API 和文件请二选一，避免来源重复。不同来源不要配置相交的文件模式。
- 关闭期间不轮询，重新开启后从已保存的进度继续。过期历史、首次导入和游标重置不会触发追溯封禁。已读文件不会因重新勾选历史导入而回放。

## 在宿主机启用 Fail2ban

### 自动接入已有 Fail2ban

适用于 Linux、systemd、Python 3.10+、iptables、运行中的宿主机 Fail2ban（按 1.0.2 设计）及本机 Docker Compose v2。脚本使用现有软件和同目录模板，不下载依赖。请使用可信的源码和 Compose 项目目录，保留独立的救援控制台。默认规则作用于 INPUT 全部端口，包括 SSH 和 host 网络下反代的其他站点。

假设已将完整的 `deploy/security-center` 目录上传到 `/docker/cpa-mp/security-center`，且已运行带安全中心的镜像。在 Compose 项目目录执行以下命令。

```sh
cd /docker/cpa-mp
sudo python3 -I -B security-center/install.py --apply
```

1. 按提示输入管理员及必要代理、监控节点的出口 IP 或 CIDR，多个用空格分隔。无人值守时可用 `--protect` 传入带引号的名单。脚本不猜测 SSH 来源，也不会自动信任 CPA 日志地址。
2. 首次接入会创建专属组、三个 Jail 及受限桥接，测试 Fail2ban 配置后分别加载缺少的专属 Jail。保留现有 SSH 和其他 Jail。模板没有配置 Docker 转发链或 Cloudflare WAF，其他拓扑见下文。
3. 脚本识别单个 `compose.yaml`、`compose.yml`、`docker-compose.yaml` 或 `docker-compose.yml`，按文件名生成同目录的 `*.override.*` 补充文件，写入组号、桥接环境变量及只读目录挂载，保留原主文件和 `.env`。后续使用默认的 `docker compose` 命令。若用 `-f` 指定主文件，需要同时指定补充文件。已有补充文件、多文件项目、自定义服务名及手工部署的桥接请按下文手工合并。
4. `--apply` 要求服务名为 `cpa-manager-plus`，有一个运行实例，当前镜像及 `/data` 挂载与 Compose 一致。只对该服务执行 `docker compose up -d --no-deps --no-build --pull never cpa-manager-plus`，可能短暂中断面板，也会应用主文件里未生效的其他改动。去掉 `--apply` 可先部署宿主机和生成配置，等下次重建容器再接入。
5. 打开「安全设置 → 重新检测」，先使用「仅观察」。脚本不修改防护模式。若之前启用了自动防护，建议接入前先切回观察，防止连接恢复后立即处理排队任务。请在非管理出口实测封禁和解禁，确认真实来源后再授权自动防护。

部署目录不同时，给下列命令加 `--compose-dir /实际项目目录`。检查会核对运行容器挂载、组、环境变量及宿主机桥接状态，不执行封禁。

```sh
# 只读检查
sudo python3 -I -B security-center/install.py check

# 更新同目录模板后重新运行，升级桥接程序及服务单元，保留本机名单和 Jail 策略
sudo python3 -I -B security-center/install.py install

# 先关闭自动防护、核对并解除专属封禁，使用 Cloudflare 时另需清空专属列表并关闭同步
sudo python3 -I -B security-center/install.py uninstall --apply
```

脚本通过 `/opt/cpamp-security/installed.json` 核对托管文件。遇到同名资源、手工改过的桥接程序或补充文件时停止。修改保护名单请编辑 `/etc/cpamp-security.env` 并重启 `cpamp-security.service`。卸载拒绝删除改过的 Jail 和过滤器，保留修改过的环境文件、系统组、目录及应用数据。

宿主机部署失败时脚本尝试恢复文件及专属服务，可能留下已创建的专属组和空目录。若配置已生效但 Compose 重建失败，宿主机配置会保留，排查后在项目目录单独重试上述 `docker compose up` 命令。自动部署和下方手工流程二选一。

### 手工接入

以下示例适用于宿主机已有 Fail2ban 1.0.2、systemd、Python 3.10+ 和 iptables 的 Linux 环境。先确认 `/usr/bin/fail2ban-client` 和 `/usr/sbin/ip` 存在。命令在本目录由具备管理权限的运维人员执行。首次部署前确认没有同名文件或 Jail，保留独立的控制台登录途径。

**影响范围**　示例在 INPUT 链封禁所有协议、所有端口。使用 host 网络的反向代理上的所有站点和宿主机 SSH 都会受影响。务必保护管理员 IP、必要的监控和健康检查节点、共享代理及回源地址。不把 Fail2ban 的原始 socket、Docker socket、宿主机防火墙权限或 Cloudflare Token 交给管理容器。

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

若公网仅由 host 模式的反向代理接收，再经本地端口访问应用，先验证现有 INPUT 规则即可。迁移后重新检查实际入口和防火墙后端。INPUT 只处理进入宿主机的流量。通过桥接网络公开映射的容器端口还需要处理转发链。若 Docker 使用 iptables 后端且已确认对应 IPv4 和 IPv6 的 DOCKER-USER 链存在，可在各 Jail 的 action 下增加第二个独立动作，按 Jail 替换名字，避免不同动作共用同一个 f2b 链。示例用于自动封禁 Jail，手动和永久 Jail 可分别用 `cpamp-manual-d`、`cpamp-permanent-d`。如服务器同时承担其他路由转发，请先核对转发范围。原生 nftables 后端请按实际链定制。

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

- 新配置默认在 300 秒内累计 5 次管理密钥验证失败。升级保留已保存的阈值，包括原先的 10 次。若 CPA 在第 5 次失败后开始返回 403，需要在安全设置中手动核对阈值。仅 GET `/v0/management/config`、`/v8/management/config` 和 `/usage-service/config` 可触发认证封禁。按同一来源、IP 计数。嵌入式面板主验证 `/v0/management/config` 失败后 2 秒内紧邻的首次备用验证 `/usage-service/config` 失败合并计数。日志无法精确识别单次登录，统计卡片仍按原始 401 条数展示。其他管理 401 独立按同一阈值告警，不触发自动封禁。
- 上述配置读取返回 200 时，清除同来源、同 IP 在成功时间之前及同秒的实时失败计数。成功记录晚到时会复核待办，派发前再按各来源的触发窗口校验。任一来源仍达到阈值时保留一个任务，历史风险提醒不变。旧版未保存触发依据的认证待办在复核时撤销。已发出的桥接操作和已有封禁不会自动撤销。共享出口可能出现不同用户相互影响，务必加入保护名单。
- 敏感路径探测默认 60 秒内 10 次。403 单独统计，普通 404 和 429 不封禁。
- 「模型列表认证失败」默认关闭。确认 CPA 在本地提供模型列表并验证真实来源后，可按需开启。仅同一可信来源、同一 IP 的 `GET /v1/models` 返回 401 时计数，默认 300 秒内 20 次。其他模型接口（包括生成请求）的 401 仅记录为「模型接口 401」，不计入封禁阈值。日志只能确认响应状态，不能证明用户在猜测密钥。
- CPAMP 内部来源仅审计，直接对端可能是代理或网关，面板自身的登录失败不会触发自动封禁。若要限制面板登录尝试，可在反向代理或 WAF 单独设置规则。自动防护只接受已验证的 CPA 来源。
- 先核实事件类型和客户端地址，在面板同时添加 IP/CIDR 保护名单。对 CPA API 先试读，再勾选对应来源「已验证真实来源 IP」，切换到「自动防护」并保存。CPAMP 内部队列只观察，不使用请求头判断来源。仅在本次启动或防护策略变更之后的新事件可触发自动封禁，允许延迟取 90 秒和来源轮询间隔加 30 秒中的较大值。防护模式下，超过该时限的本次启用后可信事件只记录，超时条数按进程累计。
- 任务和游标一起写入安全库。每个 IP 最多排队一次，每秒一轮，每轮最多执行 8 个任务，其余顺延。桥接失败后分别等待 5、30、90 秒再试。未完成任务重启后可恢复，入队超过 5 分钟不再补封。单次调用最长等待 5 秒，桥接繁忙可能延迟或漏封，请查看排队、重试和封禁历史。
- 成功封禁或解禁后有 60 秒冷却。成功解禁会清空该 IP 的待执行任务及规则窗口。改变规则、来源、保护名单或退出自动防护会取消旧任务。仅修改保留天数或操作日志选项会保留实时计数和待执行任务。
- 模板的自动 Jail `cpamp-security` 封禁 1 小时，手动临时 Jail `cpamp-manual` 为 24 小时，`cpamp-permanent` 使用 `bantime = -1`。实际时长由宿主机 Jail 决定。跨重启恢复依赖 Fail2ban 数据库。请在隔离测试环境确认已启用持久化，再对非管理测试地址执行永久封禁。分别在重启 Fail2ban 前后核对名单和实际流量，最后解禁并验证恢复访问。
- 在独立、可恢复的测试环境中使用受控的非管理出口，逐项核对 IPv4/IPv6、本机端口和转发端口的封禁与解禁。面板确认的是 Jail 名单，无法证明每条网络路径均已拦截。

### 可选 Cloudflare 橙云

代理后，宿主机看到的连接地址可能属于 Cloudflare。仅在受信代理链正确恢复访客 IP 后，才可按该地址自动封禁。不能让公网请求自行指定访客地址。建议先限制直接回源路径，核对 CPA 访问日志中的来源 IP。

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
