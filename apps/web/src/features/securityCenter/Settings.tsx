import { useEffect, useState, type ReactNode } from 'react';
import { Button } from '@/components/ui/Button';
import { IconCheck, IconChevronLeft, IconEye, IconPlus, IconRefreshCw, IconTrash2 } from '@/components/ui/icons';
import { Input } from '@/components/ui/Input';
import { SegmentedTabs } from '@/components/ui/SegmentedTabs';
import { Select } from '@/components/ui/Select';
import { ToggleSwitch } from '@/components/ui/ToggleSwitch';
import { labels, operationDetails, type Board, type Config, type Fail2banState, type PanelProxy, type Preview, type ProxyPreview, type Source, type Translate } from './security';
import s from './SecurityCenter.module.scss';

interface Props {
  board: Board;
  t: Translate;
  demo: boolean;
  checkStatus: (signal: AbortSignal) => Promise<Fail2banState>;
  save: (config: Config) => Promise<void>;
  preview: (src: Source) => Promise<Preview>;
  previewProxy: (proxy: PanelProxy) => Promise<ProxyPreview>;
  historyCleanup?: ReactNode;
  close: () => void;
}

const split = (value: string) => value.split('\n').map(v => v.trim()).filter(Boolean);

// 代理和采集设置只编辑本地草稿。操作日志下的历史清理独立确认，不提交草稿。
export function Settings({ board, t, demo, checkStatus, save, preview, previewProxy, historyCleanup, close }: Props) {
  const [cfg, set] = useState<Config>(() => ({
    ...board.Config,
    Sources: board.Config.Sources.map(src => board.Health[src.Name]?.Error === 'binding_changed'
      ? { ...src, Trusted: false, Binding: undefined } : src),
  }));
  const [allow, setAllow] = useState(cfg.Allow.join('\n'));
  const [proxyHeader, setProxyHeader] = useState(cfg.PanelProxy?.Header ?? '');
  const [proxyPeers, setProxyPeers] = useState(cfg.PanelProxy?.Peers?.join('\n') ?? '');
  const [proxyResult, setProxyResult] = useState('');
  const proxy = { Header: proxyHeader, Peers: proxyHeader ? split(proxyPeers) : [] };
  const [paths, setPaths] = useState(cfg.Sources.map(src => src.Paths.join('\n')));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState('');
  const [revision, setRevision] = useState(0);
  const [state, setState] = useState<Fail2banState | 'checking' | 'error'>('checking');
  // 检查独立于采集模式，离开设置后忽略旧连接的结果。演示站不访问宿主机。
  useEffect(() => {
    if (demo) {
      setState('ready');
      return;
    }
    const controller = new AbortController();
    setState('checking');
    checkStatus(controller.signal).then(
      value => { if (!controller.signal.aborted) setState(value); },
      () => { if (!controller.signal.aborted) setState('error'); }
    );
    return () => controller.abort();
  }, [checkStatus, demo, revision]);
  const messages = {
    checking: t('检查中…', 'Checking…'),
    ready: demo ? t('服务正常（模拟）', 'Service online (demo)') : t('服务正常', 'Service online'),
    unconfigured: t('未配置桥接', 'Bridge not configured'),
    bridge_unavailable: t('桥接不可用', 'Bridge unavailable'),
    client_missing: t('未找到 Fail2ban 客户端', 'Fail2ban client missing'),
    service_unavailable: t('服务不可达', 'Service unreachable'),
    jail_unavailable: t('专属 Jail 异常', 'Dedicated jail unavailable'),
    error: t('检测失败', 'Check failed'),
  };
  const hints = {
    checking: '',
    ready: t('三个专属 Jail 均可读取。实际拦截效果需单独验证，尤其是 Docker 映射端口和 Cloudflare 代理。',
      'All three jails are readable. Verify traffic blocking separately, especially for Docker ports and Cloudflare.'),
    unconfigured: t('未设置 CPAMP_SECURITY_SOCKET，无法判断宿主机是否安装 Fail2ban。', 'Set CPAMP_SECURITY_SOCKET to check the host installation.'),
    bridge_unavailable: t('请检查桥接版本、服务、Socket 挂载和权限。', 'Check the bridge version, service, socket mount and permissions.'),
    client_missing: t('请检查宿主机是否安装 Fail2ban，路径为 /usr/bin/fail2ban-client。', 'Check the host installation at /usr/bin/fail2ban-client.'),
    service_unavailable: t('请检查宿主机 Fail2ban 服务和访问权限。', 'Check the Fail2ban service and permissions.'),
    jail_unavailable: t('请检查自动、临时和永久封禁的三个 Jail 是否已启用。', 'Check the automatic, temporary and permanent jails.'),
    error: t('请检查管理连接后重试。', 'Check the management connection and retry.'),
  };
  const ready = state === 'ready';
  // 只有可信的 CPA 来源可触发封禁，面板对端可能是网关。
  const trusted = cfg.Sources.filter(src => src.Enabled && src.Trusted && src.Kind !== 'panel');
  const coverage = cfg.Rules.map(rule => {
    const sources = rule.Kind === 'scan' ? trusted.filter(src => !src.ExcludeScans) : trusted;
    const enabled = cfg.Mode === 'protect' && ready && !board.CollectionPaused && rule.Enabled && sources.length > 0;
    const detail = !rule.Enabled ? t('规则已关闭', 'Rule off')
      : !sources.length ? t('无可信来源', 'No trusted source')
      : sources.map(src => src.Name).join(' · ');
    return { ...rule, enabled, detail };
  });
  const kinds = labels(t);
  const operations = operationDetails(t);
  const disabled = cfg.DisabledOperations ?? [];
  // 仅在保存时提交停用项，不改动已记录的事件或安全规则。
  const setOperation = (op: string, checked: boolean) => {
    set({ ...cfg, DisabledOperations: checked ? disabled.filter(key => key !== op) : [...disabled, op] });
  };
  const sourceNames = { api: 'CPA API', panel: 'CPAMP', cpa: 'CPA main.log' };
  const modes = { off: t('关闭', 'Off'), observe: t('仅观察', 'Observe'), protect: t('自动防护', 'Protect') };
  const cpaSources = cfg.Sources.filter(src => src.Enabled && src.Kind !== 'panel' && src.Name.trim());
  // 禁用、改名或更换指定日志文件时恢复完整采集，避免将转发记录交给其他 CPA。
  const update = (index: number, change: Partial<Source>) => {
    setResult('');
    const reset = cfg.ForwardedLogSource === cfg.Sources[index].Name &&
      (change.Enabled === false || change.Name !== undefined || change.Paths !== undefined);
    set({ ...cfg, ForwardedLogSource: reset ? '' : cfg.ForwardedLogSource,
      Sources: cfg.Sources.map((src, i) => i === index ? { ...src, ...change } : src) });
  };
  // 额外的 CPA 日志文件默认仅观察，需单独确认来源。
  const addFile = () => {
    const src: Source = {
      Kind: 'cpa', Name: 'CPA ' + (cfg.Sources.length + 1),
      Zone: 'Asia/Shanghai', Enabled: true, Trusted: false, History: false,
      Paths: [], Interval: 15,
    };
    set({ ...cfg, Sources: [...cfg.Sources, src] });
    setPaths([...paths, '']);
  };

  // 用当前浏览器请求试读同一份待保存策略，不回显未经验证的请求头。
  async function checkProxy() {
    if (busy || demo) return;
    setBusy(true);
    setProxyResult('');
    try {
      const result = await previewProxy(proxy);
      const states = {
        direct: t('使用直连地址', 'Using direct peer'),
        forwarded: t('已采用代理提供的 IP，请核对是否与访问出口一致', 'Forwarded IP used. Check against your public IP'),
        untrusted: t('直连对端不在可信名单，已回退', 'Peer not trusted, using direct address'),
        missing: t('缺少指定请求头，已回退', 'Missing header, using direct address'),
        invalid: t('请求头包含多值或地址无效，已回退', 'Invalid or multiple addresses, using direct address'),
        invalid_peer: t('无法识别连接对端', 'Invalid peer address'),
      };
      setProxyResult(t('直连对端 ', 'Peer ') + (result.Peer || '—') + ' · ' +
        t('审计 IP ', 'Audit IP ') + (result.IP || '—') + ' · ' + states[result.State]);
    } catch {
      setProxyResult(t('试读失败，请检查可信代理地址和面板连接。', 'Preview failed. Check proxy addresses and the panel connection.'));
    } finally {
      setBusy(false);
    }
  }

  // 保存时提交试读所用的代理草稿，CPA 来源试读仍只返回匹配数量及绑定摘要。
  async function apply(index?: number) {
    if (busy || demo) return;
    setError('');
    setResult('');
    if (index === undefined && proxyHeader && (proxy.Peers.length === 0 || proxy.Peers.length > 16)) {
      setError(t('请填写 1 至 16 个可信代理地址，或选择仅直连地址。', 'Enter 1 to 16 trusted proxy addresses or choose direct peer only.'));
      return;
    }
    const Sources = cfg.Sources.map((src, i) => ({ ...src, Paths: split(paths[i]) }));
    if (index === undefined && cfg.Mode === 'protect' && !window.confirm(t(
      '确认启用自动封禁？请先在宿主机保护管理员出口、反代及共享代理地址。封禁会影响所有站点及 SSH。',
      'Enable automatic bans across all sites and SSH? Protect administrators and proxies on the host first.'
    ))) return;
    setBusy(true);
    try {
      if (index === undefined) {
        await save({ ...cfg, PanelProxy: proxy, Allow: split(allow), Sources });
        close();
      } else {
        const r = await preview(Sources[index]);
        if (Sources[index].Kind === 'api') {
          const old = Sources[index];
          update(index, { Binding: r.Binding, Trusted: old.Trusted && !!r.Binding && r.Binding === old.Binding });
        }
        setResult(Sources[index].Name + ' · ' + (r.Files?.join(', ') || 'API') + ' · ' +
          t('匹配记录 / 读取行数 ', 'Matched records / lines ') + r.Matched + ' / ' + r.Lines);
      }
    } catch {
      if (index === undefined && cfg.Mode === 'protect') setRevision(n => n + 1);
      setError(index === undefined
        ? t('保存失败。请重新试读 CPA 并核对代理地址、信任设置、来源、规则和存储状态。', 'Preview CPA again and check proxy addresses, trust, sources, rules and storage.')
        : t('试读失败，请检查日志挂载、时区或 CPA 日志 API。', 'Check log mounts, time zone or CPA log API.'));
    } finally {
      setBusy(false);
    }
  }

  return <section className={s.panel}>
    <div className={s.between}>
      <h2>{t('安全设置', 'Security settings')}</h2>
      <Button type="button" size="sm" variant="secondary" disabled={busy} onClick={close}>
        <IconChevronLeft size={16} />{t('返回', 'Back')}
      </Button>
    </div>
    <div className={s.source}>
      <div className={s.between}>
        <div className={s.row} role="status">
          <strong>Fail2ban</strong>
          <span className={s.badge} data-mode={ready ? 'protect' : state === 'checking' ? 'off' : 'warning'}>
            {messages[state]}
          </span>
        </div>
        <Button type="button" size="sm" variant="secondary" disabled={demo || busy || state === 'checking'}
          onClick={() => setRevision(n => n + 1)}>
          <IconRefreshCw size={15} />{t('重新检测', 'Check again')}
        </Button>
      </div>
      {state !== 'checking' && <small>{hints[state]}{!ready && t(
        ' 可使用「仅观察」记录事件，暂时无法确认封禁是否生效。',
        ' Observe mode can still record events. Enforcement is unverified.'
      )}</small>}
    </div>
    <fieldset disabled={busy}>
      <div className={s.modeRow}>
        <div className={s.modeField}>
          <strong>{t('全局模式', 'Mode')}</strong>
          <SegmentedTabs<Config['Mode']>
            idBase="security-mode"
            ariaLabel={t('全局模式', 'Mode')}
            activeTab={cfg.Mode}
            disabled={busy}
            items={[
              { id: 'off', label: modes.off },
              { id: 'observe', label: modes.observe },
              { id: 'protect', label: modes.protect, disabled: !ready },
            ]}
            onChange={Mode => set({
              ...cfg, Mode,
              Sources: Mode === 'off'
                ? cfg.Sources.map(src => ({ ...src, Trusted: false, Binding: undefined }))
                : cfg.Sources,
            })}
          />
        </div>
        <Input label={t('保留天数', 'Retention days')} type="number" min={1} max={365}
          value={cfg.Days} onChange={e => set({ ...cfg, Days: +e.target.value })} />
      </div>
      <small>{t('关闭后停止采集和自动封禁。已有封禁继续由 Fail2ban 管理，可手动解除。Fail2ban 服务正常时，仅观察模式允许手动封禁。', 'Off stops collection and automatic bans. Existing bans stay active until expiry or release. Manual bans in Observe require Fail2ban.')}</small>
      <div className={s.source}>
        <div className={s.between}>
          <strong>{t('自动防护范围', 'Automatic protection scope')}</strong>
          <small>{t('按当前表单预览，保存后生效', 'Draft preview · applies after saving')}</small>
        </div>
        {coverage.map(rule => <div className={s.between} key={rule.Kind}>
          <div className={s.row}>
            <span>{rule.Kind === 'auth' ? t('管理密钥验证', 'Admin key checks') : kinds[rule.Kind]}</span>
            <span className={s.badge} data-mode={rule.enabled ? 'protect' : 'off'}>
              {rule.enabled ? t('可触发封禁', 'Eligible') : t('不自动封禁', 'Inactive')}
            </span>
          </div>
          <small>{rule.detail}</small>
        </div>)}
        <small>{t(
          'CPAMP 内部日志仅供审计，默认记录直连地址。通过反代访问时可在下方试读客户端 IP。面板登录失败不会触发自动封禁。',
          'CPAMP logs use the direct peer by default. Preview the client IP below if you use a reverse proxy. Panel login failures cannot trigger automatic bans.'
        )}</small>
      </div>
      <h3>{t('日志来源', 'Log sources')}</h3>
      <small>{t(
        'CPA 独立记录直接访问和面板转发的请求。CPAMP 记录面板本地操作、鉴权拒绝和转发失败，可在下方选择是否同时记录已转发的请求。',
        'CPA logs direct and forwarded requests. CPAMP logs local actions, authentication rejections and proxy failures. Choose below whether to also log forwarded requests.'
      )}</small>
      <small>{t(
        '同一台 CPA 只选 CPA API 或 CPA main.log，避免重复采集。使用 CPA API 和 CPAMP 无需挂载日志目录。',
        'Choose either CPA API or CPA main.log for each CPA instance to avoid collecting the same logs twice. CPA API and CPAMP require no log mounts.'
      )}</small>
      {cfg.Sources.map((src, i) => {
        const file = src.Kind === 'cpa';
        const h = board.Health[src.Name];
        return <article className={s.source} key={i}>
          <div className={s.between}>
            <div className={s.row}>
              <strong>{sourceNames[src.Kind]}</strong>
              <ToggleSwitch
                label={t('启用', 'Enable')}
                checked={src.Enabled}
                onChange={Enabled => update(i, { Enabled, Trusted: false, Binding: undefined })}
              />
            </div>
            {file && <Button variant="ghost" size="sm" onClick={() => {
              set({ ...cfg, Sources: cfg.Sources.filter((_, j) => i !== j),
                ForwardedLogSource: cfg.ForwardedLogSource === src.Name ? '' : cfg.ForwardedLogSource });
              setPaths(paths.filter((_, j) => i !== j));
              setResult('');
            }}><IconTrash2 size={15} />{t('移除', 'Remove')}</Button>}
          </div>
          <div className={s.sourceFields}>
            <Input label={t('名称', 'Name')} value={src.Name} maxLength={48}
              onChange={e => update(i, { Name: e.target.value })} />
            {src.Kind !== 'panel' && <Input label={t('间隔（秒）', 'Interval (s)')} type="number"
              min={5} max={3600} value={src.Interval} onChange={e => update(i, { Interval: +e.target.value })} />}
            {(src.Kind === 'cpa' || src.Kind === 'api') && <Input label={t('日志时区', 'Time zone')}
              value={src.Zone} onChange={e => update(i, { Zone: e.target.value, Trusted: false, Binding: undefined })} />}
          </div>
          {src.Kind === 'panel' && <>
            <div className={s.row}>
              <strong>{t('日志采集策略', 'Logging strategy')}</strong>
              <Select
                ariaLabel={t('日志采集策略', 'Logging strategy')}
                disabled={busy}
                value={cfg.ForwardedLogSource ?? ''}
                options={[
                  { value: '', label: t('完整采集（默认）', 'Full logging (default)') },
                  ...cpaSources.map(source => ({ value: source.Name,
                    label: t('独立采集 · ', 'Independent logging · ') + source.Name })),
                ]}
                onChange={ForwardedLogSource => set({ ...cfg, ForwardedLogSource })}
              />
            </div>
            <small>{cfg.ForwardedLogSource ? t(
              '转发请求以所选 CPA 日志为准，面板不再另存客户端 IP。即使试读成功，CPA 也可能只记录内网地址。要保留面板解析的 IP，请选「完整采集」。首次轮询前、采集报错、积压或超时时仍保留面板记录。',
              'For forwarded requests, the selected CPA log may show a private address even if the preview works. Choose Full logging to retain the client IP seen by the panel. The panel keeps a copy before the first poll and during errors, backlogs or timeouts.'
            ) : t(
              '完整采集保留面板解析的客户端 IP 和 CPA 记录的地址。「管理审计」可折叠疑似转发。两种策略都不影响直接访问 CPA 的记录。',
              'Full logging retains both the client IP seen by the panel and the address logged by CPA. Admin audit can group possible forwards. Direct CPA requests are unaffected.'
            )}</small>
            <div className={s.row}>
              <strong>{t('客户端 IP 来源', 'Client IP source')}</strong>
              <Select
                ariaLabel={t('客户端 IP 来源', 'Client IP source')}
                disabled={busy}
                value={proxyHeader}
                options={[
                  { value: '', label: t('仅直连地址（默认）', 'Direct peer only (default)') },
                  ...['X-Real-IP', 'X-Forwarded-For', 'CF-Connecting-IP'].map(value => ({ value, label: value })),
                ]}
                onChange={header => { setProxyHeader(header); setProxyResult(''); }}
              />
              <Button size="sm" variant="secondary" disabled={demo || busy} onClick={() => void checkProxy()}>
                {t('试读客户端 IP', 'Preview client IP')}
              </Button>
            </div>
            {proxyHeader && <>
              <label className={s.addresses}>
                {t('可信直连代理（IP 或 CIDR，每行一个，最多 16 个）', 'Trusted direct proxies (one IP or CIDR per line, up to 16)')}
                <textarea rows={2} value={proxyPeers} placeholder="192.0.2.10"
                  onChange={e => { setProxyPeers(e.target.value); setProxyResult(''); }} />
              </label>
              <small>{t(
                '仅信任能覆盖写入单个客户端 IP 的专用入口。共享 Docker 网关可能允许伪造请求头，请勿直接信任。缺失、多值或无效时使用直连地址。仅影响新面板审计，不改变 CPA 日志和自动封禁。',
                'Trust only dedicated proxies that overwrite the header with one client IP. Do not trust a shared Docker gateway. Missing, multiple or invalid values fall back to the peer. Only new panel audits change. CPA logs and automatic bans are unaffected.'
              )}</small>
            </>}
            {proxyResult && <small role="status">{proxyResult}</small>}
          </>}
          {file && <textarea rows={2} aria-label={t('日志相对路径', 'Log paths')} value={paths[i]}
            placeholder="cpa/main*.log"
            onChange={e => {
              setPaths(paths.map((v, j) => j === i ? e.target.value : v));
              update(i, { Paths: split(e.target.value), Trusted: false });
            }} />}
          {src.Kind !== 'panel' && <div className={s.switches}>
            <ToggleSwitch label={t('排除探测事件', 'Exclude scans')}
              checked={!!src.ExcludeScans} onChange={ExcludeScans => update(i, { ExcludeScans, Trusted: false })} />
            <ToggleSwitch label={t('首次导入历史', 'Import on first read')}
              checked={src.History} onChange={History => update(i, { History })} />
            <ToggleSwitch
              label={t('已验证真实来源 IP，允许自动封禁', 'Verified client addresses, allow automatic bans')}
              checked={src.Trusted}
              disabled={!src.Enabled || cfg.Mode === 'off' || (src.Kind === 'api' && !src.Binding)}
              onChange={Trusted => update(i, { Trusted })}
            />
            <Button variant="secondary" size="sm" disabled={demo} onClick={() => void apply(i)}>
              <IconEye size={15} />{t('试读', 'Preview')}
            </Button>
            {src.Kind === 'api' && src.Enabled && !src.Binding && <small>{t('信任前请先试读当前 CPA。', 'Preview the current CPA before enabling trust.')}</small>}
          </div>}
          {h?.At && <small>
            {new Date(h.At * 1000).toLocaleString()} · {h.Error || (h.Matched + ' / ' + h.Lines)}
            {h.More && t(' · 满页，继续读取', ' · Full page, fetching more')}
            {!!h.Lag && t(' · 本批末条事件距采集 ', ' · Last event age at collection ') + h.Lag + 's'}
            {!!h.Skipped && t(' · 累计跳过超长行 ', ' · Oversized lines skipped ') + h.Skipped}
          </small>}
        </article>;
      })}
      <div className={s.row}>
        <Button variant="secondary" size="sm" onClick={addFile}><IconPlus size={15} />CPA main.log</Button>
        <small>{t('相对日志根目录，每行一个 .log 文件，文件名支持 *。', 'One .log path per line, relative to the log root. * matches filenames.')}</small>
      </div>
      {result && <div role="status">{result}</div>}
      <div className={s.source}>
        <div className={s.between}>
          <h3>{t('操作日志', 'Operation logging')}</h3>
          <div className={s.row}>
            <Button size="xs" variant="secondary" onClick={() => set({ ...cfg, DisabledOperations: [] })}>
              {t('全选', 'Select all')}
            </Button>
            <Button size="xs" variant="secondary" onClick={() => set({ ...cfg, DisabledOperations: Object.keys(operations) })}>
              {t('全不选', 'Select none')}
            </Button>
          </div>
        </div>
        <small>{t(
          '在「管理审计」查看。保存后仅记录勾选的操作，历史记录不变。管理 401/403、安全设置和封禁操作仍单独留痕。',
          'Review in Admin audit. Selections apply to new records only. Admin 401/403, security settings and ban actions remain logged.'
        )}</small>
        <div className={s.operations}>
          {Object.entries(operations).map(([op, { label, description }]) => (
            <div key={op}>
              <ToggleSwitch label={label} checked={!disabled.includes(op)} onChange={checked => setOperation(op, checked)} />
              <small>{description}</small>
            </div>
          ))}
        </div>
        <small>{t(
          '开关只控制审计记录，不影响操作本身。仅记录请求方法、固定路径和状态等信息，不保存参数、密钥或正文。',
          'These switches only control logging. Requests are logged without query strings, secrets or bodies.'
        )}</small>
        {historyCleanup}
      </div>
      <h3>{t('规则与保护名单', 'Rules and allowlist')}</h3>
      {cfg.Rules.map((rule, i) => {
        const patch = (change: Partial<typeof rule>) =>
          set({ ...cfg, Rules: cfg.Rules.map((r, j) => j === i ? { ...r, ...change } : r) });
        return <div key={rule.Kind} className={s.rule}>
          <ToggleSwitch label={rule.Kind === 'auth' ? t('管理密钥验证失败', 'Failed admin key checks') : kinds[rule.Kind]} checked={rule.Enabled} onChange={Enabled => patch({ Enabled })} />
          <Input label={t('窗口（秒）', 'Window (s)')} type="number" min={5} max={86400} value={rule.Seconds}
            onChange={e => patch({ Seconds: +e.target.value })} />
          <Input label={t('次数', 'Threshold')} type="number" min={2} max={10000} value={rule.Count}
            onChange={e => patch({ Count: +e.target.value })} />
        </div>;
      })}
      <small>{t(
        '管理认证仅对读取配置的 GET 请求计数。主验证失败后 2 秒内紧邻的备用验证合并计数，验证成功重置同来源、同 IP 的失败窗口。其他管理 401 单独统计，达到阈值仅告警。',
        'Only config GETs count. An immediate fallback within 2s counts with the first failure. Success resets that source and IP. Other admin 401s are counted separately for alerts only.'
      )}</small>
      <small>{t(
        '模型列表规则只统计 GET /v1/models 返回的 401，其他模型接口的 401 仅记录。启用前请确认模型列表由 CPA 本地提供。',
        'Only GET /v1/models 401s count. Other model 401s are logged only. Enable this rule only if CPA serves the model list locally.'
      )}</small>
      <small>{t('请将管理员地址、代理节点和共享出口加入保护名单。', 'Allowlist management IPs, proxies and shared exits.')}</small>
      <textarea aria-label={t('保护名单', 'Allowlist')} rows={3} value={allow} onChange={e => setAllow(e.target.value)} placeholder={t('保护名单，每行一个 IP 或 CIDR', 'Allowlist, one IP or CIDR per line')} />
    </fieldset>
    {error && <div role="alert">{error}</div>}
    <div className={s.row}>
      <Button disabled={demo || (cfg.Mode === 'protect' && !ready)} loading={busy} onClick={() => void apply()}><IconCheck size={16} />{t('保存设置', 'Save settings')}</Button>
      <Button disabled={busy} variant="secondary" onClick={close}>{t('取消', 'Cancel')}</Button>
    </div>
  </section>;
}
