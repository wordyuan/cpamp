import { useEffect, useState } from 'react';
import { Button } from '@/components/ui/Button';
import { IconCheck, IconChevronLeft, IconEye, IconPlus, IconRefreshCw, IconTrash2 } from '@/components/ui/icons';
import { Input } from '@/components/ui/Input';
import { SegmentedTabs } from '@/components/ui/SegmentedTabs';
import { ToggleSwitch } from '@/components/ui/ToggleSwitch';
import { labels, type Board, type Config, type Fail2banState, type Preview, type Source, type Translate } from './security';
import s from './SecurityCenter.module.scss';

interface Props {
  board: Board;
  t: Translate;
  demo: boolean;
  checkStatus: (signal: AbortSignal) => Promise<Fail2banState>;
  save: (config: Config) => Promise<void>;
  preview: (src: Source) => Promise<Preview>;
  close: () => void;
}

const split = (value: string) => value.split('\n').map(v => v.trim()).filter(Boolean);

// 只编辑本地草稿，轮询、试读和取消均不能修改生效配置。
export function Settings({ board, t, demo, checkStatus, save, preview, close }: Props) {
  const [cfg, set] = useState<Config>(() => ({
    ...board.Config,
    Sources: board.Config.Sources.map(src => board.Health[src.Name]?.Error === 'binding_changed'
      ? { ...src, Trusted: false, Binding: undefined } : src),
  }));
  const [allow, setAllow] = useState(cfg.Allow.join('\n'));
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
  // 只根据配置草稿显示可参与规则的来源，无法从文件名推断实际受保护的站点。
  const trusted = cfg.Sources.filter(src => src.Enabled && src.Trusted && src.Kind !== 'panel');
  const coverage = cfg.Rules.map(rule => {
    const sources = trusted.filter(src => rule.Kind === 'scan' ? !src.ExcludeScans : !src.ScanOnly);
    const enabled = cfg.Mode === 'protect' && ready && !board.CollectionPaused && rule.Enabled && sources.length > 0;
    const detail = !rule.Enabled ? t('规则已关闭', 'Rule off')
      : !sources.length ? t('无可信来源', 'No trusted source')
      : sources.map(src => src.Name).join(' · ');
    return { ...rule, enabled, detail };
  });
  const kinds = labels(t);
  const sourceNames = { api: 'CPA API', panel: 'CPAMP', cpa: 'CPA main.log', npm: 'NPM access.log' };
  const modes = { off: t('关闭', 'Off'), observe: t('仅观察', 'Observe'), protect: t('自动防护', 'Protect') };
  const update = (index: number, change: Partial<Source>) => {
    setResult('');
    set({ ...cfg, Sources: cfg.Sources.map((src, i) => i === index ? { ...src, ...change } : src) });
  };
  const add = (Kind: 'npm' | 'cpa') => {
    const src = {
      Kind, Name: Kind.toUpperCase() + ' ' + (cfg.Sources.length + 1),
      Zone: 'Asia/Shanghai', Enabled: true, Trusted: false, History: false,
      Paths: [], Interval: 15, ScanOnly: Kind === 'npm',
    };
    set({ ...cfg, Sources: [...cfg.Sources, src] });
    setPaths([...paths, '']);
  };

  // 试读只显示匹配数量，不在浏览器中展示未清洗的日志。
  async function apply(index?: number) {
    if (busy || demo) return;
    setError('');
    setResult('');
    const Sources = cfg.Sources.map((src, i) => ({ ...src, Paths: split(paths[i]) }));
    if (index === undefined && cfg.Mode === 'protect' && !window.confirm(t(
      '确认启用自动封禁？请先在宿主机保护管理员出口、反代及共享代理地址。封禁会影响所有站点及 SSH。',
      'Enable automatic bans across all sites and SSH? Protect administrators and proxies on the host first.'
    ))) return;
    setBusy(true);
    try {
      if (index === undefined) {
        await save({ ...cfg, Allow: split(allow), Sources });
        close();
      } else {
        const r = await preview(Sources[index]);
        if (Sources[index].Kind === 'api') {
          const old = Sources[index];
          update(index, { Binding: r.Binding, Trusted: old.Trusted && !!r.Binding && r.Binding === old.Binding });
        }
        setResult(Sources[index].Name + ' · ' + (r.Files?.join(', ') || 'API') + ' · ' +
          t('安全事件 / 读取行数 ', 'Events / lines ') + r.Matched + ' / ' + r.Lines);
      }
    } catch {
      if (index === undefined && cfg.Mode === 'protect') setRevision(n => n + 1);
      setError(index === undefined
        ? t('保存失败。请重新试读 CPA 并核对信任设置、来源、规则和存储状态。', 'Preview CPA again and check trust, sources, rules and storage.')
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
          'CPAMP 内部日志仅供审计。保护面板登录时，请单独接入该站点的 NPM 日志，关闭「仅探测事件」，核实真实客户端 IP 后再设为可信。',
          'Internal CPAMP logs are audit-only. For panel logins, add the site’s NPM log, disable Scans only and verify client IPs before trusting it.'
        )}</small>
      </div>
      <h3>{t('日志来源', 'Log sources')}</h3>
      <small>{t('每个来源独立计数。CPA API 与同一服务的文件二选一。NPM 仅采集探测时，可在对应 CPA 来源排除探测，避免重复。', 'Counts are per source. Choose API or files for the same CPA. For overlapping logs use scans only on NPM and exclude scans on the corresponding CPA.')}</small>
      {cfg.Sources.map((src, i) => {
        const file = src.Kind === 'cpa' || src.Kind === 'npm';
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
              set({ ...cfg, Sources: cfg.Sources.filter((_, j) => i !== j) });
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
          {file && <textarea rows={2} aria-label={t('日志相对路径', 'Log paths')} value={paths[i]}
            placeholder={src.Kind === 'npm' ? 'npm/proxy-host-*_access.log' : 'cpa/main*.log'}
            onChange={e => {
              setPaths(paths.map((v, j) => j === i ? e.target.value : v));
              update(i, { Trusted: false });
            }} />}
          {src.Kind !== 'panel' && <div className={s.switches}>
            {src.Kind === 'npm' && <ToggleSwitch label={t('仅探测事件', 'Scans only')}
              checked={src.ScanOnly} onChange={ScanOnly => update(i, { ScanOnly, Trusted: false })} />}
            {(src.Kind === 'api' || src.Kind === 'cpa') && <ToggleSwitch label={t('排除探测事件', 'Exclude scans')}
              checked={!!src.ExcludeScans} onChange={ExcludeScans => update(i, { ExcludeScans, Trusted: false })} />}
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
        <Button variant="secondary" size="sm" onClick={() => add('npm')}><IconPlus size={15} />NPM</Button>
        <Button variant="secondary" size="sm" onClick={() => add('cpa')}><IconPlus size={15} />CPA main.log</Button>
        <small>{t('相对日志根目录，每行一个 .log 文件，文件名支持 *。', 'One .log path per line, relative to the log root. * matches filenames.')}</small>
      </div>
      {result && <div role="status">{result}</div>}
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
      <small>{t('模型 401 可能来自上游。无法确认原因时请保持关闭。代理节点、共享出口、管理地址务必加入保护名单。', 'Model 401 may originate upstream. Leave disabled if uncertain. Allowlist management IPs, proxies and shared exits.')}</small>
      <textarea aria-label={t('保护名单', 'Allowlist')} rows={3} value={allow} onChange={e => setAllow(e.target.value)} placeholder={t('保护名单，每行一个 IP 或 CIDR', 'Allowlist, one IP or CIDR per line')} />
    </fieldset>
    {error && <div role="alert">{error}</div>}
    <div className={s.row}>
      <Button disabled={demo || (cfg.Mode === 'protect' && !ready)} loading={busy} onClick={() => void apply()}><IconCheck size={16} />{t('保存设置', 'Save settings')}</Button>
      <Button disabled={busy} variant="secondary" onClick={close}>{t('取消', 'Cancel')}</Button>
    </div>
  </section>;
}
