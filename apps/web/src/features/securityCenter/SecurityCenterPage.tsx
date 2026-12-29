import { useCallback, useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { IpLocation } from '@/components/common/IpLocation';
import { Button } from '@/components/ui/Button';
import { Input } from '@/components/ui/Input';
import { SegmentedTabs, type SegmentedTabItem } from '@/components/ui/SegmentedTabs';
import { Select } from '@/components/ui/Select';
import { ToggleSwitch } from '@/components/ui/ToggleSwitch';
import {
  IconBan, IconChevronLeft, IconChevronRight, IconEye, IconFileText, IconLayoutDashboard,
  IconPlus, IconRefreshCw, IconRotateCcw, IconSearch, IconSettings, IconShieldCheck, IconTriangleAlert,
} from '@/components/ui/icons';
import { isDemoMode } from '@/features/demo/demoMode';
import { useHeaderRefresh } from '@/hooks/useHeaderRefresh';
import { useLocalStorage } from '@/hooks/useLocalStorage';
import { usePanelFeatureAvailability } from '@/hooks/usePanelFeatureAvailability';
import { useAuthStore } from '@/stores';
import { demoBans, demoBoard, demoLookup } from './demo';
import { AuditDetails } from './AuditDetails';
import { HistoryCleanupDialog } from './HistoryCleanupDialog';
import { ManualBanDialog } from './ManualBanDialog';
import { Overview } from './Overview';
import { Settings } from './Settings';
import { SettingsAccess } from './SettingsAccess';
import { empty, labels, listKinds, operationDetails, securityApi, type Bans, type BanSummary, type Dashboard, type SettingsSnapshot, type Paging, type Query, type SecurityEvent, type Tab, type Translate } from './security';
import s from './SecurityCenter.module.scss';

type Access = { api: ReturnType<typeof securityApi>; locked: boolean; snapshot?: SettingsSnapshot };

const initialPage = { page: 1, pageSize: 10 };

// 封禁历史中的 IP 是管理操作的对象，不能当作发起请求的客户端。
function canTargetEvent(event: SecurityEvent) {
  return !!event.IP && (listKinds.events.includes(event.Kind) || event.Kind === 'request_error');
}

// 所有主列表共用页大小选项，按后端实际返回的页码处理删除或过期后的末页。
function Pager({ t, total, page, pageSize, loading, onChange }: Paging & {
  total: number;
  loading: boolean;
  t: Translate;
  onChange: (next: Paging) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  return <div className={s.between}>
    <small>{total.toLocaleString()} {t('条记录', 'records')}</small>
    <div className={s.row}>
      <Select
        className={s.pageSize}
        ariaLabel={t('每页条数', 'Page size')}
        value={String(pageSize)}
        options={[10, 20, 50].map(size => ({ value: String(size), label: size + t(' 条/页', ' / page') }))}
        disabled={loading}
        onChange={size => onChange({ page: 1, pageSize: Number(size) })}
      />
      <Button size="sm" variant="secondary" disabled={page <= 1 || loading}
        onClick={() => onChange({ page: page - 1, pageSize })}><IconChevronLeft size={14} />{t('上一页', 'Previous')}</Button>
      <small>{page} / {pages}</small>
      <Button size="sm" variant="secondary" disabled={page >= pages || loading}
        onClick={() => onChange({ page: page + 1, pageSize })}>{t('下一页', 'Next')}<IconChevronRight size={14} /></Button>
    </div>
  </div>;
}

// 管理审计由服务端按折叠状态分页，主记录和转发记录各自展示对应 IP 的归属组织。清理预览绑定当前管理连接，退出设置时再刷新列表。
export function SecurityCenterPage() {
  const { i18n } = useTranslation();
  const t = (zh: string, en: string) => i18n.language.startsWith('zh') ? zh : en;
  const demo = __DEMO_SITE__ && isDemoMode();
  const { managerServiceBase } = usePanelFeatureAvailability();
  const key = useAuthStore(state => state.managementKey);
  const remember = useAuthStore(state => state.rememberPassword);
  const [access, setAccess] = useState<Access>();
  const [cleanupApi, setCleanupApi] = useState<ReturnType<typeof securityApi> | null>(null);
  // 会话过期时撤掉设置和清理弹窗，只允许重新读取配置，不重放旧草稿。
  const api = useMemo(() => {
    const connection = securityApi(managerServiceBase, key, () => {
      setAccess(current => current?.api === connection ? { api: connection, locked: true } : current);
      setCleanupApi(current => current === connection ? null : current);
    });
    return connection;
  }, [managerServiceBase, key]);
  const currentAccess = access?.api === api ? access : undefined;
  const settings = currentAccess?.snapshot;
  const ready = useCallback((snapshot: SettingsSnapshot) => {
    setAccess(current => current?.api === api ? { api, locked: false, snapshot } : current);
  }, [api]);
  const [query, setQuery] = useState<Query>({ ...empty, tab: 'overview', days: 1, ...initialPage });
  const [filters, setFilters] = useState(empty);
  const [data, setData] = useState<Dashboard>();
  // 详情绑定当前连接与点击时的记录，自动刷新时不替换正在核对的两端数据。
  const [audit, setAudit] = useState<{ api: typeof api; event: SecurityEvent }>();
  const [lookup, setLookup] = useState<BanSummary & { api: typeof api }>();
  const summary = lookup?.api === api ? lookup : undefined;
  const [banPage, setBanPage] = useState<Paging>(initialPage);
  const [banLoading, setBanLoading] = useState(false);
  const [bans, setBans] = useState<Bans>();
  // 按浏览器记住开关，只有明确保存的布尔值 true 才恢复定时刷新。
  const [savedAuto, setAuto] = useLocalStorage('securityCenter.autoRefresh', false);
  const auto = savedAuto === true;
  const [fold, setFold] = useState(true);
  const [loading, setLoading] = useState(false);
  const [failed, setFailed] = useState(false);
  const [bridgeError, setBridgeError] = useState(false);
  const [actionError, setActionError] = useState(false);
  const [busy, setBusy] = useState(false);
  const [auditWarning, setAuditWarning] = useState(false);
  const [ip, setIp] = useState('');
  // 切换管理连接时卸载旧弹窗，取消尚未完成的批次，避免把已确认的地址发往其他实例。
  const [banDraft, setBanDraft] = useState<{ api: typeof api; ip?: string; reason?: string }>();
  const [cleared, setCleared] = useState(0);
  const cleaning = cleanupApi === api;
  const activeBans = query.tab === 'active';
  const canFold = query.tab === 'audit' && !query.source && !query.ip;
  const adding = banDraft?.api === api;
  const [revision, setRevision] = useState(0);
  const refresh = () => setRevision(r => r + 1);
  useHeaderRefresh(refresh, !settings);
  useEffect(() => {
    if (settings || adding || busy || (!demo && (!key || !managerServiceBase))) return;
    const controller = new AbortController();
    const { signal } = controller;
    let timer: number;
    async function load() {
      setLoading(true);
      try {
        const params = canFold ? { ...query, fold } : query;
        const board = demo ? demoBoard(params) : await api.board(params, signal);
        if (signal.aborted) return;
        setData(board);
        setFailed(false);
        // 批量查询当前页主行地址。折叠的上游 IP 和代理对端不作为快捷封禁目标。
        if (query.tab === 'overview' || query.tab === 'events' || query.tab === 'audit') {
          setLookup(undefined);
          setBridgeError(false);
          if (!board.Bridge || board.Config.Mode === 'off') return;
          const ips = query.tab === 'overview'
            ? (board.IPs ?? []).map(item => item.Label)
            : [...new Set((board.Events ?? []).filter(canTargetEvent).map(e => e.IP))];
          if (!ips.length && query.tab !== 'overview') return;
          try {
            const result = demo ? demoLookup(ips) : await api.lookup(ips, signal);
            if (!signal.aborted) setLookup({ ...result, api });
          } catch {
            if (!signal.aborted) setBridgeError(true);
          }
        }
      } catch {
        if (!signal.aborted) {
          setFailed(true);
          setData(undefined);
          setLookup(undefined);
        }
      } finally {
        if (!signal.aborted) {
          setLoading(false);
          if (auto) timer = window.setTimeout(load, 15000);
        }
      }
    }
    void load();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [api, query, canFold, fold, revision, auto, demo, busy, adding, settings, key, managerServiceBase]);

  // 当前名单与历史使用独立请求，翻页、按时间筛选历史时不反复读取宿主机。
  const showBans = activeBans && data?.Bridge;
  useEffect(() => {
    if (!showBans || settings || adding || busy || (!demo && (!key || !managerServiceBase))) return;
    const controller = new AbortController();
    const { signal } = controller;
    let timer: number;
    async function load() {
      setBanLoading(true);
      try {
        const result = demo ? demoBans(banPage) : await api.list(banPage, signal);
        if (signal.aborted) return;
        setBans(result);
        setBridgeError(false);
      } catch {
        if (signal.aborted) return;
        setBans(undefined);
        setBridgeError(true);
      } finally {
        if (!signal.aborted) {
          setBanLoading(false);
          if (auto) timer = window.setTimeout(load, 15000);
        }
      }
    }
    void load();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [api, showBans, banPage, revision, auto, demo, busy, adding, settings, key, managerServiceBase]);

  const tabs = {
    overview: t('安全概览', 'Overview'), events: t('安全事件', 'Events'),
    bans: t('IP 封禁管理', 'IP bans'), audit: t('管理审计', 'Audit'),
  };
  const tabItems: SegmentedTabItem<Tab>[] = [
    { id: 'overview', label: <span className={s.tabLabel}><IconLayoutDashboard size={16} />{tabs.overview}</span> },
    { id: 'events', label: <span className={s.tabLabel}><IconTriangleAlert size={16} />{tabs.events}</span> },
    { id: 'bans', label: <span className={s.tabLabel}><IconBan size={16} />{tabs.bans}</span> },
    { id: 'audit', label: <span className={s.tabLabel}><IconFileText size={16} />{tabs.audit}</span> },
  ];
  const config = settings?.Config ?? data?.Config;
  const mode = config?.Mode;
  const trusted = config && ('HasTrustedSource' in config ? config.HasTrustedSource
    : config.Sources.some(src => src.Enabled && src.Trusted && src.Kind !== 'panel'));
  const modes = { off: t('已关闭', 'Off'), observe: t('仅观察', 'Observe'), protect: t('自动防护', 'Protect') };
  const names = labels(t);
  const operations = operationDetails(t);
  const pathLabel = query.tab === 'audit' ? t('路径 / 原因 / 凭证文件名', 'Path / reason / file name') : t('路径 / 原因', 'Path / reason');
  // 当前名单与历史共用主导航；历史沿用已有的 bans 查询参数。
  const tab = query.tab === 'active' ? 'bans' : query.tab;
  const changeTab = (next: Tab, address = '') => {
    const f = { ...empty, ip: address };
    setAudit(undefined);
    setFilters(f);
    setBanDraft(undefined);
    setQuery({ ...f, tab: next === 'bans' ? 'active' : next, days: query.days, page: 1, pageSize: query.pageSize });
    setBanPage(initialPage);
    setBans(undefined);
    setLookup(undefined);
    setBridgeError(false);
    setActionError(false);
    setData(undefined);
  };

  // 只切换查询目标，两张表保留各自的页码。切换时清除旧结果，防止显示过期的封禁状态。
  const changeBanView = (next: 'active' | 'bans') => {
    if (query.tab === next) return;
    setQuery({ ...query, tab: next });
    setData(undefined);
    setBans(undefined);
    setBridgeError(false);
    setActionError(false);
  };

  // 解禁始终可用，包括关闭采集后。失败时重新查询实际名单，避免乐观显示。
  async function unban(address: string) {
    if (demo || busy || !address) return;
    const message = t('解除三个专属 Jail 中的封禁？', 'Release from all three dedicated jails?');
    if (!window.confirm(message + '\n' + address)) return;
    setBusy(true);
    setActionError(false);
    try {
      const response = await api.unban(address);
      setAuditWarning(response.data.AuditWarning);
      setIp('');
    } catch {
      setActionError(true);
    } finally {
      setBusy(false);
    }
  }

  // 退出设置时移除已清理的旧数据，避免刷新期间短暂显示旧记录。封禁列表保留原页码。
  function closeSettings() {
    setAccess(undefined);
    setCleanupApi(null);
    if (cleared > 0) {
      setCleared(0);
      setData(undefined);
      setLookup(undefined);
      if (tab !== 'bans') setQuery({ ...query, page: 1 });
    }
  }

  // 演示站只打开本地样本。真实设置独立读取，概览查询失败也能进入设置关闭采集。
  function openSettings() {
    if (demo) {
      setAccess({ api, locked: false, snapshot: demoBoard(query) });
      return;
    }
    const locked = !!data?.SettingsPasswordRequired && !api.hasSession();
    setAccess({ api, locked });
  }

  // 名单未知时不提供快捷提交入口。弹窗预览和最终提交仍按实时规则检查。
  function banAction(address: string, eligible: boolean, reason: string) {
    if (!eligible) return <small>{t('受保护', 'Protected')}</small>;
    if (mode === 'off') return <small>{t('已停用', 'Disabled')}</small>;
    if (!data?.Bridge) return <small>{t('未配置桥接', 'No bridge')}</small>;
    if (!summary) return <small>{bridgeError ? t('状态未知', 'Unknown') : t('查询中', 'Checking')}</small>;
    return <Button size="xs" variant="secondary" className={s.banAction} disabled={loading || adding || busy}
      aria-label={t('封禁 ', 'Ban ') + address} onClick={() => setBanDraft({ api, ip: address, reason })}>
      <IconBan size={13} />{t('封禁', 'Ban')}
    </Button>;
  }

  const failures = Object.entries(data?.Health ?? {}).filter(([, h]) => h.Error);
  const live = data?.Bridge && bans && !demo && !busy && !banLoading;
  const refreshing = loading || (showBans && banLoading);
  const forwards = data?.Events?.filter(event => event.PossibleForward).length ?? 0;
  const pager = data && <Pager t={t} loading={loading} total={tab === 'overview' ? data.Hosts : data.Total}
    page={data.Page} pageSize={query.pageSize} onChange={next => setQuery({ ...query, ...next })} />;
  return <div className={s.page}>
    <section className={s.controls}>
      <div className={s.between}>
        {settings ? <h2>{t('安全中心', 'Security Center')}</h2> : (
          <SegmentedTabs
            idBase="security-tab"
            items={tabItems}
            activeTab={tab}
            ariaLabel={t('安全中心', 'Security Center')}
            onChange={changeTab}
          />
        )}
        <div className={s.row}>
          {mode && <span className={s.badge} data-mode={mode}>
            {mode === 'observe' ? <IconEye size={14} /> : <IconShieldCheck size={14} />}
            {modes[mode]}
          </span>}
          {demo && <small>{t('演示数据 · 只读', 'Demo · read only')}</small>}
          {!settings && <Button size="sm" variant="secondary" disabled={busy || !!currentAccess || (!demo && (!key || !managerServiceBase))}
            loading={currentAccess?.locked === false} onClick={openSettings}>
            <IconSettings size={16} />{t('安全设置', 'Settings')}
          </Button>}
        </div>
      </div>
      {!settings && <div className={s.toolbar}>
        <div className={s.between}>
          <div className={s.row}>
            {tab === 'bans' && <SegmentedTabs<'active' | 'bans'>
              className={s.range}
              idBase="security-ban-view"
              ariaLabel={t('封禁记录', 'Ban records')}
              activeTab={activeBans ? 'active' : 'bans'}
              items={[
                { id: 'active', label: <span className={s.tabLabel}>{t('当前封禁', 'Active bans')}{bans && <span>{bans.Total}</span>}</span> },
                { id: 'bans', label: t('封禁历史', 'Ban history') },
              ]}
              onChange={changeBanView}
            />}
            {!activeBans && <SegmentedTabs
              className={s.range}
              idBase="security-days"
              ariaLabel={t('时间范围', 'Window')}
              activeTab={String(query.days)}
              items={[
                { id: '1', label: t('近 24 小时', '24 hours') },
                { id: '7', label: t('近 7 天', '7 days') },
                { id: '30', label: t('近 30 天', '30 days') },
              ]}
              onChange={days => setQuery({ ...query, days: Number(days), page: 1 })}
            />}
            {tab === 'overview' && data && !demo && <small>
              {t('概览缓存 30 秒 · ', 'Overview cached for 30s · ')}{new Date(data.Now * 1000).toLocaleTimeString()}
            </small>}
          </div>
          <div className={s.row}>
            <ToggleSwitch checked={auto} onChange={setAuto} label={t('自动刷新 · 15 秒', 'Auto refresh · 15s')} />
            <Button variant="secondary" size="sm" loading={refreshing} onClick={refresh}>
              {!refreshing && <IconRefreshCw size={15} />}{t('刷新', 'Refresh')}
            </Button>
          </div>
        </div>
        {tab !== 'overview' && !activeBans && <form className={[
          s.filters, tab === 'audit' ? s.auditFilters : tab === 'bans' ? s.banFilters : '',
        ].join(' ')} onSubmit={e => {
          e.preventDefault();
          setQuery({ ...query, ...filters, source: filters.source.trim(), path: filters.path.trim(), page: 1 });
        }}>
          <Input
            aria-label={t('客户端 IP', 'Client IP')}
            placeholder={t('客户端 IP', 'Client IP')}
            value={filters.ip}
            onChange={e => setFilters({ ...filters, ip: e.target.value.trim() })}
          />
          <Input
            aria-label={t('日志来源', 'Log source')}
            placeholder={t('日志来源', 'Log source')}
            value={filters.source}
            onChange={e => setFilters({ ...filters, source: e.target.value })}
          />
          <Select
            value={filters.kind}
            ariaLabel={t('事件类型', 'Type')}
            options={[
              { value: '', label: t('全部类型', 'All types') },
              ...listKinds[tab].map(value => ({ value, label: names[value] })),
            ]}
            onChange={kind => setFilters({ ...filters, kind })}
          />
          {tab === 'audit' && <Select
            value={filters.operation}
            ariaLabel={t('操作类型', 'Operation')}
            options={[
              { value: '', label: t('全部操作', 'All operations') },
              ...Object.entries(operations).map(([value, { label }]) => ({ value, label })),
            ]}
            onChange={operation => setFilters({ ...filters, operation })}
          />}
          <Input
            aria-label={pathLabel}
            placeholder={pathLabel}
            value={filters.path}
            onChange={e => setFilters({ ...filters, path: e.target.value })}
          />
          {tab !== 'bans' && <Input
            aria-label={t('状态码', 'Status')}
            placeholder={t('状态码', 'Status')}
            inputMode="numeric"
            value={filters.status}
            onChange={e => setFilters({ ...filters, status: e.target.value.trim() })}
          />}
          <div className={s.actions}>
            <Button type="submit" size="sm"><IconSearch size={15} />{t('筛选', 'Filter')}</Button>
            <Button type="button" size="sm" variant="secondary" onClick={() => {
              setFilters(empty);
              setQuery({ ...query, ...empty, page: 1 });
            }}>
              <IconRotateCcw size={15} />{t('重置', 'Reset')}
            </Button>
          </div>
        </form>}
      </div>}
      {mode === 'off' && <small>{t('采集与自动封禁已关闭。建议先在安全设置中开启「仅观察」，核对来源 IP。', 'Collection and automatic bans are off. Start in Observe mode and verify the source IPs.')}</small>}
      {mode === 'protect' && !trusted &&
        <div role="alert">{t('没有已验证的来源，自动封禁未生效。', 'No verified sources. Automatic bans inactive.')}</div>}
      {failures.map(([name, h]) => <div key={name} role="alert">{name} · {h.Error === 'binding_changed'
        ? t('CPA 地址已改变，请核对新来源并重新保存设置。', 'CPA address changed. Verify the new source and save settings.')
        : h.Error === 'oversized'
        ? t('单条响应过大，无法安全跳过。已保留进度并将在稍后重试，请核查 CPA 日志或切换文件采集。', 'Oversized response. Cursor retained for retry. Check CPA logs or switch to files.')
        : h.Error === 'auth_rejected'
        ? t('认证被拒，已暂停读取。修正连接后重新保存安全设置。', 'Authentication rejected. Fix the connection and save settings to resume.')
        : t('处理失败，请检查日志源、存储与桥接。', 'Processing failed. Check source, storage and bridge.')}</div>)}
      {(data?.StopWarning || auditWarning) && <div role="alert">{t('安全存储写入异常，防护已暂停。操作审计或停用状态可能未持久化，请在重启前检查磁盘并重新保存设置。', 'Storage write failed. Protection paused. Check disk and save settings again before restarting. Audit or stop state may be incomplete.')}</div>}
      {data && !data.CollectionPaused && data.StoragePercent >= 80 && <div role="alert">{t('安全库已用 ', 'Security database usage ')}{data.StoragePercent}% · {t('请检查磁盘和保留天数。', 'Check disk space and retention.')}</div>}
      {data?.CollectionPaused && <div role="alert">{data.StoragePercent}% · {t(
        '安全库已达容量保护阈值，暂停新事件采集。请缩短保留天数或释放容量，清理后自动恢复。面板队列中的新事件可能丢失。',
        'Collection paused at the storage threshold. Reduce retention or free capacity. Collection resumes after cleanup. New panel events may be lost.'
      )}</div>}
      {!!data?.Late && <small>{t('本次运行超时到达、仅记录的可信事件 ', 'Late trusted events recorded without enforcement ')}{data.Late}</small>}
      {Object.entries(data?.Health ?? {}).map(([name, h]) => h.Skipped
        ? <small key={name}>{name} · {t('已跳过超长日志行 ', 'Oversized lines skipped ')}{h.Skipped}</small> : null)}
      {!!data?.Queued && <small>{t('待执行封禁 ', 'Queued bans ')}{data.Queued} · {t('重试中 ', 'Retrying ')}{data.Retrying}</small>}
      {!!data?.Dropped && <div role="alert">{t('本次运行丢弃的面板事件 ', 'Dropped panel events ')}{data.Dropped}</div>}
      {failed && <div role="alert">{t('安全中心读取失败，请检查管理权限和服务状态。', 'Security Center unavailable. Check permissions and service status.')}</div>}
      {!settings && bridgeError && <div role="alert">{t('无法读取 Fail2ban，当前封禁状态未知。', 'Fail2ban unavailable. Ban status unknown.')}</div>}
    </section>
    {currentAccess && !settings && <SettingsAccess api={api} t={t} locked={currentAccess.locked}
      remember={remember} onReady={ready} onClose={closeSettings} />}
    {settings && <Settings board={settings} t={t} demo={demo} save={async cfg => { await api.save(cfg); setAuditWarning(false); }}
      checkStatus={api.status} preview={api.preview} previewProxy={api.previewProxy} close={closeSettings}
      historyCleanup={<div className={s.row}>
        <Button type="button" size="xs" variant="secondary" className={s.cleanupButton} onClick={() => setCleanupApi(api)}>
          {t('清理记录', 'Clear history')}
        </Button>
        {cleared > 0 && <small role="status">{t('已清理 ', 'Cleared ')}{cleared.toLocaleString()}
          {t(' 条记录，当前封禁和封禁历史已保留。', ' records. Active bans and ban history are preserved.')}</small>}
      </div>}
    />}
    {settings && cleaning && <HistoryCleanupDialog
      api={demo ? null : api} initialScope={tab === 'audit' ? 'audit' : 'events'} t={t}
      onClose={() => setCleanupApi(null)}
      onCleared={count => {
        setCleared(count);
        setCleanupApi(null);
      }}
    />}
    {adding && <ManualBanDialog
      t={t} api={api} demo={demo} initialIP={banDraft.ip} initialReason={banDraft.reason}
      onAuditWarning={() => setAuditWarning(true)}
      onClose={() => setBanDraft(undefined)}
    />}
    {!settings && data && tab === 'overview' && <Overview key={query.days} data={data} pager={pager} bans={summary} t={t}
      inspect={address => changeTab('events', address)} banAction={banAction} />}
    {!settings && failed && !demo && <section className={s.panel}>
      <h3>{t('紧急解禁', 'Emergency unban')}</h3>
      <div className={s.banBar}>
        <Input aria-label={t('目标 IP', 'Target IP')} placeholder="IPv4 / IPv6" value={ip} onChange={e => setIp(e.target.value)} />
        <Button disabled={busy || !ip.trim()} onClick={() => void unban(ip.trim())}>{t('解禁', 'Unban')}</Button>
        {actionError && <div role="alert">{t('解禁未确认，请检查宿主机名单。', 'Unconfirmed. Check the host bans.')}</div>}
      </div>
    </section>}
    {!settings && data && activeBans && <section className={s.panel}>
      <div className={s.between}>
        <h3>{t('当前封禁 · 专属 Jail', 'Active bans · dedicated jails')}</h3>
        <div className={s.row}>
          {bans && <small>{t('Cloudflare 名单同步', 'Cloudflare list sync')} · {bans.Cloudflare}</small>}
          <Button size="sm" disabled={!bans || (!demo && (!live || mode === 'off'))} onClick={() => setBanDraft({ api })}>
            <IconPlus size={16} />{t('添加封禁', 'Add ban')}
          </Button>
        </div>
      </div>
      {data.Bridge && <small>{t('名单仅反映 Fail2ban 记录。防火墙和 Cloudflare 的实际拦截效果需单独验证。', 'This list reflects Fail2ban records. Verify firewall and Cloudflare enforcement separately.')}</small>}
      {!data.Bridge && <small>{t('未配置宿主机桥接，请先完成 Fail2ban 部署。', 'Install the Fail2ban host bridge first.')}</small>}
      <div className={s.banBar}>
        <Input aria-label={t('解禁 IP', 'IP to release')} placeholder={t('输入要解禁的 IPv4 / IPv6', 'IPv4 / IPv6 to release')}
          value={ip} onChange={e => setIp(e.target.value)} />
        <Button variant="secondary" size="sm" disabled={demo || busy || !data.Bridge || !ip.trim()}
          onClick={() => void unban(ip.trim())}><IconShieldCheck size={15} />{t('按 IP 解禁', 'Unban IP')}</Button>
      </div>
      {bans?.ReasonsUnavailable && <div role="alert">{t('暂时无法读取封禁原因，当前名单仍可用。', 'Reasons unavailable. The live ban list is still available.')}</div>}
      {actionError && <div role="alert">{t('操作未确认，请检查保护名单、桥接和实时封禁状态。', 'Unconfirmed. Check the allowlist, bridge and current bans.')}</div>}
      {data.Bridge && bans && <div className={s.scroll}><table>
        <thead><tr><th>IP</th><th>{t('归属地', 'Region')}</th><th>Jail</th><th>{t('最近封禁原因', 'Last ban reason')}</th><th>{t('到期时间（宿主机）', 'Expires (host time)')}</th><th>{t('操作', 'Actions')}</th></tr></thead>
        <tbody>{bans.Bans.map(b => <tr key={b.IP + b.Jail}>
          <td>{b.IP}</td>
          <td><IpLocation region={b.Region} isp={b.ISP} asOrg={b.ASOrg} /></td>
          <td>{b.Jail}</td>
          <td className={s.reason}>{b.Reason || '—'}</td><td>{b.Jail === 'permanent' ? t('永久', 'Permanent') : b.Until || '—'}</td>
          <td><Button size="xs" variant="secondary" disabled={!live} onClick={() => void unban(b.IP)}>{t('解禁', 'Unban')}</Button></td>
        </tr>)}</tbody>
      </table>{!bans.Bans.length && <small>{t('当前没有封禁', 'No active bans')}</small>}</div>}
      {data.Bridge && bans && <Pager t={t} loading={banLoading || busy} total={bans.Total}
        page={bans.Page} pageSize={banPage.pageSize} onChange={setBanPage} />}
    </section>}
    {!settings && data && tab !== 'overview' && !activeBans && <section className={s.panel}>
      <div className={s.between}>
        <h3>{tab === 'bans' ? t('封禁历史', 'Ban history') : tabs[tab]}</h3>
        {canFold && <ToggleSwitch checked={fold} disabled={loading} onChange={value => {
          setFold(value);
          setQuery({ ...query, page: 1 });
        }} label={t('折叠疑似转发', 'Group possible forwards') + (forwards ? ' · ' + forwards : '')} />}
      </div>
      {canFold && fold && <small>{t(
        '同秒、同接口和状态的两条成功记录可能来自同一次转发。展开来源可查看 CPA 地址，分页和总数按折叠后的行数计算。',
        'Matching successful requests in the same second may be related. Expand the source for the CPA address. Page sizes and totals count grouped rows.'
      )}</small>}
      {tab === 'events' && <small>{t(
        '显示认证失败、访问被拒、敏感路径探测和高风险操作。普通管理读写及其他管理请求错误请查看「管理审计」。',
        'Shows authentication failures, access denials, sensitive path scans and high-risk actions. See Admin audit for routine reads, writes and other management errors.'
      )}</small>}
      {tab === 'audit' && <small>{t('读取配置或凭证可能来自自动刷新或编辑操作。状态码仅反映接口响应，共享密钥无法区分个人。', 'Refreshes and editors may read configuration or credential files. HTTP status reflects the response. Shared keys cannot identify individuals.')}</small>}
      <div className={s.scroll}><table>
        <thead><tr>{[t('时间', 'Time'), t('来源', 'Source'), 'IP', t('归属地', 'Region'),
          ...(tab === 'audit' ? [t('操作类型', 'Operation')] : []), t('事件', 'Event'),
          t('请求 / 原因', 'Request / reason'), t('状态码', 'Status'),
          ...(tab === 'audit' ? [t('耗时', 'Duration')] : []),
          ...(tab !== 'bans' ? [t('操作', 'Actions')] : [])].map(v => <th key={v}>{v}</th>)}</tr></thead>
        <tbody>{data.Events?.map(e => {
          const upstream = e.PossibleForward;
          const target = e.Target === '*' ? t('全部凭证', 'All credentials') : e.Target;
          return <tr key={e.ID}>
            <td>{new Date(e.At * 1000).toLocaleString()}</td>
            <td>{upstream ? <details className={s.forward}>
              <summary>{e.Source} + {upstream.Source} · {t('疑似转发', 'Possible forward')}</summary>
              <small>{upstream.Source} · {upstream.IP} · {upstream.Status}</small>
              <IpLocation region={upstream.Region} isp={upstream.ISP} asOrg={upstream.ASOrg} />
            </details> : e.Source}</td>
            <td>{e.IP || '—'}{e.Peer && <div><small>
              {e.Source === 'System' ? t('操作对端 ', 'Operator peer ') : t('代理对端 ', 'Proxy peer ')}{e.Peer}
            </small></div>}</td>
            <td>{e.IP ? <IpLocation region={e.Region} isp={e.ISP} asOrg={e.ASOrg} /> : '—'}</td>
            {tab === 'audit' && <td>
              {e.Operation ? operations[e.Operation]?.label ?? '—' : '—'}
              {target && <small className={s.auditTarget} title={target}>{target}</small>}
            </td>}
            <td>{names[e.Kind]} {e.Risk && <strong className={s.risk}>{['access', 'change'].includes(e.Kind)
              ? t('多次失败后成功', 'Success after failures') : t('达到阈值', 'Threshold reached')}</strong>}</td>
            <td>{e.Kind === 'cleanup'
              ? <>{e.Path === 'both' ? t('安全事件和管理审计', 'Events and audit') : e.Path === 'events' ? tabs.events : tabs.audit} · {e.Reason} {t('条', 'records')}</>
              : <>{e.Method} {e.Path}{e.Reason && <div className={s.reason}>{e.Reason}</div>}</>}</td>
            <td>{e.Status || '—'}</td>
            {tab === 'audit' && <td>{e.Audit?.Duration ?? '—'}</td>}
            {tab !== 'bans' && <td><div className={s.rowActions}>
              {tab === 'audit' && (e.Audit || e.Target || upstream) &&
                <Button size="xs" variant="secondary" onClick={() => setAudit({ api, event: e })}>{t('详情', 'Details')}</Button>}
              {canTargetEvent(e) && (summary?.Matches.includes(e.IP)
                ? <span className={s.badge}>{t('已封禁', 'Banned')}</span>
                : banAction(e.IP, e.Eligible, [names[e.Kind], e.Method, e.Path].join(' ')))}
            </div></td>}
          </tr>;
        })}</tbody>
      </table></div>
      {pager}
      {tab === 'audit' && audit?.api === api && <AuditDetails event={audit.event} t={t} onClose={() => setAudit(undefined)} />}
    </section>}
  </div>;
}
