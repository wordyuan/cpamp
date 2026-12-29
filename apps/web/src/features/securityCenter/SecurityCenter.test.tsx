import type { ReactNode } from 'react';
import { act, create, type ReactTestRenderer } from 'react-test-renderer';
import { describe, expect, it, vi } from 'vitest';
import axios from 'axios';
import { isDemoMode } from '@/features/demo/demoMode';
import { IpLocation } from '@/components/common/IpLocation';
import { Select } from '@/components/ui/Select';
import { ToggleSwitch } from '@/components/ui/ToggleSwitch';
import { SecurityCenterPage } from './SecurityCenterPage';
import { AuditDetails } from './AuditDetails';
import { demoBoard } from './demo';
import { HistoryCleanupDialog } from './HistoryCleanupDialog';
import { ManualBanDialog } from './ManualBanDialog';
import { Settings } from './Settings';
import { empty } from './security';

vi.mock('@/components/ui/Drawer', () => ({
  Drawer: ({ children, onClose }: { children: ReactNode; onClose: () => void }) =>
    <aside><button onClick={onClose}>Close</button>{children}</aside>,
}));
vi.mock('@/components/ui/Modal', () => ({
  Modal: ({ children, footer }: { children: ReactNode; footer: ReactNode }) => <>{children}{footer}</>,
}));
vi.mock('axios', () => ({ default: {
  get: vi.fn(), post: vi.fn(), put: vi.fn(),
  isAxiosError: (err: { isAxiosError?: boolean }) => err?.isAxiosError === true,
} }));
vi.mock('@/services/api/usageService', () => ({ normalizeUsageServiceBase: () => '/demo' }));
vi.mock('@/stores', () => ({ useAuthStore: () => 'demo' }));
vi.mock('@/hooks/usePanelFeatureAvailability', () => ({
  usePanelFeatureAvailability: () => ({ managerServiceBase: '/demo' }),
}));
vi.mock('react-i18next', () => ({ useTranslation: () => ({ i18n: { language: 'zh-CN' }, t: (key: string) => key }) }));
vi.mock('@/features/demo/demoMode', () => ({ isDemoMode: vi.fn(() => true) }));

// 每个用例使用独立的本地存储，允许在同一用例内卸载后重新进入页面。
function pageWindow() {
  const storage = new Map<string, string>();
  return {
    clearTimeout,
    localStorage: {
      getItem: (key: string) => storage.get(key) ?? null,
      setItem: (key: string, value: string) => storage.set(key, value),
    },
  };
}

describe('SecurityCenter', () => {
  it('remembers both auto-refresh choices and restores the 15-second timer only when enabled', async () => {
    const schedule = vi.fn(() => 1);
    vi.stubGlobal('window', { ...pageWindow(), setTimeout: schedule, clearTimeout: vi.fn() });
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    let view!: ReactTestRenderer;
    const toggle = () => view.root.findAllByType(ToggleSwitch).find(v => v.props.label === '自动刷新 · 15 秒')!;
    try {
      await act(async () => { view = create(<SecurityCenterPage />); });
      expect(toggle().props.checked).toBe(false);
      expect(schedule).not.toHaveBeenCalled();
      for (const enabled of [true, false]) {
        await act(async () => toggle().props.onChange(enabled));
        await act(async () => view.unmount());
        schedule.mockClear();
        await act(async () => { view = create(<SecurityCenterPage />); });
        expect(toggle().props.checked).toBe(enabled);
        expect(schedule).toHaveBeenCalledTimes(enabled ? 1 : 0);
        if (enabled) expect(schedule).toHaveBeenCalledWith(expect.any(Function), 15000);
      }
    } finally {
      await act(async () => view?.unmount());
      vi.unstubAllGlobals();
    }
  });

  it('filters before paging and separates security events from ban history', () => {
    const q = { ...empty, tab: 'events' as const, days: 30, page: 1, pageSize: 10 };
    const page = demoBoard(q);
    expect(page.Config.Sources.map(src => src.Kind)).toEqual(['api', 'panel']);
    expect(demoBoard({ ...q, kind: 'scan' }).Events?.[0].Source).toBe('CPA');
    expect(page.Events).toHaveLength(10);
    expect(page.Config.Rules[2]).toEqual({ Kind: 'model_list', Enabled: false, Count: 20, Seconds: 300 });
    expect(page.Events).toContainEqual(expect.objectContaining({ Kind: 'model_list', Path: '/v1/models' }));
    expect(page.Events).toContainEqual(expect.objectContaining({ Kind: 'model', Path: '/v1/responses', Risk: false }));
    expect(page.Events?.some(v => v.Kind === 'ban')).toBe(false);
    expect(demoBoard({ ...q, kind: 'access' }).Total).toBe(0);
    expect(demoBoard({ ...q, kind: 'request_error' }).Total).toBe(0);
    const writes = demoBoard({ ...q, kind: 'change' });
    expect(writes.Total).toBeGreaterThan(0);
    expect(writes.Events?.every(e => e.Risk)).toBe(true);
    expect(demoBoard({ ...q, tab: 'overview' }).Total).toBe(page.Total);
    expect(demoBoard({ ...q, tab: 'audit', kind: 'change' }).Total).toBeGreaterThan(writes.Total);
    expect(demoBoard({ ...q, tab: 'audit', kind: 'scan' }).Total).toBe(0);
    const ip = '192.0.2.15';
    expect(demoBoard({ ...q, ip, page: 2 }).Events?.every(v => v.IP === ip)).toBe(true);
    expect(demoBoard({ ...q, tab: 'bans' }).Events?.every(v => v.Kind === 'ban')).toBe(true);
    expect(demoBoard({ ...q, ip: '127.0.0.1' }).Total).toBe(0);
  });

  it('previews only the selected history and confirms the latest snapshot without touching bans', async () => {
    const q = { ...empty, tab: 'events' as const, days: 1, page: 1, pageSize: 10 };
    const board = demoBoard(q);
    board.Bridge = false;
    vi.stubGlobal('window', pageWindow());
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    vi.mocked(isDemoMode).mockReturnValue(false);
    const get = vi.mocked(axios.get).mockResolvedValue({ data: board });
    const plan = { Scope: 'both', Count: 15, ThroughID: 32 };
    const post = vi.mocked(axios.post)
      .mockResolvedValueOnce({ data: { Scope: 'events', Count: 10, ThroughID: 30 } })
      .mockResolvedValueOnce({ data: plan })
      .mockResolvedValueOnce({ data: plan })
      .mockResolvedValueOnce({ data: { Scope: 'audit', Count: 0, ThroughID: 0 } });
    let view!: ReactTestRenderer;
    try {
      await act(async () => { view = create(<SecurityCenterPage />); });
      const tab = (name: string) => view.root.findByProps({ role: 'tab', id: 'security-tab-' + name }).props.onClick();
      const button = (label: string) => view.root.findAllByType('button').find(b =>
        b.findAllByType('span').some(v => v.children.includes(label)))!;
      await act(async () => tab('events'));
      expect(button('清理记录')).toBeUndefined();
      await act(async () => button('安全设置').props.onClick());
      const allow = () => view.root.findByProps({ 'aria-label': '保护名单' });
      await act(async () => allow().props.onChange({ target: { value: '192.0.2.11' } }));
      await act(async () => button('清理记录').props.onClick());
      expect(post.mock.calls[0][1]).toEqual({ Scope: 'events' });
      expect(JSON.stringify(view.toJSON())).toContain('预计清理 10 条记录');
      const range = view.root.findAllByType(Select).find(v => v.props.ariaLabel === '清理范围')!;
      await act(async () => range.props.onChange('both'));
      expect(post.mock.calls[1][1]).toEqual({ Scope: 'both' });
      expect(post).toHaveBeenCalledTimes(2);
      expect(JSON.stringify(view.toJSON())).toContain('预计清理 15 条记录');
      expect(view.root.findAllByType('input').some(input => input.props.type === 'password')).toBe(false);
      await act(async () => button('确认清理').props.onClick());
      expect(post.mock.calls[2][0]).toMatch(/history\/clear$/);
      expect(post.mock.calls[2][1]).toEqual(plan);
      expect(JSON.stringify(view.toJSON())).toContain('当前封禁和封禁历史已保留');
      expect(allow().props.value).toBe('192.0.2.11');
      expect(axios.put).not.toHaveBeenCalled();
      await act(async () => button('返回').props.onClick());
      expect(get.mock.calls[get.mock.calls.length - 1]?.[1]?.params).toMatchObject({ tab: 'events', page: 1 });
      await act(async () => tab('audit'));
      expect(button('清理记录')).toBeUndefined();
      await act(async () => button('安全设置').props.onClick());
      await act(async () => button('清理记录').props.onClick());
      expect(post.mock.calls[3][1]).toEqual({ Scope: 'audit' });
      expect(button('确认清理').props.disabled).toBe(true);
      await act(async () => view.root.findByType(HistoryCleanupDialog).props.onClose());
      await act(async () => button('返回').props.onClick());
      await act(async () => tab('bans'));
      await act(async () => view.root.findByProps({ role: 'tab', id: 'security-ban-view-bans' }).props.onClick());
      expect(button('清理记录')).toBeUndefined();
      expect(post).toHaveBeenCalledTimes(4);
    } finally {
      await act(async () => view?.unmount());
      get.mockReset();
      post.mockReset();
      vi.mocked(isDemoMode).mockReturnValue(true);
      vi.unstubAllGlobals();
    }
  });

  it('unlocks settings once, shares the session with cleanup and locks on expiry', async () => {
    const board = demoBoard({ ...empty, tab: 'overview', days: 1, page: 1, pageSize: 10 });
    const summary = { ...board, Bridge: false, SettingsPasswordRequired: true, Config: { Mode: 'observe', HasTrustedSource: false } };
    const storage = new Map<string, string>();
    const sessionStorage = {
      getItem: (k: string) => storage.get(k),
      setItem: (k: string, value: string) => storage.set(k, value),
      removeItem: (k: string) => storage.delete(k),
    };
    vi.stubGlobal('window', { ...pageWindow(), sessionStorage, location: { origin: '/demo' } });
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    vi.mocked(isDemoMode).mockReturnValue(false);
    const get = vi.mocked(axios.get).mockImplementation(async url => ({
      data: url.endsWith('/settings') ? board : url.endsWith('/status') ? { State: 'unconfigured' } : summary,
    }));
    const plan = { Scope: 'events', Count: 8, ThroughID: 12 };
    const post = vi.mocked(axios.post)
      .mockRejectedValueOnce({ isAxiosError: true, response: { status: 403, data: { code: 'invalid_settings_password' } } })
      .mockResolvedValueOnce({ data: { Token: 'temporary-token' } })
      .mockResolvedValueOnce({ data: plan })
      .mockResolvedValueOnce({ data: plan })
      .mockRejectedValueOnce({ isAxiosError: true, response: { status: 403, data: { code: 'settings_session_required' } } });
    let view!: ReactTestRenderer;
    try {
      await act(async () => { view = create(<SecurityCenterPage />); });
      const button = (label: string) => view.root.findAllByType('button').find(b =>
        b.findAllByType('span').some(v => v.children.includes(label)))!;
      const input = () => view.root.findByProps({ type: 'password' });
      const enter = (value: string) => input().props.onChange({ target: { value } });
      const submit = () => view.root.findByProps({ id: 'security-settings-login' }).props.onSubmit({ preventDefault: vi.fn() });
      expect(button('紧急停用')).toBeUndefined();
      await act(async () => button('安全设置').props.onClick());
      expect(view.root.findAllByType(Settings)).toHaveLength(0);
      expect(button('验证并进入').props.disabled).toBe(true);
      await act(async () => enter('wrong'));
      await act(async () => submit());
      expect(input().props.value).toBe('');
      expect(JSON.stringify(view.toJSON())).toContain('密码错误');
      expect(storage.size).toBe(0);
      await act(async () => enter(' correct '));
      await act(async () => submit());
      expect(post.mock.calls[1][0]).toMatch(/settings\/session$/);
      expect(post.mock.calls[1][1]).toEqual({ Password: ' correct ' });
      expect([...storage.values()].join()).not.toContain('correct');
      expect([...storage.values()].join()).toContain('temporary-token');
      expect(get.mock.calls.find(call => call[0].endsWith('/settings'))?.[1]?.headers).toMatchObject({
        'X-Security-Session': 'temporary-token',
      });
      await act(async () => button('清理记录').props.onClick());
      expect(view.root.findAllByProps({ type: 'password' })).toHaveLength(0);
      await act(async () => button('确认清理').props.onClick());
      expect(post.mock.calls[3][1]).toEqual(plan);
      expect(post.mock.calls[3][2]?.headers).toMatchObject({ 'X-Security-Session': 'temporary-token' });
      await act(async () => button('返回').props.onClick());
      await act(async () => button('安全设置').props.onClick());
      expect(view.root.findAllByType(Settings)).toHaveLength(1);
      expect(post).toHaveBeenCalledTimes(4);
      await act(async () => button('清理记录').props.onClick());
      expect(view.root.findAllByType(Settings)).toHaveLength(0);
      expect(view.root.findAllByType(HistoryCleanupDialog)).toHaveLength(0);
      expect(input().props.value).toBe('');
      expect(storage.size).toBe(0);
    } finally {
      await act(async () => view?.unmount());
      get.mockReset();
      post.mockReset();
      vi.mocked(isDemoMode).mockReturnValue(true);
      vi.unstubAllGlobals();
    }
  });

  it('clears the settings token on logout and revokes it only for the same account and service', async () => {
    const { settingsSession, endSettingsSession } = await import('./settingsSession');
    const storage = new Map<string, string>();
    const sessionStorage = {
      getItem: (k: string) => storage.get(k),
      setItem: (k: string, value: string) => storage.set(k, value),
      removeItem: (k: string) => storage.delete(k),
    };
    const revoke = vi.fn().mockResolvedValue({ ok: true });
    vi.stubGlobal('fetch', revoke);
    vi.stubGlobal('window', { location: { origin: 'https://manager.test' }, sessionStorage });
    try {
      const session = settingsSession('https://manager.test', 'key');
      session.save('token', true);
      expect(settingsSession('https://other.test', 'key').read()).toBe('');
      expect(settingsSession('https://manager.test', 'another').read()).toBe('');
      endSettingsSession('key');
      expect(storage.size).toBe(0);
      expect(session.read()).toBe('');
      expect(revoke).toHaveBeenCalledWith('/usage-service/security-center/settings/session', expect.objectContaining({
        method: 'DELETE', headers: { Authorization: 'Bearer key', 'X-Security-Session': 'token' },
      }));
      session.save('transient', false);
      expect(session.read()).toBe('transient');
      expect(storage.size).toBe(0);
      endSettingsSession('key');
      expect(session.read()).toBe('');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('allows switching off only from settings even when the overview fails', async () => {
    const board = demoBoard({ ...empty, tab: 'overview', days: 1, page: 1, pageSize: 10 });
    board.Bridge = false;
    vi.stubGlobal('window', pageWindow());
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    vi.mocked(isDemoMode).mockReturnValue(false);
    const get = vi.mocked(axios.get).mockRejectedValueOnce(new Error()).mockResolvedValue({ data: board });
    const put = vi.mocked(axios.put).mockResolvedValue({ data: { ok: true } });
    let view!: ReactTestRenderer;
    try {
      await act(async () => { view = create(<SecurityCenterPage />); });
      const button = (label: string) => view.root.findAllByType('button').find(b =>
        b.findAllByType('span').some(v => v.children.includes(label)))!;
      expect(button('紧急停用')).toBeUndefined();
      expect(button('安全设置').props.disabled).toBeFalsy();
      await act(async () => button('安全设置').props.onClick());
      await act(async () => view.root.findByProps({ role: 'tab', id: 'security-mode-off' }).props.onClick());
      await act(async () => button('保存设置').props.onClick());
      expect(put.mock.calls[0][1]).toMatchObject({ Mode: 'off' });
    } finally {
      await act(async () => view?.unmount());
      get.mockReset();
      put.mockReset();
      vi.mocked(isDemoMode).mockReturnValue(true);
      vi.unstubAllGlobals();
    }
  });

  it('previews the panel proxy draft without saving or changing CPA trust', async () => {
    const board = demoBoard({ ...empty, tab: 'overview', days: 1, page: 1, pageSize: 10 });
    const save = vi.fn().mockResolvedValue(undefined);
    const previewProxy = vi.fn().mockResolvedValue({ IP: '203.0.113.9', Peer: '172.24.0.1', State: 'forwarded' });
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    let view!: ReactTestRenderer;
    try {
      await act(async () => {
        view = create(<Settings board={board} checkStatus={vi.fn().mockResolvedValue('unconfigured')}
          demo={false} t={zh => zh} close={vi.fn()} save={save} preview={vi.fn()} previewProxy={previewProxy} />);
      });
      const button = (label: string) => view.root.findAllByType('button').find(b =>
        b.findAllByType('span').some(v => v.children.includes(label)))!;
      expect(view.root.findAllByType(Select).some(v => v.props.ariaLabel === '日志采集策略')).toBe(false);
      const select = view.root.findAllByType(Select).find(v => v.props.ariaLabel === '客户端 IP 来源')!;
      expect(select.props.value).toBe('');
      await act(async () => select.props.onChange('X-Real-IP'));
      const peers = view.root.findByProps({ placeholder: '192.0.2.10' });
      await act(async () => peers.props.onChange({ target: { value: ' 172.24.0.1 ' } }));
      await act(async () => button('试读客户端 IP').props.onClick());
      expect(previewProxy).toHaveBeenCalledWith({ Header: 'X-Real-IP', Peers: ['172.24.0.1'] });
      expect(JSON.stringify(view.toJSON())).toContain('203.0.113.9');
      expect(save).not.toHaveBeenCalled();
      await act(async () => peers.props.onChange({ target: { value: '172.24.0.2' } }));
      expect(JSON.stringify(view.toJSON())).not.toContain('203.0.113.9');
      await act(async () => button('保存设置').props.onClick());
      expect(save.mock.calls[0][0]).not.toHaveProperty('ForwardedLogSource');
      expect(save.mock.calls[0][0].PanelProxy).toEqual({ Header: 'X-Real-IP', Peers: ['172.24.0.2'] });
      expect(save.mock.calls[0][0].Sources).toEqual(board.Config.Sources);
    } finally {
      await act(async () => view?.unmount());
      vi.unstubAllGlobals();
    }
  });

  it('prefers captured hints and keeps the original UA collapsed and local to the panel', async () => {
    const board = demoBoard({ ...empty, tab: 'audit', days: 1, page: 1, pageSize: 10 });
    const event = board.Events!.find(e => e.Source === 'CPAMP' && e.Audit?.UserAgent)!;
    const upstream = board.Events!.find(e => e.Source === 'CPA' && e.Audit)!;
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    let view!: ReactTestRenderer;
    try {
      await act(async () => {
        const record = { ...event, ASOrg: 'Panel Network', PossibleForward: { ...upstream, ASOrg: 'Upstream Network' } };
        view = create(<AuditDetails event={record} onClose={() => {}} t={zh => zh} />);
      });
      const [panel, cpa] = view.root.findAllByType('section');
      const values = panel.findAllByType('dd').flatMap(el => el.children);
      expect(values).toEqual(expect.arrayContaining([
        'Windows 11', 'Microsoft Edge 132.0.2957.115', '桌面设备', 'x86-64', '64 位',
      ]));
      expect(panel.findByType(IpLocation).findByType('small').children).toContain('Panel Network');
      expect(cpa.findByType(IpLocation).findByType('small').children).toContain('Upstream Network');
      expect(values).not.toContain(event.Audit!.UserAgent);
      const raw = panel.findByType('details');
      expect(raw.props.open).toBeFalsy();
      expect(raw.findByType('summary').children).toContain('原始 User-Agent');
      expect(raw.findByType('code').children).toContain(event.Audit!.UserAgent);
      expect(cpa.findAllByType('details')).toHaveLength(0);
      expect(cpa.findAllByType('dt').flatMap(el => el.children)).not.toContain('客户端');
    } finally {
      await act(async () => view?.unmount());
      vi.unstubAllGlobals();
    }
  });

  it('requests folded audit pages and reloads the original records from page one', async () => {
    const board = demoBoard({ ...empty, tab: 'audit', days: 1, page: 1, pageSize: 10 });
    const event = board.Events!.find(e => e.Operation === 'files_download')!;
    const upstream = { ...event, ID: 2, Source: 'CPA', IP: '172.22.0.1', Region: 'local', ISP: '', ASOrg: undefined };
    const panel = { ...event, ID: 1, Source: 'CPAMP', IP: '203.0.113.9', Peer: '172.24.0.1',
      Audit: { Duration: '16ms', UserAgent: 'Mozilla/5.0 (Windows NT 10.0) Chrome/132.0.0.0 Safari/537.36 Edg/132.0.0.0', Language: 'zh-CN' } };
    board.Bridge = false;
    vi.mocked(isDemoMode).mockReturnValue(false);
    const get = vi.mocked(axios.get).mockResolvedValueOnce({ data: board })
      .mockResolvedValueOnce({ data: { ...board, Total: 11, Events: board.Events } })
      .mockResolvedValueOnce({ data: { ...board, Total: 11, Page: 2, Events: [{ ...panel, PossibleForward: upstream }] } })
      .mockResolvedValueOnce({ data: { ...board, Total: 12, Events: [upstream, panel, ...board.Events!.slice(2)] } });
    vi.stubGlobal('window', pageWindow());
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    let view!: ReactTestRenderer;
    try {
      await act(async () => { view = create(<SecurityCenterPage />); });
      await act(async () => view.root.findByProps({ role: 'tab', id: 'security-tab-audit' }).props.onClick());
      const rows = () => view.root.findByType('tbody').findAllByType('tr');
      expect(get.mock.lastCall?.[1]?.params).toMatchObject({ tab: 'audit', fold: true, page: 1 });
      expect(rows()).toHaveLength(10);
      const next = view.root.findAllByType('button').find(b =>
        b.findAllByType('span').some(v => v.children.includes('下一页')))!;
      await act(async () => next.props.onClick());
      expect(get.mock.lastCall?.[1]?.params).toMatchObject({ fold: true, page: 2 });
      expect(rows()).toHaveLength(1);
      expect(rows()[0].findAllByType('td')[2].children).toContain('203.0.113.9');
      const forward = view.root.findByType('details');
      expect(forward.findByType('small').children).toContain('172.22.0.1');
      expect(forward.findByType(IpLocation).findAllByType('span').flatMap(el => el.children)).toContain('usage_analytics.client_ip_local');
      expect(rows()[0].findByProps({ title: event.Target }).children).toContain(event.Target);
      await act(async () => rows()[0].findByType('button').props.onClick());
      const drawer = view.root.findByType('aside');
      expect(drawer.findAllByType('section')).toHaveLength(2);
      expect(drawer.findAllByType('dd').flatMap(el => el.children)).toEqual(expect.arrayContaining([
        event.Target, '16ms', upstream.Audit?.Duration, 'Windows', 'Microsoft Edge 132', '桌面设备', 'zh-CN', '172.22.0.1',
      ]));
      expect(drawer.findAllByType('dt').flatMap(el => el.children)).not.toContain('系统位数');
      await act(async () => drawer.findByType('button').props.onClick());
      expect(view.root.findAllByType('aside')).toHaveLength(0);
      const toggle = view.root.findAllByType(ToggleSwitch).find(v => v.props.label === '折叠疑似转发 · 1')!;
      await act(async () => toggle.props.onChange(false));
      expect(get.mock.lastCall?.[1]?.params).toMatchObject({ tab: 'audit', fold: false, page: 1 });
      expect(rows()).toHaveLength(10);
      expect(rows()[0].findAllByType('td')[2].children).toContain('172.22.0.1');
      expect(rows()[1].findAllByType('td')[2].children).toContain('203.0.113.9');
      expect(view.root.findAllByType('details')).toHaveLength(0);
    } finally {
      await act(async () => view?.unmount());
      vi.mocked(axios.get).mockReset();
      vi.mocked(isDemoMode).mockReturnValue(true);
      vi.unstubAllGlobals();
    }
  });

  it('saves operation selections without changing security rules or the original board', async () => {
    const board = demoBoard({ ...empty, tab: 'overview', days: 1, page: 1, pageSize: 10 });
    const save = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    let view!: ReactTestRenderer;
    try {
      await act(async () => {
        view = create(<Settings board={board} checkStatus={vi.fn().mockResolvedValue('unconfigured')}
          demo={false} t={zh => zh} close={vi.fn()} save={save} preview={vi.fn()} previewProxy={vi.fn()} />);
      });
      const download = () => view.root.findAllByType(ToggleSwitch).find(v => v.props.label === '读取凭证文件')!;
      const button = (label: string) => view.root.findAllByType('button').find(b =>
        b.findAllByType('span').some(v => v.children.includes(label)))!;
      expect(download().props.checked).toBe(true);
      await act(async () => button('全不选').props.onClick());
      expect(download().props.checked).toBe(false);
      await act(async () => button('全选').props.onClick());
      await act(async () => download().props.onChange(false));
      expect(board.Config.DisabledOperations).toBeUndefined();
      await act(async () => button('保存设置').props.onClick());
      expect(save.mock.calls[0][0]).toMatchObject({ DisabledOperations: ['files_download'], Rules: board.Config.Rules });
    } finally {
      await act(async () => view?.unmount());
      vi.unstubAllGlobals();
    }
  });

  it('filters admin audit by the stored operation and shows its HTTP outcome', async () => {
    vi.stubGlobal('window', pageWindow());
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    let view!: ReactTestRenderer;
    try {
      await act(async () => { view = create(<SecurityCenterPage />); });
      await act(async () => view.root.findByProps({ role: 'tab', id: 'security-tab-audit' }).props.onClick());
      const operation = view.root.findAllByType(Select).find(v => v.props.ariaLabel === '操作类型')!;
      await act(async () => operation.props.onChange('yaml_write'));
      await act(async () => view.root.findByType('form').props.onSubmit({ preventDefault: vi.fn() }));
      const rows = view.root.findByType('tbody').findAllByType('tr');
      expect(rows.length).toBeGreaterThan(0);
      for (const row of rows) {
        const cells = row.findAllByType('td');
        expect(cells[4].children).toContain('保存配置文件');
        expect(cells[5].children).toContain('管理请求失败');
        expect(cells[7].children).toContain('500');
      }
    } finally {
      await act(async () => view?.unmount());
      vi.unstubAllGlobals();
    }
  });

  it('checks Fail2ban independently of the collection mode and recovers on recheck', async () => {
    const board = demoBoard({ ...empty, tab: 'overview', days: 1, page: 1, pageSize: 10 });
    board.Config.Mode = 'off';
    const checkStatus = vi.fn().mockResolvedValueOnce('client_missing')
      .mockResolvedValueOnce('bridge_unavailable').mockResolvedValueOnce('ready');
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    let view!: ReactTestRenderer;
    try {
      await act(async () => {
        view = create(<Settings board={board} checkStatus={checkStatus} demo={false} t={zh => zh}
          close={vi.fn()} save={vi.fn()} preview={vi.fn()} previewProxy={vi.fn()} />);
      });
      const protect = () => view.root.findByProps({ id: 'security-mode-protect', role: 'tab' });
      const recheck = () => view.root.findAllByType('button').find(b =>
        b.findAllByType('span').some(v => v.children.includes('重新检测')))!;
      expect(protect().props.disabled).toBe(true);
      expect(JSON.stringify(view.toJSON())).toContain('未找到 Fail2ban 客户端');
      await act(async () => recheck().props.onClick());
      expect(JSON.stringify(view.toJSON())).toContain('桥接不可用');
      expect(protect().props.disabled).toBe(true);
      await act(async () => recheck().props.onClick());
      expect(protect().props.disabled).toBe(false);
      expect(checkStatus).toHaveBeenCalledTimes(3);
      expect(JSON.stringify(view.toJSON())).toContain('服务正常');
      expect(JSON.stringify(view.toJSON())).toContain('实际拦截效果需单独验证');
    } finally {
      await act(async () => view?.unmount());
      vi.unstubAllGlobals();
    }
  });

  it('limits draft coverage to trusted CPA logs and honors the scan exclusion', async () => {
    const board = demoBoard({ ...empty, tab: 'overview', days: 1, page: 1, pageSize: 10 });
    board.Config.Mode = 'protect';
    Object.assign(board.Config.Sources[0], { Trusted: true, Binding: 'verified', ExcludeScans: true });
    board.Health.CPA = { At: 1, Lines: 1, Matched: 0, Error: '', Skipped: 3, More: true };
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    let view!: ReactTestRenderer;
    try {
      await act(async () => {
        view = create(<Settings board={board} checkStatus={vi.fn().mockResolvedValue('ready')} demo={false}
          t={zh => zh} close={vi.fn()} save={vi.fn()} preview={vi.fn()} previewProxy={vi.fn()} />);
      });
      const output = () => JSON.stringify(view.toJSON());
      expect(output()).toContain('CPAMP 内部日志仅供审计');
      expect(output()).not.toContain('NPM');
      expect(output()).toContain('模型列表认证失败');
      expect(output()).toContain('GET /v1/models');
      expect(output()).toContain('其他模型接口的 401 仅记录');
      expect(output()).not.toContain('仅探测事件');
      expect(output()).toContain('累计跳过超长行 3');
      expect(output()).toContain('满页，继续读取');
      expect(output()).toContain('无可信来源');
      expect(output().match(/可触发封禁/g)).toHaveLength(1);
      const scans = view.root.findAllByType(ToggleSwitch).find(v => v.props.label === '排除探测事件')!;
      await act(async () => scans.props.onChange(false));
      expect(output()).not.toContain('可触发封禁');
      const trust = view.root.findAllByType(ToggleSwitch).filter(v => v.props.label === '已验证真实来源 IP，允许自动封禁');
      expect(trust).toHaveLength(1);
      await act(async () => trust[0].props.onChange(true));
      expect(output().match(/可触发封禁/g)).toHaveLength(2);
    } finally {
      await act(async () => view?.unmount());
      vi.unstubAllGlobals();
    }
  });

  it('keeps the city, ISP and organization when opening security events from a ranked IP', async () => {
    vi.stubGlobal('window', pageWindow());
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    let view!: ReactTestRenderer;
    try {
      await act(async () => { view = create(<SecurityCenterPage />); });
      const cells = () => view.root.findByType('tbody').findAllByType('tr')[0].findAllByType('td');
      const address = cells()[0].findByType('button');
      const ip = address.children[0];
      const region = cells()[1].findByType(IpLocation);
      expect(region.findAllByType('span').flatMap(el => el.children)).toContain('中国 · 广东省 · 深圳市');
      expect(region.findByProps({ title: '中国电信' }).children).toContain('中国电信');
      expect(region.findByType('small').children).toContain('CHINANET Backbone');
      const rankedLocation = region.props;
      await act(async () => address.props.onClick());
      const event = cells();
      expect(event[2].children).toContain(ip);
      expect(event[3].findByType(IpLocation).props).toEqual(rankedLocation);
    } finally {
      await act(async () => view?.unmount());
      vi.unstubAllGlobals();
    }
  });

  it('pages suspicious IPs and keeps active bans independent from their history', async () => {
    vi.stubGlobal('window', pageWindow());
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    let view!: ReactTestRenderer;
    try {
      await act(async () => { view = create(<SecurityCenterPage />); });
      const rows = (table: number) => view.root.findAllByType('tbody')[table].findAllByType('tr');
      const next = (table: number) => view.root.findAllByType('button').filter(b =>
        b.findAllByType('span').some(v => v.children.includes('下一页')))[table];
      expect(rows(0)).toHaveLength(10);
      const first = rows(0)[0].findAllByType('td')[0].findByType('button').children;
      await act(async () => next(0).props.onClick());
      expect(rows(0)[0].findAllByType('td')[0].findByType('button').children).not.toEqual(first);
      await act(async () => view.root.findByProps({ role: 'tab', id: 'security-tab-bans' }).props.onClick());
      const switchTo = (id: string) => view.root.findByProps({ role: 'tab', id }).props.onClick();
      expect(view.root.findAllByType('tbody')).toHaveLength(1);
      expect(view.root.findAllByType('form')).toHaveLength(0);
      const location = rows(0)[0].findAllByType('td')[1].findByType(IpLocation);
      expect(location.props).toMatchObject({ region: '中国 · 广东省 · 深圳市', isp: '中国电信' });
      expect(location.findByType('small').children).toContain('CHINANET Backbone');
      const size = () => view.root.findAllByType(Select).find(v => v.props.ariaLabel === '每页条数')!;
      await act(async () => size().props.onChange('20'));
      expect(rows(0)).toHaveLength(20);
      await act(async () => next(0).props.onClick());
      expect(rows(0)).toHaveLength(3);
      const last = rows(0)[0].findAllByType('td')[0].children;
      await act(async () => switchTo('security-ban-view-bans'));
      expect(view.root.findAllByType('tbody')).toHaveLength(1);
      expect(view.root.findAllByType('form')).toHaveLength(1);
      expect(view.root.findAllByProps({ 'aria-label': '状态码' })).toHaveLength(0);
      await act(async () => switchTo('security-days-30'));
      expect(rows(0)).toHaveLength(10);
      await act(async () => next(0).props.onClick());
      const history = rows(0)[0].findAllByType('td')[2].children;
      await act(async () => switchTo('security-ban-view-active'));
      expect(rows(0)[0].findAllByType('td')[0].children).toEqual(last);
      expect(rows(0)).toHaveLength(3);
      await act(async () => switchTo('security-ban-view-bans'));
      expect(rows(0)[0].findAllByType('td')[2].children).toEqual(history);
      const reset = view.root.findAllByType('button').find(b =>
        b.findAllByType('span').some(v => v.children.includes('重置')))!;
      await act(async () => reset.props.onClick());
      expect(view.root.findByProps({ role: 'tab', id: 'security-ban-view-bans' }).props['aria-selected']).toBe(true);
    } finally {
      await act(async () => view?.unmount());
      vi.unstubAllGlobals();
    }
  });

  it('loads history only on demand and cancels pending list requests when switching', async () => {
    vi.stubGlobal('window', pageWindow());
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    vi.mocked(isDemoMode).mockReturnValue(false);
    const board = demoBoard({ ...empty, tab: 'overview', days: 1, page: 1, pageSize: 10 });
    board.Config.Mode = 'off';
    const get = vi.mocked(axios.get).mockResolvedValue({ data: board });
    const post = vi.mocked(axios.post).mockImplementation(() => new Promise(() => {}));
    let view!: ReactTestRenderer;
    try {
      await act(async () => { view = create(<SecurityCenterPage />); });
      const switchTo = (id: string) => view.root.findByProps({ role: 'tab', id }).props.onClick();
      await act(async () => switchTo('security-tab-bans'));
      const requests = () => get.mock.calls.map(call => call[1]?.params);
      expect(requests()).toEqual([expect.objectContaining({ tab: 'overview' }), { tab: 'active' }]);
      expect(post).toHaveBeenCalledTimes(1);
      expect(post.mock.calls[0][1]).toMatchObject({ Action: 'list' });
      const signal = post.mock.calls[0][2]?.signal;
      expect(signal?.aborted).toBe(false);
      await act(async () => switchTo('security-ban-view-bans'));
      expect(signal?.aborted).toBe(true);
      await act(async () => switchTo('security-days-7'));
      expect(requests().slice(2)).toEqual([
        expect.objectContaining({ tab: 'bans', days: 1 }),
        expect.objectContaining({ tab: 'bans', days: 7 }),
      ]);
      expect(post).toHaveBeenCalledTimes(1);
    } finally {
      await act(async () => view?.unmount());
      get.mockReset();
      post.mockReset();
      vi.mocked(isDemoMode).mockReturnValue(true);
      vi.unstubAllGlobals();
    }
  });

  it('does not carry trust across a CPA change or edited file paths', async () => {
    const board = demoBoard({ ...empty, tab: 'overview', days: 1, page: 1, pageSize: 10 });
    board.Bridge = false;
    board.Config.Sources[0].Trusted = true;
    board.Config.Sources.push({
      ...board.Config.Sources[0], Kind: 'cpa', Name: 'CPA files', Paths: ['cpa/main.log'],
    });
    board.Health.CPA = { Error: 'binding_changed', At: 1, Lines: 0, Matched: 0 };
    const save = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    let view!: ReactTestRenderer;
    try {
      await act(async () => {
        view = create(<Settings board={board} checkStatus={vi.fn().mockResolvedValue('unconfigured')} demo={false} t={zh => zh} close={vi.fn()} save={save} preview={vi.fn()} previewProxy={vi.fn()} />);
      });
      expect(view.root.findByProps({ role: 'tab', id: 'security-mode-protect' }).props.disabled).toBe(true);
      await act(async () => view.root.findByProps({ 'aria-label': '日志相对路径' })
        .props.onChange({ target: { value: 'cpa/a.log\ncpa/b.log' } }));
      expect(save).not.toHaveBeenCalled();
      const button = view.root.findAllByType('button').find(b =>
        b.findAllByType('span').some(v => v.children.includes('保存设置'))
      )!;
      await act(async () => button.props.onClick());
      const draft = save.mock.calls[0][0];
      expect(draft.Sources[0].Trusted).toBe(false);
      expect(draft.Sources[2].Trusted).toBe(false);
      expect(draft.Sources[2].Paths).toEqual(['cpa/a.log', 'cpa/b.log']);
    } finally {
      await act(async () => view?.unmount());
      vi.unstubAllGlobals();
    }
  });

  it('requires a current CPA preview and clears trust after disabling a source', async () => {
    const board = demoBoard({ ...empty, tab: 'overview', days: 1, page: 1, pageSize: 10 });
    const preview = vi.fn().mockResolvedValue({ Binding: 'verified', Lines: 1, Matched: 1 });
    const save = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    let view!: ReactTestRenderer;
    try {
      await act(async () => {
        view = create(<Settings board={board} checkStatus={vi.fn().mockResolvedValue('unconfigured')} demo={false} t={zh => zh} close={vi.fn()} save={save} preview={preview} previewProxy={vi.fn()} />);
      });
      const checkbox = (text: string) => view.root.findAllByType(ToggleSwitch)
        .find(toggle => toggle.props.label === text)!.findByType('input');
      const trust = () => checkbox('已验证真实来源 IP，允许自动封禁');
      const button = (name: string) => view.root.findAllByType('button').find(b =>
        b.findAllByType('span').some(v => v.children.includes(name)))!;
      expect(trust().props.disabled).toBe(true);
      await act(async () => button('试读').props.onClick());
      expect(trust().props.disabled).toBe(false);
      await act(async () => trust().props.onChange({ target: { checked: true } }));
      await act(async () => button('保存设置').props.onClick());
      expect(save.mock.calls[0][0].Sources[0]).toMatchObject({ Trusted: true, Binding: 'verified' });
      for (const checked of [false, true]) {
        await act(async () => checkbox('启用').props.onChange({ target: { checked } }));
      }
      expect(trust().props.checked).toBe(false);
      expect(trust().props.disabled).toBe(true);
    } finally {
      await act(async () => view?.unmount());
      vi.unstubAllGlobals();
    }
  });

  it('previews demo history only in operation logging settings without contacting the server', async () => {
    const q = { ...empty, days: 30, page: 1, pageSize: 10 };
    const events = demoBoard({ ...q, tab: 'events' }).Total;
    const audit = demoBoard({ ...q, tab: 'audit' }).Total - demoBoard({ ...q, tab: 'bans' }).Total;
    const onlyEvents = ['scan', 'model', 'model_list'].reduce((count, kind) =>
      count + demoBoard({ ...q, tab: 'events', kind }).Total, 0);
    vi.stubGlobal('window', pageWindow());
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    vi.mocked(axios.post).mockClear();
    let view!: ReactTestRenderer;
    try {
      await act(async () => { view = create(<SecurityCenterPage />); });
      const button = (label: string) => view.root.findAllByType('button').find(b =>
        b.findAllByType('span').some(v => v.children.includes(label)))!;
      const range = () => view.root.findAllByType(Select).find(v => v.props.ariaLabel === '清理范围')!;
      const checkCount = (count: number) => {
        expect(JSON.stringify(view.toJSON())).toContain('预计清理 ' + count + ' 条记录');
        expect(button('确认清理').props.disabled).toBe(true);
      };
      for (const tab of ['overview', 'events', 'audit']) {
        await act(async () => view.root.findByProps({ role: 'tab', id: 'security-tab-' + tab }).props.onClick());
        expect(button('清理记录')).toBeUndefined();
        await act(async () => button('安全设置').props.onClick());
        expect(button('清理记录').props.className).toContain('btn-secondary');
        expect(button('清理记录').props.disabled).toBeFalsy();
        await act(async () => button('清理记录').props.onClick());
        expect(JSON.stringify(view.toJSON())).toContain('演示模式仅供预览');
        expect(range().props.value).toBe(tab === 'audit' ? 'audit' : 'events');
        checkCount(tab === 'audit' ? audit : events);
        await act(async () => range().props.onChange('both'));
        checkCount(audit + onlyEvents);
        await act(async () => button('确认清理').props.onClick());
        checkCount(audit + onlyEvents);
        await act(async () => view.root.findByType(HistoryCleanupDialog).props.onClose());
        await act(async () => button('返回').props.onClick());
      }
      expect(axios.post).not.toHaveBeenCalled();
    } finally {
      await act(async () => view?.unmount());
      vi.unstubAllGlobals();
    }
  });

  it('switches time windows and applies or resets the event filters as a group', async () => {
    vi.stubGlobal('window', pageWindow());
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    let view!: ReactTestRenderer;
    try {
      await act(async () => { view = create(<SecurityCenterPage />); });
      const tab = (id: string) => view.root.findByProps({ role: 'tab', id });
      await act(async () => tab('security-tab-events').props.onClick());
      await act(async () => tab('security-days-30').props.onClick());
      expect(tab('security-tab-events').props['aria-selected']).toBe(true);
      const kinds = view.root.findByType('form').findByType(Select).props.options;
      expect(kinds).toContainEqual(expect.objectContaining({ value: 'access' }));
      expect(kinds).not.toContainEqual(expect.objectContaining({ value: 'request_error' }));
      expect(tab('security-days-30').props['aria-selected']).toBe(true);
      const tableRows = () => view.root.findByType('tbody').findAllByType('tr');
      expect(tableRows()).toHaveLength(10);
      const ip = () => view.root.findAllByType('input').find(input => input.props['aria-label'] === '客户端 IP')!;
      await act(async () => ip().props.onChange({ target: { value: '127.0.0.1' } }));
      await act(async () => view.root.findByType('form').findByType(Select).props.onChange('auth'));
      expect(tableRows()).toHaveLength(10);
      await act(async () => view.root.findByType('form').props.onSubmit({ preventDefault: vi.fn() }));
      expect(tableRows()).toHaveLength(0);
      const reset = view.root.findByType('form').findAllByType('button')
        .find(b => b.findAllByType('span').some(v => v.children.includes('重置')))!;
      await act(async () => reset.props.onClick());
      expect(ip().props.value).toBe('');
      expect(view.root.findByType('form').findByType(Select).props.value).toBe('');
      expect(tableRows()).toHaveLength(10);
    } finally {
      await act(async () => view?.unmount());
      vi.unstubAllGlobals();
    }
  });

  it('bans the selected client only after preview, then refreshes all matching rows in place', async () => {
    const board = demoBoard({ ...empty, tab: 'events', days: 1, page: 1, pageSize: 10 });
    const ip = '8.8.8.8';
    const event = { ...board.Events![0], IP: ip, ID: 1, Kind: 'auth', Path: '/v8/management/config', Method: 'GET' };
    const protectedRow = { ...event, ID: 3, IP: '172.22.0.1', Eligible: false };
    const events = { ...board, Events: [event, { ...event, ID: 2 }, protectedRow] };
    const folded = { ...event, Source: 'CPAMP', Peer: '172.24.0.1', PossibleForward: protectedRow };
    const audit = { ...board, Events: [folded, { ...event, ID: 4, Kind: 'ban', IP: '9.9.9.9' }] };
    const get = vi.mocked(axios.get).mockResolvedValueOnce({ data: { ...board, Bridge: false } })
      .mockResolvedValueOnce({ data: events }).mockResolvedValueOnce({ data: events })
      .mockResolvedValue({ data: audit });
    const available = { data: { Unique: 0, Matches: [] } };
    const post = vi.mocked(axios.post).mockResolvedValueOnce(available)
      .mockResolvedValueOnce({ data: [{ IP: ip, Status: 'ready' }] })
      .mockResolvedValueOnce({ data: { OK: true } })
      .mockResolvedValueOnce({ data: { Unique: 1, Matches: [ip] } })
      .mockResolvedValueOnce(available).mockRejectedValueOnce(new Error('unavailable'));
    vi.mocked(isDemoMode).mockReturnValue(false);
    vi.stubGlobal('window', pageWindow());
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    let view!: ReactTestRenderer;
    try {
      await act(async () => { view = create(<SecurityCenterPage />); });
      const tab = (id: string) => view.root.findByProps({ role: 'tab', id: 'security-tab-' + id }).props.onClick();
      const quick = () => view.root.findAllByType('button').filter(b => b.props['aria-label'] === '封禁 ' + ip);
      const button = (label: string) => view.root.findAllByType('button').find(b =>
        b.findAllByType('span').some(v => v.children.includes(label)))!;
      await act(async () => tab('events'));
      expect(post.mock.calls[0][1]).toEqual({ Action: 'lookup', IPs: [ip, protectedRow.IP] });
      expect(quick()).toHaveLength(2);
      expect(JSON.stringify(view.toJSON())).toContain('受保护');
      await act(async () => quick()[1].props.onClick());
      const dialog = view.root.findByType(ManualBanDialog);
      expect(dialog.findByType('textarea').props.value).toBe(ip);
      const reason = '管理认证失败 GET /v8/management/config';
      expect(dialog.findByType('input').props.value).toBe(reason);
      expect(post).toHaveBeenCalledTimes(1);
      await act(async () => button('检查 IP').props.onClick());
      expect(post.mock.calls[1][1]).toEqual({ IPs: [ip], Jail: 'manual' });
      expect(post).toHaveBeenCalledTimes(2);
      await act(async () => button('确认封禁').props.onClick());
      expect(post.mock.calls[2][1]).toEqual({ Action: 'ban', IP: ip, Jail: 'manual', Reason: reason });
      await act(async () => button('完成').props.onClick());
      expect(get.mock.lastCall?.[1]?.params).toMatchObject({ tab: 'events', page: 1 });
      expect(quick()).toHaveLength(0);
      expect(JSON.stringify(view.toJSON()).match(/已封禁/g)).toHaveLength(2);
      await act(async () => tab('audit'));
      expect(post.mock.lastCall?.[1]).toEqual({ Action: 'lookup', IPs: [ip] });
      await act(async () => quick()[0].props.onClick());
      expect(view.root.findByType('textarea').props.value).toBe(ip);
      await act(async () => button('取消').props.onClick());
      expect(quick()).toHaveLength(0);
      expect(JSON.stringify(view.toJSON())).toContain('状态未知');
    } finally {
      await act(async () => view?.unmount());
      get.mockReset();
      post.mockReset();
      vi.mocked(isDemoMode).mockReturnValue(true);
      vi.unstubAllGlobals();
    }
  });

  it.each([false, true])('reviews IPs before sending and handles audit warning %s', async warning => {
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    const previewBans = vi.fn().mockResolvedValue([
      { IP: '8.8.8.8', Status: 'ready' },
      { IP: '8.8.8.8', Status: 'duplicate' },
      { IP: '127.0.0.1', Status: 'protected' },
      { IP: 'invalid', Status: 'invalid' },
      { IP: '8.8.4.4', Status: 'active' },
      { IP: '9.9.9.9', Status: 'ready' },
    ]);
    const ban = vi.fn();
    if (warning) ban.mockResolvedValueOnce({ OK: true, AuditWarning: true });
    else ban.mockRejectedValueOnce(new Error()).mockResolvedValueOnce({ OK: true });
    const alert = vi.fn();
    let view!: ReactTestRenderer;
    try {
      await act(async () => {
        view = create(<ManualBanDialog api={{ previewBans, ban }} t={zh => zh} onClose={vi.fn()}
          onAuditWarning={alert} demo={false} />);
      });
      const enter = (value: string) => view.root.findByType('textarea').props.onChange({ target: { value } });
      const button = (label: string) => view.root.findAllByType('button').find(b =>
        b.findAllByType('span').some(v => v.children.includes(label)))!;
      await act(async () => enter('8.8.8.8'));
      expect(button('检查 IP').props.disabled).toBe(true);
      await act(async () => view.root.findByType('input').props.onChange({ target: { value: ' 重复探测 ' } }));
      await act(async () => enter('8.8.8.8 '.repeat(51)));
      expect(button('检查 IP').props.disabled).toBe(true);
      await act(async () => enter('8.8.8.8，::ffff:8.8.8.8\n127.0.0.1 invalid,8.8.4.4;9.9.9.9'));
      await act(async () => button('检查 IP').props.onClick());
      expect(previewBans.mock.calls[0][0]).toHaveLength(6);
      expect(previewBans.mock.calls[0][1]).toBe('manual');
      expect(ban).not.toHaveBeenCalled();
      await act(async () => button('确认封禁').props.onClick());
      expect(ban.mock.calls.map(call => call[0])).toEqual(warning ? ['8.8.8.8'] : ['8.8.8.8', '9.9.9.9']);
      expect(ban.mock.calls[0].slice(1, 3)).toEqual(['manual', '重复探测']);
      expect(alert).toHaveBeenCalledTimes(warning ? 1 : 0);
      expect(view.root.findAllByProps({ 'data-status': warning ? 'skipped' : 'unknown' })).toHaveLength(1);
      expect(view.root.findAllByProps({ 'data-status': 'success' })).toHaveLength(1);
    } finally {
      await act(async () => view?.unmount());
      vi.unstubAllGlobals();
    }
  });

  it('keeps demo ban and settings controls read-only without contacting a live service', async () => {
    vi.stubGlobal('window', pageWindow());
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    let view!: ReactTestRenderer;
    try {
      await act(async () => { view = create(<SecurityCenterPage />); });
      const button = (label: string) => view.root.findAllByType('button').find(b =>
        b.findAllByType('span').some(v => v.children.includes(label))
      )!;
      const ranking = view.root.findByType('tbody').findAllByType('tr')[0].findAllByType('td');
      expect(ranking[5].children).toContain('已封禁');
      expect(ranking[6].findAllByType('button')).toHaveLength(0);
      const quick = view.root.findAllByType('button').find(b => b.props['aria-label']?.startsWith('封禁 '))!;
      await act(async () => quick.props.onClick());
      expect(view.root.findByType('textarea').props.value).toBe(quick.props['aria-label'].slice(3));
      expect(button('检查 IP').props.disabled).toBe(true);
      await act(async () => button('取消').props.onClick());
      await act(async () => button('IP 封禁管理').props.onClick());
      expect(button('解禁').props.disabled).toBe(true);
      await act(async () => button('添加封禁').props.onClick());
      expect(button('检查 IP').props.disabled).toBe(true);
      await act(async () => button('取消').props.onClick());
      await act(async () => button('安全设置').props.onClick());
      expect(button('保存设置').props.disabled).toBe(true);
      for (const request of [axios.get, axios.put, axios.post]) expect(request).not.toHaveBeenCalled();
    } finally {
      await act(async () => view?.unmount());
      vi.unstubAllGlobals();
    }
  });
});
