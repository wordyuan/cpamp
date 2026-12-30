import { act, create, type ReactTestRenderer } from 'react-test-renderer';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import axios from 'axios';
import { SelectionCheckbox } from '@/components/ui/SelectionCheckbox';
import { IpLocation } from '@/components/common/IpLocation';
import { DisplayPanel } from './DisplayPanel';
import { defaultDisplay } from './api';
import { sampleFields } from './layout';
import { Select } from '@/components/ui/Select';
import { isDemoMode } from '@/features/demo/demoMode';
import { IpDatabasePage } from './IpDatabasePage';
import { DatabaseCard } from './DatabaseCard';

vi.mock('axios', () => ({ default: { get: vi.fn(), post: vi.fn(), isAxiosError: () => true } }));
vi.mock('@/services/api/usageService', () => ({ normalizeUsageServiceBase: () => '/test' }));
vi.mock('@/stores', () => ({ useAuthStore: () => 'panel-key' }));
vi.mock('@/hooks/usePanelFeatureAvailability', () => ({
  usePanelFeatureAvailability: () => ({ managerServiceBase: '/test' }),
}));
vi.mock('react-i18next', () => ({
  useTranslation: () => ({ t: (key: string) => key, i18n: { language: 'zh-CN' } }),
}));
vi.mock('@/features/demo/demoMode', () => ({ isDemoMode: vi.fn(() => false) }));

const official = { name: 'ip2region_v4.xdb', format: 'standard_5', size: 1048576 };
const custom = { name: 'vendor.xdb', format: 'extended_6', size: 2097152, id: 'file1', sample: '中国|山东省|济南市|历下区|0|联通' };
const ipv4 = { family: 'ipv4', revision: 'v1', source: 'official', official, active: official };
const ipv6 = { ...ipv4, family: 'ipv6', revision: 'v6' };
const staged = { ...ipv4, revision: 'v2', custom };
const active = { ...staged, revision: 'v3', source: 'custom', active: custom };

it('expands clipped text by touch or keyboard without selecting the table row', async () => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
  let view!: ReactTestRenderer;
  try {
    await act(async () => {
      view = create(<IpLocation region="北京" isp="联通" asOrg="Long organization" />, {
        createNodeMock: () => ({ closest: () => null, querySelectorAll: () => [{ scrollWidth: 300, clientWidth: 120 }] }),
      });
    });
    const trigger = () => view.root.findByProps({ role: 'button' });
    expect(trigger().props.title).toBe('北京\n联通\nLong organization');
    expect(trigger().props['aria-label']).toContain('usage_analytics.client_ip_expand');
    expect(view.root.findByProps({ id: trigger().props['aria-controls'] })).toBeDefined();
    const stopPropagation = vi.fn();
    await act(async () => trigger().props.onKeyDown({ key: 'Escape', stopPropagation }));
    expect(stopPropagation).not.toHaveBeenCalled();
    await act(async () => trigger().props.onClick({ currentTarget: { focus: vi.fn() }, stopPropagation }));
    expect(trigger().props['aria-expanded']).toBe(true);
    expect(stopPropagation).toHaveBeenCalledOnce();
    await act(async () => trigger().props.onKeyDown({ key: 'Escape', stopPropagation }));
    expect(trigger().props['aria-expanded']).toBe(false);
    await act(async () => trigger().props.onKeyDown({ key: 'Enter', stopPropagation, preventDefault: vi.fn() }));
    expect(trigger().props['aria-expanded']).toBe(true);
    await act(async () => trigger().props.onKeyDown({ key: 'Enter', repeat: true, stopPropagation, preventDefault: vi.fn() }));
    expect(trigger().props['aria-expanded']).toBe(true);
    expect(trigger().props.onBlur).toBeUndefined();
    expect(trigger().props['aria-label']).toContain('usage_analytics.client_ip_collapse');
  } finally {
    await act(async () => view?.unmount());
    vi.unstubAllGlobals();
  }
});

it('keeps one tab stop per table and moves it with the arrow keys', async () => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
  let view!: ReactTestRenderer;
  const nodes: { tabIndex: number; focus: () => void }[] = [];
  const table = {
    querySelector: () => nodes.find(node => node.tabIndex === 0),
    querySelectorAll: () => nodes,
  };
  const triggers = () => view.root.findAllByProps({ role: 'button' });
  try {
    await act(async () => {
      view = create(<><IpLocation region="A" /><IpLocation region="B" /></>, {
        createNodeMock: () => {
          const index = nodes.length;
          const node = {
            tabIndex: -1,
            closest: () => table,
            setAttribute: vi.fn(),
            removeAttribute: vi.fn(),
            querySelectorAll: () => [{ scrollWidth: 300, clientWidth: 120 }],
            focus: () => triggers()[index].props.onFocus({ currentTarget: node }),
          };
          nodes.push(node);
          return node;
        },
      });
    });
    expect(nodes.map(node => node.tabIndex)).toEqual([0, -1]);
    await act(async () => triggers()[0].props.onKeyDown({
      currentTarget: nodes[0], key: 'ArrowDown', stopPropagation: vi.fn(), preventDefault: vi.fn(),
    }));
    expect(nodes.map(node => node.tabIndex)).toEqual([-1, 0]);
    await act(async () => view.update(<><IpLocation region="A" /></>));
    expect(nodes[0].tabIndex).toBe(0);
  } finally {
    await act(async () => view?.unmount());
    vi.unstubAllGlobals();
  }
});

it('allows a missing trailing company only for the eight-field preset', () => {
  const raw = '中国|山东省|济南市|历下区|联通|AS4837|Org';
  const fields = sampleFields(raw, { format: 'asn_8' });
  expect(fields).toMatchObject({ as_org: 'Org', asn: 'AS4837', isp: '联通' });
  expect(fields).toEqual(sampleFields(raw + '|', { format: 'asn_8' }));
  expect(sampleFields(raw, { format: 'mapped', mapping: { company: 8, as_org: 7 } })).toEqual({});
  expect(sampleFields(raw.slice(0, -4), { format: 'asn_8' })).toEqual({});
});

it('renders both demo cards and simulates lookup, mapping and replacement without manager requests', async () => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
  vi.mocked(isDemoMode).mockReturnValue(true);
  let view!: ReactTestRenderer;
  try {
    await act(async () => { view = create(<IpDatabasePage />); });
    const cards = () => view.root.findAllByType(DatabaseCard);
    const click = async (key: string) => {
      const button = cards()[0].findAllByType('button').find(b =>
        b.findAllByType('span').some(span => span.children.includes('ip_database.' + key)))!;
      expect(button.props.disabled).toBe(false);
      await act(async () => button.props.onClick());
    };
    expect(cards().map(card => card.props.status.source)).toEqual(['custom', 'official']);
    const query = () => act(async () => view.root.findByType('form').props.onSubmit({ preventDefault: vi.fn() }));
    await query();
    expect(cards()[0].props.draft.format).toBe('asn_8');
    expect(view.root.findByType('dl').findByType('code').children[0]).toContain('历下区|中国联通|AS4837');
    const panel = view.root.findByType(DisplayPanel);
    const toggle = panel.findByType('button');
    await act(async () => toggle.props.onClick());
    for (const name of ['asn', 'company']) {
      const check = panel.findAllByType(SelectionCheckbox).find(box => box.props.label === 'ip_database.' + name)!;
      await act(async () => check.props.onChange(true));
    }
    const preview = () => panel.findByType(IpLocation).props;
    expect(preview()).toMatchObject({
      region: '中国 · 山东省 · 济南市 · 历下区', asn: 'AS4837', asOrg: 'CHINA UNICOM China169 Backbone',
      company: '中国联合网络通信有限公司',
    });
    const enter = (value: string) => act(async () => view.root.findAllByType('input')[0].props.onChange({ target: { value } }));
    await enter('203.0.113.26');
    await query();
    expect(preview()).toMatchObject({
      region: '中国 · 广东省 · 深圳市 · 宝安区', asn: 'AS4134', asOrg: 'CHINANET Backbone', company: '中国电信股份有限公司',
    });
    await act(async () => cards()[0].findAllByType(Select)[1].props.onChange('mapped'));
    const company = cards()[0].findAllByType(Select).find(el => el.props.id === 'ipv4-company')!;
    expect(company.props.options).toContainEqual({ value: '8', label: '8 · 中国电信股份有限公司' });
    await enter('::ffff:203.0.113.26');
    await query();
    expect(preview()).toMatchObject({ asn: 'AS4134', company: '中国电信股份有限公司' });
    await act(async () => toggle.props.onClick());
    await enter('203.0.113.26');
    const file = { name: 'example.xdb', size: 4096, arrayBuffer: vi.fn() };
    const input = view.root.findAllByType('input').find(el => el.props.type === 'file')!;
    await act(async () => input.props.onChange({ target: { files: [file] } }));
    expect(cards()[0].props.status.active.name).toBe('demo_ipv4.xdb');
    const target = () => view.root.findAllByType(Select)[0];
    expect(target().props.options.map((o: { value: string }) => o.value)).toEqual(['official', 'custom', 'candidate']);
    expect(target().props.value).toBe('candidate');
    expect(cards()[0].findAllByType('button').find(b =>
      b.findAllByType('span').some(span => span.children.includes('ip_database.apply')))?.props.disabled).toBe(true);
    await query();
    expect(view.root.findByType('dl').findByType('code').children[0].toString().split('|')).toHaveLength(13);
    const column = (role: string) => cards()[0].findAllByType(Select).find(el => el.props.id === 'ipv4-' + role)!;
    expect(column('region')).toBeUndefined();
    const mapping = {
      country: 1, isp: 5, longitude: 6, latitude: 7, asn: 8, alpha2_code: 9, currency: 10, as_org: 11, company: 12, township: 13,
    };
    for (const [role, index] of Object.entries(mapping)) {
      await act(async () => column(role).props.onChange(String(index)));
    }
    expect(column('isp').props.options.map((o: { value: string }) => o.value)).not.toContain('1');
    await act(async () => column('format').props.onChange('mapped'));
    expect(column('isp').props.value).toBe('5');
    await query();
    const values = view.root.findAllByType('dd').map(el => el.children[0]);
    expect(values.slice(1, 10)).toEqual([
      '中国 · 新安街道', '中国电信', 'CN', 'AS4134', 'CHINANET Backbone', '中国电信股份有限公司', 'CNY', '113.88311', '22.55371',
    ]);
    await click('apply');
    expect(cards()[0].props.status.active.name).toBe(file.name);
    expect(cards()[0].props.status.active.mapping).toEqual(mapping);
    await query();
    expect(view.root.findAllByType('dd').map(el => el.children[0]).slice(1, 10)).toEqual(values.slice(1, 10));
    expect(target().props.value).toBe('custom');
    await act(async () => cards()[0].findAllByType(Select)[0].props.onChange('official'));
    await click('apply');
    expect(cards()[0].props.status.source).toBe('official');
    const update = (index: number) => view.root.findByType('fieldset').findAllByType('button')[index];
    await act(async () => update(0).props.onClick());
    await act(async () => update(1).props.onClick());
    expect(cards()[0].props.status.official.size).toBe(11 * 1024 * 1024);
    expect(cards()[0].props.status.active).toStrictEqual(cards()[0].props.status.official);
    await enter('2001:db8:42::7');
    await query();
    expect(view.root.findByType('dl').findByType('code').children[0]).toBe(
      'United States|California|San Francisco|Example Network Services|US');
    await enter('::ffff:192.168.1.1');
    await query();
    expect(view.root.findAllByType('dd')[1].children).toContain('ip_database.local');
    await enter('bad-ip');
    await query();
    expect(view.root.findByProps({ role: 'alert' }).children).toContain('ip_database.error_input');
    expect(file.arrayBuffer).not.toHaveBeenCalled();
    expect(axios.get).not.toHaveBeenCalled();
    expect(axios.post).not.toHaveBeenCalled();
  } finally {
    await act(async () => view?.unmount());
    vi.mocked(isDemoMode).mockReturnValue(false);
    vi.unstubAllGlobals();
  }
});

describe('IP database management', () => {
  let view: ReactTestRenderer;
  const get = vi.mocked(axios.get);
  const post = vi.mocked(axios.post);
  const upload = async (size = custom.size) => {
    const input = view.root.findAllByType('input').find(el => el.props.type === 'file')!;
    await act(async () => input.props.onChange({ target: { files: [{ name: custom.name, size }] } }));
  };

  beforeEach(async () => {
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    get.mockResolvedValueOnce({ data: [ipv4, ipv6] });
    post.mockResolvedValue({ data: { updated: true } });
    await act(async () => { view = create(<IpDatabasePage />); });
  });
  afterEach(async () => {
    await act(async () => view.unmount());
    vi.unstubAllGlobals();
    vi.resetAllMocks();
  });

  it('previews global field, layout and separator changes before saving the original snapshot', async () => {
    const panel = () => view.root.findByType(DisplayPanel);
    get.mockResolvedValueOnce({ data: defaultDisplay });
    await act(async () => panel().findByType('button').props.onClick());
    const preview = () => panel().findByType(IpLocation).props;
    const check = (name: string) => panel().findAllByType(SelectionCheckbox)
      .find(box => box.props.label === 'ip_database.' + name)!;
    expect(preview()).toMatchObject({ region: '中国 · 北京市 · 海淀区', displayStyle: 'compact', wrap: false });
    await act(async () => check('company').props.onChange(true));
    await act(async () => check('country').props.onChange(false));
    await act(async () => panel().findAllByType(Select)[0].props.onChange('single'));
    await act(async () => panel().findAllByType(Select)[1].props.onChange('1'));
    expect(preview()).toMatchObject({ region: '北京市 / 海淀区', displayStyle: 'single', company: 'China Unicom' });
    expect(post).not.toHaveBeenCalled();
    const button = (name: string) => panel().findAllByType('button')
      .find(item => item.findAllByType('span').some(span => span.children.includes('ip_database.' + name)))!;
    await act(async () => button('apply').props.onClick());
    expect(post.mock.calls[0]).toMatchObject(['/test/usage-service/ipregion/display', {
      previous: defaultDisplay,
      next: { ...defaultDisplay, company: true, country: false, style: 'single', separator: ' / ' },
    }, { headers: { Authorization: 'Bearer panel-key' } }]);
    expect(button('apply').props.disabled).toBe(true);
    await act(async () => button('display_reset').props.onClick());
    expect(preview().region).toBe('中国 · 北京市 · 海淀区');
    for (const field of ['country', 'province', 'city', 'district', 'isp', 'as_org']) {
      await act(async () => check(field).props.onChange(false));
    }
    expect(button('apply').props.disabled).toBe(true);
    expect(panel().findByProps({ role: 'alert' }).children).toContain('ip_database.display_empty');
  });

  it('keeps edits across conflicts and only replaces them after explicit loading', async () => {
    const panel = view.root.findByType(DisplayPanel);
    const toggle = panel.findByType('button');
    const click = (key: string) => act(async () => panel.findAllByType('button')
      .find(item => item.findAllByType('span').some(span => span.children.includes('ip_database.' + key)))!.props.onClick());
    const check = (key: string) => panel.findAllByType(SelectionCheckbox)
      .find(box => box.props.label === 'ip_database.' + key)!;
    const server = { ...defaultDisplay, style: 'full' };
    const conflict = { response: { status: 409, data: { code: 'changed' } } };
    get.mockResolvedValueOnce({ data: defaultDisplay });
    await act(async () => toggle.props.onClick());
    await act(async () => check('company').props.onChange(true));
    await act(async () => toggle.props.onClick());
    await act(async () => toggle.props.onClick());
    expect(get).toHaveBeenCalledTimes(2);
    post.mockRejectedValueOnce(conflict);
    get.mockRejectedValueOnce(new Error('offline'));
    await click('apply');
    expect(panel.findByProps({ role: 'alert' }).children).toContain('ip_database.error_display_read');
    get.mockResolvedValueOnce({ data: server });
    await click('refresh');
    expect(panel.findByProps({ role: 'alert' }).children).toContain('ip_database.error_display_conflict');
    expect(panel.findAllByType('small').some(el => el.children.join('').includes('ip_database.display_full'))).toBe(true);
    expect(check('company').props.checked).toBe(true);
    await act(async () => check('asn').props.onChange(true));
    const newer = { ...server, truncate: false };
    post.mockRejectedValueOnce(conflict);
    get.mockResolvedValueOnce({ data: newer });
    await click('display_retry');
    const draft = { ...defaultDisplay, company: true, asn: true };
    expect(post.mock.calls[1][1]).toEqual({ previous: server, next: draft });
    await click('display_retry');
    expect(post.mock.calls[2][1]).toEqual({ previous: newer, next: draft });
    await act(async () => check('country').props.onChange(false));
    post.mockRejectedValueOnce(conflict);
    get.mockResolvedValueOnce({ data: server });
    await click('apply');
    expect(check('country').props.checked).toBe(false);
    await click('display_load');
    expect(check('country').props.checked).toBe(true);
    expect(panel.findByType(IpLocation).props.displayStyle).toBe('full');
    await act(async () => toggle.props.onClick());
    get.mockResolvedValueOnce({ data: draft });
    await act(async () => toggle.props.onClick());
    expect(check('company').props.checked).toBe(true);
    expect(post).toHaveBeenCalledTimes(4);
  });

  it('does not treat a busy response as a display conflict', async () => {
    const panel = view.root.findByType(DisplayPanel);
    get.mockResolvedValueOnce({ data: defaultDisplay });
    await act(async () => panel.findByType('button').props.onClick());
    const check = () => panel.findAllByType(SelectionCheckbox).find(box => box.props.label === 'ip_database.asn')!;
    await act(async () => check().props.onChange(true));
    post.mockRejectedValueOnce({ response: { status: 409, data: { code: 'busy' } } });
    await act(async () => panel.findAllByType('button').find(item =>
      item.findAllByType('span').some(span => span.children.includes('ip_database.apply')))!.props.onClick());
    expect(get).toHaveBeenCalledTimes(2);
    expect(check().props.checked).toBe(true);
    expect(panel.findByProps({ role: 'alert' }).children).toContain('ip_database.error_busy');
    await act(async () => check().props.onChange(false));
    expect(panel.findAllByProps({ role: 'alert' })).toHaveLength(0);
  });

  it('shares one top-level test with the mapping columns and the live display draft', async () => {
    const file = { ...custom, format: 'asn_8', sample: '中国|广东省|深圳市|南山区|电信|AS4134|Network|Company' };
    get.mockResolvedValueOnce({ data: [{ ...staged, custom: file }, ipv6] });
    await upload();
    const panel = view.root.findByType(DisplayPanel);
    get.mockResolvedValueOnce({ data: defaultDisplay });
    await act(async () => panel.findByType('button').props.onClick());
    const input = view.root.findAllByType('input')[0];
    const card = view.root.findAllByType(DatabaseCard)[0];
    const column = (name: string) => card.findAllByType(Select).find(el => el.props.id === 'ipv4-' + name)!;
    const check = (name: string, value: boolean) => act(async () => panel.findAllByType(SelectionCheckbox)
      .find(box => box.props.label === 'ip_database.' + name)!.props.onChange(value));
    const preview = () => panel.findByType(IpLocation).props;
    const raw = '中国|上海市|上海市|0|Example|AS123|EXAMPLE|上海公司';
    get.mockClear();
    post.mockClear();
    await act(async () => input.props.onChange({ target: { value: '8.8.8.8' } }));
    expect(get).not.toHaveBeenCalled();
    get.mockResolvedValueOnce({ data: { ip: '8.8.8.8', family: 'ipv4', source: 'custom', raw } });
    await act(async () => view.root.findByType('form').props.onSubmit({ preventDefault: vi.fn() }));
    expect(preview()).toMatchObject({ region: '中国 · 上海市', isp: 'Example', asOrg: undefined });
    await act(async () => column('format').props.onChange('mapped'));
    expect(card.findByType('code').children).toContain(raw);
    expect(column('company').props.options).toContainEqual({ value: '8', label: '8 · 上海公司' });
    await check('company', true);
    await check('display_deduplicate', false);
    expect(preview()).toMatchObject({ region: '中国 · 上海市 · 上海市', asOrg: 'EXAMPLE', company: '上海公司' });
    await act(async () => column('as_org').props.onChange(''));
    await act(async () => column('company').props.onChange('7'));
    expect(preview()).toMatchObject({ company: 'EXAMPLE', asOrg: undefined });
    expect(card.findByType('code').children).toContain(raw);
    expect(get).toHaveBeenCalledTimes(1);
    expect(post).not.toHaveBeenCalled();
    const saved = { ...file, format: 'mapped', mapping: card.props.draft.mapping };
    get.mockResolvedValueOnce({ data: [{ ...active, active: saved, custom: saved }, ipv6] });
    const apply = card.findAllByType('button').find(b =>
      b.findAllByType('span').some(span => span.children.includes('ip_database.apply')))!;
    await act(async () => apply.props.onClick());
    expect(preview()).toMatchObject({ company: 'EXAMPLE', asOrg: undefined });
    expect(get.mock.calls.map(call => call[0])).toEqual(['/test/usage-service/ipregion/test', '/test/usage-service/ipregion/status']);
    await act(async () => input.props.onChange({ target: { value: '' } }));
    expect(view.root.findAllByType(DatabaseCard)[0].findByType('code').children).toContain(file.sample);
    expect(preview().region).toBe('中国 · 北京市 · 北京市 · 海淀区');
  });

  it('keeps the active file data out of the pending mapping and handles local IPs', async () => {
    const replacement = { ...custom, id: 'file2', sample: '中国|广东省|深圳市|南山区|0|电信' };
    get.mockResolvedValueOnce({ data: [{ ...active, custom: replacement }, ipv6] });
    await upload();
    const panel = view.root.findByType(DisplayPanel);
    get.mockResolvedValueOnce({ data: defaultDisplay });
    await act(async () => panel.findByType('button').props.onClick());
    const card = view.root.findAllByType(DatabaseCard)[0];
    const input = view.root.findAllByType('input')[0];
    const submit = () => act(async () => view.root.findByType('form').props.onSubmit({ preventDefault: vi.fn() }));
    const preview = () => panel.findByType(IpLocation).props;
    await act(async () => input.props.onChange({ target: { value: '8.8.8.8' } }));
    await act(async () => view.root.findAllByType(Select)[0].props.onChange('custom'));
    get.mockResolvedValueOnce({ data: { ip: '8.8.8.8', family: 'ipv4', source: 'custom', raw: custom.sample } });
    await submit();
    expect(preview().region).toBe('中国 · 山东省 · 济南市 · 历下区');
    expect(card.findByType('code').children).toContain(replacement.sample);
    await act(async () => input.props.onChange({ target: { value: '::1' } }));
    get.mockResolvedValueOnce({ data: { ip: '::1', family: 'ipv6', source: 'local', raw: '' } });
    await submit();
    expect(preview().region).toBe('local');
    expect(card.findByType('code').children).toContain(replacement.sample);
  });

  it('tracks the selected upload until the server confirms it and status is refreshed', async () => {
    const size = 90 * 1024 * 1024;
    let confirm!: () => void;
    let refresh!: () => void;
    post.mockImplementationOnce(() => new Promise(resolve => {
      confirm = () => resolve({ data: { updated: true } });
    }));
    get.mockImplementationOnce(() => new Promise(resolve => {
      refresh = () => resolve({ data: [staged, ipv6] });
    }));
    await upload(size);
    const cards = view.root.findAllByType(DatabaseCard);
    const percent = () => cards[0].findByType('progress').props.value;
    const phase = () => cards[0].findByProps({ role: 'status' }).children[0];
    expect(cards[1].findAllByType('progress')).toHaveLength(0);
    expect(percent()).toBe(0);
    const progress = post.mock.calls[0][2]!.onUploadProgress!;
    const send = (loaded: number) => act(async () => {
      progress({ loaded, bytes: size / 2, total: size, rate: 1048576, lengthComputable: true, upload: true });
    });
    await send(size / 2);
    expect(percent()).toBe(50);
    expect(phase()).toBe('ip_database.uploading');
    expect(cards[0].findAllByType('small').map(el => el.children.join(''))).toContain('45.00 MB / 90.00 MB · 1.00 MB/s');
    await send(size);
    expect(percent()).toBe(100);
    expect(phase()).toBe('ip_database.upload_waiting');
    expect(get).toHaveBeenCalledTimes(1);
    await act(async () => confirm());
    expect(phase()).toBe('ip_database.upload_refreshing');
    await act(async () => refresh());
    expect(view.root.findAllByType('progress')).toHaveLength(0);
    expect(view.root.findAllByProps({ role: 'status' }).flatMap(el => el.children)).toContain('ip_database.uploaded');
  });

  it('distinguishes upload timeouts from failed refreshes after a confirmed upload', async () => {
    post.mockRejectedValueOnce({ code: 'ECONNABORTED' });
    await upload();
    expect(view.root.findByProps({ role: 'alert' }).children).toContain('ip_database.error_upload_timeout');
    expect(view.root.findAllByType('progress')).toHaveLength(0);
    get.mockRejectedValueOnce({ code: 'ETIMEDOUT' });
    await upload();
    expect(view.root.findByProps({ role: 'alert' }).children).toContain('ip_database.error_upload_refresh');
    expect(view.root.findAllByType('progress')).toHaveLength(0);
  });

  it('previews the seven-field ASN preset and keeps the AS organization in custom mapping', async () => {
    const sample = '中国|广东省|深圳市|南山区|电信|AS4134|CHINANET Backbone';
    const file = { ...custom, format: 'asn_7', sample };
    get.mockResolvedValueOnce({ data: [{ ...staged, custom: file }, ipv6] });
    await upload();
    const card = view.root.findAllByType(DatabaseCard)[0];
    const format = card.findAllByType(Select)[1];
    expect(format.props.value).toBe('asn_7');
    expect(format.props.options.map((o: { value: string }) => o.value)).toEqual(['asn_7', 'mapped']);
    get.mockResolvedValueOnce({ data: { ip: '8.8.8.8', family: 'ipv4', format: 'asn_7', source: 'custom',
      raw: sample, isp: '电信', asn: 'AS4134', as_org: 'CHINANET Backbone' } });
    await act(async () => view.root.findAllByType('input')[0].props.onChange({ target: { value: '8.8.8.8' } }));
    await act(async () => view.root.findByType('form').props.onSubmit({ preventDefault: vi.fn() }));
    expect(get.mock.calls[2][1]?.params).toMatchObject({ format: 'asn_7', target: 'candidate' });
    expect(view.root.findAllByType('dd').map(el => el.children[0]).slice(2, 5)).toEqual(['电信', 'AS4134', 'CHINANET Backbone']);
    await act(async () => format.props.onChange('mapped'));
    expect(card.props.draft.mapping).toEqual({ country: 1, province: 2, city: 3, district: 4, isp: 5, asn: 6, as_org: 7 });
    const fields = card.findAllByType(Select).slice(2);
    expect(fields.map(el => el.props.id)).toEqual([
      'ipv4-alpha2_code', 'ipv4-country', 'ipv4-province', 'ipv4-city', 'ipv4-district', 'ipv4-township',
      'ipv4-isp', 'ipv4-asn', 'ipv4-as_org', 'ipv4-company', 'ipv4-currency', 'ipv4-longitude', 'ipv4-latitude',
    ]);
    expect(fields.find(el => el.props.id === 'ipv4-as_org')?.props.value).toBe('7');
  });

  it('keeps AS organization and company independent in the eight-field preset and mapping', async () => {
    const sample = '中国|广东省|深圳市||电信|AS4134|Network|Example Ltd';
    const file = { ...custom, format: 'asn_8', sample };
    get.mockResolvedValueOnce({ data: [{ ...staged, custom: file }, ipv6] });
    await upload();
    const card = view.root.findAllByType(DatabaseCard)[0];
    const format = card.findAllByType(Select)[1];
    expect(format.props.options.map((o: { value: string }) => o.value)).toEqual(['asn_8', 'mapped']);
    get.mockResolvedValueOnce({ data: { ip: '8.8.8.8', family: 'ipv4', format: 'asn_8', source: 'custom',
      raw: sample, as_org: 'Network', company: 'Example Ltd' } });
    await act(async () => view.root.findAllByType('input')[0].props.onChange({ target: { value: '8.8.8.8' } }));
    await act(async () => view.root.findByType('form').props.onSubmit({ preventDefault: vi.fn() }));
    expect(view.root.findAllByType('dd').map(el => el.children[0])).toEqual(expect.arrayContaining(['Network', 'Example Ltd']));
    await act(async () => format.props.onChange('mapped'));
    expect(card.props.draft.mapping).toMatchObject({ as_org: 7, company: 8 });
  });

  it('previews a candidate without activation and applies only the selected family', async () => {
    get.mockResolvedValueOnce({ data: [staged, ipv6] });
    await upload();
    expect(post.mock.calls[0]).toMatchObject([
      '/test/usage-service/ipregion/upload', { name: custom.name },
      { params: { family: 'ipv4', revision: 'v1' }, headers: { Authorization: 'Bearer panel-key' } },
    ]);
    const card = () => view.root.findAllByType(DatabaseCard)[0];
    expect(card().props.status.active.name).toBe(official.name);
    expect(card().props.draft).toEqual({ source: 'custom', format: 'extended_6' });
    const raw = '中国|山东省|济南市|历下区|0|联通';
    get.mockResolvedValueOnce({ data: { ip: '8.8.8.8', family: 'ipv4', source: 'custom', raw } });
    await act(async () => view.root.findAllByType('input')[0].props.onChange({ target: { value: '8.8.8.8' } }));
    await act(async () => view.root.findByType('form').props.onSubmit({ preventDefault: vi.fn() }));
    expect(get.mock.calls[2][1]?.params).toEqual({ ip: '8.8.8.8', family: 'ipv4', revision: 'v2', target: 'candidate', format: 'extended_6' });
    expect(view.root.findByType('dl').findByType('code').children).toContain(raw);
    expect(post).toHaveBeenCalledTimes(1);
    get.mockResolvedValueOnce({ data: [active, ipv6] });
    const apply = card().findAllByType('button').find(b =>
      b.findAllByType('span').some(span => span.children.includes('ip_database.apply')))!;
    expect(apply.props.disabled).toBe(false);
    await act(async () => apply.props.onClick());
    expect(post.mock.calls[1][2]?.params).toEqual({ family: 'ipv4', revision: 'v2', source: 'custom', format: 'extended_6' });
    expect(card().props.status.active.id).toBe(custom.id);
    expect(view.root.findAllByType(DatabaseCard)[1].props.status.source).toBe('official');
    expect(view.root.findAllByType(Select)[0].props.value).toBe('custom');
    expect(view.root.findAllByType('dl')).toHaveLength(0);
  });

  it('uses the selected family and sends identical mapping for a preview and a switch', async () => {
    const full = { ...custom, sample: '中国||山东省|济南市|历下区|泉城路街道|117|36|联通', format: 'mapped' };
    get.mockResolvedValueOnce({ data: [{ ...staged, custom: full }, ipv6] });
    await upload();
    const card = () => view.root.findAllByType(DatabaseCard)[0];
    const input = view.root.findAllByType('input')[0];
    const lookup = async (ip: string) => {
      get.mockResolvedValueOnce({ data: { ip, family: 'ipv4', source: 'custom', raw: full.sample } });
      await act(async () => input.props.onChange({ target: { value: ip } }));
      await act(async () => view.root.findByType('form').props.onSubmit({ preventDefault: vi.fn() }));
    };
    await act(async () => card().findAllByType(Select).find(el => el.props.id === 'ipv4-isp')!.props.onChange('9'));
    await lookup('2001:db8::1');
    expect(get.mock.calls[2][1]?.params).toMatchObject({ family: 'ipv6', target: 'official', revision: 'v6' });
    await lookup('::ffff:8.8.8.8');
    const params = { family: 'ipv4', revision: 'v2', format: 'mapped', mapping: '{"isp":9}' };
    expect(get.mock.calls[3][1]?.params).toMatchObject({ ...params, target: 'candidate' });
    const applied = { ...full, mapping: { isp: 9 } };
    get.mockResolvedValueOnce({ data: [{ ...active, custom: applied, active: applied }, ipv6] });
    const apply = card().findAllByType('button').find(b =>
      b.findAllByType('span').some(span => span.children.includes('ip_database.apply')))!;
    await act(async () => apply.props.onClick());
    expect(post.mock.calls[1][2]?.params).toEqual({ ...params, source: 'custom' });
    await act(async () => card().findAllByType(Select).find(el => el.props.id === 'ipv4-city')!.props.onChange('4'));
    const target = view.root.findAllByType(Select)[0];
    expect(target.props.value).toBe('candidate');
    await act(async () => target.props.onChange('custom'));
    await lookup('8.8.8.8');
    expect(get.mock.calls[5][1]?.params).toEqual({ ip: '8.8.8.8', family: 'ipv4', revision: 'v3', target: 'custom' });
  });

  it('drops a draft when the other family was replaced during an upload', async () => {
    get.mockResolvedValueOnce({ data: [staged, ipv6] });
    await upload();
    const card = () => view.root.findAllByType(DatabaseCard)[0];
    await act(async () => card().findAllByType(Select)[1].props.onChange('mapped'));
    expect(card().props.draft.mapping.isp).toBe(6);
    const replaced = { ...staged, revision: 'v3', custom: { ...custom, id: 'file2', format: 'mapped', sample: '中国|联通' } };
    get.mockResolvedValueOnce({ data: [replaced, { ...staged, family: 'ipv6' }] });
    const input = view.root.findAllByType('input').filter(el => el.props.type === 'file')[1];
    await act(async () => input.props.onChange({ target: { files: [{ name: 'v6.xdb', size: 1024 }] } }));
    expect(card().props.draft.source).toBe('official');
    expect(card().props.draft.mapping).toBeUndefined();
  });

  it('keeps the current database when an upload is too large or stale', async () => {
    await upload(512 * 1024 * 1024 + 1);
    expect(post).not.toHaveBeenCalled();
    expect(view.root.findByProps({ role: 'alert' }).children).toContain('ip_database.error_too_large');
    post.mockRejectedValueOnce({ response: { data: { code: 'changed' } } });
    await upload();
    expect(view.root.findByProps({ role: 'alert' }).children).toContain('ip_database.error_changed');
    expect(view.root.findAllByType(DatabaseCard)[0].props.status.source).toBe('official');
  });
});
