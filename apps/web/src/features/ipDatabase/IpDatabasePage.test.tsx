import { act, create, type ReactTestRenderer } from 'react-test-renderer';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import axios from 'axios';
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
    expect(view.root.findByType('dl').findByType('code').children[0]).toContain('历下区|泉城路街道');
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
    expect(view.root.findByType('dl').findByType('code').children[0].toString().split('|')).toHaveLength(10);
    const column = (role: string) => cards()[0].findAllByType(Select).find(el => el.props.id === 'ipv4-' + role)!;
    expect(column('region')).toBeUndefined();
    const mapping = { country: 1, isp: 5, longitude: 6, latitude: 7, asn: 8, alpha2_code: 9, currency: 10 };
    for (const [role, index] of Object.entries(mapping)) {
      await act(async () => column(role).props.onChange(String(index)));
    }
    expect(column('isp').props.options.map((o: { value: string }) => o.value)).not.toContain('1');
    await act(async () => column('format').props.onChange('mapped'));
    expect(column('isp').props.value).toBe('5');
    await query();
    const values = view.root.findAllByType('dd').map(el => el.children[0]);
    expect(values.slice(1, 8)).toEqual(['中国', '电信', 'CN', 'AS4134', 'CNY', '113.88311', '22.55371']);
    await click('apply');
    expect(cards()[0].props.status.active.name).toBe(file.name);
    expect(cards()[0].props.status.active.mapping).toEqual(mapping);
    await query();
    expect(view.root.findAllByType('dd').map(el => el.children[0]).slice(1, 8)).toEqual(values.slice(1, 8));
    expect(target().props.value).toBe('custom');
    await act(async () => cards()[0].findAllByType(Select)[0].props.onChange('official'));
    await click('apply');
    expect(cards()[0].props.status.source).toBe('official');
    const update = (index: number) => view.root.findByType('fieldset').findAllByType('button')[index];
    await act(async () => update(0).props.onClick());
    await act(async () => update(1).props.onClick());
    expect(cards()[0].props.status.official.size).toBe(11 * 1024 * 1024);
    expect(cards()[0].props.status.active).toStrictEqual(cards()[0].props.status.official);
    await act(async () => view.root.findAllByType('input')[0].props.onChange({ target: { value: '2001:db8::1' } }));
    await query();
    expect(view.root.findByType('dl').findByType('code').children[0]).toContain('中国联通|CN');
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
      'ipv4-isp', 'ipv4-asn', 'ipv4-as_org', 'ipv4-currency', 'ipv4-longitude', 'ipv4-latitude',
    ]);
    expect(fields.find(el => el.props.id === 'ipv4-as_org')?.props.value).toBe('7');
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
      get.mockResolvedValueOnce({ data: { ip, family: 'ipv4', source: 'custom' } });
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
