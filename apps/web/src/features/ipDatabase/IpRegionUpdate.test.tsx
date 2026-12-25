import { act, create, type ReactTestRenderer } from 'react-test-renderer';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setDemoMode } from '@/features/demo/demoMode';
import { IpRegionUpdate } from './IpRegionUpdate';

const mocks = vi.hoisted(() => ({
  checkIpRegion: vi.fn(),
  updateIpRegion: vi.fn(),
  refresh: vi.fn(),
}));
vi.mock('@/services/api/usageService', () => ({ monitoringAnalyticsApi: mocks }));
vi.mock('@/stores', () => ({ useAuthStore: () => 'test-key' }));
vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string, args?: { family: string; size: string }) =>
      args ? [key, args.family, args.size].join(' ') : key,
  }),
}));

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
const plan = { version: 'v4-v6', bytes: 1048576, ipv4: true, ipv6: false };
let view: ReactTestRenderer;
const render = (refreshing = false) => (
  <IpRegionUpdate base="http://manager" onUpdated={mocks.refresh} refreshing={refreshing} />
);
const click = async (index = 0) => {
  await act(async () => {
    await view.root.findAllByType('button')[index].props.onClick();
  });
};
const text = () => view.root.findByProps({ role: 'status' }).children.join('');

describe('IP database updates', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    act(() => {
      view = create(render());
    });
  });
  afterEach(() => {
    act(() => view.unmount());
    setDemoMode(false);
  });

  it('shows a simulated update in demo mode without calling the manager', async () => {
    setDemoMode(true);
    act(() => view.update(render()));
    const labels = view.root.findAllByType('span').map((node) => node.children[0]);
    expect(labels).toContain('usage_analytics.ip_region_demo');
    await click();
    expect(text()).toContain('IPv4 11.0');
    await click(1);
    expect(text()).toContain('ip_region_demo_updated');
    await click();
    expect(text()).toContain('ip_region_current');
    expect(view.root.findAllByType('button')).toHaveLength(1);
    expect(mocks.checkIpRegion).not.toHaveBeenCalled();
    expect(mocks.updateIpRegion).not.toHaveBeenCalled();
    expect(mocks.refresh).toHaveBeenCalledTimes(1);
  });

  it('only checks on demand and skips installation for unchanged files', async () => {
    expect(mocks.checkIpRegion).not.toHaveBeenCalled();
    mocks.checkIpRegion.mockResolvedValue({ ...plan, bytes: 0, ipv4: false });
    await click();
    expect(text()).toContain('ip_region_current');
    expect(view.root.findAllByType('button')).toHaveLength(1);
    expect(mocks.updateIpRegion).not.toHaveBeenCalled();
  });

  it('confirms the checked version and refreshes once open analytics requests finish', async () => {
    mocks.checkIpRegion.mockResolvedValue(plan);
    mocks.updateIpRegion.mockResolvedValue({ updated: true });
    act(() => view.update(render(true)));
    await click();
    expect(text()).toContain('IPv4 1.0');
    expect(mocks.updateIpRegion).not.toHaveBeenCalled();
    await click(1);
    expect(mocks.updateIpRegion).toHaveBeenCalledWith(
      'http://manager', 'test-key', plan.version, expect.any(AbortSignal)
    );
    expect(text()).toContain('ip_region_updated');
    expect(mocks.refresh).not.toHaveBeenCalled();
    act(() => view.update(render()));
    expect(mocks.refresh).toHaveBeenCalledTimes(1);
    expect(view.root.findAllByType('button')).toHaveLength(1);
  });

  it('keeps failed checks and rejected installations distinct from success', async () => {
    mocks.checkIpRegion.mockRejectedValueOnce(new Error('offline')).mockResolvedValue(plan);
    await click();
    expect(text()).toContain('ip_region_check_error');
    await click();
    mocks.updateIpRegion.mockRejectedValue({
      isAxiosError: true, response: { data: { code: 'changed' } },
    });
    await click(1);
    expect(text()).toContain('ip_region_changed');
    expect(view.root.findAllByType('button')).toHaveLength(1);
    expect(mocks.refresh).not.toHaveBeenCalled();
  });
});
