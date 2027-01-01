import { act, create, type ReactTestRenderer } from 'react-test-renderer';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import { Input } from '@/components/ui/Input';
import { PaginationControls } from '@/features/monitoring/components/MonitoringShared';
import { monitoringAnalyticsApi } from '@/services/api/usageService';
import type { UseUsageAnalyticsReturn } from '../hooks/useUsageAnalytics';
import { buildUsageAnalyticsInclude } from '../model/filters';
import { buildMonitoringDetailUrl } from '../model/drilldown';
import { ClientIPTab } from './ClientIPTab';

vi.mock('@/hooks/usePanelFeatureAvailability', () => ({
  usePanelFeatureAvailability: () => ({ managerServiceBase: '/console' }),
}));
vi.mock('@/stores', () => ({ useAuthStore: () => 'panel-key' }));
vi.mock('react-i18next', async importOriginal => ({
  ...await importOriginal<typeof import('react-i18next')>(),
  useTranslation: () => ({ t: (key: string) => key, i18n: { language: 'en' } }),
}));

it('defers IP lookup, ranks the whole range and only resolves addresses on the visible page', async () => {
  expect(buildUsageAnalyticsInclude('ips', 'hour')).toEqual({
    client_ip_stats: true,
  });
  const lookup = vi.spyOn(monitoringAnalyticsApi, 'getClientIPLocations').mockResolvedValue({});
  const stats = Array.from({ length: 23 }, (_, i) => ({
    client_ip: '192.0.2.' + (i + 1), cost: i, calls: 1, total_tokens: 3, success_rate: 1,
  }));
  const usage = {
    filters: {}, bounds: { fromMs: 1, toMs: 2 }, clientIPStats: stats,
  } as unknown as UseUsageAnalyticsReturn;
  const ranked = stats.map(row => row.client_ip).reverse();
  let view!: ReactTestRenderer;
  try {
    await act(async () => {
      view = create(<MemoryRouter><ClientIPTab usage={usage} /></MemoryRouter>);
    });
    const pager = () => view.root.findByType(PaginationControls).props;
    expect(pager()).toMatchObject({ count: 23, pageSize: 10, totalPages: 3 });
    expect(lookup.mock.calls[0][2]).toEqual(ranked.slice(0, 10));
    await act(async () => pager().onPageChange(3));
    expect(lookup.mock.calls[0][3].aborted).toBe(true);
    expect(lookup.mock.calls[1][2]).toEqual(ranked.slice(20));
    await act(async () => view.root.findByType(Input).props.onChange({ target: { value: '2.23' } }));
    expect(pager().currentPage).toBe(1);
    expect(lookup.mock.calls[2][2]).toEqual(['192.0.2.23']);
    expect(view.root.findByType('a').props.href).toContain('client_ip=192.0.2.23');
    expect(buildMonitoringDetailUrl(null, { clientIp: '' })).toContain('client_ip=');
    expect(lookup).toHaveBeenCalledTimes(3);
  } finally {
    act(() => view?.unmount());
    lookup.mockRestore();
  }
});
