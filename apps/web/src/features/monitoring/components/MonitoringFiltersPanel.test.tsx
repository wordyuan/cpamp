import { renderToStaticMarkup } from 'react-dom/server';
import type { TFunction } from 'i18next';
import { describe, expect, it } from 'vitest';
import { MonitoringFiltersPanel } from './MonitoringFiltersPanel';

const t = ((key: string) => key) as TFunction;

describe('MonitoringFiltersPanel', () => {
  const renderPanel = (mode: 'full' | 'masked', selectedClientIp?: string) =>
    renderToStaticMarkup(
      <MonitoringFiltersPanel
        timeRange="today"
        autoRefreshMs="30000"
        selectedAccount="all"
        selectedProvider="all"
        selectedModel="all"
        selectedChannel="all"
        selectedApiKeyHash="all"
        selectedClientIp={selectedClientIp}
        clientIps={['203.0.113.1', '2001:db8::1']}
        accountDisplayMode={mode}
        selectedStatus="all"
        searchInput=""
        accountOptions={[]}
        providerOptions={[]}
        modelOptions={[]}
        channelOptions={[]}
        apiKeyOptions={[]}
        statusOptions={[]}
        combinedError={null}
        usageStatisticsEnabled
        overallLoading={false}
        t={t}
        onTimeRangeChange={() => {}}
        onAutoRefreshChange={() => {}}
        onRefreshAll={() => {}}
        onAccountFilterChange={() => {}}
        onProviderChange={() => {}}
        onModelChange={() => {}}
        onChannelChange={() => {}}
        onApiKeyChange={() => {}}
        onClientIpChange={() => {}}
        onStatusChange={() => {}}
        onSearchChange={() => {}}
        onClearFilters={() => {}}
      />
    );

  it('shows the client IP between API key and status and preserves a drilldown selection', () => {
    const markup = renderPanel('full', '203.0.113.8');
    const index = markup.indexOf('aria-label="monitoring.client_ip"');
    expect(index).toBeGreaterThan(markup.indexOf('aria-label="monitoring.filter_api_key"'));
    expect(index).toBeLessThan(markup.indexOf('aria-label="monitoring.filter_status"'));
    expect(markup).toContain('>203.0.113.8<');
    expect(renderPanel('full')).toContain('monitoring.filter_all_client_ips');
    expect(renderPanel('full', '')).toContain('monitoring.filter_unknown_client_ip');
  });

  it('keeps an active IP private in masked mode', () => {
    const markup = renderPanel('masked', '203.0.113.1');
    expect(markup).toContain('monitoring.filter_ip_applied');
    expect(markup).not.toContain('203.0.113.1');
  });

  it('places yesterday after today in the Request Monitoring presets', () => {
    const markup = renderPanel('full');
    const rangeLabels = [
      'monitoring.range_today',
      'monitoring.range_yesterday',
      'monitoring.range_7d',
      'monitoring.range_14d',
      'monitoring.range_30d',
      'monitoring.range_all',
      'monitoring.range_custom',
    ];
    const labelPositions = rangeLabels.map((label) => markup.indexOf(`>${label}<`));

    expect(labelPositions.every((position) => position >= 0)).toBe(true);
    expect(labelPositions).toEqual([...labelPositions].sort((left, right) => left - right));
  });
});
