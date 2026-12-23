import { act, create, type ReactTestRenderer } from 'react-test-renderer';
import { renderToStaticMarkup } from 'react-dom/server';
import type { TFunction } from 'i18next';
import { describe, expect, it, vi } from 'vitest';
import { MonitoringFiltersPanel } from './MonitoringFiltersPanel';

const t = ((key: string) => key) as TFunction;

describe('MonitoringFiltersPanel', () => {
  const panel = (
    mode: 'full' | 'masked',
    selectedClientIp?: string,
    onClientIpChange: (value: string | undefined) => void = () => {}
  ) => (
    <MonitoringFiltersPanel
      timeRange="today"
      autoRefreshMs="30000"
      selectedAccount="all"
      selectedProvider="all"
      selectedModel="all"
      selectedChannel="all"
      selectedApiKeyHash="all"
      selectedClientIp={selectedClientIp}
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
      onClientIpChange={onClientIpChange}
      onStatusChange={() => {}}
      onSearchChange={() => {}}
      onClearFilters={() => {}}
    />
  );

  const renderPanel = (mode: 'full' | 'masked', selectedClientIp?: string) =>
    renderToStaticMarkup(panel(mode, selectedClientIp));

  it('shows the client IP between API key and status and preserves a drilldown selection', () => {
    const markup = renderPanel('full', '203.0.113.8');
    const index = markup.indexOf('aria-label="monitoring.client_ip"');
    expect(index).toBeGreaterThan(markup.indexOf('aria-label="monitoring.filter_api_key"'));
    expect(index).toBeLessThan(markup.indexOf('aria-label="monitoring.filter_status"'));
    expect(markup).toContain('value="203.0.113.8"');
    expect(markup).toMatch(/<input [^>]*aria-label="monitoring.client_ip"/);
    expect(renderPanel('full')).toContain('monitoring.filter_client_ip_placeholder');
    expect(renderPanel('full', '')).toContain('monitoring.filter_unknown_client_ip');
  });

  it('keeps an active IP private in masked mode', () => {
    const markup = renderPanel('masked', '203.0.113.1');
    expect(markup).toContain('monitoring.filter_ip_applied');
    expect(markup).toContain('monitoring.clear_client_ip');
    expect(markup).not.toContain('203.0.113.1');
  });

  it('applies a trimmed IP on commit and never passes the active address to a masked input', () => {
    const change = vi.fn();
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    let renderer!: ReactTestRenderer;
    const input = () => renderer.root.findByProps({ 'aria-label': 'monitoring.client_ip' });
    try {
      act(() => { renderer = create(panel('full', undefined, change)); });
      const field = input();
      const target = {
        value: ' 2001:db8::1 ',
        blur: () => field.props.onBlur({ currentTarget: target }),
      };
      const keyDown = (key: string) =>
        field.props.onKeyDown({ key, nativeEvent: {}, currentTarget: target, preventDefault: vi.fn() });

      keyDown('1');
      expect(change).not.toHaveBeenCalled();
      keyDown('Enter');
      expect(change).toHaveBeenCalledExactlyOnceWith('2001:db8::1');

      act(() => renderer.update(panel('full', '2001:db8::1', change)));
      input().props.onBlur({ currentTarget: { value: '  ' } });
      expect(change).toHaveBeenLastCalledWith(undefined);
      input().props.onBlur({ currentTarget: { value: 'monitoring.filter_unknown_client_ip' } });
      expect(change).toHaveBeenLastCalledWith('');

      act(() => renderer.update(panel('masked', '2001:db8::1', change)));
      expect(input().props.readOnly).toBe(true);
      expect(input().props.defaultValue).toBe('monitoring.filter_ip_applied');
      renderer.root.findByProps({ 'aria-label': 'monitoring.clear_client_ip' }).props.onClick();
      expect(change).toHaveBeenLastCalledWith(undefined);
    } finally {
      act(() => renderer?.unmount());
      vi.unstubAllGlobals();
    }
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
