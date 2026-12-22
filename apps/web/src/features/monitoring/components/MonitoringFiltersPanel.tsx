import { useMemo } from 'react';
import type { TFunction } from 'i18next';
import { Input } from '@/components/ui/Input';
import { Select, type SelectOption } from '@/components/ui/Select';
import { IconRefreshCw, IconSearch, IconSlidersHorizontal, IconTimer } from '@/components/ui/icons';
import { MonitoringPanel } from '@/features/monitoring/components/MonitoringPanel';
import type { AccountDisplayMode } from '@/features/monitoring/accountOverviewState';
import { useClientIpOptions, type ClientIpScope } from '../hooks/useClientIpOptions';
import type { MonitoringTimeRange } from '@/features/monitoring/hooks/useMonitoringData';
import styles from '../MonitoringCenterPage.module.scss';

type MonitoringFiltersPanelProps = {
  timeRange: MonitoringTimeRange;
  autoRefreshMs: string;
  selectedAccount: string;
  selectedProvider: string;
  selectedModel: string;
  selectedChannel: string;
  selectedApiKeyHash: string;
  selectedClientIp?: string;
  clientIpScope: ClientIpScope | null;
  accountDisplayMode: AccountDisplayMode;
  selectedStatus: string;
  searchInput: string;
  accountOptions: ReadonlyArray<SelectOption>;
  providerOptions: ReadonlyArray<SelectOption>;
  modelOptions: ReadonlyArray<SelectOption>;
  channelOptions: ReadonlyArray<SelectOption>;
  apiKeyOptions: ReadonlyArray<SelectOption>;
  statusOptions: ReadonlyArray<SelectOption>;
  combinedError: string | null;
  usageStatisticsEnabled: boolean;
  overallLoading: boolean;
  t: TFunction;
  onTimeRangeChange: (value: MonitoringTimeRange) => void;
  onAutoRefreshChange: (value: string) => void;
  onRefreshAll: () => void | Promise<void>;
  onAccountFilterChange: (value: string) => void;
  onProviderChange: (value: string) => void;
  onModelChange: (value: string) => void;
  onChannelChange: (value: string) => void;
  onApiKeyChange: (value: string) => void;
  onClientIpChange: (value: string | undefined) => void;
  onStatusChange: (value: string) => void;
  onSearchChange: (value: string) => void;
  onClearFilters: () => void;
};

const TIME_RANGE_OPTIONS: Array<{ value: MonitoringTimeRange; labelKey: string }> = [
  { value: 'today', labelKey: 'monitoring.range_today' },
  { value: 'yesterday', labelKey: 'monitoring.range_yesterday' },
  { value: '7d', labelKey: 'monitoring.range_7d' },
  { value: '14d', labelKey: 'monitoring.range_14d' },
  { value: '30d', labelKey: 'monitoring.range_30d' },
  { value: 'all', labelKey: 'monitoring.range_all' },
  { value: 'custom', labelKey: 'monitoring.range_custom' },
];

const AUTO_REFRESH_OPTIONS = [
  { value: '0', labelKey: 'monitoring.auto_refresh_off' },
  { value: '5000', labelKey: 'monitoring.auto_refresh_5s' },
  { value: '10000', labelKey: 'monitoring.auto_refresh_10s' },
  { value: '30000', labelKey: 'monitoring.auto_refresh_30s' },
  { value: '60000', labelKey: 'monitoring.auto_refresh_60s' },
  { value: '300000', labelKey: 'monitoring.auto_refresh_5m' },
];

const shortLabel = (t: TFunction, shortKey: string, fallbackKey: string) => {
  const fallback = t(fallbackKey);
  const label = t(shortKey, { defaultValue: fallback });
  return label === shortKey ? fallback : label;
};

export function MonitoringFiltersPanel({
  timeRange,
  autoRefreshMs,
  selectedAccount,
  selectedProvider,
  selectedModel,
  selectedChannel,
  selectedApiKeyHash,
  selectedClientIp,
  clientIpScope,
  accountDisplayMode,
  selectedStatus,
  searchInput,
  accountOptions,
  providerOptions,
  modelOptions,
  channelOptions,
  apiKeyOptions,
  statusOptions,
  combinedError,
  usageStatisticsEnabled,
  overallLoading,
  t,
  onTimeRangeChange,
  onAutoRefreshChange,
  onRefreshAll,
  onAccountFilterChange,
  onProviderChange,
  onModelChange,
  onChannelChange,
  onApiKeyChange,
  onClientIpChange,
  onStatusChange,
  onSearchChange,
  onClearFilters,
}: MonitoringFiltersPanelProps) {
  // 脱敏时不向下拉框传递地址，仍允许清除筛选或单独查看未记录 IP 的请求。
  const showIps = accountDisplayMode === 'full';
  const ipSearch = useClientIpOptions(clientIpScope);
  const clientIps = ipSearch.items;
  const clientIpOptions = useMemo(() => {
    const options: SelectOption[] = [
      {
        value: 'all',
        label: t(showIps ? 'monitoring.filter_all_client_ips' : 'monitoring.filter_ips_masked'),
      },
      { value: '', label: t('monitoring.filter_unknown_client_ip') },
    ];
    if (showIps) {
      // 固定当前选项，避免异步返回时高亮位置跳到其他地址。
      if (selectedClientIp) options.push({ value: selectedClientIp, label: selectedClientIp });
      for (const ip of clientIps) {
        if (ip !== selectedClientIp) options.push({ value: ip, label: ip });
      }
    } else if (selectedClientIp) {
      options.push({ value: 'masked', label: t('monitoring.filter_ip_applied') });
    }
    return options;
  }, [clientIps, selectedClientIp, showIps, t]);

  const autoRefreshLabel = shortLabel(
    t,
    'monitoring.auto_refresh_short',
    'monitoring.auto_refresh'
  );
  const clearFiltersLabel = shortLabel(
    t,
    'monitoring.clear_filters_short',
    'monitoring.clear_filters'
  );

  return (
    <MonitoringPanel className={styles.toolbarPanel}>
      <div className={styles.controlBar}>
        <div className={styles.segmentedControl}>
          {TIME_RANGE_OPTIONS.map((option) => (
            <button
              key={option.value}
              type="button"
              className={`${styles.segmentButton} ${timeRange === option.value ? styles.segmentButtonActive : ''}`}
              onClick={() => onTimeRangeChange(option.value)}
            >
              {t(option.labelKey)}
            </button>
          ))}
        </div>

        <div className={styles.filterSearchInputWrap}>
          <Input
            value={searchInput}
            onChange={(event) => onSearchChange(event.target.value)}
            placeholder={t('monitoring.search_placeholder')}
            className={styles.filterSearchInput}
            rightElement={<IconSearch size={16} />}
            aria-label={t('monitoring.search_placeholder')}
          />
        </div>

        <div className={styles.refreshControls}>
          <div className={styles.autoRefreshField}>
            <span className={styles.autoRefreshLabel} title={t('monitoring.auto_refresh')}>
              <IconTimer size={16} />
              {autoRefreshLabel}
            </span>
            <Select
              className={styles.autoRefreshSelect}
              triggerClassName={styles.autoRefreshSelectTrigger}
              value={autoRefreshMs}
              options={AUTO_REFRESH_OPTIONS.map((option) => ({
                value: option.value,
                label: t(option.labelKey),
              }))}
              onChange={onAutoRefreshChange}
              ariaLabel={t('monitoring.auto_refresh')}
              fullWidth={false}
            />
          </div>

          <button
            type="button"
            className={styles.refreshButton}
            onClick={() => void onRefreshAll()}
            disabled={overallLoading}
          >
            <IconRefreshCw
              size={16}
              className={overallLoading ? styles.refreshIconSpinning : styles.refreshIcon}
            />
            <span className={styles.refreshButtonLabel}>{t('usage_stats.refresh')}</span>
          </button>

          <button
            type="button"
            className={styles.clearButton}
            onClick={onClearFilters}
            title={t('monitoring.clear_filters')}
            aria-label={t('monitoring.clear_filters')}
          >
            <IconSlidersHorizontal size={16} />
            <span>{clearFiltersLabel}</span>
          </button>
        </div>
      </div>

      <div className={styles.filterBar}>
        <div className={styles.filterGrid}>
          <div className={styles.filterAccountStack}>
            <Select
              value={selectedAccount}
              options={accountOptions}
              onChange={onAccountFilterChange}
              ariaLabel={t('monitoring.filter_account')}
              triggerClassName={styles.filterSelectTrigger}
            />
          </div>
          <Select
            value={selectedProvider}
            options={providerOptions}
            onChange={onProviderChange}
            ariaLabel={t('monitoring.filter_provider')}
            triggerClassName={styles.filterSelectTrigger}
          />
          <Select
            value={selectedModel}
            options={modelOptions}
            onChange={onModelChange}
            ariaLabel={t('monitoring.filter_model')}
            triggerClassName={styles.filterSelectTrigger}
          />
          <Select
            value={selectedChannel}
            options={channelOptions}
            onChange={onChannelChange}
            ariaLabel={t('monitoring.filter_channel')}
            triggerClassName={styles.filterSelectTrigger}
          />
          <Select
            value={selectedApiKeyHash}
            options={apiKeyOptions}
            onChange={onApiKeyChange}
            ariaLabel={t('monitoring.filter_api_key')}
            triggerClassName={styles.filterSelectTrigger}
          />
          <Select
            key={accountDisplayMode}
            value={!showIps && selectedClientIp ? 'masked' : selectedClientIp ?? 'all'}
            options={clientIpOptions}
            onChange={(value) => {
              if (value !== 'masked') onClientIpChange(value === 'all' ? undefined : value);
            }}
            search={
              showIps
                ? {
                    placeholder: t('usage_analytics.client_ip_keyword_placeholder'),
                    emptyLabel: t('monitoring.filter_no_matching_ips'),
                    onQueryChange: ipSearch.onQueryChange,
                    onLoadMore: ipSearch.onLoadMore,
                    loadingLabel: ipSearch.loading ? t('common.loading') : undefined,
                    retry: ipSearch.retry
                      ? { label: t('common.retry'), onClick: ipSearch.retry }
                      : undefined,
                  }
                : undefined
            }
            ariaLabel={t('monitoring.client_ip')}
            triggerClassName={styles.filterSelectTrigger}
          />
          <Select
            value={selectedStatus}
            options={statusOptions}
            onChange={onStatusChange}
            ariaLabel={t('monitoring.filter_status')}
            triggerClassName={styles.filterSelectTrigger}
          />
        </div>
      </div>

      {combinedError ? <div className={styles.errorBox}>{combinedError}</div> : null}
      {!usageStatisticsEnabled ? (
        <div className={styles.callout}>
          <strong>{t('monitoring.usage_disabled_title')}</strong>
          <span>{t('monitoring.usage_disabled_body')}</span>
        </div>
      ) : null}
    </MonitoringPanel>
  );
}
