import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { IpLocation } from '@/components/common/IpLocation';
import { Input } from '@/components/ui/Input';
import { PaginationControls } from '@/features/monitoring/components/MonitoringShared';
import { buildPaginationState } from '@/features/monitoring/model/monitoringCenterPageModel';
import { usePanelFeatureAvailability } from '@/hooks/usePanelFeatureAvailability';
import { monitoringAnalyticsApi, type ClientIPLocation } from '@/services/api/usageService';
import { useAuthStore } from '@/stores';
import type { UseUsageAnalyticsReturn } from '../hooks/useUsageAnalytics';
import { applyCredentialDrillFilters, buildMonitoringDetailUrl, canDrillToMonitoring } from '../model/drilldown';
import styles from '../UsageAnalyticsPage.module.scss';

// 先对完整结果排序和搜索，再按稳定的页内地址列表查询归属地。
export function ClientIPTab({ usage }: { usage: UseUsageAnalyticsReturn }) {
  const { t, i18n } = useTranslation();
  const { managerServiceBase } = usePanelFeatureAvailability();
  const key = useAuthStore(state => state.managementKey);
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [retry, setRetry] = useState(0);
  const [locations, setLocations] = useState<Record<string, ClientIPLocation>>({});
  const [failed, setFailed] = useState(false);
  const rows = useMemo(() => {
    const keyword = search.trim().toLowerCase();
    return (usage.clientIPStats ?? [])
      .filter(row => row.client_ip.toLowerCase().includes(keyword))
      .sort((a, b) => b.cost - a.cost || b.calls - a.calls || a.client_ip.localeCompare(b.client_ip));
  }, [usage.clientIPStats, search]);
  const pagination = buildPaginationState(rows, page, pageSize);
  const addresses = JSON.stringify(pagination.pageItems.map(row => row.client_ip).filter(Boolean));

  useEffect(() => {
    const ips: string[] = JSON.parse(addresses);
    setLocations({});
    setFailed(false);
    if (!ips.length || !managerServiceBase || !key) return;
    // 快速翻页时取消旧请求，避免迟到的响应覆盖新页。
    const controller = new AbortController();
    const { signal } = controller;
    void monitoringAnalyticsApi.getClientIPLocations(managerServiceBase, key, ips, signal).then(
      result => { if (!signal.aborted) setLocations(result); },
      () => { if (!signal.aborted) setFailed(true); }
    );
    return () => controller.abort();
  }, [addresses, managerServiceBase, key, retry]);

  const { bounds, filters, credentialDisplayContext } = usage;
  const scope = applyCredentialDrillFilters({ ...filters, tab: 'realtime' }, filters.credential, credentialDisplayContext);
  const price = new Intl.NumberFormat(i18n.language, {
    style: 'currency', currency: 'USD', minimumFractionDigits: 2, maximumFractionDigits: 6,
  });
  // 缺少价格时保持与用量分析其他标签相同的不可用语义。
  const cost = (value: number) => usage.pricingUnavailable ? '—' : price.format(value);
  return (
    <section className={styles.chartPanel}>
      <div className={styles.panelHeader}>
        <div>
          <h2>{t('usage_analytics.client_ip_rank_title')}</h2>
          <p>{t('usage_analytics.client_ip_rank_context_total', { total: rows.length })}</p>
        </div>
        <Input
          value={search}
          placeholder={t('usage_analytics.client_ip_keyword_placeholder')}
          aria-label={t('usage_analytics.client_ip_keyword_placeholder')}
          onChange={event => { setSearch(event.target.value); setPage(1); }}
        />
      </div>
      {failed && (
        <div role="alert">
          {t('usage_analytics.client_ip_lookup_failed')}{' '}
          <button type="button" onClick={() => setRetry(value => value + 1)}>{t('common.retry')}</button>
        </div>
      )}
      <div className={styles.tableWrap}>
        <table>
          <thead>
            <tr>
              {['rank', 'client_ip', 'ip_region', 'requests', 'success_rate', 'tokens', 'cost', 'avg_latency', 'model', 'action'].map(col =>
                <th key={col}>{t(`usage_analytics.col_${col}`)}</th>
              )}
            </tr>
          </thead>
          <tbody>
            {pagination.pageItems.map((row, index) => {
              const location = locations[row.client_ip];
              return (
                <tr key={row.client_ip}>
                  <td>{pagination.startItem + index}</td>
                  <td>{row.client_ip || t('usage_analytics.client_ip_unknown')}</td>
                  <td style={{ maxWidth: 260 }}>
                    <IpLocation {...location} asOrg={location?.as_org} displayStyle={location?.style} />
                  </td>
                  <td>{row.calls.toLocaleString()}</td>
                  <td>{(row.success_rate * 100).toFixed(1)}%</td>
                  <td>{row.total_tokens.toLocaleString()}</td>
                  <td>{cost(row.cost)}</td>
                  <td>{row.average_latency_ms == null ? '—' : Math.round(row.average_latency_ms) + ' ms'}</td>
                  <td>
                    <details>
                      <summary>{row.models?.length ?? 0}</summary>
                      {row.models?.map(model => (
                        <div key={model.model}>
                          {model.model} · {model.calls} {t('usage_analytics.col_requests')} · {model.total_tokens.toLocaleString()} tokens · {cost(model.cost)}
                        </div>
                      ))}
                    </details>
                  </td>
                  <td>
                    {bounds && canDrillToMonitoring(scope) && (
                      <Link to={buildMonitoringDetailUrl(
                        { bucketMs: bounds.fromMs, bucketEndMs: bounds.toMs },
                        { ...scope, clientIp: row.client_ip }
                      )}>{t('usage_analytics.view_request_details')}</Link>
                    )}
                  </td>
                </tr>
              );
            })}
            {!rows.length && (
              <tr><td colSpan={10}>{t(usage.loading ? 'common.loading' : 'usage_analytics.empty_title')}</td></tr>
            )}
          </tbody>
        </table>
      </div>
      <PaginationControls
        {...pagination}
        count={rows.length}
        pageSize={pageSize}
        pageSizeOptions={[10, 20, 50]}
        onPageChange={setPage}
        onPageSizeChange={size => { setPageSize(size); setPage(1); }}
        t={t}
      />
    </section>
  );
}
