import { useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useMonitoringAnalytics } from '@/features/monitoring/hooks/useMonitoringAnalytics';
import { useUsageData } from '@/features/monitoring/hooks/useUsageData';
import { buildApiKeyDisplayMap } from '@/features/monitoring/model/apiKeys';
import { buildMonitoringAuthMetaMap } from '@/features/monitoring/model/authMeta';
import { readString } from '@/features/monitoring/model/base';
import { buildPaginationState } from '@/features/monitoring/model/monitoringCenterPageModel';
import type { MonitoringChannelMeta } from '@/features/monitoring/model/types';
import { loadMonitoringMetaPayload } from '@/features/monitoring/services/monitoringMetaService';
import { monitoringAnalyticsApi, type ClientIPLocation } from '@/services/api/usageService';
import { useAuthStore, useConfigStore } from '@/stores';
import type { AuthFileItem } from '@/types/authFile';
import type { CredentialInfo } from '@/types/sourceInfo';
import { buildSourceInfoMap } from '@/utils/sourceResolver';
import { normalizeAuthIndex } from '@/utils/usage';
import {
  adaptUsageAnalyticsData,
  analyzeUsageBucket,
  buildApiKeyTrendSeries,
  buildSelectedApiKeyTrendSeries,
  buildSelectedCredentialTrendSeries,
  buildCredentialQuotaRows,
  buildEntityTrendSeries,
  buildKeyAnomalies,
  buildUsageInsights,
  buildUsageHeatmap,
  buildUsageHeatmapCellDetail,
  buildUsageHeatmapCellDateOptions,
  buildUsageHeatmapHighlights,
  buildUsageHeatmapRangeContext,
  buildUsageMatrix,
  buildUsageSummaryDelta,
  buildUsageCredentialTimeline,
  buildUsageApiKeyTimeline,
  buildUsageAnalyticsFilters,
  buildUsageAnalyticsFilterSelectorsInclude,
  buildUsageAnalyticsInclude,
  buildUsageTimeline,
  getSelectableApiKeyHash,
  getUsagePresentationRangeScopeKey,
  getUsageRangeBounds,
  resolveUsageGranularity,
  USAGE_ANALYTICS_DEFAULT_FILTERS,
  CLIENT_IP_PAGE_SIZES,
  type UsageMatrixDimension,
  type UsageMatrixMetricKey,
  type UsageTrendMetricKey,
  type UsageAnalyticsFiltersState,
  type UsageAnalyticsTab,
  type UsageSelectedFilterKey,
  type UsageAnomalyAnalysis,
  type UsageHeatmapCellSelection,
  type UsageHeatmapDateOption,
  type UsageHeatmapMetricKey,
  type UsageHeatmapScaleMode,
  type UsageTimelinePoint,
  type UsageCredentialDisplayContext,
} from './usageAnalyticsModel';
import {
  buildUsageAnalyticsSearchParams,
  buildUsageAnalyticsUiStateFromSearchParams,
  readUsageAnalyticsUiState,
  writeUsageAnalyticsUiState,
  type UsageAnalyticsUiState,
} from './usageAnalyticsUiState';

const USAGE_SEARCH_DEBOUNCE_MS = 350;
const USAGE_HEATMAP_ALL_DATES_KEY = 'all';
const API_KEY_TREND_SERIES_LIMIT = 4;

type UsageAnalyticsMonitoringMeta = {
  authFiles: AuthFileItem[];
  channels: MonitoringChannelMeta[];
};

const EMPTY_USAGE_ANALYTICS_MONITORING_META: UsageAnalyticsMonitoringMeta = {
  authFiles: [],
  channels: [],
};

const getBrowserTimeZone = () => {
  if (typeof Intl === 'undefined') return 'UTC';
  return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
};

function useDebouncedValue<T>(value: T, delayMs: number): T {
  const [debouncedValue, setDebouncedValue] = useState(value);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedValue(value), delayMs);
    return () => clearTimeout(timer);
  }, [delayMs, value]);

  return debouncedValue;
}

export function useUsageAnalytics() {
  const config = useConfigStore((state) => state.config);
  const { apiKeyAliases, loadApiKeyAliases } = useUsageData({ loadUsageEvents: false });
  const [monitoringMeta, setMonitoringMeta] = useState<UsageAnalyticsMonitoringMeta>(
    EMPTY_USAGE_ANALYTICS_MONITORING_META
  );
  const [monitoringMetaError, setMonitoringMetaError] = useState('');
  const [searchParams, setSearchParams] = useSearchParams();
  const [initialUiState] = useState<UsageAnalyticsUiState>(() =>
    buildUsageAnalyticsUiStateFromSearchParams(searchParams, readUsageAnalyticsUiState())
  );
  const [filters, setFiltersState] = useState<UsageAnalyticsFiltersState>(() => ({
    ...initialUiState.filters,
    apiKeyHash: getSelectableApiKeyHash(initialUiState.filters.apiKeyHash) || 'all',
  }));
  const [activeTabState, setActiveTabState] = useState<UsageAnalyticsTab>(
    () => initialUiState.activeTab
  );
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [selectedBucketMs, setSelectedBucketMs] = useState<number | null>(null);
  const [selectedModelId, setSelectedModelId] = useState('');
  const [selectedApiKeyHash, setSelectedApiKeyHash] = useState('');
  const [selectedCredentialId, setSelectedCredentialId] = useState('');
  const [selectedClientIp, setSelectedClientIp] = useState<string | null>(null);
  const [clientIpKeyword, setClientIpKeyword] = useState('');
  const [clientIPPage, setClientIPPage] = useState(1);
  const [clientIPPageSize, setClientIPPageSize] = useState<number>(CLIENT_IP_PAGE_SIZES[0]);
  const [trendMetric, setTrendMetric] = useState<UsageTrendMetricKey>('requestCount');
  const [matrixDimension, setMatrixDimension] = useState<UsageMatrixDimension>('apiKeyModel');
  const [matrixMetric, setMatrixMetric] = useState<UsageMatrixMetricKey>('requestCount');
  const [heatmapMetric, setHeatmapMetric] = useState<UsageHeatmapMetricKey>('requestCount');
  const [heatmapScaleMode, setHeatmapScaleMode] = useState<UsageHeatmapScaleMode>('absolute');
  const [selectedHeatmapDateKey, setSelectedHeatmapDateKey] = useState(USAGE_HEATMAP_ALL_DATES_KEY);
  const [selectedHeatmapCell, setSelectedHeatmapCell] = useState<UsageHeatmapCellSelection | null>(
    null
  );
  const browserTimeZone = useMemo(() => getBrowserTimeZone(), []);
  const apiKeyDisplayMap = useMemo(
    () => buildApiKeyDisplayMap(config?.apiKeys || [], apiKeyAliases || []),
    [apiKeyAliases, config?.apiKeys]
  );
  const loadMonitoringMeta = useCallback(async () => {
    const payload = await loadMonitoringMetaPayload(config);
    setMonitoringMeta((current) => ({
      authFiles: payload.authFilesLoaded ? payload.authFiles : current.authFiles,
      channels: payload.channelsLoaded ? payload.channels : current.channels,
    }));
    setMonitoringMetaError(payload.error);
  }, [config]);
  useEffect(() => {
    let cancelled = false;
    loadMonitoringMetaPayload(config)
      .then((payload) => {
        if (cancelled) return;
        setMonitoringMeta({
          authFiles: payload.authFiles,
          channels: payload.channels,
        });
        setMonitoringMetaError(payload.error);
      })
      .catch((error) => {
        if (!cancelled) {
          setMonitoringMeta(EMPTY_USAGE_ANALYTICS_MONITORING_META);
          setMonitoringMetaError(error instanceof Error ? error.message : String(error));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [config]);
  const authMetaMap = useMemo(
    () => buildMonitoringAuthMetaMap(monitoringMeta.authFiles),
    [monitoringMeta.authFiles]
  );
  const authFileMap = useMemo(() => {
    const map = new Map<string, CredentialInfo>();
    monitoringMeta.authFiles.forEach((entry) => {
      const authIndex = normalizeAuthIndex(entry['auth_index'] ?? entry.authIndex);
      if (!authIndex) return;
      map.set(authIndex, {
        name:
          readString(entry.label) ||
          readString(entry.name) ||
          readString(entry.email) ||
          readString(entry.account) ||
          authIndex,
        type: readString(entry.provider) || readString(entry.type),
      });
    });
    return map;
  }, [monitoringMeta.authFiles]);
  const sourceInfoMap = useMemo(
    () =>
      buildSourceInfoMap({
        geminiApiKeys: config?.geminiApiKeys || [],
        claudeApiKeys: config?.claudeApiKeys || [],
        codexApiKeys: config?.codexApiKeys || [],
        xaiApiKeys: config?.xaiApiKeys || [],
        metaApiKeys: config?.metaApiKeys || [],
        vertexApiKeys: config?.vertexApiKeys || [],
        openaiCompatibility: config?.openaiCompatibility || [],
      }),
    [config]
  );
  const channelByAuthIndex = useMemo(() => {
    const map = new Map<string, MonitoringChannelMeta>();
    monitoringMeta.channels.forEach((channel) => {
      channel.authIndices.forEach((authIndex) => {
        map.set(authIndex, channel);
      });
    });
    return map;
  }, [monitoringMeta.channels]);
  const credentialDisplayContext = useMemo<UsageCredentialDisplayContext>(
    () => ({
      authMetaMap,
      authFileMap,
      sourceInfoMap,
      channelByAuthIndex,
    }),
    [authFileMap, authMetaMap, channelByAuthIndex, sourceInfoMap]
  );
  const setActiveTab = useCallback((tab: UsageAnalyticsTab) => {
    setActiveTabState(tab);
    writeUsageAnalyticsUiState({ activeTab: tab });
  }, []);
  const debouncedSearchQuery = useDebouncedValue(
    filters.searchQuery.trim(),
    USAGE_SEARCH_DEBOUNCE_MS
  );

  const bounds = useMemo(() => getUsageRangeBounds(filters, nowMs), [filters, nowMs]);
  const presentationRangeScopeKey = getUsagePresentationRangeScopeKey(filters, bounds);
  const heatmapRangeContext = useMemo(
    () => buildUsageHeatmapRangeContext(bounds, 'en-US', browserTimeZone),
    [bounds, browserTimeZone]
  );
  const heatmapDateOptions = useMemo(
    () => buildUsageHeatmapCellDateOptions(heatmapRangeContext, selectedHeatmapCell),
    [heatmapRangeContext, selectedHeatmapCell]
  );
  const selectedHeatmapDate = useMemo<UsageHeatmapDateOption | null>(
    () =>
      selectedHeatmapDateKey === USAGE_HEATMAP_ALL_DATES_KEY
        ? null
        : (heatmapDateOptions.find((option) => option.key === selectedHeatmapDateKey) ?? null),
    [heatmapDateOptions, selectedHeatmapDateKey]
  );
  const activeHeatmapDateKey = selectedHeatmapDate
    ? selectedHeatmapDateKey
    : USAGE_HEATMAP_ALL_DATES_KEY;
  const resolvedGranularity = useMemo(
    () => resolveUsageGranularity(filters, nowMs),
    [filters, nowMs]
  );
  const analyticsFilters = useMemo(
    () =>
      buildUsageAnalyticsFilters({
        ...filters,
        apiKeyHash: getSelectableApiKeyHash(filters.apiKeyHash) || 'all',
      }),
    [filters]
  );

  useEffect(() => {
    const nextState = { activeTab: activeTabState, filters };
    writeUsageAnalyticsUiState(nextState);
    const nextParams = buildUsageAnalyticsSearchParams(nextState);
    if (nextParams.toString() !== searchParams.toString()) {
      setSearchParams(nextParams, { replace: true });
    }
  }, [activeTabState, filters, searchParams, setSearchParams]);
  const drilldownPreview = useMemo(() => {
    if (selectedBucketMs === null) return null;
    return {
      fromMs: selectedBucketMs,
      toMs:
        selectedBucketMs + (resolvedGranularity === 'day' ? 24 * 60 * 60 * 1000 : 60 * 60 * 1000),
      limit: 12,
    };
  }, [resolvedGranularity, selectedBucketMs]);
  const include = useMemo(
    () => buildUsageAnalyticsInclude(activeTabState, resolvedGranularity, drilldownPreview),
    [activeTabState, drilldownPreview, resolvedGranularity]
  );
  const dataScopeKey = useMemo(
    () =>
      JSON.stringify({
        activeTab: activeTabState,
        presentationRangeScopeKey,
        drilldownPreview,
        filters: analyticsFilters,
        granularity: resolvedGranularity,
        searchQuery: debouncedSearchQuery,
      }),
    [
      activeTabState,
      analyticsFilters,
      presentationRangeScopeKey,
      debouncedSearchQuery,
      drilldownPreview,
      resolvedGranularity,
    ]
  );

  const analytics = useMonitoringAnalytics({
    fromMs: bounds?.fromMs,
    toMs: bounds?.toMs,
    nowMs,
    dataScopeKey,
    searchQuery: debouncedSearchQuery,
    filters: analyticsFilters,
    include,
    throttleMs: 0,
  });

  const filterSelectorsInclude = useMemo(() => buildUsageAnalyticsFilterSelectorsInclude(), []);
  const filterSelectorsDataScopeKey = useMemo(
    () =>
      JSON.stringify({
        presentationRangeScopeKey,
        searchQuery: debouncedSearchQuery,
      }),
    [presentationRangeScopeKey, debouncedSearchQuery]
  );
  const filterSelectorsAnalytics = useMonitoringAnalytics({
    fromMs: bounds?.fromMs,
    toMs: bounds?.toMs,
    nowMs,
    dataScopeKey: filterSelectorsDataScopeKey,
    searchQuery: debouncedSearchQuery,
    include: filterSelectorsInclude,
    throttleMs: 0,
  });

  const heatmapDateInclude = useMemo(
    () => ({
      granularity: 'hour' as const,
      heatmap: true,
    }),
    []
  );
  const heatmapDateDataScopeKey = useMemo(
    () =>
      JSON.stringify({
        date: selectedHeatmapDate
          ? {
              fromMs: selectedHeatmapDate.fromMs,
              key: selectedHeatmapDate.key,
              toMs: selectedHeatmapDate.toMs,
            }
          : null,
        filters: analyticsFilters,
        searchQuery: debouncedSearchQuery,
      }),
    [analyticsFilters, debouncedSearchQuery, selectedHeatmapDate]
  );
  const heatmapDateAnalytics = useMonitoringAnalytics({
    fromMs: selectedHeatmapDate?.fromMs,
    toMs: selectedHeatmapDate?.toMs,
    nowMs,
    dataScopeKey: heatmapDateDataScopeKey,
    searchQuery: debouncedSearchQuery,
    filters: analyticsFilters,
    include: heatmapDateInclude,
    throttleMs: 0,
  });

  const analyticsData = analytics.dataStale ? null : analytics.data;
  const filterSelectorsData = filterSelectorsAnalytics.dataStale
    ? null
    : filterSelectorsAnalytics.data;
  const timelineBounds = include.timeline ? bounds : null;
  const adapted = useMemo(
    () =>
      adaptUsageAnalyticsData(
        analyticsData,
        resolvedGranularity,
        filters.apiKeyKeyword,
        apiKeyDisplayMap,
        credentialDisplayContext,
        timelineBounds,
        clientIpKeyword
      ),
    [
      analyticsData,
      apiKeyDisplayMap,
      clientIpKeyword,
      credentialDisplayContext,
      filters.apiKeyKeyword,
      timelineBounds,
      resolvedGranularity,
    ]
  );
  // 先筛选并按费用排序，再让排行、归属地查询和选中明细共用同一页。
  const clientIPPagination = buildPaginationState(
    adapted.clientIPRows,
    clientIPPage,
    clientIPPageSize
  );
  const managementKey = useAuthStore((state) => state.managementKey);
  const visibleIPs =
    analytics.enabled && activeTabState === 'clientIPs' && analyticsData?.client_ip_locations_deferred
      ? clientIPPagination.pageItems.map((row) => row.clientIp).filter((ip): ip is string => !!ip)
      : [];
  const locationDelay = clientIpKeyword.trim() ? 100 : 0;
  const batch = visibleIPs.length ? JSON.stringify(visibleIPs) : '';
  // 同一连接下复用归属地，翻页时只补查当前页缺失或过期的地址。
  const [locationCache, setLocationCache] = useState<{
    base: string;
    key: typeof managementKey;
    entries: Map<string, { value: ClientIPLocation; expires: number }>;
  }>();
  const entries = locationCache?.base === analytics.serviceBase && locationCache.key === managementKey
    ? locationCache.entries : undefined;
  const clientIPLocations = batch && entries
    ? Object.fromEntries(visibleIPs.flatMap(ip => {
        const item = entries.get(ip);
        return item ? [[ip, item.value] as const] : [];
      }))
    : undefined;
  const [locationError, setLocationError] = useState(false);
  const [locationRetry, setLocationRetry] = useState(0);
  useEffect(() => {
    setLocationError(false);
    if (!batch) return;
    const now = Date.now();
    const visible = JSON.parse(batch) as string[];
    const ips = visible.filter(ip => (entries?.get(ip)?.expires ?? 0) <= now);
    if (!ips.length) return;
    const controller = new AbortController();
    const { signal } = controller;
    const timer = setTimeout(async () => {
      try {
        const result = await monitoringAnalyticsApi.getClientIPLocations(
          analytics.serviceBase, managementKey, ips, signal
        );
        if (signal.aborted) return;
        const next = new Map(entries);
        const expires = Date.now() + 60_000;
        for (const ip of ips) {
          next.delete(ip);
          next.set(ip, { value: result[ip], expires });
        }
        for (const ip of next.keys()) {
          if (next.size <= clientIPPageSize * 2) break;
          if (!visible.includes(ip)) next.delete(ip);
        }
        setLocationCache({ base: analytics.serviceBase, key: managementKey, entries: next });
      } catch {
        if (!signal.aborted) setLocationError(true);
      }
    }, locationDelay);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [
    analytics.lastRefreshedAt,
    analytics.serviceBase,
    batch,
    clientIPPageSize,
    entries,
    locationDelay,
    locationRetry,
    managementKey,
  ]);

  const apiKeyTrendRows = useMemo(
    () => adapted.apiKeyRows.filter((row) => Boolean(getSelectableApiKeyHash(row.apiKeyHash))),
    [adapted.apiKeyRows]
  );
  const apiKeyTrendHashes = useMemo(() => {
    if (activeTabState !== 'overview' && activeTabState !== 'trends') return [];
    return Array.from(
      new Set(apiKeyTrendRows.map((row) => getSelectableApiKeyHash(row.apiKeyHash)))
    ).slice(0, API_KEY_TREND_SERIES_LIMIT);
  }, [activeTabState, apiKeyTrendRows]);
  const apiKeyTrendFilters = useMemo(
    () =>
      apiKeyTrendHashes.length > 0
        ? { ...analyticsFilters, api_key_hashes: apiKeyTrendHashes }
        : analyticsFilters,
    [analyticsFilters, apiKeyTrendHashes]
  );
  const apiKeyTrendInclude = useMemo(
    () => ({
      granularity: resolvedGranularity,
      api_key_timeline: true,
    }),
    [resolvedGranularity]
  );
  const apiKeyTrendDataScopeKey = useMemo(
    () =>
      JSON.stringify({
        activeTab: activeTabState,
        apiKeyHashes: apiKeyTrendHashes,
        presentationRangeScopeKey,
        filters: apiKeyTrendFilters,
        granularity: resolvedGranularity,
        searchQuery: debouncedSearchQuery,
      }),
    [
      activeTabState,
      apiKeyTrendFilters,
      apiKeyTrendHashes,
      presentationRangeScopeKey,
      debouncedSearchQuery,
      resolvedGranularity,
    ]
  );
  const apiKeyTrendAnalytics = useMonitoringAnalytics({
    fromMs:
      (activeTabState === 'overview' || activeTabState === 'trends') && apiKeyTrendHashes.length > 0
        ? bounds?.fromMs
        : undefined,
    toMs:
      (activeTabState === 'overview' || activeTabState === 'trends') && apiKeyTrendHashes.length > 0
        ? bounds?.toMs
        : undefined,
    nowMs,
    dataScopeKey: apiKeyTrendDataScopeKey,
    searchQuery: debouncedSearchQuery,
    filters: apiKeyTrendFilters,
    include: apiKeyTrendInclude,
    throttleMs: 0,
  });
  const apiKeyTrendData = apiKeyTrendAnalytics.dataStale ? null : apiKeyTrendAnalytics.data;
  const apiKeyTimeline = useMemo(
    () => buildUsageApiKeyTimeline(apiKeyTrendData?.api_key_timeline ?? [], resolvedGranularity),
    [apiKeyTrendData, resolvedGranularity]
  );
  const hasExactAPIKeyTimeline = Array.isArray(apiKeyTrendData?.api_key_timeline);
  const heatmapDateData = heatmapDateAnalytics.dataStale ? null : heatmapDateAnalytics.data;
  const heatmapDateRows = useMemo(
    () => buildUsageHeatmap(heatmapDateData?.heatmap ?? [], apiKeyDisplayMap),
    [apiKeyDisplayMap, heatmapDateData]
  );
  const heatmapDetailSource = selectedHeatmapDate ? heatmapDateRows : adapted.heatmap;
  const heatmapDateRefreshing = Boolean(
    selectedHeatmapDate &&
    (heatmapDateAnalytics.loading ||
      heatmapDateAnalytics.dataStale ||
      (!heatmapDateAnalytics.data && !heatmapDateAnalytics.error))
  );
  const pricingUnavailable = Boolean(adapted.coverage?.pricing_unavailable);
  const comparisonPricingUnavailable = Boolean(adapted.coverage?.comparison_pricing_unavailable);
  const heatmapDateCoverage = selectedHeatmapDate ? (heatmapDateData?.coverage ?? null) : null;
  const heatmapDetailPricingUnavailable = selectedHeatmapDate
    ? Boolean(heatmapDateCoverage?.pricing_unavailable)
    : pricingUnavailable;
  const summaryDelta = useMemo(
    () =>
      buildUsageSummaryDelta(adapted.summary, adapted.summaryComparison, pricingUnavailable),
    [adapted.summary, adapted.summaryComparison, pricingUnavailable]
  );

  const selectedBucket = useMemo(
    () =>
      selectedBucketMs === null
        ? null
        : (adapted.timeline.find((point) => point.bucketMs === selectedBucketMs) ?? null),
    [adapted.timeline, selectedBucketMs]
  );

  const anomalyAnalysis = useMemo<UsageAnomalyAnalysis | null>(
    () =>
      selectedBucketMs === null ? null : analyzeUsageBucket(adapted.timeline, selectedBucketMs),
    [adapted.timeline, selectedBucketMs]
  );

  const selectedModel =
    adapted.modelRows.find((row) => row.id === selectedModelId) ?? adapted.modelRows[0] ?? null;
  const selectedApiKey =
    adapted.apiKeyRows.find((row) => {
      const apiKeyHash = getSelectableApiKeyHash(row.apiKeyHash);
      return Boolean(apiKeyHash) && apiKeyHash === selectedApiKeyHash;
    }) ??
    adapted.apiKeyRows.find((row) => Boolean(getSelectableApiKeyHash(row.apiKeyHash))) ??
    adapted.apiKeyRows[0] ??
    null;
  const selectedCredential =
    adapted.credentialRows.find((row) => row.id === selectedCredentialId) ??
    adapted.credentialRows[0] ??
    null;
  const selectedClientIP =
    clientIPPagination.pageItems.find((row) => row.clientIp === selectedClientIp) ??
    clientIPPagination.pageItems[0] ??
    null;

  const modelTrendSeries = useMemo(
    () => buildEntityTrendSeries(adapted.modelRows, adapted.timeline, trendMetric, 4),
    [adapted.modelRows, adapted.timeline, trendMetric]
  );
  const apiKeyTrendSeries = useMemo(
    () =>
      hasExactAPIKeyTimeline
        ? buildApiKeyTrendSeries(
            apiKeyTrendRows,
            adapted.timeline,
            apiKeyTimeline,
            trendMetric,
            API_KEY_TREND_SERIES_LIMIT
          )
        : buildEntityTrendSeries(
            apiKeyTrendRows,
            adapted.timeline,
            trendMetric,
            API_KEY_TREND_SERIES_LIMIT,
            adapted.apiKeyRows
          ),
    [
      apiKeyTimeline,
      apiKeyTrendRows,
      adapted.apiKeyRows,
      adapted.timeline,
      hasExactAPIKeyTimeline,
      trendMetric,
    ]
  );
  const selectedApiKeyFilterHash = getSelectableApiKeyHash(selectedApiKey?.apiKeyHash);
  const selectedApiKeyTimelineFilters = useMemo(
    () =>
      selectedApiKeyFilterHash
        ? buildUsageAnalyticsFilters({ ...filters, apiKeyHash: selectedApiKeyFilterHash })
        : {},
    [filters, selectedApiKeyFilterHash]
  );
  const selectedApiKeyTimelineInclude = useMemo(
    () => ({
      granularity: resolvedGranularity,
      timeline: true,
    }),
    [resolvedGranularity]
  );
  const selectedApiKeyTimelineDataScopeKey = useMemo(
    () =>
      JSON.stringify({
        activeTab: activeTabState,
        presentationRangeScopeKey,
        filters: selectedApiKeyTimelineFilters,
        granularity: resolvedGranularity,
        searchQuery: debouncedSearchQuery,
        selectedApiKeyHash: selectedApiKeyFilterHash,
      }),
    [
      activeTabState,
      presentationRangeScopeKey,
      debouncedSearchQuery,
      resolvedGranularity,
      selectedApiKeyFilterHash,
      selectedApiKeyTimelineFilters,
    ]
  );
  const selectedApiKeyTimelineAnalytics = useMonitoringAnalytics({
    fromMs: activeTabState === 'apiKeys' && selectedApiKeyFilterHash ? bounds?.fromMs : undefined,
    toMs: activeTabState === 'apiKeys' && selectedApiKeyFilterHash ? bounds?.toMs : undefined,
    nowMs,
    dataScopeKey: selectedApiKeyTimelineDataScopeKey,
    searchQuery: debouncedSearchQuery,
    filters: selectedApiKeyTimelineFilters,
    include: selectedApiKeyTimelineInclude,
    throttleMs: 0,
  });
  const selectedApiKeyTimelineData = selectedApiKeyTimelineAnalytics.dataStale
    ? null
    : selectedApiKeyTimelineAnalytics.data;
  const selectedApiKeyTimeline = useMemo(
    () => buildUsageTimeline(selectedApiKeyTimelineData?.timeline ?? [], resolvedGranularity),
    [resolvedGranularity, selectedApiKeyTimelineData]
  );
  const selectedApiKeyTrendSeries = useMemo(
    () => buildSelectedApiKeyTrendSeries(selectedApiKey, selectedApiKeyTimeline, trendMetric),
    [selectedApiKey, selectedApiKeyTimeline, trendMetric]
  );
  const selectedCredentialFilterID = selectedCredential?.id || '';
  const selectedCredentialTimelineFilters = useMemo(
    () =>
      selectedCredentialFilterID
        ? { ...analyticsFilters, credential_ids: [selectedCredentialFilterID] }
        : analyticsFilters,
    [analyticsFilters, selectedCredentialFilterID]
  );
  const selectedCredentialTimelineInclude = useMemo(
    () => ({
      granularity: resolvedGranularity,
      credential_timeline: true,
    }),
    [resolvedGranularity]
  );
  const selectedCredentialTimelineDataScopeKey = useMemo(
    () =>
      JSON.stringify({
        activeTab: activeTabState,
        presentationRangeScopeKey,
        filters: selectedCredentialTimelineFilters,
        granularity: resolvedGranularity,
        searchQuery: debouncedSearchQuery,
        selectedCredentialID: selectedCredentialFilterID,
      }),
    [
      activeTabState,
      presentationRangeScopeKey,
      debouncedSearchQuery,
      resolvedGranularity,
      selectedCredentialFilterID,
      selectedCredentialTimelineFilters,
    ]
  );
  const selectedCredentialTimelineAnalytics = useMonitoringAnalytics({
    fromMs:
      activeTabState === 'credentials' && selectedCredentialFilterID ? bounds?.fromMs : undefined,
    toMs: activeTabState === 'credentials' && selectedCredentialFilterID ? bounds?.toMs : undefined,
    nowMs,
    dataScopeKey: selectedCredentialTimelineDataScopeKey,
    searchQuery: debouncedSearchQuery,
    filters: selectedCredentialTimelineFilters,
    include: selectedCredentialTimelineInclude,
    throttleMs: 0,
  });
  const selectedCredentialTimelineData = selectedCredentialTimelineAnalytics.dataStale
    ? null
    : selectedCredentialTimelineAnalytics.data;
  const credentialTrendLoading = Boolean(
    activeTabState === 'credentials' &&
    selectedCredentialFilterID &&
    (selectedCredentialTimelineAnalytics.loading ||
      selectedCredentialTimelineAnalytics.dataStale ||
      (!selectedCredentialTimelineAnalytics.data && !selectedCredentialTimelineAnalytics.error))
  );
  const credentialTrendError =
    activeTabState === 'credentials' && selectedCredentialFilterID
      ? selectedCredentialTimelineAnalytics.error
      : '';
  const selectedCredentialTimeline = useMemo(
    () =>
      buildUsageCredentialTimeline(
        selectedCredentialTimelineData?.credential_timeline ?? [],
        resolvedGranularity,
        credentialDisplayContext
      ),
    [credentialDisplayContext, resolvedGranularity, selectedCredentialTimelineData]
  );
  const credentialTrendSeries = useMemo(
    () =>
      buildSelectedCredentialTrendSeries(
        selectedCredential,
        selectedCredentialTimeline,
        trendMetric
      ),
    [selectedCredential, selectedCredentialTimeline, trendMetric]
  );
  const heatmapDetail = useMemo(
    () => buildUsageHeatmapCellDetail(heatmapDetailSource, selectedHeatmapCell, heatmapMetric),
    [heatmapDetailSource, heatmapMetric, selectedHeatmapCell]
  );
  const heatmapHighlights = useMemo(
    () => buildUsageHeatmapHighlights(adapted.heatmap),
    [adapted.heatmap]
  );
  const matrix = useMemo(
    () =>
      buildUsageMatrix({
        apiKeyRows: adapted.apiKeyRows,
        credentialRows: adapted.credentialRows,
        providerRows: adapted.providerRows,
        dimension: matrixDimension,
        metric: matrixMetric,
      }),
    [adapted.apiKeyRows, adapted.credentialRows, adapted.providerRows, matrixDimension, matrixMetric]
  );
  const keyAnomalies = useMemo(
    () => buildKeyAnomalies(adapted.apiKeyRows, { pricingUnavailable }),
    [adapted.apiKeyRows, pricingUnavailable]
  );
  const credentialAnomalies = useMemo(
    () => buildKeyAnomalies(adapted.credentialRows, { pricingUnavailable }),
    [adapted.credentialRows, pricingUnavailable]
  );
  const credentialQuotaRows = useMemo(
    () => buildCredentialQuotaRows(adapted.credentialRows, nowMs),
    [adapted.credentialRows, nowMs]
  );
  const insights = useMemo(
    () =>
      buildUsageInsights({
        apiKeyRows: adapted.apiKeyRows,
        credentialRows: adapted.credentialRows,
        modelRows: adapted.modelRows,
        providerRows: adapted.providerRows,
        summary: adapted.summary,
      }),
    [
      adapted.apiKeyRows,
      adapted.credentialRows,
      adapted.modelRows,
      adapted.providerRows,
      adapted.summary,
    ]
  );
  // 范围或筛选条件变化后从第一页展示新排行，后台刷新则保留当前页。
  const setFilters = useCallback((patch: Partial<UsageAnalyticsFiltersState>) => {
    setFiltersState((current) => {
      const next = {
        ...current,
        ...patch,
        ...(patch.apiKeyHash === undefined
          ? {}
          : { apiKeyHash: getSelectableApiKeyHash(patch.apiKeyHash) || 'all' }),
      };
      writeUsageAnalyticsUiState({ filters: next });
      return next;
    });
    setSelectedBucketMs(null);
    setClientIPPage(1);
    setSelectedHeatmapDateKey(USAGE_HEATMAP_ALL_DATES_KEY);
    setSelectedHeatmapCell(null);
  }, []);

  // 恢复默认筛选后，IP 排行和明细回到新结果的第一页。
  const resetFilters = useCallback(() => {
    setFiltersState(USAGE_ANALYTICS_DEFAULT_FILTERS);
    writeUsageAnalyticsUiState({ filters: USAGE_ANALYTICS_DEFAULT_FILTERS });
    setSelectedBucketMs(null);
    setClientIPPage(1);
    setSelectedHeatmapDateKey(USAGE_HEATMAP_ALL_DATES_KEY);
    setSelectedHeatmapCell(null);
  }, []);

  // 移除单个筛选条件也可能改变 IP 排序，重新从第一页展示。
  const clearFilter = useCallback((key: UsageSelectedFilterKey) => {
    setFiltersState((current) => {
      const next = {
        ...current,
        [key]: 'all',
      };
      writeUsageAnalyticsUiState({ filters: next });
      return next;
    });
    setSelectedBucketMs(null);
    setClientIPPage(1);
    setSelectedHeatmapDateKey(USAGE_HEATMAP_ALL_DATES_KEY);
    setSelectedHeatmapCell(null);
  }, []);

  const selectBucket = useCallback((point: UsageTimelinePoint | null) => {
    setSelectedBucketMs(point?.bucketMs ?? null);
  }, []);

  const selectHeatmapCell = useCallback((cell: UsageHeatmapCellSelection | null) => {
    setSelectedHeatmapCell(cell);
    setSelectedHeatmapDateKey(USAGE_HEATMAP_ALL_DATES_KEY);
  }, []);

  const selectHeatmapDate = useCallback((key: string) => {
    setSelectedHeatmapDateKey(key || USAGE_HEATMAP_ALL_DATES_KEY);
  }, []);

  const selectApiKeyHash = useCallback((hash: string) => {
    setSelectedApiKeyHash(getSelectableApiKeyHash(hash));
  }, []);

  const refresh = useCallback(() => {
    setNowMs(Date.now());
    void loadApiKeyAliases();
    void loadMonitoringMeta();
    void analytics.refresh({ force: true });
    void filterSelectorsAnalytics.refresh({ force: true });
    if (selectedApiKeyTimelineAnalytics.enabled) {
      void selectedApiKeyTimelineAnalytics.refresh({ force: true });
    }
    if (apiKeyTrendAnalytics.enabled) {
      void apiKeyTrendAnalytics.refresh({ force: true });
    }
    if (selectedCredentialTimelineAnalytics.enabled) {
      void selectedCredentialTimelineAnalytics.refresh({ force: true });
    }
    if (selectedHeatmapDate) {
      void heatmapDateAnalytics.refresh({ force: true });
    }
  }, [
    analytics,
    apiKeyTrendAnalytics,
    filterSelectorsAnalytics,
    heatmapDateAnalytics,
    loadApiKeyAliases,
    loadMonitoringMeta,
    selectedApiKeyTimelineAnalytics,
    selectedCredentialTimelineAnalytics,
    selectedHeatmapDate,
  ]);

  return {
    filters,
    setFilters,
    resetFilters,
    clearFilter,
    activeTab: activeTabState,
    setActiveTab,
    bounds,
    resolvedGranularity,
    loading: analytics.loading,
    error: analytics.error || monitoringMetaError,
    enabled: analytics.enabled,
    serviceBase: analytics.serviceBase,
    apiKeyDisplayMap,
    unavailableReason: analytics.unavailableReason,
    lastRefreshedAt: analytics.lastRefreshedAt,
    refresh,
    coverage: adapted.coverage,
    pricingUnavailable,
    comparisonPricingUnavailable,
    summary: adapted.summary,
    summaryDelta,
    timeline: adapted.timeline,
    modelRows: adapted.modelRows,
    apiKeyRows: adapted.apiKeyRows,
    clientIPCount: adapted.clientIPRows.length,
    clientIPPagination,
    clientIPPageSize,
    setClientIPPage,
    // 改变每页条数后从第一页开始，避免沿用旧页码跳过结果。
    setClientIPPageSize: (size: number) => {
      setClientIPPageSize(size);
      setClientIPPage(1);
    },
    clientIPLocations,
    locationError,
    retryLocations: () => setLocationRetry(value => value + 1),
    clientIpKeyword,
    // 关键词匹配整个排行，搜索和清空搜索均回到第一页。
    setClientIpKeyword: (keyword: string) => {
      setClientIpKeyword(keyword);
      setClientIPPage(1);
    },
    credentialRows: adapted.credentialRows,
    allCredentialRows: adapted.credentialRows,
    providerRows: adapted.providerRows,
    heatmap: adapted.heatmap,
    heatmapMetric,
    setHeatmapMetric,
    heatmapScaleMode,
    setHeatmapScaleMode,
    heatmapDateOptions,
    selectedHeatmapDateKey: activeHeatmapDateKey,
    selectHeatmapDate,
    heatmapDateLoading: heatmapDateRefreshing,
    heatmapDateLoaded: Boolean(heatmapDateData),
    heatmapDateError: selectedHeatmapDate ? heatmapDateAnalytics.error : '',
    heatmapDateCoverage,
    heatmapDetailPricingUnavailable,
    selectedHeatmapCell,
    selectHeatmapCell,
    heatmapDetail,
    heatmapHighlights,
    browserTimeZone,
    matrix,
    matrixDimension,
    setMatrixDimension,
    matrixMetric,
    setMatrixMetric,
    trendMetric,
    setTrendMetric,
    modelTrendSeries,
    apiKeyTrendSeries,
    selectedApiKeyTrendSeries,
    credentialTrendSeries,
    credentialTrendLoading,
    credentialTrendLoaded: Boolean(selectedCredentialTimelineData),
    credentialTrendError,
    keyAnomalies,
    credentialAnomalies,
    credentialQuotaRows,
    insights,
    anomalyPoints: adapted.anomalyPoints,
    drilldownPreview: adapted.drilldownPreview,
    filterOptions: filterSelectorsData?.filter_options ?? adapted.filterOptions,
    selectedBucket,
    selectBucket,
    anomalyAnalysis,
    selectedModel,
    setSelectedModelId,
    selectedApiKey,
    setSelectedApiKeyHash: selectApiKeyHash,
    selectedCredential,
    setSelectedCredentialId,
    selectedClientIP,
    setSelectedClientIp,
  };
}
