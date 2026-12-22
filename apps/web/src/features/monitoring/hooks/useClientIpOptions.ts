import { useCallback, useEffect, useRef, useState } from 'react';
import type { MonitoringAnalyticsRequest, MonitoringAnalyticsResponse } from '@/services/api/usageService';
import { getRangeBounds } from '../model/range';
import type { MonitoringCustomTimeRange, MonitoringTimeRange } from '../model/types';

export type ClientIpScope = {
  timeRange: MonitoringTimeRange;
  customTimeRange: MonitoringCustomTimeRange | null;
  load: (request: MonitoringAnalyticsRequest, signal: AbortSignal) => Promise<MonitoringAnalyticsResponse>;
};

type Page = {
  scope: ClientIpScope;
  fromMs: number;
  toMs: number;
  items: string[];
  next?: { before_ms: number; before_ip: string };
};

type Query = { keyword: string; previous?: Page };
type Result = { scope: ClientIpScope; query: Query; page: Page | null };

const CACHE_MS = 30_000;
const SEARCH_DELAY_MS = 300;

// 以展开状态和搜索词驱动请求，翻页沿用首批数据的时间边界，避免自动刷新改变游标范围。
export function useClientIpOptions(scope: ClientIpScope | null) {
  const [query, setQuery] = useState<Query | null>(null);
  const [result, setResult] = useState<Result | null>(null);
  const cache = useRef<{ page: Page; expires: number } | null>(null);

  // 只保留无搜索词的第一页，关闭后释放追加的页和搜索结果。
  const onQueryChange = useCallback((keyword: string | null) => {
    setQuery(keyword === null ? null : { keyword });
    setResult(null);
  }, []);

  const prior = query?.previous?.scope === scope ? query.previous : undefined;
  useEffect(() => {
    if (cache.current?.page.scope !== scope) cache.current = null;
    if (!scope || !query) return;
    const { keyword } = query;
    const now = Date.now();
    const bounds = getRangeBounds(scope.timeRange, now, scope.customTimeRange);
    if (!bounds || Math.max(1, bounds.startMs) >= bounds.endMs) {
      setResult({ scope, query, page: null });
      return;
    }
    const fromMs = prior?.fromMs ?? Math.max(1, bounds.startMs);
    const toMs = prior?.toMs ?? bounds.endMs;
    const cached = cache.current;
    if (!prior && !keyword && cached && cached.expires > now && cached.page.fromMs === fromMs) {
      setResult({ scope, query, page: cached.page });
      return;
    }

    const controller = new AbortController();
    const load = async () => {
      try {
        const response = await scope.load({
          from_ms: fromMs,
          to_ms: toMs,
          include: { client_ip_page: { keyword, ...prior?.next } },
        }, controller.signal);
        if (controller.signal.aborted) return;
        const result = response.client_ip_page;
        if (!result) throw new Error('Missing client_ip_page');
        const nextPage: Page = {
          scope,
          fromMs,
          toMs,
          items: prior ? [...new Set([...prior.items, ...result.items])] : result.items,
          next: result.next_before_ms && result.next_before_ip
            ? { before_ms: result.next_before_ms, before_ip: result.next_before_ip }
            : undefined,
        };
        if (!prior && !keyword) cache.current = { page: nextPage, expires: Date.now() + CACHE_MS };
        setResult({ scope, query, page: nextPage });
      } catch {
        if (!controller.signal.aborted) setResult({ scope, query, page: null });
      }
    };
    const timer = keyword && !prior ? setTimeout(load, SEARCH_DELAY_MS) : undefined;
    if (!timer) void load();
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [scope, query, prior]);

  // 仅展示当前范围与请求的结果。翻页失败时保留先前选项和原游标供重试。
  const current = result?.scope === scope && result.query === query ? result : null;
  const page = current?.page;
  return {
    items: page?.items ?? prior?.items ?? [],
    onQueryChange,
    loading: Boolean(scope && query && !current),
    onLoadMore: page?.next && query
      ? () => setQuery({ keyword: query.keyword, previous: page })
      : undefined,
    retry: current?.page === null ? () => setQuery({ ...current.query }) : undefined,
  };
}
