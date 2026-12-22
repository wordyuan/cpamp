import { act, create, type ReactTestRenderer } from 'react-test-renderer';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useClientIpOptions, type ClientIpScope } from './useClientIpOptions';

const response = (items: string[], more = false) => ({
  generated_at_ms: 100,
  granularity: 'hour',
  client_ip_page: {
    items,
    ...(more ? { next_before_ms: 90, next_before_ip: items[items.length - 1] } : {}),
  },
});

describe('useClientIpOptions', () => {
  const load = vi.fn<ClientIpScope['load']>();
  const scope: ClientIpScope = { timeRange: 'all', customTimeRange: null, load };
  let renderer: ReactTestRenderer;
  let options: ReturnType<typeof useClientIpOptions>;
  function Probe({ value }: { value: ClientIpScope | null }) {
    options = useClientIpOptions(value);
    return null;
  }
  const query = async (keyword: string | null) => {
    await act(async () => options.onQueryChange(keyword));
  };

  beforeEach(() => {
    vi.useFakeTimers();
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    load.mockReset();
    act(() => { renderer = create(<Probe value={scope} />); });
  });

  afterEach(() => {
    act(() => renderer.unmount());
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('opens lazily, freezes the range for paging and caches only the first page', async () => {
    expect(load).not.toHaveBeenCalled();
    load.mockResolvedValueOnce(response(['192.0.2.1'], true))
      .mockResolvedValueOnce(response(['192.0.2.1', '192.0.2.2']))
      .mockResolvedValueOnce(response(['192.0.2.3']));
    const end = Date.now();
    await query('');
    expect(options.items).toEqual(['192.0.2.1']);
    vi.advanceTimersByTime(5000);
    act(() => renderer.update(<Probe value={scope} />));
    expect(load).toHaveBeenCalledTimes(1);
    await act(async () => options.onLoadMore?.());
    expect(load.mock.calls[1][0]).toEqual({
      from_ms: 1,
      to_ms: end,
      include: { client_ip_page: { keyword: '', before_ms: 90, before_ip: '192.0.2.1' } },
    });
    expect(options.items).toEqual(['192.0.2.1', '192.0.2.2']);
    expect(options.onLoadMore).toBeUndefined();
    await query(null);
    expect(options.items).toEqual([]);
    await query('');
    expect(options.items).toEqual(['192.0.2.1']);
    expect(load).toHaveBeenCalledTimes(2);
    await query(null);
    vi.advanceTimersByTime(30000);
    await query('');
    expect(options.items).toEqual(['192.0.2.3']);
  });

  it('debounces typing, ignores stale results and cancels on close', async () => {
    let resolveOld!: (value: ReturnType<typeof response>) => void;
    load.mockImplementationOnce(() => new Promise((resolve) => { resolveOld = resolve; }))
      .mockResolvedValueOnce(response(['2001:db8::1']));
    await query('');
    const signal = load.mock.calls[0][1];
    await query('d');
    expect(signal.aborted).toBe(true);
    vi.advanceTimersByTime(200);
    await query('db8');
    vi.advanceTimersByTime(299);
    expect(load).toHaveBeenCalledTimes(1);
    await act(async () => { vi.advanceTimersByTime(1); });
    expect(load.mock.calls[1][0].include?.client_ip_page).toEqual({ keyword: 'db8' });
    await act(async () => resolveOld(response(['192.0.2.1'])));
    expect(options.items).toEqual(['2001:db8::1']);
    await query('192');
    await query(null);
    vi.advanceTimersByTime(300);
    expect(load).toHaveBeenCalledTimes(2);
  });

  it('retains previous items on failure, retries the cursor and clears scope on masking', async () => {
    load.mockResolvedValueOnce(response(['192.0.2.1'], true))
      .mockRejectedValueOnce(new Error('offline'))
      .mockResolvedValueOnce(response(['192.0.2.2']))
      .mockResolvedValueOnce(response(['192.0.2.3']));
    await query('');
    await act(async () => options.onLoadMore?.());
    expect(options.items).toEqual(['192.0.2.1']);
    expect(options.onLoadMore).toBeUndefined();
    await act(async () => options.retry?.());
    expect(load.mock.calls[2][0]).toEqual(load.mock.calls[1][0]);
    expect(options.items).toEqual(['192.0.2.1', '192.0.2.2']);
    act(() => renderer.update(<Probe value={null} />));
    await query(null);
    expect(options.items).toEqual([]);
    expect(load).toHaveBeenCalledTimes(3);
    act(() => renderer.update(<Probe value={{ ...scope, timeRange: '7d' }} />));
    await query('');
    expect(load.mock.calls[3][0].from_ms).toBeGreaterThan(1);
    expect(options.items).toEqual(['192.0.2.3']);
  });
});
