import type { Bans, BanSummary, Board, Item, Paging, Query, SecurityEvent } from './security';

const banned = Array.from({ length: 23 }, (_, i) => ({
  IP: '192.0.2.' + (15 + i), Jail: 'permanent', Until: '', Reason: '重复探测敏感路径',
}));

// 模拟宿主机分页，名单与历史各自维护页码。
export function demoBans({ page, pageSize }: Paging): Bans {
  const Page = Math.min(page, Math.ceil(banned.length / pageSize));
  return { Page, Total: banned.length, Bans: banned.slice((Page - 1) * pageSize, Page * pageSize), Cloudflare: 'off' };
}

// 概览只返回本页命中地址和全局计数。
export function demoLookup(ips: string[]): BanSummary {
  return { Unique: banned.length, Matches: ips.filter(ip => banned.some(row => row.IP === ip)) };
}

// 演示仅使用保留网段，按相同的筛选、分组和分页口径生成榜单。
export function demoBoard(q: Query): Board {
  const now = Math.floor(Date.now() / 1000);
  const Step = q.days === 1 ? 3600 : 86400;
  const Since = now - q.days * 86400;
  const events: SecurityEvent[] = Array.from({ length: 320 }, (_, i) => {
    const [Kind, Status, Path] = ([
      ['auth', 401, '/v0/management/config'], ['scan', 404, '/.env'],
      ['auth', 401, '/v0/management/auth-files'], ['model', 401, '/v1/models'],
      ['denied', 403, '/v0/management/config'], ['access', 200, '/usage-service/config'],
      ['change', 200, '/v0/management/api-keys'], ['ban', 0, 'manual/permanent'],
    ] as const)[i % 8];
    const Source = Kind === 'scan' ? 'NPM' : Kind === 'access' ? 'CPAMP' : 'CPA';
    return {
      Reason: Kind === 'ban' ? '重复探测敏感路径' : undefined,
      ID: i + 1, Peer: '', At: now - 30 - (i < 80 ? i * 984 : i * 7900), Source, Kind, Status, Path,
      IP: i % 3 === 0 ? '192.0.2.15' : (i % 3 === 1 ? '198.51.100.' : '203.0.113.') + (i % 36 + 1),
      Region: ['美国', '日本', '德国'][i % 3], ISP: i % 3 === 0 ? 'Demo ISP' : '',
      Method: Kind === 'ban' ? 'ban' : Kind === 'change' ? 'PUT' : 'GET',
      Risk: i % 9 === 0 && Kind === 'auth',
    };
  }).filter(e => e.At >= Since && (!q.ip || e.IP === q.ip) && (!q.kind || e.Kind === q.kind)
    && (!q.source || e.Source === q.source) && (!q.path || e.Path === q.path || e.Reason === q.path)
    && (!q.status || String(e.Status) === q.status)
    && (q.tab === 'bans' ? e.Kind === 'ban' : q.tab === 'events' ? e.Kind !== 'ban'
      : q.tab === 'audit' ? !['scan', 'model'].includes(e.Kind) : true));
  const suspicious = events.filter(e => ['auth', 'denied', 'model', 'scan'].includes(e.Kind));
  function group(label: (e: SecurityEvent) => string) {
    const result = new Map<string, Item>();
    for (const e of suspicious) {
      const Label = label(e);
      const item = result.get(Label) ?? { Label, N: 0, High: 0, Last: e.At, Region: e.Region, ISP: e.ISP };
      item.N++;
      if (e.Risk) item.High++;
      result.set(Label, item);
    }
    return [...result.values()].sort((a, b) => b.N - a.N);
  }
  const IPs = group(e => e.IP);
  const regions = new Map<string, number>();
  for (const v of IPs.slice(0, 50)) regions.set(v.Region, (regions.get(v.Region) ?? 0) + v.N);
  const Regions = Array.from(regions, ([Label, N]) => ({ Label, N })).sort((a, b) => b.N - a.N);
  const overview = q.tab === 'overview';
  const Page = Math.max(1, Math.min(q.page, Math.ceil((overview ? IPs.length : events.length) / q.pageSize)));
  const start = (Page - 1) * q.pageSize;
  return {
    StopWarning: false, CollectionPaused: false, Late: 0, StoragePercent: 4, Queued: 0, Retrying: 0,
    Config: {
      Mode: 'observe', Days: 30, Allow: [],
      Sources: ['api', 'panel', 'npm'].map((kind, i) => ({
        Name: ['CPA', 'CPAMP', 'NPM'][i], Kind: kind as 'api' | 'panel' | 'npm',
        Zone: 'Asia/Shanghai', Enabled: true, Interval: 30, History: false, Trusted: false,
        ExcludeScans: kind === 'api', ScanOnly: kind === 'npm', Paths: kind === 'npm' ? ['npm/*_access.log'] : [],
      })),
      Rules: ['auth', 'scan', 'model'].map((Kind, i) => ({
        Kind, Enabled: i !== 2, Count: [10, 10, 30][i], Seconds: [300, 60, 300][i],
      })),
    },
    Now: now, Since, Step, Page, Regions, Health: {}, Bridge: true, Dropped: 0,
    Failures: suspicious.filter(e => e.Kind === 'auth').length, Hosts: IPs.length,
    High: suspicious.filter(e => e.Risk).length, Denied: suspicious.filter(e => e.Kind === 'denied').length,
    Types: group(e => e.Kind), Sources: group(e => e.Source), Routes: group(e => e.Path),
    Trend: group(e => String(Math.floor((e.At - Since) / Step))),
    IPs: overview ? IPs.slice(start, start + q.pageSize) : null,
    Total: events.length, Events: overview ? null : events.slice(start, start + q.pageSize),
  };
}
