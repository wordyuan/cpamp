import { listKinds } from './security';
import type { Bans, BanSummary, Board, HistoryScope, Item, Paging, Query, SecurityEvent } from './security';

const banned = Array.from({ length: 23 }, (_, i) => ({
  IP: '192.0.2.' + (15 + i), Jail: 'permanent', Until: '', Region: '中国 · 广东省 · 深圳市',
  ISP: '中国电信', ASOrg: 'CHINANET Backbone', Reason: '重复探测敏感路径',
}));

// 模拟宿主机分页，名单与历史各自维护页码。
export function demoBans({ page, pageSize }: Paging): Bans {
  const Page = Math.min(page, Math.ceil(banned.length / pageSize));
  return { Page, Total: banned.length, Bans: banned.slice((Page - 1) * pageSize, Page * pageSize), Cloudflare: 'off' };
}

// 列表仅查询当前页地址，使用演示名单模拟封禁状态。
export function demoLookup(ips: string[]): BanSummary {
  return { Unique: banned.length, Matches: ips.filter(ip => banned.some(row => row.IP === ip)) };
}

// 列表和清理预览共用演示记录，按 IP 提供可选组织信息，只有 CPAMP 的管理审计附带客户端提示。
function demoEvents(now: number): SecurityEvent[] {
  const events: SecurityEvent[] = Array.from({ length: 320 }, (_, i) => {
    const [Kind, Status, Path, Method, Operation] = ([
      ['auth', 401, '/v0/management/config', 'GET', 'config_read'], ['scan', 404, '/.env', 'GET'],
      ['auth', 401, '/v0/management/auth-files', 'GET', 'files_list'], ['model_list', 401, '/v1/models', 'GET'],
      ['model', 401, '/v1/responses', 'POST'],
      ['denied', 403, '/v0/management/config', 'GET', 'config_read'],
      ['access', 200, '/v0/management/auth-files/download', 'GET', 'files_download'],
      ['change', 200, '/v0/management/auth-files/fields', 'PATCH', 'files_fields'],
      ['ban', 0, 'manual/permanent', 'ban'],
      ['change', 200, '/v0/management/api-keys', 'PUT', 'keys_replace'],
      ['change', 200, '/v0/management/auth-files/status', 'PATCH', 'files_status'],
      ['request_error', 500, '/v0/management/config.yaml', 'PUT', 'yaml_write'],
      ['access', 200, '/usage-service/config', 'GET', 'config_read'],
      ['change', 200, '/v0/management/auth-files', 'DELETE', 'files_delete'],
      ['change', 200, '/usage-service/config', 'PUT', 'manager_write'],
      ['change', 200, '/v0/management/logs', 'DELETE', 'logs_clear'],
      ['ban', 0, 'manual/permanent', 'ban'],
    ] as const)[i % 17];
    const Source = Path.startsWith('/usage-service/') || Operation === 'files_fields' || Operation === 'files_status' ? 'CPAMP' : 'CPA';
    return {
      Reason: Kind === 'ban' ? '重复探测敏感路径' : undefined,
      ID: i + 1, Peer: '', At: now - 30 - (i < 80 ? i * 984 : i * 7900), Source, Kind, Status, Path,
      IP: i % 3 === 0 ? '192.0.2.15' : (i % 3 === 1 ? '198.51.100.' : '203.0.113.') + (i % 36 + 1),
      Region: ['中国 · 广东省 · 深圳市', '日本 · 大阪府 · 大阪市', '美国 · 加利福尼亚州 · 旧金山'][i % 3],
      ISP: i % 3 === 0 ? '中国电信' : '',
      ASOrg: i % 3 === 0 ? 'CHINANET Backbone' : undefined,
      Method, Operation, Eligible: true,
      Target: Operation?.startsWith('files_') && Operation !== 'files_list' ? 'demo-' + i + '.json' : undefined,
      Audit: Operation ? {
        Duration: (i % 80 + 1) + 'ms',
        ...(Source === 'CPAMP' && {
          UserAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/132.0.0.0 Safari/537.36 Edg/132.0.0.0',
          System: 'Windows 11', Client: 'Microsoft Edge 132.0.2957.115', Device: 'Desktop',
          Arch: 'x86', Bitness: '64', Language: 'zh-CN', Protocol: 'HTTP/1.1',
        } as const),
        ...(Operation === 'files_fields' && { Priority: 0, Weight: 5 }),
        ...(Operation === 'files_status' && { Disabled: false }),
      } : undefined,
      Risk: i % 9 === 0 && (Kind === 'auth' || Kind === 'change'),
    };
  });
  events.unshift({
    ID: events.length + 1, At: now, Source: 'System', Peer: '192.0.2.10', Kind: 'settings',
    IP: '', Eligible: false, Region: '', ISP: '', Method: 'PUT', Path: 'observe', Status: 200, Risk: false,
  });
  return events;
}

// 安全事件只展示高风险管理读写，管理审计仍保留普通操作。
function isSecurityEvent(e: SecurityEvent) {
  return listKinds.events.includes(e.Kind) && (e.Risk || !['access', 'change'].includes(e.Kind));
}

// 预览统计全部演示历史，不应用当前页面的日期、筛选和分页。
export function demoHistoryCount(scope: HistoryScope) {
  return demoEvents(Math.floor(Date.now() / 1000)).filter(e => {
    if (listKinds.bans.includes(e.Kind) || e.Kind === 'cleanup') return false;
    return (scope !== 'audit' && isSecurityEvent(e)) || (scope !== 'events' && listKinds.audit.includes(e.Kind));
  }).length;
}

// 同一 IP 在排行与事件明细中展示相同的组织信息，地区汇总只使用地名。
export function demoBoard(q: Query): Board {
  const now = Math.floor(Date.now() / 1000);
  const Step = q.days === 1 ? 3600 : 86400;
  const Since = now - q.days * 86400;
  const events = q.tab === 'active' ? [] : demoEvents(now).filter(e => e.At >= Since && (!q.ip || e.IP === q.ip) && (!q.kind || e.Kind === q.kind)
    && (!q.operation || e.Operation === q.operation)
    && (!q.source || e.Source === q.source) && (!q.path || e.Path === q.path || e.Reason === q.path || (q.tab === 'audit' && e.Target === q.path))
    && (!q.status || String(e.Status) === q.status)
    && (q.tab === 'bans' || q.tab === 'audit' ? listKinds[q.tab].includes(e.Kind) : isSecurityEvent(e)));
  const suspicious = events.filter(isSecurityEvent);
  function group(label: (e: SecurityEvent) => string) {
    const result = new Map<string, Item>();
    for (const e of suspicious) {
      const Label = label(e);
      const item = result.get(Label) ?? { Label, N: 0, High: 0, Last: e.At, Region: e.Region, ISP: e.ISP, ASOrg: e.ASOrg, Company: e.Company };
      item.N++;
      if (e.Risk) item.High++;
      result.set(Label, item);
    }
    return [...result.values()].sort((a, b) => b.N - a.N);
  }
  const IPs = group(e => e.IP).map(item => ({ ...item, Eligible: true }));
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
      Sources: [
        { Name: 'CPA', Kind: 'api', Zone: 'Asia/Shanghai', Enabled: true, Interval: 30, History: false, Trusted: false, Paths: [] },
        { Name: 'CPAMP', Kind: 'panel', Zone: '', Enabled: true, Interval: 5, History: false, Trusted: false, Paths: [] },
      ],
      Rules: ['auth', 'scan', 'model_list'].map((Kind, i) => ({
        Kind, Enabled: i !== 2, Count: [5, 10, 20][i], Seconds: [300, 60, 300][i],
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
