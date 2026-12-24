import axios from 'axios';
import { normalizeUsageServiceBase } from '@/services/api/usageService';

export type Source = {
  Name: string;
  Kind: 'api' | 'panel' | 'cpa' | 'npm';
  Zone: string;
  Paths: string[];
  Enabled: boolean;
  Trusted: boolean;
  History: boolean;
  ScanOnly: boolean;
  ExcludeScans?: boolean;
  Binding?: string;
  Interval: number;
};

export type Config = {
  Mode: 'off' | 'observe' | 'protect';
  Days: number;
  Allow: string[];
  Sources: Source[];
  Rules: { Kind: string; Enabled: boolean; Count: number; Seconds: number }[];
};

export type Item = {
  Label: string;
  N: number;
  Last: number;
  High: number;
  Region: string;
  ISP: string;
};

export type SecurityEvent = {
  ID: number;
  At: number;
  Source: string;
  Peer: string;
  Kind: string;
  IP: string;
  Status: number;
  Method: string;
  Path: string;
  Reason?: string;
  Risk: boolean;
  Region: string;
  ISP: string;
};

export type Board = {
  Config: Config;
  Health: Record<string, { At: number; Lines: number; Matched: number; Error: string; More?: boolean; Lag?: number; Skipped?: number }>;
  Bridge: boolean;
  Dropped: number;
  Late: number;
  CollectionPaused: boolean;
  StopWarning: boolean;
  StoragePercent: number;
  Queued: number;
  Retrying: number;
  Now: number;
  Since: number;
  Step: number;
  Failures: number;
  Hosts: number;
  Denied: number;
  High: number;
  Total: number;
  Page: number;
  Regions: Pick<Item, 'Label' | 'N'>[] | null;
  Types: Item[] | null;
  Routes: Item[] | null;
  Sources: Item[] | null;
  IPs: Item[] | null;
  Trend: Item[] | null;
  Events: SecurityEvent[] | null;
};

export type Fail2banState = 'unconfigured' | 'bridge_unavailable' | 'client_missing'
  | 'service_unavailable' | 'jail_unavailable' | 'ready';
export type BanSummary = { Unique: number; Matches: string[] };
export type Bans = {
  Page: number;
  Total: number;
  Bans: { IP: string; Jail: string; Until: string; Reason?: string }[];
  ReasonsUnavailable?: boolean;
  Cloudflare: string;
};
export type BanTarget = { IP: string; Status: 'ready' | 'invalid' | 'protected' | 'duplicate' | 'active' };
export type Preview = { Binding?: string; Lines: number; Matched: number; Files: string[] | null };
export type Filters = { ip: string; kind: string; status: string; source: string; path: string };
export const empty = { ip: '', kind: '', status: '', source: '', path: '' };
export type Tab = 'overview' | 'events' | 'audit' | 'bans';
export type Paging = { page: number; pageSize: number };
export type Query = Filters & Paging & { tab: Tab; days: number };
export type Translate = (zh: string, en: string) => string;

// 统一安全事件和规则的名称，避免把模型 401 直接解释成客户端密钥错误。
export function labels(t: Translate): Record<string, string> {
  return {
    auth: t('管理认证失败', 'Admin 401'), denied: t('管理访问被拒', 'Admin 403'),
    model: t('模型接口 401', 'Model 401'), scan: t('敏感路径探测', 'Sensitive path scan'),
    change: t('管理写请求', 'Admin write request'), access: t('管理读取', 'Admin read'),
    settings: t('安全设置', 'Security settings'), pending: t('结果待核实', 'Pending'),
    ban: t('封禁', 'Ban'), unban: t('解禁', 'Unban'), failure: t('操作异常', 'Action error'),
  };
}

// 使用当前面板的管理员凭证，日志来源和宿主机控制地址只由服务端解析。
export function securityApi(base: string, key: string) {
  const url = normalizeUsageServiceBase(base).replace(/\/+$/, '') + '/usage-service/security-center';
  const options = { headers: { Authorization: 'Bearer ' + key }, timeout: 12000 };
  return {
    board: async (params: Query, signal: AbortSignal) =>
      (await axios.get<Board>(url, { ...options, params, signal })).data,
    status: async (signal: AbortSignal) =>
      (await axios.get<{ State: Fail2banState }>(url + '/status', { ...options, signal })).data.State,
    list: async ({ page, pageSize }: Paging, signal: AbortSignal) =>
      (await axios.post<Bans>(url + '/ban', { Action: 'list', Page: page, PageSize: pageSize }, { ...options, signal })).data,
    lookup: async (IPs: string[], signal: AbortSignal) =>
      (await axios.post<BanSummary>(url + '/ban', { Action: 'lookup', IPs }, { ...options, signal })).data,
    stop: () => axios.post(url + '/stop', {}, options),
    save: (config: Config) => axios.put(url, config, options),
    preview: async (src: Source) => (await axios.post<Preview>(url + '/preview', src, options)).data,
    previewBans: async (IPs: string[], Jail: string, signal: AbortSignal) =>
      (await axios.post<BanTarget[]>(url + '/ban/preview', { IPs, Jail }, { ...options, signal })).data,
    ban: async (IP: string, Jail: string, Reason: string, signal: AbortSignal) =>
      (await axios.post<{ OK: boolean; AuditWarning: boolean }>(
        url + '/ban', { Action: 'ban', IP, Jail, Reason }, { ...options, signal }
      )).data,
    unban: (IP: string) =>
      axios.post<{ AuditWarning: boolean }>(url + '/ban', { Action: 'unban', IP }, options),
  };
}
