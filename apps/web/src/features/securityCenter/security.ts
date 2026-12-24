import axios from 'axios';
import { normalizeUsageServiceBase } from '@/services/api/usageService';

export type Source = {
  Name: string;
  Kind: 'api' | 'panel' | 'cpa';
  Zone: string;
  Paths: string[];
  Enabled: boolean;
  Trusted: boolean;
  History: boolean;
  ExcludeScans?: boolean;
  Binding?: string;
  Interval: number;
};

export type Config = {
  Mode: 'off' | 'observe' | 'protect';
  Days: number;
  Allow: string[];
  Sources: Source[];
  DisabledOperations?: string[] | null;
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
  Operation?: string;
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
  Bans: { IP: string; Jail: string; Until: string; Region?: string; Reason?: string }[];
  ReasonsUnavailable?: boolean;
  Cloudflare: string;
};
export type BanTarget = { IP: string; Status: 'ready' | 'invalid' | 'protected' | 'duplicate' | 'active' };
export type Preview = { Binding?: string; Lines: number; Matched: number; Files: string[] | null };
export type Filters = { ip: string; kind: string; operation: string; status: string; source: string; path: string };
export const empty = { ip: '', kind: '', operation: '', status: '', source: '', path: '' };
export type Tab = 'overview' | 'events' | 'audit' | 'bans';
export type Paging = { page: number; pageSize: number };
export type Query = Filters & Paging & { tab: Tab | 'active'; days: number };
export type Translate = (zh: string, en: string) => string;

// 统一安全事件和规则的名称，避免把模型 401 直接解释成客户端密钥错误。
export function labels(t: Translate): Record<string, string> {
  return {
    auth: t('管理认证失败', 'Admin 401'), denied: t('管理访问被拒', 'Admin 403'),
    model_list: t('模型列表认证失败', 'Model list 401'),
    model: t('模型接口 401', 'Model 401'), scan: t('敏感路径探测', 'Sensitive path scan'),
    request_error: t('管理请求失败', 'Admin request failed'),
    change: t('管理写请求', 'Admin write request'), access: t('管理读取', 'Admin read'),
    settings: t('安全设置', 'Security settings'), pending: t('结果待核实', 'Pending'),
    ban: t('封禁', 'Ban'), unban: t('解禁', 'Unban'), failure: t('操作异常', 'Action error'),
  };
}

// 设置、筛选和审计共用后端的操作标识。名称只描述接口请求，不推断操作人员或变更结果。
export function operationLabels(t: Translate): Record<string, string> {
  return {
    config_read: t('读取配置', 'Read configuration'),
    yaml_read: t('读取配置文件', 'Read configuration file'),
    yaml_write: t('保存配置文件', 'Save configuration file'),
    manager_write: t('保存面板配置', 'Save panel settings'),
    routing_write: t('修改调度策略', 'Update routing strategy'),
    logs_clear: t('清空运行日志', 'Clear logs'),
    keys_read: t('读取 API Key', 'Read API keys'),
    keys_replace: t('替换 API Key 列表', 'Replace API keys'),
    keys_update: t('修改 API Key', 'Update API key'),
    keys_delete: t('删除 API Key', 'Delete API key'),
    files_list: t('查看凭证列表', 'List credentials'),
    files_download: t('下载凭证', 'Download credentials'),
    files_upload: t('上传凭证', 'Upload credentials'),
    files_delete: t('删除凭证', 'Delete credentials'),
    files_status: t('修改凭证状态', 'Update credential status'),
    files_fields: t('修改凭证属性', 'Update credential fields'),
    files_refresh: t('刷新凭证', 'Refresh credentials'),
    other_read: t('其他管理读取', 'Other admin reads'),
    other_write: t('其他管理写请求', 'Other admin writes'),
  };
}

// 使用当前面板的管理员凭证，日志来源和宿主机控制地址只由服务端解析。
export function securityApi(base: string, key: string) {
  const url = normalizeUsageServiceBase(base).replace(/\/+$/, '') + '/usage-service/security-center';
  const options = { headers: { Authorization: 'Bearer ' + key }, timeout: 12000 };
  return {
    board: async (params: Query, signal: AbortSignal) =>
      (await axios.get<Board>(url, { ...options, params: params.tab === 'active' ? { tab: 'active' } : params, signal })).data,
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
