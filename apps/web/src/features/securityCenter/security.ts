import axios from 'axios';
import { settingsSession } from './settingsSession';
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

export type PanelProxy = { Header: string; Peers: string[] | null };
export type ProxyPreview = {
  IP: string;
  Peer: string;
  State: 'direct' | 'forwarded' | 'missing' | 'invalid' | 'untrusted' | 'invalid_peer';
};

export type Config = {
  PanelProxy?: PanelProxy;
  Mode: 'off' | 'observe' | 'protect';
  Days: number;
  Allow: string[];
  Sources: Source[];
  DisabledOperations?: string[] | null;
  Rules: { Kind: string; Enabled: boolean; Count: number; Seconds: number }[];
};

// 安全中心沿用大写接口字段，所有列表和审计详情统一转换为归属地组件参数。
type SecurityLocation = {
  Region?: string;
  ISP?: string;
  ASN?: string;
  ASOrg?: string;
  Company?: string;
  Style?: 'compact' | 'single' | 'full';
  Wrap?: boolean;
};

export const locationProps = (row: SecurityLocation) => ({
  region: row.Region, isp: row.ISP, asn: row.ASN, asOrg: row.ASOrg,
  company: row.Company, displayStyle: row.Style, wrap: row.Wrap,
});

export type Item = SecurityLocation & {
  Label: string;
  Eligible?: boolean;
  N: number;
  Last: number;
  High: number;
  Region: string;
  ISP: string;
};

export type SecurityEvent = SecurityLocation & {
  ID: number;
  Eligible: boolean;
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
  Target?: string;
  Audit?: {
    Duration?: string;
    UserAgent?: string;
    System?: string;
    Client?: string;
    Device?: 'Desktop' | 'Tablet' | 'Mobile';
    Arch?: 'x86' | 'arm';
    Bitness?: '32' | '64';
    Protocol?: string;
    Language?: string;
    Disabled?: boolean;
    Weight?: number;
    Priority?: number;
  };
  PossibleForward?: SecurityEvent;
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

export type SettingsSnapshot = Pick<Board, 'Config' | 'Health' | 'CollectionPaused'>;
export type Dashboard = Omit<Board, 'Config'> & {
  SettingsPasswordRequired?: boolean;
  Config: Config | { Mode: Config['Mode']; HasTrustedSource: boolean };
};

export type Fail2banState = 'unconfigured' | 'bridge_unavailable' | 'client_missing'
  | 'service_unavailable' | 'jail_unavailable' | 'ready';
export type BanSummary = { Unique: number; Matches: string[] };
export type Bans = {
  Page: number;
  Total: number;
  Bans: (SecurityLocation & { IP: string; Jail: string; Until: string; Reason?: string })[];
  ReasonsUnavailable?: boolean;
  Cloudflare: string;
};
export type BanTarget = { IP: string; Status: 'ready' | 'invalid' | 'protected' | 'duplicate' | 'active' };
export type Preview = { Binding?: string; Lines: number; Matched: number; Files: string[] | null };
export type Filters = { ip: string; kind: string; operation: string; status: string; source: string; path: string };
export const empty = { ip: '', kind: '', operation: '', status: '', source: '', path: '' };
export type Tab = 'overview' | 'events' | 'audit' | 'bans';
export type HistoryScope = 'events' | 'audit' | 'both';
export type HistoryPreview = { Scope: HistoryScope; ThroughID: number; Count: number };
export type Paging = { page: number; pageSize: number };
export type Query = Filters & Paging & { tab: Tab | 'active'; days: number; fold?: boolean };
export type Translate = (zh: string, en: string) => string;

// 列表筛选和演示数据共用各页可见类型。管理读写仅在标记为高风险时进入安全事件。
const banKinds = ['ban', 'unban', 'failure', 'pending'];
export const listKinds = {
  events: ['auth', 'denied', 'model_list', 'model', 'scan', 'change', 'access'],
  audit: ['auth', 'denied', 'request_error', 'change', 'access', 'settings', 'cleanup', ...banKinds],
  bans: banKinds,
};

// 统一安全事件和规则的名称，避免把模型 401 直接解释成客户端密钥错误。
export function labels(t: Translate): Record<string, string> {
  return {
    auth: t('管理认证失败', 'Admin 401'), denied: t('管理访问被拒', 'Admin 403'),
    model_list: t('模型列表认证失败', 'Model list 401'),
    model: t('模型接口 401', 'Model 401'), scan: t('敏感路径探测', 'Sensitive path scan'),
    request_error: t('管理请求失败', 'Admin request failed'),
    change: t('管理写请求', 'Admin write request'), access: t('管理读取', 'Admin read'),
    settings: t('安全设置', 'Security settings'), pending: t('结果待核实', 'Pending'),
    cleanup: t('清理历史记录', 'History cleared'),
    ban: t('封禁', 'Ban'), unban: t('解禁', 'Unban'), failure: t('操作异常', 'Action error'),
  };
}

// 设置页显示操作说明，管理审计的筛选和列表只使用短名称。两者按后端操作标识对应。
export function operationDetails(t: Translate): Record<string, { label: string; description: string }> {
  return {
    config_read: {
      label: t('读取配置', 'Read configuration'),
      description: t('管理密钥验证和面板自动刷新都可能读取配置。', 'Admin key checks and automatic panel refreshes can both fetch settings.'),
    },
    yaml_read: {
      label: t('读取配置文件', 'Read configuration file'),
      description: t('查看或下载 CPA 的 config.yaml，文件可能包含密钥。', 'View or download the CPA config.yaml file, which may contain secrets.'),
    },
    yaml_write: {
      label: t('保存配置文件', 'Save configuration file'),
      description: t('提交整份 config.yaml，可能同时修改多项 CPA 设置。', 'Submit the full config.yaml file, potentially changing several CPA settings at once.'),
    },
    manager_write: {
      label: t('保存面板配置', 'Save panel settings'),
      description: t('保存面板的 CPA 连接、用量采集或凭证巡检等设置。', 'Save panel settings for the CPA connection, usage collection or credential inspections.'),
    },
    routing_write: {
      label: t('修改调度策略', 'Update routing strategy'),
      description: t('更改 CPA 在可用账号之间分配请求的方式。', 'Change how CPA distributes requests among available accounts.'),
    },
    logs_clear: {
      label: t('清空运行日志', 'Clear logs'),
      description: t('请求清空 CPA 运行日志，管理审计记录仍保留。', 'Request deletion of CPA runtime logs. Admin audit records are retained.'),
    },
    keys_read: {
      label: t('读取 API Key', 'Read API keys'),
      description: t('获取密钥列表。仪表盘和配置页也会发起此请求。', 'Fetch the key list. The dashboard and configuration page also make this request.'),
    },
    keys_replace: {
      label: t('替换 API Key 列表', 'Replace API keys'),
      description: t('提交完整的密钥列表，未列出的旧密钥可能失效。', 'Submit the entire key list. Omitted keys may stop working.'),
    },
    keys_update: {
      label: t('修改 API Key', 'Update API key'),
      description: t('单独修改某个密钥，审计中不保存新旧密钥值。', 'Edit one key. The audit log omits both the old and new values.'),
    },
    keys_delete: {
      label: t('删除 API Key', 'Delete API key'),
      description: t('移除指定密钥，使用它的客户端可能无法再访问。', 'Remove a key. Clients using it may lose access.'),
    },
    files_list: {
      label: t('查看凭证列表', 'List credentials'),
      description: t('查询账号凭证清单。仪表盘、监控和巡检都会调用。', 'List credentials for the dashboard, monitoring or inspections.'),
    },
    config_write: {
      label: t('修改 CPA 配置', 'Edit CPA configuration'),
      description: t('通过 v8 管理接口提交配置变更，不记录配置内容。', 'Submit configuration changes via v8. Configuration contents are omitted.'),
    },
    api_call: {
      label: t('代发 API 请求', 'Proxy API request'),
      description: t('请求 CPA 代发 API 调用，可能来自额度查询。不记录目标地址和请求内容。', 'Ask CPA to send an API request, including quota checks. The destination and payload are omitted.'),
    },
    files_models: {
      label: t('查看凭证模型', 'List credential models'),
      description: t('查询指定凭证的可用模型。', 'List available models for a credential.'),
    },
    files_verify: {
      label: t('验证凭证', 'Verify credential'),
      description: t('通过 CPA v8 接口验证凭证。', 'Request credential verification via CPA v8.'),
    },
    files_download: {
      label: t('读取凭证文件', 'Read credential file'),
      description: t('下载或编辑都可能读取凭证文件，不能据此确认文件已另存。', 'Downloads and editors can both read files. This does not confirm a file was saved.'),
    },
    files_upload: {
      label: t('上传凭证', 'Upload credentials'),
      description: t('向 CPA 导入一个或多个账号的凭证文件。', 'Import credential files for one or more accounts into CPA.'),
    },
    files_delete: {
      label: t('删除凭证', 'Delete credentials'),
      description: t('删除一个或多个凭证文件，可能影响相关账号的使用。', 'Request deletion of one or more credential files.'),
    },
    files_status: {
      label: t('修改凭证状态', 'Update credential status'),
      description: t('启用或停用凭证。面板可读取时显示请求的状态。', 'Enable or disable a credential. Panel details include the requested state when available.'),
    },
    files_fields: {
      label: t('修改凭证属性', 'Update credential fields'),
      description: t('修改凭证属性。面板仅展示可获取的状态、权重和优先级。', 'Edit a credential. Panel details may include the requested state, weight and priority.'),
    },
    files_refresh: {
      label: t('刷新凭证', 'Refresh credentials'),
      description: t('请求更新账号的授权凭证，刷新列表不会触发此项。', 'Request a credential renewal. Reloading the list does not trigger this event.'),
    },
    other_read: {
      label: t('其他管理读取', 'Other admin reads'),
      description: t('记录未单独列出的敏感读取，例如查询凭证可用的模型。', 'Log other sensitive reads, such as listing models available to a credential.'),
    },
    other_write: {
      label: t('其他管理写请求', 'Other admin writes'),
      description: t('记录未单独列出的管理写请求，例如保存模型价格。', 'Log other admin writes, such as saving model prices.'),
    },
  };
}

// 仅设置相关请求携带临时令牌。失效后关闭受保护的页面，不自动重放保存或清理请求。
export function securityApi(base: string, key: string, onLocked: () => void) {
  const origin = normalizeUsageServiceBase(base).replace(/\/+$/, '');
  const url = origin + '/usage-service/security-center';
  const options = { headers: { Authorization: 'Bearer ' + key }, timeout: 12000 };
  const session = settingsSession(origin, key);

  async function protectedRequest<T>(send: (config: typeof options) => Promise<{ data: T }>) {
    const token = session.read();
    const headers = token ? { ...options.headers, 'X-Security-Session': token } : options.headers;
    try {
      return (await send({ ...options, headers })).data;
    } catch (err) {
      if (axios.isAxiosError(err) && err.response?.data?.code === 'settings_session_required' && session.read() === token) {
        session.save('', false);
        onLocked();
      }
      throw err;
    }
  }

  return {
    board: async (params: Query, signal: AbortSignal) =>
      (await axios.get<Dashboard>(url, { ...options, params: params.tab === 'active' ? { tab: 'active' } : params, signal })).data,
    hasSession: () => !!session.read(),
    unlock: async (Password: string, remember: boolean, signal: AbortSignal) => {
      const { data } = await axios.post<{ Token: string }>(url + '/settings/session', { Password }, { ...options, signal });
      if (!signal.aborted) session.save(data.Token, remember);
    },
    settings: (signal: AbortSignal) =>
      protectedRequest(config => axios.get<SettingsSnapshot>(url + '/settings', { ...config, signal })),
    status: async (signal: AbortSignal) =>
      (await protectedRequest(config => axios.get<{ State: Fail2banState }>(url + '/status', { ...config, signal }))).State,
    list: async ({ page, pageSize }: Paging, signal: AbortSignal) =>
      (await axios.post<Bans>(url + '/ban', { Action: 'list', Page: page, PageSize: pageSize }, { ...options, signal })).data,
    lookup: async (IPs: string[], signal: AbortSignal) =>
      (await axios.post<BanSummary>(url + '/ban', { Action: 'lookup', IPs }, { ...options, signal })).data,
    previewHistory: (Scope: HistoryScope, signal: AbortSignal) =>
      protectedRequest(config => axios.post<HistoryPreview>(url + '/history/preview', { Scope }, { ...config, signal })),
    clearHistory: ({ Scope, ThroughID, Count }: HistoryPreview, signal: AbortSignal) =>
      protectedRequest(config => axios.post<HistoryPreview>(url + '/history/clear', { Scope, ThroughID, Count }, { ...config, signal })),
    save: (draft: Config) => protectedRequest(config => axios.put(url, draft, config)),
    previewProxy: (proxy: PanelProxy) =>
      protectedRequest(config => axios.post<ProxyPreview>(url + '/proxy/preview', proxy, config)),
    preview: (src: Source) => protectedRequest(config => axios.post<Preview>(url + '/preview', src, config)),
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
