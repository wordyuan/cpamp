import axios, { type AxiosProgressEvent } from 'axios';
import { normalizeUsageServiceBase } from '@/services/api/usageService';

export type Family = 'ipv4' | 'ipv6';
export type Source = 'official' | 'custom';
export type Format = 'standard_5' | 'legacy_5' | 'extended_6' | 'asn_7' | 'asn_8' | 'mapped';
export type Target = Source | 'candidate';
// 映射表单按展示顺序排列，实际列号由预设或已保存的映射决定。
export const roles = [
  'alpha2_code', 'country', 'province', 'city', 'district', 'township',
  'isp', 'asn', 'as_org', 'company', 'currency', 'longitude', 'latitude',
] as const;
export const extraFields = ['alpha2_code', 'asn', 'as_org', 'company', 'currency', 'longitude', 'latitude'] as const;
export type Mapping = Partial<Record<typeof roles[number], number>>;
export type Draft = { source: Source; format: Format; mapping?: Mapping };

export interface DatabaseFile {
  name: string;
  size: number;
  format: Format;
  mapping?: Mapping;
  sample?: string;
  origin?: 'preset' | 'online';
  id?: string;
}

export interface DatabaseStatus {
  family: Family;
  revision: string;
  source: Source;
  active: DatabaseFile | null;
  official: DatabaseFile | null;
  custom: DatabaseFile | null;
  loadedAt: string | null;
  fallback: boolean;
}

export interface Preview extends Partial<Record<typeof extraFields[number], string>> {
  ip: string;
  family: Family;
  source: Source | 'local';
  format: Format | '';
  region: string;
  detail?: string;
  isp: string;
  raw: string;
}

export const placeFields = ['country', 'province', 'city', 'district', 'township'] as const;
export const networkFields = ['isp', 'asn', 'as_org', 'company'] as const;
export type DisplaySettings = Record<typeof placeFields[number] | typeof networkFields[number], boolean> & {
  style: 'compact' | 'single' | 'full';
  separator: string;
  deduplicate: boolean;
  truncate: boolean;
};

export const defaultDisplay: DisplaySettings = {
  country: true, province: true, city: true, district: true, township: false,
  isp: true, asn: false, as_org: true, company: false,
  style: 'compact', separator: ' · ', deduplicate: true, truncate: true,
};

export type Change =
  | { action: 'upload'; file: File }
  | ({ action: 'select' } & Draft)
  | { action: 'delete' };

// 上传直接传输二进制文件。版本号绑定管理员看到的快照，服务端负责决定文件路径。
export function databaseApi(base: string, key: string) {
  const url = normalizeUsageServiceBase(base).replace(/\/+$/, '') + '/usage-service/ipregion/';
  const options = { headers: { Authorization: 'Bearer ' + key }, timeout: 15000 };
  return {
    // 展示设置独立保存，不提交数据库卡片中尚未应用的字段映射。
    display: async (signal: AbortSignal) =>
      (await axios.get<DisplaySettings>(url + 'display', { ...options, signal })).data,
    saveDisplay: async (previous: DisplaySettings, next: DisplaySettings, signal: AbortSignal) => {
      const { data } = await axios.post<{ updated: boolean }>(url + 'display', { previous, next }, { ...options, signal });
      if (!data?.updated) throw new Error('Unconfirmed IP display change');
    },
    status: async (signal: AbortSignal) => {
      const { data } = await axios.get<DatabaseStatus[]>(url + 'status', { ...options, signal });
      if (!Array.isArray(data) || data.length !== 2 || data[0]?.family !== 'ipv4' || data[1]?.family !== 'ipv6') {
        throw new Error('Invalid IP database status');
      }
      return data;
    },
    // 测试与应用传递相同的列号映射。仅待应用文件使用页面草稿。
    test: async (ip: string, signal: AbortSignal, query: {
      family: Family; revision: string; target: Target; format?: Format; mapping?: Mapping;
    }) => {
      const params = { ip, ...query, mapping: JSON.stringify(query.mapping) };
      return (await axios.get<Preview>(url + 'test', { ...options, params, signal })).data;
    },
    // 仅上传时监听浏览器发送进度，服务端确认仍以响应中的 updated 为准。
    change: async ({ family, revision }: DatabaseStatus, change: Change, signal: AbortSignal,
      onUploadProgress?: (event: AxiosProgressEvent) => void) => {
      const upload = change.action === 'upload' ? change.file : null;
      const params = change.action === 'select'
        ? { family, revision, source: change.source, format: change.format, mapping: JSON.stringify(change.mapping) }
        : { family, revision, name: upload?.name };
      const { data } = await axios.post<{ updated: boolean }>(url + change.action, upload, {
        headers: { ...options.headers, 'Content-Type': 'application/octet-stream' },
        timeout: upload ? 310000 : 60000,
        onUploadProgress: upload ? onUploadProgress : undefined,
        params,
        signal,
      });
      if (!data?.updated) throw new Error('Unconfirmed IP database change');
    },
  };
}
