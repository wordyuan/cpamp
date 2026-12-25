import axios from 'axios';
import { normalizeUsageServiceBase } from '@/services/api/usageService';

export type Family = 'ipv4' | 'ipv6';
export type Source = 'official' | 'custom';
export type Format = 'standard_5' | 'legacy_5' | 'extended_6' | 'mapped';
export type Target = Source | 'candidate';
export const extraFields = ['alpha2_code', 'longitude', 'latitude', 'asn'] as const;
export const roles = ['country', 'province', 'city', 'district', 'township', 'isp', ...extraFields] as const;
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

export type Change =
  | { action: 'upload'; file: File }
  | ({ action: 'select' } & Draft)
  | { action: 'delete' };

// 上传直接传输二进制文件。版本号绑定管理员看到的快照，服务端负责决定文件路径。
export function databaseApi(base: string, key: string) {
  const url = normalizeUsageServiceBase(base).replace(/\/+$/, '') + '/usage-service/ipregion/';
  const options = { headers: { Authorization: 'Bearer ' + key }, timeout: 15000 };
  return {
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
    change: async ({ family, revision }: DatabaseStatus, change: Change, signal: AbortSignal) => {
      const upload = change.action === 'upload' ? change.file : null;
      const params = change.action === 'select'
        ? { family, revision, source: change.source, format: change.format, mapping: JSON.stringify(change.mapping) }
        : { family, revision, name: upload?.name };
      const { data } = await axios.post<{ updated: boolean }>(url + change.action, upload, {
        headers: { ...options.headers, 'Content-Type': 'application/octet-stream' },
        timeout: upload ? 310000 : 60000,
        params,
        signal,
      });
      if (!data?.updated) throw new Error('Unconfirmed IP database change');
    },
  };
}
