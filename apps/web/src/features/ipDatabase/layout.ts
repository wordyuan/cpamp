import { roles, type DatabaseStatus, type Draft, type Format, type Mapping } from './api';

// 切换到自定义映射时沿用现有预设的列号，避免重新录入相同字段。
export const presets: Record<Exclude<Format, 'mapped'>, Mapping> = {
  standard_5: { country: 1, province: 2, city: 3, isp: 4, alpha2_code: 5 },
  legacy_5: { country: 1, province: 3, city: 4, isp: 5 },
  extended_6: { country: 1, province: 2, city: 3, district: 4, township: 5, isp: 6 },
  asn_7: { country: 1, province: 2, city: 3, district: 4, isp: 5, asn: 6, as_org: 7 },
  asn_8: { country: 1, province: 2, city: 3, district: 4, isp: 5, asn: 6, as_org: 7, company: 8 },
};

export type SampleFields = Partial<Record<typeof roles[number], string>>;

// 仅八段预设允许省略末尾空 Company，保留原始列号供测试预览使用。
export function sampleColumns(raw: string, format: Format) {
  const fields = raw.split('|');
  if (format === 'asn_8' && fields.length === 7) fields.push('');
  return fields;
}

// 演示查询和展示草稿都从原始列取值，保留同名行政层级，按服务端规则忽略占位值。
export function sampleFields(raw: string, layout: Pick<Draft, 'format' | 'mapping'>): SampleFields {
  const columns = layout.format === 'mapped' ? layout.mapping : presets[layout.format];
  const fields = sampleColumns(raw, layout.format);
  // 预设要求段数匹配，自定义映射只要求所选列存在，避免异常记录的列值错位。
  if (!columns) return {};
  const last = Math.max(...Object.values(columns));
  if (layout.format === 'mapped' ? last > fields.length : last !== fields.length) return {};
  const values: SampleFields = {};
  for (const role of roles) {
    const column = columns[role];
    if (!column) continue;
    const value = fields[column - 1]?.trim();
    if (!value || value === 'Reserved' || (value === '0' && role !== 'longitude' && role !== 'latitude')) continue;
    values[role] = value;
  }
  return values;
}

// 同一文件换了布局也可单独预览，生效库仍按原映射查询。
export function hasCandidate({ source, custom, active }: DatabaseStatus, draft: Draft) {
  if (!custom) return false;
  return source !== 'custom' || active?.id !== custom.id || active?.format !== draft.format ||
    roles.some(role => active?.mapping?.[role] !== draft.mapping?.[role]);
}

// 与服务端的 Unmap 一致，IPv4 映射地址使用 IPv4 的文件。最终合法性由查询端检查。
export function lookupFamily(ip: string) {
  if (!ip.includes(':')) return 'ipv4';
  try {
    const host = new URL('http://[' + ip + ']').hostname;
    if (/^\[::ffff:[\da-f]+:[\da-f]+\]$/.test(host)) return 'ipv4';
  } catch {
    // 输入未完成时仍展示 IPv6 的选项。
  }
  return 'ipv6';
}
