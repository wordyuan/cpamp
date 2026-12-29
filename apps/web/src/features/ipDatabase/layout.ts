import { roles, type DatabaseStatus, type Draft, type Format, type Mapping } from './api';

// 切换到自定义映射时沿用现有预设的列号，避免重新录入相同字段。
export const presets: Record<Exclude<Format, 'mapped'>, Mapping> = {
  standard_5: { country: 1, province: 2, city: 3, isp: 4, alpha2_code: 5 },
  legacy_5: { country: 1, province: 3, city: 4, isp: 5 },
  extended_6: { country: 1, province: 2, city: 3, district: 4, township: 5, isp: 6 },
  asn_7: { country: 1, province: 2, city: 3, district: 4, isp: 5, asn: 6, as_org: 7 },
};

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
