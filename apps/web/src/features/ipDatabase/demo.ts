import type { databaseApi, DatabaseFile, DatabaseStatus, Family, Mapping } from './api';
import { lookupFamily, presets } from './layout';

const sample = {
  standard_5: '中国|山东省|济南市|中国联通|CN',
  mapped: '中国|广东|深圳|宝安|电信|113.88311|22.55371|AS4134|CN|CNY',
  extended_6: '中国|山东省|济南市|历下区|泉城路街道|中国联通',
};

// 仅做本地地址格式检查，避免把任意文本当作一次成功的演示查询。
function demoFamily(ip: string): Family {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip) && ip.split('.').every(part => Number(part) <= 255)) {
    return 'ipv4';
  }
  if (ip.includes(':') && /^[\da-f:.]+$/i.test(ip)) {
    try {
      // URL 构造器只解析 IPv6 字面量，不发起网络请求。
      new URL('http://[' + ip + ']');
      return lookupFamily(ip);
    } catch {
      throw new Error('input');
    }
  }
  throw new Error('input');
}

// 每次进入页面创建独立的演示状态。文件只取名称和大小，不读取内容或访问管理服务。
export function createDemoDatabaseApi() {
  const loadedAt = new Date().toISOString();
  const v4: DatabaseFile = { name: 'ip2region_v4.xdb', size: 11124956, format: 'standard_5', origin: 'preset' };
  const v6: DatabaseFile = { name: 'ip2region_v6.xdb', size: 37283723, format: 'standard_5', origin: 'preset' };
  const custom: DatabaseFile = { id: 'sample', name: 'demo_ipv4.xdb', size: 86402640, format: 'extended_6', sample: sample.extended_6 };
  let rows: DatabaseStatus[] = [
    { family: 'ipv4', revision: '0', source: 'custom', official: v4, custom, active: custom, loadedAt, fallback: false },
    { family: 'ipv6', revision: '0', source: 'official', official: v6, custom: null, active: v6, loadedAt, fallback: false },
  ];

  const api: ReturnType<typeof databaseApi> = {
    status: async () => rows,
    // 按所选列号读取网络信息和货币，便于对比生效和待应用的映射。
    test: async (ip, _signal, query) => {
      const family = demoFamily(ip);
      if (query.family !== family) throw new Error('input');
      const row = rows[family === 'ipv4' ? 0 : 1];
      if (/^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|::1$|f[cd][a-f\d]{2}:|fe[89ab][a-f\d]:)/i.test(ip)) {
        return { ip, family, source: 'local', format: '', region: 'local', isp: '', raw: '' };
      }
      const pending = query.target === 'candidate';
      const file = pending ? row.custom : query.target === 'official' ? row.official : row.active;
      if (!file) throw new Error('database');
      const raw = file.sample ?? sample.standard_5;
      const format = query.format ?? file.format;
      const mapping = format === 'mapped' ? (pending ? query.mapping : file.mapping) : presets[format];
      const fields = raw.split('|');
      const value = (role: keyof Mapping) => {
        const column = mapping?.[role];
        return column ? fields[column - 1] : undefined;
      };
      const location = [value('country'), value('province'), value('city')];
      return {
        ip, family, format, raw, source: query.target === 'official' ? 'official' : 'custom',
        region: location.filter(Boolean).join(' · '),
        detail: [...location, value('district'), value('township')].filter(Boolean).join(' · '),
        isp: value('isp') ?? '',
        alpha2_code: value('alpha2_code'),
        longitude: value('longitude'),
        latitude: value('latitude'),
        asn: value('asn'),
        as_org: value('as_org'),
        currency: value('currency'),
      };
    },
    // 模拟上传、切换和撤销替换，刷新状态时仍保留本次演示的更改。
    change: async (row, change) => {
      const next = { ...row, revision: String(Number(row.revision) + 1) };
      if (change.action === 'upload') {
        const { name, size } = change.file;
        if (!/\.xdb$/i.test(name)) throw new Error('input');
        const format = row.family === 'ipv4' ? 'mapped' : 'standard_5';
        next.custom = { id: next.revision, name, size, format, sample: sample[format] };
      } else if (change.action === 'delete') {
        next.custom = row.source === 'custom' ? row.active : null;
      } else {
        const file = row[change.source];
        if (!file) throw new Error('database');
        next.source = change.source;
        next.active = { ...file, format: change.format, mapping: change.mapping };
        if (change.source === 'custom') next.custom = next.active;
        next.loadedAt = new Date().toISOString();
      }
      rows = rows.map(item => item.family === row.family ? next : item);
    },
  };

  // 演示更新计划只包含 IPv4，保留当前自定义库。
  function updateOfficial() {
    const [row, ipv6] = rows;
    const official: DatabaseFile = { ...v4, size: 11 * 1024 * 1024, origin: 'online' };
    const next = { ...row, official, revision: String(Number(row.revision) + 1) };
    if (row.source === 'official') {
      next.active = official;
      next.loadedAt = new Date().toISOString();
    }
    rows = [next, ipv6];
  }

  return { api, updateOfficial };
}
