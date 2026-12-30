import { defaultDisplay, placeFields, type databaseApi, type DatabaseFile, type DatabaseStatus, type Family } from './api';
import { sampleFields } from './layout';

// 文档地址有固定样本。三种文件从同一条记录取列，切换库或调整映射不改变该地址的原始信息。
const samples = [
  {
    ip: '192.0.2.15', asn8: '中国|山东省|济南市|历下区|中国联通|AS4837|CHINA UNICOM China169 Backbone|中国联合网络通信有限公司',
    township: '泉城路街道', code: 'CN', currency: 'CNY', longitude: '117.02', latitude: '36.67',
  },
  {
    ip: '203.0.113.26', asn8: '中国|广东省|深圳市|宝安区|中国电信|AS4134|CHINANET Backbone|中国电信股份有限公司',
    township: '新安街道', code: 'CN', currency: 'CNY', longitude: '113.88311', latitude: '22.55371',
  },
  {
    ip: '198.51.100.8', asn8: 'Japan|Tokyo|Tokyo|Chiyoda|Example ISP|AS64501|Example Network|Example Japan Ltd.',
    township: 'Marunouchi', code: 'JP', currency: 'JPY', longitude: '139.76', latitude: '35.68',
  },
  {
    ip: '2001:db8:42::7', asn8: 'United States|California|San Francisco|Mission|Example Network Services|AS64502|Example Backbone|Example West LLC',
    township: 'Mission District', code: 'US', currency: 'USD', longitude: '-122.42', latitude: '37.76',
  },
  {
    ip: '192.0.2.17', asn8: '中国|上海市|上海市|浦东新区|中国联通|AS4837|CHINA UNICOM China169 Backbone|上海联通',
    township: '陆家嘴街道', code: 'CN', currency: 'CNY', longitude: '121.50', latitude: '31.24',
  },
];

export const demoTestIP = samples[0].ip;

// 其他公网地址按规范化后的字符稳定分配模拟记录，不访问外部服务。原始列序由文件决定，独立于字段映射。
function demoRaw(ip: string, format: 'standard_5' | 'asn_8' | 'mapped') {
  const index = Array.from(ip).reduce((sum, char) => sum + char.charCodeAt(0), 0) % samples.length;
  const sample = samples.find(item => item.ip === ip) ?? samples[index];
  if (format === 'asn_8') return sample.asn8;
  const [country, province, city, district, isp, asn, org, company] = sample.asn8.split('|');
  if (format === 'standard_5') return [country, province, city, isp, sample.code].join('|');
  return [country, province, city, district, isp, sample.longitude, sample.latitude, asn,
    sample.code, sample.currency, org, company, sample.township].join('|');
}

// 校验并规范化输入，IPv4 映射地址与对应的 IPv4 共用样本和内网判断。
function demoAddress(ip: string): { family: Family; address: string } {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip) && ip.split('.').every(part => Number(part) <= 255 && String(Number(part)) === part)) {
    return { family: 'ipv4', address: ip };
  }
  if (ip.includes(':') && /^[\da-f:.]+$/i.test(ip)) {
    try {
      const address = new URL('http://[' + ip + ']').hostname.slice(1, -1);
      if (!address.startsWith('::ffff:')) return { family: 'ipv6', address };
      const words = address.slice(7).split(':');
      if (words.length !== 2) return { family: 'ipv6', address };
      const bytes = words.flatMap(word => {
        const n = parseInt(word, 16);
        return [n >> 8, n & 255];
      });
      return { family: 'ipv4', address: bytes.join('.') };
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
  const custom: DatabaseFile = {
    id: 'sample', name: 'demo_ipv4.xdb', size: 86402640, format: 'asn_8', sample: demoRaw(demoTestIP, 'asn_8'),
  };
  let rows: DatabaseStatus[] = [
    { family: 'ipv4', revision: '0', source: 'custom', official: v4, custom, active: custom, loadedAt, fallback: false },
    { family: 'ipv6', revision: '0', source: 'official', official: v6, custom: null, active: v6, loadedAt, fallback: false },
  ];

  let display = defaultDisplay;
  const api: ReturnType<typeof databaseApi> = {
    display: async () => display,
    saveDisplay: async (_, next) => { display = next; },
    status: async () => rows,
    // 按测试 IP 获取原始列，再用所选库的生效映射或候选草稿解析。
    test: async (ip, _signal, query) => {
      const { family, address } = demoAddress(ip);
      if (query.family !== family) throw new Error('input');
      const row = rows[family === 'ipv4' ? 0 : 1];
      if (/^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|::1$|f[cd][a-f\d]{2}:|fe[89ab][a-f\d]:)/i.test(address)) {
        return { ip, family, source: 'local', format: '', region: 'local', isp: '', raw: '' };
      }
      const pending = query.target === 'candidate';
      const file = pending ? row.custom : query.target === 'official' ? row.official : row.active;
      if (!file) throw new Error('database');
      const customFormat = file.id === custom.id || family === 'ipv6' ? 'asn_8' : 'mapped';
      const raw = demoRaw(address, query.target === 'official' ? 'standard_5' : customFormat);
      const format = query.format ?? file.format;
      const values = sampleFields(raw, { format, mapping: pending ? query.mapping : file.mapping });
      const places = placeFields.map(role => values[role]);
      // 只合并相邻同名层级，原始列保留供下方展示草稿自行选择。
      const place = (levels: typeof places) => levels.filter(Boolean)
        .filter((name, i, names) => name !== names[i - 1]).join(' · ');
      return {
        ip, family, format, raw, source: query.target === 'official' ? 'official' : 'custom',
        region: place(places.slice(0, 3)),
        detail: place(places),
        isp: values.isp ?? '',
        alpha2_code: values.alpha2_code,
        longitude: values.longitude,
        latitude: values.latitude,
        asn: values.asn,
        as_org: values.as_org,
        company: values.company,
        currency: values.currency,
      };
    },
    // 模拟上传、切换和撤销替换，刷新状态时仍保留本次演示的更改。
    change: async (row, change) => {
      const next = { ...row, revision: String(Number(row.revision) + 1) };
      if (change.action === 'upload') {
        const { name, size } = change.file;
        if (!/\.xdb$/i.test(name)) throw new Error('input');
        const format = row.family === 'ipv4' ? 'mapped' : 'asn_8';
        next.custom = { id: next.revision, name, size, format, sample: demoRaw(demoTestIP, format) };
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
