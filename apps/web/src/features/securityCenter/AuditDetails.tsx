import { Fragment, type ReactNode } from 'react';
import { IpLocation } from '@/components/common/IpLocation';
import { Drawer } from '@/components/ui/Drawer';
import { labels, operationDetails, type SecurityEvent, type Translate } from './security';
import s from './SecurityCenter.module.scss';

// 旧记录和未提供提示的浏览器按原始 UA 识别。Windows NT 10.0 无法区分 Windows 10 和 11。
function clientInfo(audit: SecurityEvent['Audit'], t: Translate) {
  const ua = audit?.UserAgent ?? '';
  const system = audit?.System || (
    /Android/i.test(ua) ? 'Android' : /iPhone|iPad|iPod/i.test(ua) ? 'iOS'
      : /Windows/i.test(ua) ? 'Windows' : /CrOS/i.test(ua) ? 'ChromeOS'
      : /Macintosh|Mac OS X/i.test(ua) ? 'macOS' : /Linux/i.test(ua) ? 'Linux' : undefined
  );
  let device = audit?.Device;
  if (!device) {
    if (/iPad|Tablet/i.test(ua)) device = 'Tablet';
    else if (/iPhone|iPod|Mobile/i.test(ua)) device = 'Mobile';
    else if (/^(Windows|macOS|Chrome ?OS)/.test(system ?? '')) device = 'Desktop';
  }
  const devices = { Desktop: t('桌面设备', 'Desktop'), Tablet: t('平板设备', 'Tablet'), Mobile: t('移动设备', 'Mobile') };
  const arch = audit?.Arch === 'x86' ? (audit.Bitness === '64' ? 'x86-64' : 'x86')
    : audit?.Arch === 'arm' ? (audit.Bitness === '64' ? 'ARM64' : 'ARM') : undefined;
  const client = audit?.Client || browserFromUA(ua);
  return { system, client, device: device && devices[device], arch };
}

// 先匹配 Edge 等具体品牌，再匹配兼容标识。精简 UA 的零后缀只展示主版本。
function browserFromUA(ua: string) {
  const products = [
    ['Microsoft Edge', /(?:Edg|EdgA|EdgiOS)\/([\d.]+)/],
    ['Opera', /OPR\/([\d.]+)/],
    ['Firefox', /(?:Firefox|FxiOS)\/([\d.]+)/],
    ['Chrome', /(?:Chrome|CriOS)\/([\d.]+)/],
    ['Safari', /Version\/([\d.]+).*Safari\//],
    ['curl', /curl\/([\d.]+)/],
  ] as const;
  for (const [name, pattern] of products) {
    const match = ua.match(pattern);
    if (match) return name + ' ' + match[1].replace(/\.0\.0\.0$/, '');
  }
}

// 疑似转发的两端分别展示各自的归属组织和采集信息，原始 UA 默认折叠供核对。
export function AuditDetails({ event, onClose, t }: { event: SecurityEvent; onClose: () => void; t: Translate }) {
  const operations = operationDetails(t);
  const kinds = labels(t);
  const records = event.PossibleForward ? [event, event.PossibleForward] : [event];
  return <Drawer open title={t('管理审计详情', 'Audit details')} onClose={onClose} width={560}>
    <div className={s.auditDetails}>
      {records.map(e => {
        const a = e.Audit;
        const { system, client, device, arch } = clientInfo(a, t);
        const rows: [string, ReactNode][] = [
          [t('时间', 'Time'), new Date(e.At * 1000).toLocaleString()],
          [t('操作', 'Operation'), e.Operation && operations[e.Operation]?.label],
          [t('操作对象', 'Target'), e.Target === '*' ? t('全部凭证', 'All credentials') : e.Target],
          [t('请求状态', 'Requested state'), a?.Disabled === undefined ? undefined : a.Disabled ? t('停用', 'Disable') : t('启用', 'Enable')],
          [t('请求权重', 'Requested weight'), a?.Weight],
          [t('请求优先级', 'Requested priority'), a?.Priority],
          [t('请求', 'Request'), e.Method + ' ' + e.Path],
          [t('状态码', 'Status'), e.Status],
          [t('耗时', 'Duration'), a?.Duration],
          ['IP', e.IP],
          [t('代理对端', 'Proxy peer'), e.Peer],
          [t('归属地', 'Region'), e.IP && <IpLocation region={e.Region} isp={e.ISP} asOrg={e.ASOrg} />],
          [t('操作系统', 'Operating system'), system],
          [t('客户端', 'Client'), client],
          [t('设备类型', 'Device type'), device],
          [t('处理器架构', 'CPU architecture'), arch],
          [t('系统位数', 'Platform bitness'), a?.Bitness && a.Bitness + t(' 位', '-bit')],
          [t('请求协议', 'Protocol'), a?.Protocol],
          [t('首选语言', 'Language'), a?.Language],
        ];
        return <section key={e.ID}>
          <h3>{e.Source} · {kinds[e.Kind]}</h3>
          <dl>{rows.map(([label, value]) => value !== undefined && value !== '' && <Fragment key={label}>
            <dt>{label}</dt><dd>{value}</dd>
          </Fragment>)}</dl>
          {a?.UserAgent && <details>
            <summary>{t('原始 User-Agent', 'Raw User-Agent')}</summary>
            <code>{a.UserAgent}</code>
          </details>}
        </section>;
      })}
      <small>{t(
        '系统、客户端和设备信息根据请求头推测，可能被伪造。CPA 访问日志没有客户端请求头或正文。请求值不代表变更已生效。',
        'OS, client and device details are inferred from headers and can be spoofed. CPA access logs omit client headers and bodies. Requested values do not confirm a change.'
      )}</small>
    </div>
  </Drawer>;
}
