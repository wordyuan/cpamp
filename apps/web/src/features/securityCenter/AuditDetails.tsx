import { Fragment } from 'react';
import { Drawer } from '@/components/ui/Drawer';
import { labels, operationDetails, type SecurityEvent, type Translate } from './security';
import s from './SecurityCenter.module.scss';

// 只在打开详情时解析常见 UA，保留原文供核对。系统和客户端均为推测。
function clientInfo(ua: string) {
  const system = /Android/i.test(ua) ? 'Android' : /iPhone|iPad|iPod/i.test(ua) ? 'iOS'
    : /Windows/i.test(ua) ? 'Windows' : /CrOS/i.test(ua) ? 'ChromeOS'
    : /Macintosh|Mac OS X/i.test(ua) ? 'macOS' : /Linux/i.test(ua) ? 'Linux' : undefined;
  const products = [
    ['Edge', /(?:Edg|EdgA|EdgiOS)\/([\d.]+)/],
    ['Opera', /OPR\/([\d.]+)/],
    ['Firefox', /(?:Firefox|FxiOS)\/([\d.]+)/],
    ['Chrome', /(?:Chrome|CriOS)\/([\d.]+)/],
    ['Safari', /Version\/([\d.]+).*Safari\//],
    ['curl', /curl\/([\d.]+)/],
  ] as const;
  for (const [name, pattern] of products) {
    const match = ua.match(pattern);
    if (match) return { system, client: name + ' ' + match[1] };
  }
  return { system, client: undefined };
}

// 同一次疑似转发分别展示两端实际记录，避免把面板请求头或耗时归到 CPA。
export function AuditDetails({ event, onClose, t }: { event: SecurityEvent; onClose: () => void; t: Translate }) {
  const operations = operationDetails(t);
  const kinds = labels(t);
  const records = event.PossibleForward ? [event, event.PossibleForward] : [event];
  return <Drawer open title={t('管理审计详情', 'Audit details')} onClose={onClose} width={560}>
    <div className={s.auditDetails}>
      {records.map(e => {
        const a = e.Audit;
        const { system, client } = clientInfo(a?.UserAgent ?? '');
        const rows: [string, string | number | undefined][] = [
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
          [t('归属地', 'Region'), [e.Region, e.ISP].filter(Boolean).join(' · ')],
          [t('系统（推测）', 'Likely OS'), system],
          [t('客户端（推测）', 'Likely client'), client],
          [t('请求协议', 'Protocol'), a?.Protocol],
          [t('首选语言', 'Language'), a?.Language],
          ['User-Agent', a?.UserAgent],
        ];
        return <section key={e.ID}>
          <h3>{e.Source} · {kinds[e.Kind]}</h3>
          <dl>{rows.map(([label, value]) => value !== undefined && value !== '' && <Fragment key={label}>
            <dt>{label}</dt><dd>{value}</dd>
          </Fragment>)}</dl>
        </section>;
      })}
      <small>{t(
        '仅展示采集到的字段。CPA 访问日志没有客户端请求头或正文。客户端信息可伪造，请求值不代表变更已生效。',
        'Only captured fields are shown. CPA access logs omit client headers and bodies. Client information can be spoofed. Requested values do not confirm a change.'
      )}</small>
    </div>
  </Drawer>;
}
