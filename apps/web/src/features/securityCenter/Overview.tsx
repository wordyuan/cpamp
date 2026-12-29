import { useState, type ReactNode } from 'react';
import { IpLocation } from '@/components/common/IpLocation';
import { Button } from '@/components/ui/Button';
import { IconBan, IconChevronLeft, IconChevronRight, IconGlobe, IconKey, IconShield, IconTriangleAlert } from '@/components/ui/icons';
import { labels, type BanSummary, type Dashboard, type Item, type Translate } from './security';
import s from './SecurityCenter.module.scss';

interface Props {
  data: Dashboard;
  bans?: BanSummary;
  pager: ReactNode;
  t: Translate;
  inspect: (ip: string) => void;
  banAction: (ip: string, eligible: boolean, reason: string) => ReactNode;
}

// 小卡片仅翻阅已聚合的有限排名，不重复请求概览和封禁状态。
function Rank({ title, items, t, names }: {
  title: string;
  items: Pick<Item, 'Label' | 'N'>[] | null;
  t: Translate;
  names?: Record<string, string>;
}) {
  const [current, setCurrent] = useState(1);
  const pages = Math.ceil((items?.length ?? 0) / 5);
  const page = Math.min(current, Math.max(1, pages));
  return <section className={s.panel}>
    <div className={s.between}>
      <h3>{title}</h3>
      {pages > 1 && <div className={s.row}>
        <Button variant="secondary" size="xs" aria-label={title + t('上一页', ' previous')} disabled={page <= 1}
          onClick={() => setCurrent(page - 1)}><IconChevronLeft size={14} /></Button>
        <small>{page}/{pages}</small>
        <Button variant="secondary" size="xs" aria-label={title + t('下一页', ' next')} disabled={page >= pages}
          onClick={() => setCurrent(page + 1)}><IconChevronRight size={14} /></Button>
      </div>}
    </div>
    {!items?.length && <small>{t('暂无记录', 'No records')}</small>}
    {items?.slice((page - 1) * 5, page * 5).map(v => <div key={v.Label} className={s.rank}>
      <span>{names?.[v.Label] ?? (v.Label || t('未知', 'Unknown'))}</span>
      <strong>{v.N.toLocaleString()}</strong>
      <i style={{ width: (100 * v.N / items[0].N) + '%' }} />
    </div>)}
  </section>;
}

// 按服务端窗口补齐趋势空桶。归属组织只随单个 IP 展示，地区排行继续按城市汇总。
export function Overview({ data, bans, t, inspect, pager, banAction }: Props) {
  const names = labels(t);
  const bars = Array<number>(data.Step === 3600 ? 24 : Math.round((data.Now - data.Since) / data.Step)).fill(0);
  for (const item of data.Trend ?? []) bars[Math.min(bars.length - 1, +item.Label)] += item.N;
  const max = Math.max(1, ...bars);
  const blocked = bans && new Set(bans.Matches);
  const metrics = [
    { label: t('管理认证失败', 'Admin 401'), value: data.Failures, icon: IconKey, tone: 'warning' },
    { label: t('可疑 IP', 'Suspicious IPs'), value: data.Hosts, icon: IconGlobe, tone: 'primary' },
    { label: t('当前封禁 IP', 'Banned IPs'), value: bans?.Unique ?? '—', icon: IconBan, tone: 'primary' },
    { label: t('管理访问被拒', 'Admin 403'), value: data.Denied, icon: IconShield, tone: 'success' },
    { label: t('高风险事件', 'High risk'), value: data.High, icon: IconTriangleAlert, tone: 'danger' },
  ];
  return <>
    <div className={s.metrics}>
      {metrics.map(({ label, value, icon: Icon, tone }) => <div key={label} className={s.panel}>
        <small className={s.metricLabel}>
          <span className={s.metricIcon} data-tone={tone}><Icon size={16} /></span>
          {label}
        </small>
        <b>{value.toLocaleString()}</b>
      </div>)}
    </div>
    <section className={s.panel}>
      <div className={s.between}>
        <h3>{t('异常事件趋势', 'Suspicious events')}</h3>
        <small>{t('合计 ', 'Total ')}{bars.reduce((a, b) => a + b, 0).toLocaleString()}</small>
      </div>
      <div className={s.chart}>
        {bars.map((n, i) => {
          const date = new Date((data.Since + data.Step * i) * 1000);
          const label = date.toLocaleString() + ' · ' + n;
          return <div key={i} title={label} aria-label={label}>
            <i style={{ height: (100 * n / max) + '%' }} />
            <span>{i % Math.ceil(bars.length / 7) === 0
              ? data.Step === 3600 ? date.getHours() + 'h' : date.getMonth() + 1 + '/' + date.getDate()
              : ''}</span>
          </div>;
        })}
      </div>
    </section>
    <div className={s.ranks}>
      <Rank title={t('事件类型', 'Types')} items={data.Types} names={names} t={t} />
      <Rank title={t('日志来源 · 前 10', 'Sources · top 10')} items={data.Sources} t={t} />
      <Rank title={t('归属地 · 前 50 个 IP', 'Regions · top 50 IPs')} items={data.Regions} t={t} />
      <Rank title={t('访问路径 · 前 10', 'Paths · top 10')} items={data.Routes} t={t} />
    </div>
    <section className={s.panel}>
      <h3>{t('可疑 IP 排行', 'Suspicious IPs')}</h3>
      <div className={s.scroll}><table>
        <thead><tr>
          <th>IP</th><th>{t('归属地', 'Region')}</th>
          <th>{t('异常事件', 'Events')}</th><th>{t('高风险', 'High risk')}</th>
          <th>{t('最近出现', 'Last seen')}</th><th>Fail2ban</th><th>{t('操作', 'Actions')}</th>
        </tr></thead>
        <tbody>{data.IPs?.map(v => <tr key={v.Label}>
          <td><button className={s.link} onClick={() => inspect(v.Label)}>{v.Label}</button></td>
          <td><IpLocation region={v.Region} isp={v.ISP} asOrg={v.ASOrg} /></td>
          <td>{v.N}</td><td className={v.High ? s.risk : ''}>{v.High}</td>
          <td>{new Date(v.Last * 1000).toLocaleString()}</td>
          <td>{!blocked ? '—' : blocked.has(v.Label) ? t('已封禁', 'Banned') : t('未封禁', 'Not banned')}</td>
          <td>{blocked?.has(v.Label) ? '—' : banAction(v.Label, !!v.Eligible,
            t('可疑 IP 排行', 'Suspicious IPs') + ' · ' + v.N + t(' 条异常事件', ' suspicious events'))}</td>
        </tr>)}</tbody>
      </table></div>
      {!data.IPs?.length && <small>{t('当前范围暂无异常事件', 'No suspicious events in this window')}</small>}
      {pager}
    </section>
  </>;
}
