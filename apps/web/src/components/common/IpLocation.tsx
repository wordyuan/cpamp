import { useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import styles from './IpLocation.module.scss';

type Props = {
  region?: string;
  isp?: string;
  asn?: string;
  asOrg?: string;
  company?: string;
  displayStyle?: 'compact' | 'single' | 'full';
  wrap?: boolean;
};

// 用量分析、审计和设置预览共用布局。仅在实际截断时占用键盘焦点并支持点按展开。
export function IpLocation({ region, isp, asn, asOrg, company, displayStyle = 'compact', wrap }: Props) {
  const { t } = useTranslation();
  const root = useRef<HTMLSpanElement>(null);
  const [clipped, setClipped] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const network = [isp, asn, asOrg, company].filter(Boolean);
  const location = region === 'local'
    ? t('usage_analytics.client_ip_local')
    : region || (network.length ? '' : t('usage_analytics.client_ip_unknown'));
  const text = [location, ...network].filter(Boolean).join('\n');

  useLayoutEffect(() => {
    setExpanded(false);
  }, [text, displayStyle, wrap]);

  useLayoutEffect(() => {
    const node = root.current;
    if (!node || expanded) return;
    if (wrap) {
      setClipped(false);
      return;
    }
    // 表格宽度和抽屉开合都会影响截断状态，按实际内容宽度决定交互。
    const measure = () => setClipped(Array.from(node.querySelectorAll('[data-line], small'))
      .some(line => line.scrollWidth > line.clientWidth));
    measure();
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(measure);
    observer.observe(node);
    return () => observer.disconnect();
  }, [text, displayStyle, expanded, wrap]);

  return (
    <span
      ref={root}
      className={[styles.location, styles[displayStyle], (wrap || expanded) && styles.wrap].filter(Boolean).join(' ')}
      title={clipped && !expanded ? text : undefined}
      role={clipped ? 'button' : undefined}
      aria-expanded={clipped ? expanded : undefined}
      tabIndex={clipped ? 0 : undefined}
      onClick={clipped ? event => {
        event.stopPropagation();
        event.currentTarget.focus();
        setExpanded(!expanded);
      } : undefined}
      onBlur={() => setExpanded(false)}
      onKeyDown={clipped ? event => {
        if (event.key === 'Escape') {
          event.stopPropagation();
          setExpanded(false);
        } else if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          event.stopPropagation();
          setExpanded(!expanded);
        }
      } : undefined}
    >
      {location && <span data-line="true" className={styles.place}>{location}</span>}
      {network.length > 0 && <span className={styles.network}>
        {isp && <span data-line="true" className={styles.ispBadge} title={clipped ? undefined : isp}>{isp}</span>}
        {(asn || asOrg || company) && <span data-line="true" className={styles.details}>
          {asn && <small>{asn}</small>}
          {asOrg && <small>{asOrg}</small>}
          {company && <small>{company}</small>}
        </span>}
      </span>}
    </span>
  );
}
