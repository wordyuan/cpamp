import { useId, useLayoutEffect, useRef, useState } from 'react';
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

const triggerSelector = '[data-ip-toggle]';

// 用量分析、审计和设置预览共用布局。仅在实际截断时占用键盘焦点并支持点按展开。
export function IpLocation({ region, isp, asn, asOrg, company, displayStyle = 'compact', wrap }: Props) {
  const { t } = useTranslation();
  const contentId = useId();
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

  // 同一表格仅保留一个 Tab 入口，焦点所在项移除或不再截断时将入口交给另一项。
  useLayoutEffect(() => {
    const node = root.current;
    if (!clipped || !node) return;
    const table = node.closest('table');
    if (!table || !table.querySelector(triggerSelector + '[tabindex="0"]')) node.tabIndex = 0;
    if (table) node.setAttribute('aria-keyshortcuts', 'ArrowUp ArrowDown');
    return () => {
      if (!table) return;
      node.removeAttribute('aria-keyshortcuts');
      // 宽度改变时 React 可能已移除当前项的 tabIndex，仍须确保表格保留一个入口。
      const current = table.querySelector(triggerSelector + '[tabindex="0"]');
      if (current && current !== node) return;
      const next = Array.from(table.querySelectorAll<HTMLElement>(triggerSelector)).find(item => item !== node);
      if (next) next.tabIndex = 0;
    };
  }, [clipped]);

  return (
    <span
      ref={root}
      className={[styles.location, styles[displayStyle], (wrap || expanded) && styles.wrap].filter(Boolean).join(' ')}
      title={clipped && !expanded ? text : undefined}
      role={clipped ? 'button' : undefined}
      aria-expanded={clipped ? expanded : undefined}
      aria-controls={clipped ? contentId : undefined}
      aria-label={clipped ? t(expanded ? 'usage_analytics.client_ip_collapse' : 'usage_analytics.client_ip_expand') + ' ' + text : undefined}
      data-ip-toggle={clipped || undefined}
      tabIndex={clipped ? -1 : undefined}
      onFocus={clipped ? event => {
        const node = event.currentTarget;
        const previous = node.closest('table')?.querySelector<HTMLElement>(triggerSelector + '[tabindex="0"]');
        if (previous && previous !== node) previous.tabIndex = -1;
        node.tabIndex = 0;
      } : undefined}
      onClick={clipped ? event => {
        event.stopPropagation();
        event.currentTarget.focus();
        setExpanded(!expanded);
      } : undefined}
      onKeyDown={clipped ? event => {
        if (event.key === 'Escape' && expanded) {
          event.stopPropagation();
          setExpanded(false);
        } else if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          event.stopPropagation();
          if (!event.repeat) setExpanded(value => !value);
        } else if (event.key === 'ArrowUp' || event.key === 'ArrowDown') {
          const node = event.currentTarget;
          const table = node.closest('table');
          if (!table || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
          const items = Array.from(table.querySelectorAll<HTMLElement>(triggerSelector));
          const next = items[items.indexOf(node) + (event.key === 'ArrowUp' ? -1 : 1)];
          if (next) {
            event.preventDefault();
            event.stopPropagation();
            next.focus();
          }
        }
      } : undefined}
    >
      <span id={contentId} className={styles.content}>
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
    </span>
  );
}
