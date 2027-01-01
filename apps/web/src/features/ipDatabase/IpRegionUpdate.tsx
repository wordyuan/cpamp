import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import axios from 'axios';
import { Button } from '@/components/ui/Button';
import { IconRefreshCw } from '@/components/ui/icons';
import { monitoringAnalyticsApi, type IpRegionPlan } from '@/services/api/usageService';
import { useAuthStore } from '@/stores';
import styles from './IpDatabasePage.module.scss';

type Props = {
  base: string;
  onUpdated: () => void;
  refreshing: boolean;
};

// 只在手动检查和确认安装时访问官方快照。
export function IpRegionUpdate({ base, onUpdated, refreshing }: Props) {
  const { t } = useTranslation();
  const key = useAuthStore((s) => s.managementKey);
  const request = useRef<AbortController | null>(null);
  const [plan, setPlan] = useState<IpRegionPlan | null>(null);
  const [busy, setBusy] = useState<'check' | 'update' | null>(null);
  const [message, setMessage] = useState('');
  const refreshPending = useRef(false);

  useEffect(() => {
    setPlan(null);
    setMessage('');
    setBusy(null);
    return () => {
      request.current?.abort();
      request.current = null;
      refreshPending.current = false;
    };
  }, [base, key]);

  // 等当前管理请求结束后刷新文件状态，避免更新后的读取被正在执行的操作跳过。
  useEffect(() => {
    if (!refreshing && refreshPending.current) {
      refreshPending.current = false;
      onUpdated();
    }
  }, [refreshing, onUpdated, message]);

  if (!base || !key) return null;

  // 检查结果与确认操作绑定，发生错误时必须重新检查。
  const run = async (action: 'check' | 'update') => {
    if (request.current || (action === 'update' && !plan)) return;
    const controller = new AbortController();
    request.current = controller;
    setBusy(action);
    setMessage('');
    try {
      if (action === 'update' && plan) {
        const result = await monitoringAnalyticsApi.updateIpRegion(
          base,
          key,
          plan.version,
          controller.signal
        );
        if (controller.signal.aborted) return;
        if (!result?.updated) throw new Error('Invalid IP region update response');
        setPlan(null);
        refreshPending.current = true;
        setMessage('ip_region_updated');
      } else {
        const next = await monitoringAnalyticsApi.checkIpRegion(base, key, controller.signal);
        if (controller.signal.aborted) return;
        if (!next?.version || !Number.isSafeInteger(next.bytes) || next.bytes < 0) {
          throw new Error('Invalid IP region check response');
        }
        setPlan(next.bytes > 0 ? next : null);
        if (!next.bytes) setMessage('ip_region_current');
      }
    } catch (err) {
      if (controller.signal.aborted) return;
      setPlan(null);
      const code = axios.isAxiosError(err) ? err.response?.data?.code : undefined;
      if (code === 'changed' || code === 'busy') setMessage(`ip_region_${code}`);
      else setMessage(action === 'update' ? 'ip_region_update_error' : 'ip_region_check_error');
    } finally {
      if (request.current === controller) {
        request.current = null;
        setBusy(null);
      }
    }
  };

  return (
    <div className={styles.ipUpdate}>
      <span role="status">
        {plan
          ? t('usage_analytics.ip_region_available', {
              family: [plan.ipv4 && 'IPv4', plan.ipv6 && 'IPv6'].filter(Boolean).join(' / '),
              size: (plan.bytes / 1024 / 1024).toFixed(1),
            })
          : message && t(`usage_analytics.${message}`)}
      </span>
      <Button
        type="button"
        size="sm"
        variant="secondary"
        disabled={!!busy}
        loading={busy === 'check'}
        onClick={() => run('check')}
      >
        {!busy && <IconRefreshCw size={13} aria-hidden="true" />}
        {t(busy === 'check' ? 'usage_analytics.ip_region_checking' : 'usage_analytics.ip_region_check')}
      </Button>
      {plan && (
        <Button
          type="button"
          size="sm"
          disabled={!!busy}
          loading={busy === 'update'}
          onClick={() => run('update')}
        >
          {t(busy === 'update' ? 'usage_analytics.ip_region_updating' : 'usage_analytics.ip_region_update')}
        </Button>
      )}
    </div>
  );
}
