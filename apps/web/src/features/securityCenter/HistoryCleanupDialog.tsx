import { useEffect, useRef, useState } from 'react';
import { Button } from '@/components/ui/Button';
import { Modal } from '@/components/ui/Modal';
import { Select } from '@/components/ui/Select';
import { demoHistoryCount } from './demo';
import type { HistoryPreview, HistoryScope, securityApi, Translate } from './security';
import s from './SecurityCenter.module.scss';

interface Props {
  api: Pick<ReturnType<typeof securityApi>, 'previewHistory' | 'clearHistory'> | null;
  initialScope: 'events' | 'audit';
  t: Translate;
  onClose: () => void;
  onCleared: (count: number) => void;
}

// 演示模式只统计本地样本。真实预览绑定当前范围，切换时撤销旧请求，提交失败后需重新预览。
export function HistoryCleanupDialog({ api, initialScope, t, onClose, onCleared }: Props) {
  const [scope, setScope] = useState<HistoryScope>(initialScope);
  const [preview, setPreview] = useState<HistoryPreview>();
  const [error, setError] = useState<'preview' | 'clear'>();
  const [busy, setBusy] = useState(false);
  const [revision, setRevision] = useState(0);
  const request = useRef<AbortController | null>(null);
  const count = api ? preview?.Count : demoHistoryCount(scope);
  useEffect(() => {
    if (!api) return;
    const controller = new AbortController();
    request.current = controller;
    setPreview(undefined);
    setError(undefined);
    api.previewHistory(scope, controller.signal).then(
      result => { if (!controller.signal.aborted) setPreview(result); },
      () => { if (!controller.signal.aborted) setError('preview'); }
    );
    return () => controller.abort();
  }, [api, scope, revision]);

  // 仅确认服务器预览过的记录，保留预览之后写入的事件，包括延迟采集的旧日志。
  async function confirm() {
    const signal = request.current?.signal;
    if (!api || !signal || signal.aborted || busy || !preview?.Count || scope !== preview.Scope) return;
    setBusy(true);
    try {
      const result = await api.clearHistory(preview, signal);
      if (!signal.aborted) onCleared(result.Count);
    } catch {
      if (signal.aborted) return;
      setPreview(undefined);
      setError('clear');
      setBusy(false);
    }
  }

  return <Modal open width={500} title={t('清理历史记录', 'Clear history')} onClose={onClose} closeDisabled={busy}
    footer={<>
      <Button variant="secondary" disabled={busy} onClick={onClose}>{t('取消', 'Cancel')}</Button>
      {error ? <Button onClick={() => setRevision(n => n + 1)}>{t('重新预览', 'Preview again')}</Button>
        : <Button variant="danger" loading={busy} disabled={!api || !preview?.Count || preview.Scope !== scope}
          onClick={() => void confirm()}>{t('确认清理', 'Confirm cleanup')}</Button>}
    </>}>
    <div className={s.banDialog}>
      <Select value={scope} disabled={busy} ariaLabel={t('清理范围', 'History to clear')}
        options={[
          { value: 'events', label: t('仅安全事件', 'Security events only') },
          { value: 'audit', label: t('仅管理审计', 'Admin audit only') },
          { value: 'both', label: t('安全事件和管理审计', 'Security events and admin audit') },
        ]}
        onChange={value => setScope(value as HistoryScope)} />
      {!api && <small>{t('演示模式仅供预览，无法执行清理。', 'Demo mode is read-only. Cleanup is disabled.')}</small>}
      <strong>{t('将清理所选列表的全部历史，不限当前时间和筛选条件。此操作不可撤销。',
        'Clears all history in the selected lists regardless of date or filters. This cannot be undone.')}</strong>
      <small>{t('保留当前封禁、封禁历史、清理记录和防护任务。预览后写入的记录会保留。',
        'Active bans, ban history, cleanup records, pending enforcement and records written after preview are preserved.')}</small>
      <small>{scope === 'both'
        ? t('两个列表共有的记录只计一次。', 'Records shared by both lists are counted once.')
        : t('另一列表中的共有记录仍可查看。', 'Shared records remain visible in the other list.')}</small>
      {error ? <div role="alert">{error === 'preview'
        ? t('预览失败，未执行清理。', 'Preview failed. No cleanup was performed.')
        : t('清理结果未确认，数据可能已变化。请重新预览。', 'Cleanup unconfirmed. Data may have changed. Preview again.')}</div>
        : <div role="status">{count === undefined ? t('正在统计…', 'Counting…') : count
          ? t('预计清理 ', 'Records to clear · ') + count.toLocaleString() + t(' 条记录', '')
          : t('没有可清理的记录。', 'No records to clear.')}</div>}
    </div>
  </Modal>;
}
