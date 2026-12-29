import { useEffect, useRef, useState } from 'react';
import { Button } from '@/components/ui/Button';
import { Input } from '@/components/ui/Input';
import { Modal } from '@/components/ui/Modal';
import { Select } from '@/components/ui/Select';
import { IconBan, IconTriangleAlert } from '@/components/ui/icons';
import type { BanTarget, Translate, securityApi } from './security';
import s from './SecurityCenter.module.scss';

type Row = {
  IP: string;
  Status: BanTarget['Status'] | 'running' | 'success' | 'unknown' | 'skipped';
};

interface Props {
  api: Pick<ReturnType<typeof securityApi>, 'previewBans' | 'ban'>;
  t: Translate;
  demo: boolean;
  initialIP?: string;
  initialReason?: string;
  onClose: () => void;
  onAuditWarning: () => void;
}

// 列表快捷入口只预填可编辑的地址和原因，仍由后端检查并由管理员确认。
export function ManualBanDialog({ api, t, demo, initialIP = '', initialReason = '', onClose, onAuditWarning }: Props) {
  const [raw, setRaw] = useState(initialIP);
  const [reason, setReason] = useState(initialReason);
  const [jail, setJail] = useState('manual');
  const [rows, setRows] = useState<Row[]>([]);
  const [stage, setStage] = useState<'edit' | 'review' | 'running' | 'done'>('edit');
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState('');
  const request = useRef<AbortController | null>(null);
  const stop = useRef(false);
  const ips = raw.split(/[\s,，;；]+/).filter(Boolean);
  const ready = rows.filter(row => row.Status === 'ready').length;
  const success = rows.filter(row => row.Status === 'success').length;
  const unknown = rows.filter(row => row.Status === 'unknown').length;
  const selected = rows.filter(row => ['ready', 'running', 'success', 'unknown', 'skipped'].includes(row.Status)).length;
  const busy = checking || stage === 'running';
  const durations = [
    { value: 'manual', label: t('临时 · 按 Jail 配置', 'Temporary · Jail duration') },
    { value: 'permanent', label: t('永久', 'Permanent') },
  ];
  const status = {
    ready: t('待封禁', 'Ready'), duplicate: t('重复', 'Duplicate'), invalid: t('格式无效', 'Invalid IP'),
    protected: t('受保护', 'Protected'), active: t('已在此 Jail', 'Already banned'),
    running: t('执行中', 'In progress'), success: t('已加入 Jail', 'Added to jail'),
    unknown: t('未确认，请核对名单', 'Unconfirmed · check list'), skipped: t('未执行', 'Not sent'),
  };

  useEffect(() => () => { request.current?.abort(); }, [api]);

  // 预览时由桥接核对整个 Jail，已存在的 IP 保留原有原因。
  async function preview() {
    if (demo || request.current || !reason.trim() || !ips.length || ips.length > 50) return;
    const controller = new AbortController();
    request.current = controller;
    setError('');
    setChecking(true);
    try {
      const targets = await api.previewBans(ips, jail, controller.signal);
      if (controller.signal.aborted) return;
      setRows(targets);
      setStage('review');
    } catch {
      setError(t('地址检查失败，未发起封禁。请稍后重试。', 'Address check failed. No bans sent.'));
    } finally {
      request.current = null;
      setChecking(false);
    }
  }

  // 每个地址分别请求，避免整批超时。停止时等待当前结果，审计故障时不继续发起新操作。
  async function execute() {
    if (demo || request.current || stage !== 'review' || !ready) return;
    const controller = new AbortController();
    request.current = controller;
    setStage('running');
    const results = [...rows];
    for (const [i, row] of rows.entries()) {
      if (controller.signal.aborted) return;
      if (row.Status !== 'ready') continue;
      if (stop.current) {
        results[i] = { ...row, Status: 'skipped' };
        continue;
      }
      results[i] = { ...row, Status: 'running' };
      setRows([...results]);
      try {
        const result = await api.ban(row.IP, jail, reason.trim(), controller.signal);
        if (controller.signal.aborted) return;
        results[i] = { ...row, Status: result.OK ? 'success' : 'unknown' };
        if (result.AuditWarning) {
          stop.current = true;
          onAuditWarning();
          setError(t('审计写入异常，已停止后续封禁。', 'Audit write failed. Remaining bans stopped.'));
        }
      } catch {
        if (controller.signal.aborted) return;
        results[i] = { ...row, Status: 'unknown' };
      }
    }
    request.current = null;
    setRows(results);
    setStage('done');
  }

  return (
    <Modal
      open
      width={560}
      title={stage === 'done' ? t('封禁结果', 'Ban results') : t('添加封禁', 'Add ban')}
      onClose={onClose}
      closeDisabled={busy}
      footer={<>
        {stage === 'edit' && <>
          <Button variant="secondary" disabled={checking} onClick={onClose}>{t('取消', 'Cancel')}</Button>
          <Button loading={checking} disabled={demo || !ips.length || ips.length > 50 || !reason.trim()}
            onClick={() => void preview()}>{t('检查 IP', 'Check IPs')}</Button>
        </>}
        {stage === 'review' && <>
          <Button variant="secondary" onClick={() => setStage('edit')}>{t('返回修改', 'Edit')}</Button>
          <Button variant="danger" disabled={demo || !ready} onClick={() => void execute()}>
            <IconBan size={16} />{t('确认封禁', 'Confirm ban')} ({ready})
          </Button>
        </>}
        {stage === 'running' && <Button variant="secondary" onClick={() => {
          stop.current = true;
          setError(t('当前操作结束后停止。', 'Stopping after this address.'));
        }}>{t('停止后续操作', 'Stop remaining')}</Button>}
        {stage === 'done' && <Button onClick={onClose}>{t('完成', 'Done')}</Button>}
      </>}
    >
      <div className={s.banDialog}>
        {stage === 'edit' ? <>
          <label className={s.addresses}>
            <span>{t('目标 IP', 'Target IPs')} · {ips.length} / 50</span>
            <textarea rows={5} value={raw} maxLength={4096} disabled={checking} spellCheck={false}
              placeholder={t('每行一个 IPv4 或 IPv6，也可用逗号或空格分隔', 'IPv4 or IPv6, separated by lines, commas or spaces')}
              onChange={e => setRaw(e.target.value)} />
          </label>
          {ips.length > 50 && <span role="alert">{t('每批最多 50 个地址，请分批添加。', 'Limit 50 addresses per batch.')}</span>}
          <Input label={t('封禁原因（必填）', 'Reason (required)')} required maxLength={120} disabled={checking}
            value={reason} onChange={e => setReason(e.target.value)}
            placeholder={t('例如：多次管理认证失败', 'Repeated admin authentication failures')}
            hint={t('本批共用，最多 120 字。请勿填写密钥等敏感信息。', 'Shared by this batch. Up to 120 characters. Never enter secrets.')} />
          <div className={s.duration}>
            <strong>{t('封禁时间', 'Duration')}</strong>
            <Select value={jail} options={durations} onChange={setJail} disabled={checking}
              ariaLabel={t('封禁时间', 'Duration')} />
          </div>
          {demo && <small>{t('演示模式仅可查看表单，不会发起封禁。', 'Demo only. No requests will be sent.')}</small>}
        </> : <>
          <strong>{durations.find(d => d.value === jail)?.label} · {reason.trim()}</strong>
          {stage === 'review' && <div className={s.banWarning}>
            <IconTriangleAlert size={16} />
            {t('封禁可能影响所有站点和 SSH。请核对管理员、反向代理和共享出口地址。仅执行标记为「待封禁」的地址。',
              'Bans may affect every site and SSH. Check admin, proxy and shared IPs. Only ready addresses will be sent.')}
          </div>}
          <div aria-live="polite">
            {stage === 'review'
              ? t('待封禁 ' + ready + ' 个，跳过 ' + (rows.length - ready) + ' 个', ready + ' ready, ' + (rows.length - ready) + ' skipped')
              : t('已确认封禁 ', 'Confirmed bans ') + success + ' / ' + selected}
            {unknown > 0 && t(' · 未确认 ' + unknown + ' 个', ' · ' + unknown + ' unconfirmed')}
          </div>
          <ul className={s.banResults}>
            {rows.map((row, i) => <li key={i}>
              <code>{row.IP}</code><span data-status={row.Status}>{status[row.Status]}</span>
            </li>)}
          </ul>
        </>}
        {error && <div role="alert">{error}</div>}
      </div>
    </Modal>
  );
}
