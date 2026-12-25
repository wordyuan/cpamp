import { useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '@/components/ui/Button';
import { Modal } from '@/components/ui/Modal';
import { Select } from '@/components/ui/Select';
import { IconArrowUpFromLine, IconTrash2 } from '@/components/ui/icons';
import { roles, type Change, type DatabaseFile, type DatabaseStatus, type Draft, type Format, type Source } from './api';
import { hasCandidate, presets } from './layout';
import s from './IpDatabasePage.module.scss';

type Props = {
  status: DatabaseStatus;
  draft: Draft;
  busy: boolean;
  processing?: Change['action'];
  onDraft: (draft: Draft) => void;
  onChange: (change: Change) => void;
};

const sources: Source[] = ['official', 'custom'];
const description = (file: DatabaseFile) => file.name + ' · ' + (file.size / 1048576).toFixed(2) + ' MiB';

// 生效区始终使用服务端状态。修改选项和上传候选文件不会改变当前查询结果。
export function DatabaseCard({ status, draft, busy, processing, onDraft, onChange }: Props) {
  const { t, i18n } = useTranslation();
  const input = useRef<HTMLInputElement>(null);
  const [confirm, setConfirm] = useState<Extract<Change, { action: 'upload' | 'delete' }>>();
  const { active, custom, family } = status;
  const version = family === 'ipv4' ? 'IPv4' : 'IPv6';
  const selected = status[draft.source];
  const currentFile = !!custom && custom.id === active?.id;
  const pending = draft.source !== status.source || (draft.source === 'custom' && hasCandidate(status, draft));
  const showCustom = draft.source === 'custom';
  const format = showCustom ? draft.format : 'standard_5';
  const fields = custom?.sample?.split('|') ?? [];
  const formats: Format[] = fields.length === 5 ? ['standard_5', 'legacy_5', 'mapped']
    : fields.length === 6 ? ['extended_6', 'mapped'] : ['mapped'];
  const needsMapping = format === 'mapped' && !Object.keys(draft.mapping ?? {}).length;

  // 同一列最多用于一个字段，取消选择时从请求中移除该字段。
  function changeColumn(role: typeof roles[number], value: string) {
    const mapping = { ...draft.mapping };
    if (value) mapping[role] = Number(value);
    else delete mapping[role];
    onDraft({ ...draft, mapping });
  }

  return <section className={s.panel} aria-label={version}>
    <div className={s.between}>
      <h3>{version}</h3>
      <span className={active ? s.active : s.pending}>{t(active ? 'ip_database.active' : 'ip_database.missing')}</span>
    </div>
    <div className={s.current}>
      <strong>{t('ip_database.' + status.source)}{active && ' · ' + t('ip_database.' + active.format)}</strong>
      <span>{active ? description(active) : '—'}{active?.origin && ' · ' + t('ip_database.' + active.origin)}</span>
      {status.loadedAt && <small>{t('ip_database.loaded', { time: new Date(status.loadedAt).toLocaleString(i18n.language) })}</small>}
      {status.fallback && <small role="alert">{t('ip_database.fallback')}</small>}
    </div>
    <div className={s.fields}>
      <div>
        <label htmlFor={family + '-source'}>{t('ip_database.source')}</label>
        <Select id={family + '-source'} fullWidth value={draft.source} disabled={busy}
          ariaLabel={version + ' ' + t('ip_database.source')}
          options={sources.filter(source => status[source] || source === draft.source)
            .map(value => ({ value, label: t('ip_database.' + value) }))}
          onChange={value => onDraft({ ...draft, source: value as Source })} />
      </div>
      <div>
        <label htmlFor={family + '-format'}>{t('ip_database.format')}</label>
        <Select id={family + '-format'} fullWidth value={format} disabled={busy || !showCustom}
          ariaLabel={version + ' ' + t('ip_database.format')}
          options={(showCustom ? formats : ['standard_5']).map(value => ({ value, label: t('ip_database.' + value) }))}
          onChange={value => {
            if (value === format) return;
            const mapping = value === 'mapped' && format !== 'mapped' ? presets[format] : undefined;
            onDraft({ ...draft, format: value as Format, mapping });
          }} />
      </div>
    </div>
    {format !== 'mapped' && <small>{t('ip_database.fields_' + format)}</small>}
    {showCustom && custom?.sample && <div className={s.current}>
      <small>{t('ip_database.sample', { count: fields.length })}</small>
      <code>{custom.sample}</code>
    </div>}
    {format === 'mapped' && <>
      <small>{t('ip_database.mapping_hint')}</small>
      <div className={s.fields}>
        {roles.map(role => {
          const id = family + '-' + role;
          const column = draft.mapping?.[role];
          return <div key={role}>
            <label htmlFor={id}>{t('ip_database.' + role)}</label>
            <Select id={id} fullWidth value={column ? String(column) : ''} disabled={busy}
              ariaLabel={version + ' ' + t('ip_database.' + role)}
              options={[
                { value: '', label: t('ip_database.ignore') },
                ...fields.flatMap((field, index) => {
                  const n = index + 1;
                  if (column !== n && Object.values(draft.mapping ?? {}).includes(n)) return [];
                  return [{ value: String(n), label: n + ' · ' + (field || '—') }];
                }),
              ]}
              onChange={value => changeColumn(role, value)} />
          </div>;
        })}
      </div>
    </>}
    {pending && <div className={s.between}>
      <small>{selected && description(selected)}{selected?.origin && ' · ' + t('ip_database.' + selected.origin)}</small>
      <span className={s.pending}>{t('ip_database.pending')}</span>
    </div>}
    <div className={s.row}>
      <Button size="sm" disabled={busy || !pending || !selected || needsMapping} loading={processing === 'select'}
        onClick={() => onChange({ action: 'select', source: draft.source, format, mapping: showCustom ? draft.mapping : undefined })}>
        {t('ip_database.apply')}
      </Button>
    </div>
    <div className={s.upload}>
      <div>
        <strong>{t('ip_database.custom')}</strong>
        <small>{custom ? description(custom) : 'XDB · ≤ 512 MiB'}</small>
      </div>
      <div className={s.row}>
        <input hidden ref={input} type="file" accept=".xdb" disabled={busy}
          aria-label={version + ' ' + t('ip_database.upload')}
          onChange={event => {
            const file = event.target.files?.[0];
            event.target.value = '';
            if (!file) return;
            const change = { action: 'upload' as const, file };
            if (custom && !currentFile) setConfirm(change);
            else onChange(change);
          }} />
        <Button size="sm" variant="secondary" disabled={busy} loading={processing === 'upload'} onClick={() => input.current?.click()}>
          <IconArrowUpFromLine size={14} />{t(custom ? 'ip_database.replace' : 'ip_database.upload')}
        </Button>
        {custom && !currentFile && <Button size="sm" variant="ghost" disabled={busy} loading={processing === 'delete'}
          onClick={() => setConfirm({ action: 'delete' })}>
          <IconTrash2 size={14} />{t('ip_database.remove')}
        </Button>}
      </div>
    </div>
    {confirm && custom && <Modal open width={440} onClose={() => setConfirm(undefined)}
      title={t(confirm.action === 'delete' ? 'ip_database.remove' : 'ip_database.replace')}
      footer={<>
        <Button variant="secondary" onClick={() => setConfirm(undefined)}>{t('ip_database.cancel')}</Button>
        <Button variant="danger" disabled={busy} onClick={() => {
          setConfirm(undefined);
          onChange(confirm);
        }}>{t(confirm.action === 'delete' ? 'ip_database.remove' : 'ip_database.replace')}</Button>
      </>}>
      {t(confirm.action === 'delete' ? 'ip_database.remove_confirm' : 'ip_database.replace_confirm', { name: custom.name })}
    </Modal>}
  </section>;
}
