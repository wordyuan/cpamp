import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import axios from 'axios';
import { IpLocation } from '@/components/common/IpLocation';
import { Button } from '@/components/ui/Button';
import { Select } from '@/components/ui/Select';
import { SelectionCheckbox } from '@/components/ui/SelectionCheckbox';
import { IconChevronDown } from '@/components/ui/icons';
import { defaultDisplay, networkFields, placeFields, type databaseApi, type DisplaySettings } from './api';
import type { SampleFields } from './layout';
import s from './IpDatabasePage.module.scss';

const fields = [...placeFields, ...networkFields];
const styles = ['compact', 'single', 'full'] as const;
const separators = [' · ', ' / ', ' ', ''];
const example = {
  country: '中国', province: '北京市', city: '北京市', district: '海淀区', township: '中关村街道',
  isp: '中国联通', asn: 'AS4837', as_org: 'CHINA UNICOM China169 Backbone', company: 'China Unicom',
};

type PanelProps = {
  api: ReturnType<typeof databaseApi>;
  preview?: { ip: string; fields: SampleFields; local: boolean };
  disabled: boolean;
};

// 与服务端展示规则一致，先选层级再去重，网络信息按展示顺序保留首次出现的值。
function previewLocation(draft: DisplaySettings, preview: PanelProps['preview']) {
  if (preview?.local) return { region: 'local' };
  const data = preview?.fields ?? example;
  const parts = placeFields.filter(key => draft[key] && data[key]).map(key => data[key]);
  const region = parts.filter((name, i) => !draft.deduplicate || name !== parts[i - 1]).join(draft.separator);
  const seen = new Set<string>();
  const [isp, asn, asOrg, company] = networkFields.map(key => {
    const value = data[key];
    if (!draft[key] || !value) return undefined;
    if (draft.deduplicate) {
      const normalized = value.toLowerCase();
      if (seen.has(normalized)) return undefined;
      seen.add(normalized);
    }
    return value;
  });
  return { region, isp, asn, asOrg, company };
}

// 展开时读取全局设置。保存时一并提交原快照，连接切换或离开页面时中止旧请求。
export function DisplayPanel({ api, preview, disabled }: PanelProps) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const [saved, setSaved] = useState<DisplaySettings>();
  const [draft, setDraft] = useState<DisplaySettings>();
  const [conflict, setConflict] = useState<DisplaySettings>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const request = useRef<AbortController | null>(null);
  const valid = draft && fields.some(key => draft[key]);
  const changed = saved && draft && (Object.keys(saved) as (keyof DisplaySettings)[])
    .some(key => saved[key] !== draft[key]);

  // 仅在明确加载、无草稿刷新或保存成功后替换本地快照。
  function accept(settings: DisplaySettings) {
    setSaved(settings);
    setDraft(settings);
    setConflict(undefined);
    setError('');
  }

  // 重试仍用用户看到的服务端快照做并发检查，冲突后重新读取只用于对照。
  async function sync(previous?: DisplaySettings) {
    if (request.current || disabled) return;
    const controller = new AbortController();
    const { signal } = controller;
    let comparing = !previous && !!changed;
    request.current = controller;
    setBusy(true);
    setError('');
    setConfirmed(false);
    try {
      if (previous && draft) {
        try {
          await api.saveDisplay(previous, draft, signal);
          if (!signal.aborted) {
            accept(draft);
            setConfirmed(true);
          }
          return;
        } catch (err) {
          if (signal.aborted) return;
          const response = axios.isAxiosError(err) ? err.response : undefined;
          if (response?.data?.code === 'busy' ||
            (response?.data?.code !== 'changed' && response?.status !== 409)) throw err;
          comparing = true;
          setConflict(undefined);
        }
      }
      const settings = await api.display(signal);
      if (signal.aborted) return;
      if (comparing) {
        setConflict(settings);
        setError('');
      } else {
        accept(settings);
      }
    } catch (err) {
      if (signal.aborted) return;
      const code = axios.isAxiosError(err) ? err.response?.data?.code : '';
      setError(comparing ? 'display_read' : code === 'busy' ? 'busy' : 'request');
    } finally {
      if (request.current === controller) {
        request.current = null;
        setBusy(false);
      }
    }
  }

  useEffect(() => () => {
    request.current?.abort();
    request.current = null;
  }, [api]);

  // 恢复默认值也仅更新草稿，待用户显式保存。
  function edit(change: Partial<DisplaySettings>) {
    if (!draft) return;
    setDraft({ ...draft, ...change });
    setError('');
    setConfirmed(false);
  }

  return <section className={s.panel}>
    <button type="button" className={s.displayHeading} aria-expanded={open} disabled={disabled && !open}
      onClick={() => {
        if (!open && !changed && !conflict) void sync();
        setOpen(!open);
      }}>
      <span>{t('ip_database.display_title')}</span>
      <IconChevronDown size={17} />
    </button>
    {open && <>
      <small>{t('ip_database.display_hint')}</small>
      {error && <div className={s.between}>
        <span role="alert">{t('ip_database.error_' + error)}</span>
        {(!changed || error === 'display_read') && !conflict && <Button size="sm" variant="secondary" disabled={busy || disabled} onClick={() => void sync()}>
          {t('ip_database.refresh')}
        </Button>}
      </div>}
      {conflict && <div className={s.current}>
        <span role="alert">{t('ip_database.error_display_conflict')}</span>
        <small>{t('ip_database.display_server')} — {[
          ...fields.filter(key => conflict[key]).map(key => t('ip_database.' + key)),
          t('ip_database.display_' + conflict.style),
          t('ip_database.display_separator') + ' ' + (conflict.separator.trim() ||
            t(conflict.separator ? 'ip_database.display_space' : 'ip_database.display_none')),
          ...(['deduplicate', 'truncate'] as const).map(key =>
            t('ip_database.display_' + key) + ' ' + t(conflict[key] ? 'common.enabled' : 'common.disabled')),
        ].join(' / ')}</small>
        <div className={s.row}>
          <Button size="sm" variant="secondary" disabled={busy || disabled} onClick={() => accept(conflict)}>
            {t('ip_database.display_load')}
          </Button>
          <Button size="sm" disabled={busy || disabled || !valid} onClick={() => void sync(conflict)}>
            {t('ip_database.display_retry')}
          </Button>
        </div>
      </div>}
      {busy && !draft && <progress className={s.progress} />}
      {draft && <>
        <div className={s.displayGrid}>
          <div className={s.displayControls}>
            {[placeFields, networkFields].map(group => <fieldset key={group[0]} disabled={busy || disabled}>
              <legend>{t(group === placeFields ? 'ip_database.location' : 'ip_database.display_network')}</legend>
              <div className={s.displayChecks}>
                {group.map(key => <SelectionCheckbox key={key} checked={draft[key]}
                  label={t('ip_database.' + key)} onChange={value => edit({ [key]: value })} />)}
              </div>
            </fieldset>)}
            <div className={s.fields}>
              <div>
                <label htmlFor="ip-display-style">{t('ip_database.display_style')}</label>
                <Select id="ip-display-style" fullWidth value={draft.style} disabled={busy || disabled}
                  options={styles.map(value => ({ value, label: t('ip_database.display_' + value) }))}
                  onChange={value => edit({ style: value as DisplaySettings['style'] })} />
              </div>
              <div>
                <label htmlFor="ip-display-separator">{t('ip_database.display_separator')}</label>
                <Select id="ip-display-separator" fullWidth value={String(separators.indexOf(draft.separator))}
                  disabled={busy || disabled}
                  options={separators.map((separator, i) => ({ value: String(i),
                    label: separator.trim() || t(separator ? 'ip_database.display_space' : 'ip_database.display_none') }))}
                  onChange={value => edit({ separator: separators[Number(value)] })} />
              </div>
            </div>
            <div className={s.displayChecks}>
              {(['deduplicate', 'truncate'] as const).map(key =>
                <SelectionCheckbox key={key} disabled={busy || disabled} checked={draft[key]}
                  label={t('ip_database.display_' + key)} onChange={value => edit({ [key]: value })} />)}
            </div>
          </div>
          <div className={s.displayExample} aria-live="polite">
            <small>{preview ? t('ip_database.display_test_preview') + ' · ' + preview.ip : t('ip_database.display_preview')}</small>
            {valid ? <IpLocation {...previewLocation(draft, preview)} displayStyle={draft.style} wrap={!draft.truncate} />
              : <span role="alert">{t('ip_database.display_empty')}</span>}
          </div>
        </div>
        <div className={s.between}>
          {confirmed ? <small role="status" className={s.notice}>{t('ip_database.saved')}</small> : <span />}
          <div className={s.row}>
            <Button variant="secondary" size="sm" disabled={busy || disabled} onClick={() => edit(defaultDisplay)}>
              {t('ip_database.display_reset')}
            </Button>
            {!conflict && <Button size="sm" loading={busy} disabled={disabled || !valid || !changed}
              onClick={() => void sync(saved)}>{t('ip_database.apply')}</Button>}
          </div>
        </div>
      </>}
    </>}
  </section>;
}
