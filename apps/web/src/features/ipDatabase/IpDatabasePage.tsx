import { Fragment, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import axios from 'axios';
import { Button } from '@/components/ui/Button';
import { Input } from '@/components/ui/Input';
import { Select } from '@/components/ui/Select';
import { IconGlobe, IconRefreshCw, IconSearch } from '@/components/ui/icons';
import { isDemoMode } from '@/features/demo/demoMode';
import { createDemoDatabaseApi, demoTestIP } from './demo';
import { DisplayPanel } from './DisplayPanel';
import { IpRegionUpdate } from './IpRegionUpdate';
import { useHeaderRefresh } from '@/hooks/useHeaderRefresh';
import { usePanelFeatureAvailability } from '@/hooks/usePanelFeatureAvailability';
import { useAuthStore } from '@/stores';
import { databaseApi, extraFields, type Change, type DatabaseStatus, type Draft, type Family, type Preview, type Target } from './api';
import { DatabaseCard, type UploadProgress } from './DatabaseCard';
import { hasCandidate, lookupFamily, sampleFields } from './layout';
import s from './IpDatabasePage.module.scss';

const version = (family: Family) => family === 'ipv4' ? 'IPv4' : 'IPv6';

// 只有上传完成时自动选中新文件，仍需显式应用。普通刷新从服务端恢复已保存配置。
function initialDraft(status: DatabaseStatus, uploaded?: Family): Draft {
  return {
    source: status.family === uploaded ? 'custom' : status.source,
    format: status.custom?.format ?? 'standard_5',
    mapping: status.custom?.mapping,
  };
}

// 演示模式用页面内存中的样本驱动相同界面。切换连接或模式时清空旧请求与预览。
export function IpDatabasePage() {
  const { t } = useTranslation();
  const demo = __DEMO_SITE__ && isDemoMode();
  const { managerServiceBase: base } = usePanelFeatureAvailability();
  const key = useAuthStore(state => state.managementKey);
  const { api, updateOfficial } = useMemo(() => demo
    ? createDemoDatabaseApi()
    : { api: databaseApi(base, key), updateOfficial: undefined }, [base, key, demo]);
  const request = useRef<AbortController | null>(null);
  const [databases, setDatabases] = useState<DatabaseStatus[]>([]);
  const [drafts, setDrafts] = useState<Partial<Record<Family, Draft>>>({});
  const [choice, setChoice] = useState<{ family: Family; target: Target }>();
  const [ip, setIp] = useState('');
  // 映射变化后服务端解析结果失效，同一文件的原始列仍可供下方两个面板使用。
  const [test, setTest] = useState<{ result?: Preview; sample?: Pick<Preview, 'ip' | 'raw' | 'family'> }>();
  const result = test?.result;
  const [busy, setBusy] = useState<'test' | 'load' | { family: Family; action: Change['action'] }>();
  const [upload, setUpload] = useState<UploadProgress>();
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  // 按输入地址选择协议，替换期间同时提供旧文件和待应用文件。
  const family = ip.trim() ? lookupFamily(ip.trim()) : choice?.family ?? 'ipv4';
  const database = databases.find(db => db.family === family);
  const draft = database && (drafts[family] ?? initialDraft(database));
  const options: { value: Target; label: string }[] = [];
  if (database && draft) {
    if (database.official) {
      const suffix = database.source === 'official' ? ' · ' + t('ip_database.active') : '';
      options.push({ value: 'official', label: t('ip_database.official') + suffix });
    }
    if (database.source === 'custom' && database.active) {
      options.push({ value: 'custom', label: t('ip_database.custom') + ' · ' + t('ip_database.active') });
    }
    if (hasCandidate(database, draft)) {
      options.push({ value: 'candidate', label: t('ip_database.custom') + ' · ' + t('ip_database.pending') });
    }
  }
  const preferred = choice?.family === family ? choice.target : database?.source;
  const selected = options.find(option => option.value === preferred) ?? options[0];
  const target = selected?.value;

  // 顶部测试可以指定旧库或待应用文件，按实际查询来源解释原始列，不能套用另一份文件的映射。
  const tested = result ?? test?.sample;
  const layout = target === 'candidate' ? draft : target === 'custom' ? database?.active : database?.official;
  const preview = tested && layout ? {
    ip: tested.ip, fields: sampleFields(tested.raw, layout), local: result?.source === 'local',
  } : undefined;

  // 串行执行操作，分别跟踪浏览器发送、服务端确认和状态刷新，旧请求不能更新新上传的进度。
  async function run(action: 'load' | 'test' | { status: DatabaseStatus; change: Change }) {
    if ((!demo && (!base || !key)) || request.current) return;
    const controller = new AbortController();
    const { signal } = controller;
    request.current = controller;
    let uploaded: Family | undefined;
    setUpload(undefined);
    setBusy(typeof action === 'string' ? action : { family: action.status.family, action: action.change.action });
    setError('');
    setMessage('');
    setTest(undefined);
    try {
      if (action === 'test') {
        if (!database || !target || !draft) return;
        const preview = await api.test(ip.trim(), signal, {
          family, revision: database.revision, target,
          ...(target === 'candidate' ? { format: draft.format, mapping: draft.mapping } : {}),
        });
        if (signal.aborted) return;
        const sameFile = target === 'candidate' || (target === 'custom' && database.active?.id === database.custom?.id);
        const sample = sameFile && preview.raw && database.custom
          ? { ip: preview.ip, family: preview.family, raw: preview.raw }
          : undefined;
        setTest({ result: preview, sample });
        return;
      }
      if (action !== 'load') {
        const { status, change } = action;
        if (change.action === 'upload') {
          if (change.file.size > 512 * 1024 * 1024) {
            setError('too_large');
            return;
          }
          const { file } = change;
          if (!demo) setUpload({ file, loaded: 0 });
          await api.change(status, change, signal, ({ loaded, rate }) => {
            if (request.current === controller && !uploaded) setUpload({ file, loaded, rate });
          });
          if (signal.aborted) return;
          uploaded = status.family;
          if (!demo) setUpload({ file, loaded: file.size, confirmed: true });
        } else {
          await api.change(status, change, signal);
        }
      }
      const next = await api.status(signal);
      if (signal.aborted) return;
      setDatabases(next);
      setChoice(uploaded ? { family: uploaded, target: 'candidate' } : undefined);
      if (action === 'load') {
        setDrafts({});
      } else {
        // 同步两种协议的最新版本。其他管理员替换文件后，旧草稿不能套用到新文件。
        const updatedDrafts = { ...drafts };
        for (const db of next) {
          const previous = databases.find(item => item.family === db.family);
          // 保存映射会更新版本号，仅在生效文件和候选文件仍是原文件时保留测试样本。
          if (action.change.action === 'select' && action.status.family === db.family &&
            test?.sample?.family === db.family && db.source === 'custom' && db.active?.id &&
            db.active.id === action.status.custom?.id && db.active.id === db.custom?.id) {
            setTest({ sample: test.sample });
          }
          if (db.family === action.status.family || db.revision !== previous?.revision) {
            updatedDrafts[db.family] = initialDraft(db, uploaded);
          }
        }
        setDrafts(updatedDrafts);
        setMessage(({ upload: demo ? 'demo_uploaded' : 'uploaded', select: 'saved', delete: 'deleted' })[action.change.action]);
      }
    } catch (err) {
      if (signal.aborted) return;
      if (uploaded) {
        setError('upload_refresh');
        return;
      }
      const failure = axios.isAxiosError(err) ? err : undefined;
      const response = failure?.response;
      const timedOut = failure?.code === 'ECONNABORTED' || failure?.code === 'ETIMEDOUT' ||
        response?.status === 408 || response?.status === 504;
      if (typeof action === 'object' && action.change.action === 'upload' && timedOut) {
        setError('upload_timeout');
        return;
      }
      const code = demo && err instanceof Error ? err.message :
        response?.status === 413 ? 'too_large' : response?.data?.code;
      setError(['too_large', 'changed', 'input', 'database', 'format', 'active', 'busy'].includes(code) ? code : 'request');
    } finally {
      if (request.current === controller) {
        request.current = null;
        setUpload(undefined);
        setBusy(undefined);
      }
    }
  }

  useEffect(() => {
    setDatabases([]);
    setDrafts({});
    setChoice(undefined);
    setIp(demo ? demoTestIP : '');
    setTest(undefined);
    setBusy(undefined);
    setError('');
    setMessage('');
    void run('load');
    return () => {
      request.current?.abort();
      request.current = null;
    };
  }, [api, demo]);

  const refresh = () => run('load');
  useHeaderRefresh(refresh, !busy);

  return <div className={s.page}>
    <header className={s.between}>
      <div>
        <h2><IconGlobe size={22} />{t('nav.ip_database')}</h2>
        <small>{t('ip_database.intro')}</small>
      </div>
      <Button variant="secondary" size="sm" disabled={!!busy} loading={busy === 'load'} onClick={refresh}>
        <IconRefreshCw size={15} />{t('ip_database.refresh')}
      </Button>
    </header>
    {demo && <small>{t('ip_database.demo')}</small>}
    <section className={s.panel}>
      <h3>{t('ip_database.lookup')}</h3>
      <form className={s.query} onSubmit={event => { event.preventDefault(); void run('test'); }}>
        <Input aria-label={t('ip_database.lookup')} placeholder={t('ip_database.placeholder')}
          value={ip} maxLength={64} required disabled={!!busy} autoComplete="off"
          onChange={event => { setIp(event.target.value); setTest(undefined); }} />
        <Select ariaLabel={t('ip_database.source')} value={target ?? ''} fullWidth disabled={!!busy || !target}
          placeholder={t('ip_database.missing')} options={options}
          onChange={value => { setChoice({ family, target: value as Target }); setTest(undefined); }} />
        <Button type="submit" loading={busy === 'test'} disabled={!!busy || !ip.trim() || !target}>
          <IconSearch size={16} />{t('ip_database.test')}
        </Button>
      </form>
      {result && <dl className={s.result} aria-live="polite">
        <dt>{t('ip_database.source')}</dt>
        <dd>{result.ip} · {version(result.family)} · {result.source === 'local' ? t('ip_database.local') : selected?.label}
          {result.format && ' · ' + t('ip_database.' + result.format)}</dd>
        <dt>{t('ip_database.location')}</dt>
        <dd>{result.region === 'local' ? t('ip_database.local') : result.detail || result.region || t('ip_database.unknown')}</dd>
        <dt>{t('ip_database.isp')}</dt><dd>{result.isp || '—'}</dd>
        {extraFields.map(field => result[field] && <Fragment key={field}>
          <dt>{t('ip_database.' + field)}</dt><dd>{result[field]}</dd>
        </Fragment>)}
        <dt>{t('ip_database.raw')}</dt><dd><code>{result.raw || '—'}</code></dd>
      </dl>}
    </section>
    {error && <div role="alert" className={s.error}>{t('ip_database.error_' + error)}</div>}
    {message && <div role="status" className={s.notice}>{t('ip_database.' + message)}</div>}
    {databases.length > 0 && <>
      <div className={s.cards}>
        {databases.map(status => <DatabaseCard key={status.family + status.revision}
          status={status} draft={drafts[status.family] ?? initialDraft(status)} busy={!!busy}
          processing={typeof busy === 'object' && busy.family === status.family ? busy.action : undefined}
          upload={upload} sample={test?.sample?.family === status.family ? test.sample : undefined}
          onDraft={draft => {
            setDrafts(previous => ({ ...previous, [status.family]: draft }));
            setMessage('');
            setError('');
            if (ip.trim() && status.family !== family) return;
            setTest(draft.source === 'custom' && test?.sample ? { sample: test.sample } : undefined);
            const pending = draft.source === 'custom' && hasCandidate(status, draft);
            setChoice({ family: status.family, target: pending ? 'candidate' : draft.source });
          }}
          onChange={change => void run({ status, change })} />)}
      </div>
      <small>{t('ip_database.hint')}</small>
      <DisplayPanel api={api} preview={preview} disabled={!!busy} />
    </>}
    <section className={s.panel}>
      <div className={s.between}>
        <h3>{t('ip_database.official')} · ip2region</h3>
        <fieldset disabled={!!busy}>
          <IpRegionUpdate base={base} refreshing={!!busy} onUpdated={() => {
            updateOfficial?.();
            void refresh();
          }} />
        </fieldset>
      </div>
      <small>{t('ip_database.official_hint')}</small>
    </section>
  </div>;
}
