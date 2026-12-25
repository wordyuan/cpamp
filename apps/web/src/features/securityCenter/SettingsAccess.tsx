import { useEffect, useRef, useState } from 'react';
import axios from 'axios';
import { Button } from '@/components/ui/Button';
import { Input } from '@/components/ui/Input';
import { Modal } from '@/components/ui/Modal';
import type { securityApi, SettingsSnapshot, Translate } from './security';

interface Props {
  api: ReturnType<typeof securityApi>;
  t: Translate;
  locked: boolean;
  remember: boolean;
  onReady: (snapshot: SettingsSnapshot) => void;
  onClose: () => void;
}

// 每次进入都向服务端读取设置。令牌失效或配置了密码且没有令牌时，先完成验证。
export function SettingsAccess({ api, t, locked, remember, onReady, onClose }: Props) {
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<'wrong' | 'failed'>();
  const request = useRef<AbortController | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    request.current = controller;
    if (!locked) {
      api.settings(controller.signal).then(
        snapshot => { if (!controller.signal.aborted) onReady(snapshot); },
        err => {
          if (controller.signal.aborted || (axios.isAxiosError(err) && err.response?.data?.code === 'settings_session_required')) return;
          setError('failed');
        }
      );
    }
    return () => controller.abort();
  }, [api, locked, onReady]);

  // 密码只随解锁请求发送。切换实例或取消时，不再接收旧连接的令牌与设置。
  async function unlock() {
    const signal = request.current?.signal;
    if (!password || busy || !signal || signal.aborted) return;
    setBusy(true);
    setError(undefined);
    setPassword('');
    try {
      await api.unlock(password, remember, signal);
      if (signal.aborted) return;
      const snapshot = await api.settings(signal);
      if (!signal.aborted) onReady(snapshot);
    } catch (err) {
      if (!signal.aborted) {
        setError(axios.isAxiosError(err) && err.response?.data?.code === 'invalid_settings_password' ? 'wrong' : 'failed');
      }
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  if (!locked && !error) return null;
  return <Modal open width={420} title={t('安全设置', 'Security settings')} onClose={onClose}
    footer={<>
      <Button type="button" variant="secondary" onClick={onClose}>{t('取消', 'Cancel')}</Button>
      {locked && <Button type="submit" form="security-settings-login" loading={busy} disabled={!password}>
        {t('验证并进入', 'Verify and enter')}
      </Button>}
    </>}>
    {locked && <form id="security-settings-login" onSubmit={event => {
      event.preventDefault();
      void unlock();
    }}>
      <Input label={t('安全设置密码', 'Security settings password')} type="password" autoComplete="off"
        autoFocus required disabled={busy} value={password}
        hint={t('验证后，本标签页内 8 小时有效。退出登录后需重新验证。', 'Valid for 8 hours in this tab. Signing out ends access.')}
        error={error === 'wrong' ? t('密码错误，请重新输入。', 'Incorrect password. Try again.') : undefined}
        onChange={event => { setPassword(event.target.value); setError(undefined); }} />
    </form>}
    {error === 'failed' && <div role="alert">{t('无法读取安全设置，请重新进入或检查服务状态。', 'Cannot load settings. Reopen settings or check service status.')}</div>}
  </Modal>;
}
