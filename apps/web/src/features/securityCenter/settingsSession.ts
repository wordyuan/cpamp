import { sha256Hex } from '@/utils/apiKeyHash';

const storageKey = 'cpamp.security.settings';
let memory = '';

// 仅保留一个管理连接的临时令牌。未记住登录或浏览器禁用存储时，只在当前页面生命周期内复用。
export function settingsSession(base: string, key: string) {
  const prefix = sha256Hex(base + '\0' + key) + '.';
  function read() {
    let value = memory;
    try {
      value ||= window.sessionStorage?.getItem(storageKey) ?? '';
    } catch {
      // 隐私模式可能禁止读取会话存储。
    }
    return value.startsWith(prefix) ? value.slice(prefix.length) : '';
  }

  function save(token: string, remember: boolean) {
    memory = token ? prefix + token : '';
    try {
      if (remember && memory) window.sessionStorage?.setItem(storageKey, memory);
      else window.sessionStorage?.removeItem(storageKey);
    } catch {
      // 禁止存储时仍可在内存中完成本次设置操作。
    }
  }

  return { read, save };
}

// 面板登出时同步清空本地凭据，并向同源管理服务撤销令牌。网络异常不阻塞面板登出。
export function endSettingsSession(key: string) {
  if (typeof window === 'undefined') return;
  const session = settingsSession(window.location.origin, key);
  const token = session.read();
  session.save('', false);
  if (!token) return;
  void fetch('/usage-service/security-center/settings/session', {
    method: 'DELETE', keepalive: true, mode: 'same-origin',
    headers: { Authorization: 'Bearer ' + key, 'X-Security-Session': token },
  }).then(response => {
    if (!response.ok) console.warn('Security settings session revocation failed.', response.status);
  }).catch(() => console.warn('Security settings session revocation could not be confirmed.'));
}
