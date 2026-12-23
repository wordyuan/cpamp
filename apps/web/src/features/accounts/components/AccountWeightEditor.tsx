import { useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { UseAuthFilesDataResult } from '@/features/authFiles/hooks/useAuthFilesData';
import { getAuthFilePatchTarget } from '@/features/authFiles/model/credentialStatus';
import { useNotificationStore } from '@/stores';
import {
  getCredentialWeightComparisonValue,
  getCredentialWeightError,
  MAX_CREDENTIAL_WEIGHT,
} from '@/utils/credentialWeight';
import type { RoutingStrategy } from '@/utils/routingStrategy';
import type { AccountRow } from '../model/accountRows';
import styles from '../AccountsPage.module.scss';

type AccountWeightEditorProps = {
  row: AccountRow;
  disabled: boolean;
  routingStrategy?: RoutingStrategy;
  patchFields: UseAuthFilesDataResult['batchPatchFields'];
};

// 列表和卡片共用编辑状态规则。未配置时展示默认值，编辑时保留空值与显式权重的区别。
export function AccountWeightEditor({
  row,
  disabled,
  routingStrategy,
  patchFields,
}: AccountWeightEditorProps) {
  const { t } = useTranslation();
  const showNotification = useNotificationStore((state) => state.showNotification);
  const [initialValue, setInitialValue] = useState<string | null>(null);
  const active = useRef(false);
  const weight = getCredentialWeightComparisonValue(row.raw.weight);
  const label = `${t('accounts.config_weight_label')} ${weight === 'invalid' ? '—' : (weight ?? 1)}`;
  const readOnly = disabled || row.runtimeOnly;
  // 只有加权轮询才会因非正权重排除凭证，其他已知策略仍允许提前编辑权重。
  const weighted = routingStrategy === 'weighted-round-robin';
  const excluded = weighted && typeof weight === 'number' && weight <= 0;
  const inactive = routingStrategy !== undefined && !weighted;
  const hint = excluded
    ? t('accounts.weight_excluded')
    : inactive
      ? t('accounts.weight_inactive')
      : t('accounts.config_weight_hint');

  // Enter 通过失焦统一提交，Escape 先取消再卸载输入框，防止重复保存。
  const finishEdit = async (value: string) => {
    if (!active.current) return;
    active.current = false;
    setInitialValue(null);
    if (readOnly || value.trim() === initialValue) return;
    const error = getCredentialWeightError(value);
    if (error) {
      showNotification(
        t(error === 'maximum' ? 'auth_files.weight_error_maximum' : 'auth_files.weight_error_integer', {
          max: MAX_CREDENTIAL_WEIGHT,
        }),
        'error'
      );
      return;
    }
    // 与配置页一致，清空移除覆盖值，非正数保存为 0。
    const next = value.trim() ? Math.max(0, Number(value)) : null;
    if (next === weight) return;
    try {
      const result = await patchFields([getAuthFilePatchTarget(row.raw)], { weight: next });
      if (result && result.failed > 0) showNotification(t('notification.update_failed'), 'error');
    } catch (err) {
      showNotification(err instanceof Error ? err.message : t('notification.update_failed'), 'error');
    }
  };

  if (initialValue !== null) {
    return (
      <input
        autoFocus
        type="text"
        inputMode="numeric"
        data-account-weight-input={row.selectionKey}
        className={styles.accountPriorityInput}
        defaultValue={initialValue}
        readOnly={readOnly}
        placeholder="1"
        aria-label={t('accounts.config_weight_label')}
        title={t('accounts.config_weight_hint')}
        onFocus={(event) => event.currentTarget.select()}
        onClick={(event) => event.stopPropagation()}
        onKeyDown={(event) => {
          event.stopPropagation();
          if (event.nativeEvent.isComposing) return;
          if (event.key === 'Enter') {
            event.preventDefault();
            event.currentTarget.blur();
          } else if (event.key === 'Escape') {
            event.preventDefault();
            active.current = false;
            setInitialValue(null);
          }
        }}
        onBlur={(event) => void finishEdit(event.currentTarget.value)}
      />
    );
  }

  return (
    <button
      type="button"
      className={`${styles.accountPriorityButton} ${styles.accountWeightMeta}`}
      data-weight-state={excluded ? 'excluded' : inactive ? 'inactive' : undefined}
      data-account-weight-trigger={row.selectionKey}
      disabled={readOnly}
      title={hint}
      aria-description={hint}
      onClick={(event) => {
        event.stopPropagation();
        active.current = true;
        setInitialValue(String(row.raw.weight ?? '').trim());
      }}
    >
      {label}
    </button>
  );
}
