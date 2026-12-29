import { useTranslation } from 'react-i18next';
import styles from './IpLocation.module.scss';

type Props = {
  region?: string;
  isp?: string;
  asOrg?: string;
};

// 单个 IP 的归属地统一沿用客户端 IP 排行样式。运营商和归属组织可分别缺失。
export function IpLocation({ region, isp, asOrg }: Props) {
  const { t } = useTranslation();
  const location = region === 'local'
    ? t('usage_analytics.client_ip_local')
    : region || t('usage_analytics.client_ip_unknown');

  return (
    <span className={styles.location}>
      <span>{location}</span>
      {isp && <span className={styles.ispBadge} title={isp}>{isp}</span>}
      {asOrg && <small className={styles.organization}>{asOrg}</small>}
    </span>
  );
}
