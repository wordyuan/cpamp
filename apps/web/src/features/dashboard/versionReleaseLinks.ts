export type DashboardVersionReleaseTarget = 'manager' | 'core';

const RELEASE_REPOSITORIES: Record<DashboardVersionReleaseTarget, string> = {
  manager: 'cpamp-hq/cpamp',
  core: 'router-for-me/CLIProxyAPI',
};

export const upstreamRepositoryURL = 'https://github.com/' + RELEASE_REPOSITORIES.manager;
export const forkRepositoryURL = 'https://github.com/wordyuan/cpamp';

// 镜像内版本使用 +wy，Docker 标签使用 -wy，两者对应同一条发布流水线。
export const isForkVersion = (version?: string | null): boolean =>
  /^v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)[+-]wy\.[1-9]\d*(?:\.r[1-9]\d*)?$/.test(
    version?.trim() || ''
  );

const prereleaseIdentifier = String.raw`(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)`;
const releaseVersionPattern = new RegExp(
  String.raw`^[vV]?(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-${prereleaseIdentifier}(?:\.${prereleaseIdentifier})*)?$`
);
const gitDescribeVersionPattern = /-\d+-g[0-9a-f]+(?:-dirty)?$/i;

export const normalizeDashboardReleaseTag = (version?: string | null): string => {
  const trimmed = version?.trim() || '';
  if (gitDescribeVersionPattern.test(trimmed) || !releaseVersionPattern.test(trimmed)) return '';
  return `v${trimmed.replace(/^[vV]/, '')}`;
};

// 个性化版只发布到 GHCR，没有对应的 GitHub Release。
export const buildDashboardVersionReleaseURL = (
  target: DashboardVersionReleaseTarget,
  version?: string | null
): string => {
  if (target === 'manager' && isForkVersion(version)) {
    return forkRepositoryURL + '/pkgs/container/cpamp';
  }
  const tag = normalizeDashboardReleaseTag(version);
  if (!tag) return '';
  return `https://github.com/${RELEASE_REPOSITORIES[target]}/releases/tag/${encodeURIComponent(tag)}`;
};
