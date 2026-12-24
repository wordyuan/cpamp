package updatecheck

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	forkRepository = "https://github.com/wordyuan/cpamp"
	forkImageName  = "ghcr.io/wordyuan/cpamp"
	registryBase   = "https://ghcr.io/v2/wordyuan/cpamp/"
	registryToken  = "https://ghcr.io/token?service=ghcr.io&scope=repository:wordyuan/cpamp:pull"
	manifestAccept = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
)

var (
	forkVersionPattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)[+-]wy\.([1-9][0-9]*)(?:\.r([1-9][0-9]*))?$`)
	digestPattern      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

type forkState struct {
	checkHistory
	Selected bool       `json:"selected"`
	Image    *forkImage `json:"image,omitempty"`
}

// 只读取工作流写入的公开标签，不缓存令牌、镜像环境变量或任意外部链接。
type forkImage struct {
	Source  string `json:"org.opencontainers.image.source"`
	Version string `json:"org.opencontainers.image.version"`
	Commit  string `json:"org.opencontainers.image.revision"`
}

// 镜像配置必须来自预期仓库，并使用工作流生成的 SemVer 构建号。
func (i forkImage) valid() bool {
	return i.Source == forkRepository && commitPattern.MatchString(i.Commit) &&
		strings.Contains(i.Version, "+wy.") && forkVersionPattern.MatchString(i.Version) && len(i.Version) <= 128
}

// Docker 标签使用连字符，应用版本使用加号。比较上游时两者均取稳定版基线。
func runningVersion(raw string) (Version, error) {
	if forkVersionPattern.MatchString(raw) {
		raw = strings.Replace(raw, "-wy.", "+wy.", 1)
	}
	return ParseVersion(raw)
}

// 先比较上游基线，再按数字比较工作流运行号和重试次数。普通上游版没有个性化构建号。
func compareFork(target, current string, cur Version) int {
	next, _ := ParseVersion(target)
	if cmp := Compare(next, cur); cmp != 0 {
		return cmp
	}
	a, b := forkVersionPattern.FindStringSubmatch(target), forkVersionPattern.FindStringSubmatch(current)
	if b == nil {
		return 1
	}
	if cmp := numberCompare(a[4], b[4]); cmp != 0 {
		return cmp
	}
	return numberCompare(a[5], b[5])
}

// 从已校验标签构造 Docker 发行信息，不复用上游二进制包或发布说明。
func (s *Service) forkSnapshot(out Status, cur Version) Status {
	image := s.state.Fork.Image
	if image == nil {
		return out
	}
	cmp := compareFork(image.Version, s.current, cur)
	if cmp < 0 {
		out.State = "ahead_of_channel"
		return out
	}
	info := &ReleaseInfo{SchemaVersion: 1}
	info.Release.Version = image.Version
	info.Release.Stage = "fork"
	info.Release.SourceCommit = image.Commit
	info.Content.Summary = map[string]string{
		"zh": "wordyuan/cpamp 个性化 Docker 镜像，源码提交 " + image.Commit[:12],
		"en": "Custom Docker image from wordyuan/cpamp, commit " + image.Commit[:12],
	}
	commitURL := forkRepository + "/commit/" + image.Commit
	info.Content.Notes = map[string]string{"zh": commitURL, "en": commitURL}
	info.Update.UpgradeGuideURL = forkRepository + "/blob/" + image.Commit + "/README_CN.md"
	info.Distribution.Docker.Image = forkImageName
	info.Distribution.Docker.VersionTag = strings.Replace(image.Version, "+", "-", 1)
	info.Distribution.Native.Assets = []string{}
	out.Target = info
	out.State = "up_to_date"
	if cmp > 0 {
		out.State = "update_available"
		out.UpgradeAction = "direct"
		next, _ := ParseVersion(image.Version)
		if next.core[0] != cur.core[0] {
			out.UpgradeAction = "migration_guide"
		}
	}
	return out
}

// 匿名拉取公开 latest 的索引、平台清单和配置，不下载镜像层。以 latest 为准，排除历史任务重跑的孤立标签。
func (s *Service) discoverFork(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	client := *s.client
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) != 1 || !strings.HasPrefix(via[0].URL.Path, "/v2/wordyuan/cpamp/blobs/") ||
			req.URL.Scheme != "https" || req.URL.Host != "pkg-containers.githubusercontent.com" || req.URL.User != nil {
			return errors.New("untrusted registry redirect")
		}
		req.Header.Del("Authorization")
		return nil
	}
	var auth struct {
		Token string `json:"token"`
	}
	get := func(raw string, dst any) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil {
			return err
		}
		if auth.Token != "" {
			req.Header.Set("Authorization", "Bearer "+auth.Token)
		}
		if strings.HasPrefix(raw, registryBase+"manifests/") {
			req.Header.Set("Accept", manifestAccept)
		}
		return fetchJSON(&client, req, dst)
	}
	if err := get(registryToken, &auth); err != nil {
		return err
	}
	if auth.Token == "" {
		return errors.New("missing registry pull token")
	}
	var index struct {
		Manifests []struct {
			Digest   string
			Platform struct{ OS, Architecture string }
		}
	}
	if err := get(registryBase+"manifests/latest", &index); err != nil {
		return err
	}
	// 两种平台使用同一个 VERSION，固定读取 amd64 并跳过构建证明清单。
	var digest string
	for _, m := range index.Manifests {
		if m.Platform.OS == "linux" && m.Platform.Architecture == "amd64" {
			digest = m.Digest
			break
		}
	}
	if !digestPattern.MatchString(digest) {
		return errors.New("invalid fork image manifest")
	}
	var manifest struct{ Config struct{ Digest string } }
	if err := get(registryBase+"manifests/"+digest, &manifest); err != nil {
		return err
	}
	if !digestPattern.MatchString(manifest.Config.Digest) {
		return errors.New("invalid fork image configuration")
	}
	var config struct{ Config struct{ Labels forkImage } }
	if err := get(registryBase+"blobs/"+manifest.Config.Digest, &config); err != nil {
		return err
	}
	if !config.Config.Labels.valid() {
		return errors.New("invalid fork image labels")
	}
	s.state.Fork.Image = &config.Config.Labels
	return nil
}
