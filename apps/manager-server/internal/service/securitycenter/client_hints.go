package securitycenter

import (
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// PanelClientHints 由面板文档请求调用。未启用面板采集或所有管理操作均被关闭时无需额外设备信息。
func (s *Service) PanelClientHints() string {
	if s == nil {
		return ""
	}
	c := s.cfg.Load()
	if c == nil || c.Mode == "off" || !slices.ContainsFunc(c.Sources, func(src Source) bool {
		return src.Kind == "panel" && src.Enabled
	}) {
		return ""
	}
	const hints = "Sec-CH-UA-Platform-Version, Sec-CH-UA-Full-Version-List, Sec-CH-UA-Form-Factors, Sec-CH-UA-Arch, Sec-CH-UA-Bitness"
	if !slices.Contains(c.DisabledOperations, "other_read") || !slices.Contains(c.DisabledOperations, "other_write") {
		return hints
	}
	for _, op := range operationRoutes {
		if !slices.Contains(c.DisabledOperations, op) {
			return hints
		}
	}
	return ""
}

var (
	hintVersion = regexp.MustCompile(`^"([0-9]{1,5}(?:\.[0-9]{1,5}){0,3})"$`)
	hintBrowser = regexp.MustCompile(`^"(Microsoft Edge|Google Chrome|Opera|Brave|Samsung Internet)";[ \t]*v="([0-9]{1,5}(?:\.[0-9]{1,5}){0,3})"$`)
)

// clientHint 拒绝多值、超长或含敏感片段的提示。仅在解析当前请求时使用原始值。
func clientHint(h http.Header, name string) string {
	values := h.Values(name)
	if len(values) != 1 || len(values[0]) > 512 || auditSecret.MatchString(values[0]) {
		return ""
	}
	return strings.TrimSpace(values[0])
}

// hintedClient 优先采用完整版本，忽略兼容引擎和随机品牌。多个不同的浏览器标识交给 UA 兜底。
func hintedClient(h http.Header) string {
	for _, name := range []string{"Sec-CH-UA-Full-Version-List", "Sec-CH-UA"} {
		var client string
		for item := range strings.SplitSeq(clientHint(h, name), ",") {
			match := hintBrowser.FindStringSubmatch(strings.TrimSpace(item))
			if match == nil {
				continue
			}
			if client != "" {
				return ""
			}
			client = match[1] + " " + match[2]
		}
		if client != "" {
			return client
		}
	}
	return ""
}

// hintedSystem 在 Windows 上按微软的 API 合约版本区分系统大版本，无法映射时只显示平台名。
func hintedSystem(h http.Header) string {
	platform := clientHint(h, "Sec-CH-UA-Platform")
	switch platform {
	case `"Windows"`, `"macOS"`, `"Android"`, `"iOS"`, `"Chrome OS"`, `"Linux"`:
		platform = strings.Clone(platform[1 : len(platform)-1])
	default:
		return ""
	}
	match := hintVersion.FindStringSubmatch(clientHint(h, "Sec-CH-UA-Platform-Version"))
	if match == nil {
		return platform
	}
	major, _, _ := strings.Cut(match[1], ".")
	if platform == "Windows" {
		switch n, _ := strconv.Atoi(major); {
		case n >= 13:
			return "Windows 11"
		case n >= 1 && n <= 10:
			return "Windows 10"
		}
		return platform
	}
	if major == "0" {
		return platform
	}
	return platform + " " + match[1]
}

// readClientHints 只保存白名单内的设备属性，不采集硬件型号。非移动偏好也可能来自平板。
func (a *AuditDetail) readClientHints(h http.Header) {
	a.System = hintedSystem(h)
	a.Client = hintedClient(h)
	switch device := clientHint(h, "Sec-CH-UA-Form-Factors"); device {
	case `"Desktop"`, `"Tablet"`, `"Mobile"`:
		a.Device = strings.Clone(device[1 : len(device)-1])
	default:
		if clientHint(h, "Sec-CH-UA-Mobile") == "?1" {
			a.Device = "Mobile"
		}
	}
	switch arch := clientHint(h, "Sec-CH-UA-Arch"); arch {
	case `"arm"`, `"x86"`:
		a.Arch = strings.Clone(arch[1 : len(arch)-1])
	}
	switch bits := clientHint(h, "Sec-CH-UA-Bitness"); bits {
	case `"32"`, `"64"`:
		a.Bitness = strings.Clone(bits[1 : len(bits)-1])
	}
}
