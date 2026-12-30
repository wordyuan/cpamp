package ipregion

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
)

// DisplaySettings 是两种协议共用的展示配置，字段开关与 XDB 列号映射互相独立。
type DisplaySettings struct {
	Country     bool   `json:"country"`
	Province    bool   `json:"province"`
	City        bool   `json:"city"`
	District    bool   `json:"district"`
	Township    bool   `json:"township"`
	ISP         bool   `json:"isp"`
	ASN         bool   `json:"asn"`
	ASOrg       bool   `json:"as_org"`
	Company     bool   `json:"company"`
	Style       string `json:"style"`
	Separator   string `json:"separator"`
	Deduplicate bool   `json:"deduplicate"`
	Truncate    bool   `json:"truncate"`
}

var defaultDisplay = DisplaySettings{
	Country: true, Province: true, City: true, District: true, ISP: true, ASOrg: true,
	Style: "compact", Separator: regionSeparator, Deduplicate: true, Truncate: true,
}

var placeRoles = [...]string{"country", "province", "city", "district", "township"}

// Location 仅传递业务页面选中的内容，默认样式无需随每条记录重复传输。
type Location struct {
	Region  string `json:"region,omitempty"`
	ISP     string `json:"isp,omitempty"`
	ASOrg   string `json:"as_org,omitempty"`
	Company string `json:"company,omitempty"`
	ASN     string `json:"asn,omitempty"`
	Style   string `json:"style,omitempty"`
	Wrap    bool   `json:"wrap,omitempty"`
}

// 至少启用一项，分隔符和展示方式只允许界面支持的选项。
func (d DisplaySettings) valid() bool {
	return (d.Country || d.Province || d.City || d.District || d.Township || d.ISP || d.ASN || d.ASOrg || d.Company) &&
		(d.Style == "compact" || d.Style == "single" || d.Style == "full") &&
		(d.Separator == regionSeparator || d.Separator == " / " || d.Separator == " " || d.Separator == "")
}

// 根据解析时记录的边界取出层级，名称本身包含分隔符时也不影响选择。
func (r parsedRegion) placeNames() [5]string {
	text := r.Detail
	if text == "" {
		text = r.Region
	}
	var names [5]string
	start, previous := 0, 0
	for i, offset := range r.placeEnds {
		end := int(offset)
		if end == 0 {
			continue
		}
		if previous != 0 && end != previous {
			start = previous + len(regionSeparator)
		}
		names[i] = text[start:end]
		previous = end
	}
	return names
}

// 默认地名直接复用解析结果。按原始层级选择后再去重，避免只选城市时丢失直辖市。
func (d DisplaySettings) location(r parsedRegion) Location {
	var loc Location
	if d.Style != "compact" {
		loc.Style = d.Style
	}
	loc.Wrap = !d.Truncate
	if r.Region == "local" {
		loc.Region = "local"
		return loc
	}
	if d.Country && d.Province && d.City && d.District && !d.Township && d.Deduplicate && d.Separator == regionSeparator {
		loc.Region = r.DisplayRegion()
	} else {
		names := r.placeNames()
		var parts [5]string
		n := 0
		for i, show := range [...]bool{d.Country, d.Province, d.City, d.District, d.Township} {
			name := names[i]
			if show && name != "" && (!d.Deduplicate || n == 0 || parts[n-1] != name) {
				parts[n] = name
				n++
			}
		}
		loc.Region = strings.Join(parts[:n], d.Separator)
	}
	if d.ISP {
		loc.ISP = r.ISP
	}
	if d.ASN {
		loc.ASN = r.ASN
	}
	if d.ASOrg {
		loc.ASOrg = r.ASOrg
	}
	if d.Company {
		loc.Company = r.Company
	}
	if d.Deduplicate {
		// 按展示顺序保留首次出现的网络信息，大小写差异不重复占行。
		values := [...]*string{&loc.ISP, &loc.ASN, &loc.ASOrg, &loc.Company}
		for i, value := range values {
			for _, previous := range values[:i] {
				if *value != "" && strings.EqualFold(*value, *previous) {
					*value = ""
					break
				}
			}
		}
	}
	return loc
}

// 首次安装使用默认配置，损坏的配置不影响数据库加载。
func (m *Manager) restoreDisplay() {
	m.display = defaultDisplay
	data, err := os.ReadFile(filepath.Join(m.root, "display.json"))
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var saved DisplaySettings
	if err == nil {
		err = json.Unmarshal(data, &saved)
	}
	if err == nil && !saved.valid() {
		err = ErrInput
	}
	if err != nil {
		log.Printf("restore ipregion display settings: %v", err)
		return
	}
	m.display = saved
}

// Display 返回当前快照，保存时用它检测其他管理员的并发修改。
func (m *Manager) Display() DisplaySettings {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.display
}

// SaveDisplay 仅替换展示配置并使安全中心概览失效，保留查询器和已解析地址的缓存。
func (m *Manager) SaveDisplay(ctx context.Context, previous, next DisplaySettings) error {
	if !next.valid() {
		return ErrInput
	}
	if !m.op.TryLock() {
		return ErrBusy
	}
	defer m.op.Unlock()
	if m.Display() != previous {
		return ErrChanged
	}
	if next == previous {
		return nil
	}
	if err := m.writeConfig(ctx, "display.json", next); err != nil {
		return err
	}
	m.mu.Lock()
	m.display = next
	m.generation++
	m.mu.Unlock()
	return nil
}
