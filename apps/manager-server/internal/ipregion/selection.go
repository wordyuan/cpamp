package ipregion

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"
)

var families = [2]string{"ipv4", "ipv6"}

// Active 指向正在使用的自定义库，Custom 指向最近一次校验通过的上传。
// 替换时两者可短暂不同，应用前即使重启也保留原库。
type selection struct {
	Source string        `json:"source"`
	Active *databaseFile `json:"active,omitempty"`
	Custom *databaseFile `json:"custom,omitempty"`
}

// DatabaseStatus 描述单个协议的运行状态及可切换的文件，不返回本地路径。
type DatabaseStatus struct {
	Family   string        `json:"family"`
	Revision string        `json:"revision"`
	Source   string        `json:"source"`
	Active   *databaseFile `json:"active"`
	Official *databaseFile `json:"official"`

	Custom   *databaseFile `json:"custom"`
	LoadedAt *time.Time    `json:"loadedAt"`
	Fallback bool          `json:"fallback"`
}

// 打开自定义文件前重新核对内容，防止上传后文件被替换或截断。
func (m *Manager) openCustom(i int, file *databaseFile) (*Resolver, error) {
	if file == nil || !validID(file.ID) || file.Size <= 0 || file.Size > MaxUploadSize || file.Format == "" {
		return nil, ErrInput
	}
	path := filepath.Join(m.root, file.ID)
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDatabase, err)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, file.Size+1))
	if err != nil || n != file.Size || hex.EncodeToString(h.Sum(nil)) != file.Checksum {
		return nil, ErrDatabase
	}
	return openSingle(path, i, file.Layout)
}

// 每个协议单独恢复。单库损坏时保留另一协议的选择，并在状态中提示回退。
func (m *Manager) restoreChoices() {
	for i, family := range families {
		c := selection{Source: "official"}
		data, err := os.ReadFile(filepath.Join(m.root, family+".json"))
		if errors.Is(err, os.ErrNotExist) {
			m.choices[i] = c
			continue
		}
		if err == nil {
			err = json.Unmarshal(data, &c)
		}
		if err != nil || (c.Custom != nil && !validID(c.Custom.ID)) {
			c = selection{}
			if err == nil {
				err = ErrInput
			}
		} else {
			switch c.Source {
			case "official", "bundled":
				// 旧配置中的预置目录现由官方库统一管理。
				c.Source, c.Active = "official", nil
			case "custom":
				m.override[i], err = m.openCustom(i, c.Active)
			default:
				err = ErrInput
			}
		}
		if err != nil {
			log.Printf("restore %s IP database, using official source: %v", family, err)
			m.fallback[i] = true
			c.Source, c.Active = "official", nil
		}
		// 旧版上传未保存样本，优先复用已打开的库，避免再次加载索引。
		if c.Custom != nil && c.Custom.Sample == "" {
			if c.Active != nil && c.Active.ID == c.Custom.ID {
				c.Custom.Sample = m.override[i].sample
			} else if r, e := openSingle(filepath.Join(m.root, c.Custom.ID), i, Layout{}); e == nil {
				c.Custom.Sample = r.sample
				r.Close()
			} else {
				log.Printf("read %s custom IP database sample: %v", family, e)
			}
		}
		m.choices[i] = c
	}
}

// 将预览、删除和应用绑定到当前文件及官方版本，避免并发管理时操作了别人的上传。
func (m *Manager) revision(i int) string {
	data, _ := json.Marshal(m.choices[i])
	return fmt.Sprintf("%x", sha256.Sum256(append(data, m.ids[i]...)))
}

// 仅允许操作页面读取过的协议版本，避免跨管理员覆盖。
func (m *Manager) checkRevision(family, revision string) (int, error) {
	for i, name := range families {
		if family == name {
			if revision != m.revision(i) {
				return 0, ErrChanged
			}
			return i, nil
		}
	}
	return 0, ErrInput
}

// Status 分别报告生效文件和可选文件，上传候选库不会改变生效信息。
func (m *Manager) Status() ([2]DatabaseStatus, error) {
	var result [2]DatabaseStatus
	if !m.op.TryLock() {
		return result, ErrBusy
	}
	defer m.op.Unlock()
	for i, c := range m.choices {
		s := DatabaseStatus{Family: families[i], Revision: m.revision(i), Source: c.Source, Active: c.Active, Custom: c.Custom, Fallback: m.fallback[i]}
		if m.active != nil && m.active.loaded[i] {
			stat, err := os.Stat(filepath.Join(m.dir, names[i]))
			if err != nil {
				return result, err
			}
			origin := "preset"
			if m.installed {
				origin = "online"
			}
			s.Official = &databaseFile{Name: names[i], Size: stat.Size(), Layout: Layout{Format: standard}, Origin: origin}
		}
		r := m.override[i]
		if c.Source == "official" {
			s.Active, r = s.Official, m.active
		}
		if r != nil && r.loaded[i] {
			s.LoadedAt = &r.loadedAt
		}
		result[i] = s
	}
	return result, nil
}

// Select 只切换指定协议。原库持续服务到新库试读和配置提交都成功。
func (m *Manager) Select(ctx context.Context, family, revision, source string, layout Layout) error {
	if !m.op.TryLock() {
		return ErrBusy
	}
	defer m.op.Unlock()
	i, err := m.checkRevision(family, revision)
	if err != nil {
		return err
	}
	next := m.choices[i]
	next.Source, next.Active = source, nil
	var r *Resolver
	switch source {
	case "official":
		if m.active == nil || !m.active.loaded[i] {
			return ErrDatabase
		}
	case "custom":
		if next.Custom == nil {
			return ErrInput
		}
		file := *next.Custom
		file.Layout = layout
		next.Active, next.Custom = &file, &file
		r, err = m.openCustom(i, &file)
		if err == nil {
			file.Sample = r.sample
		}
	default:
		return ErrInput
	}
	if err != nil {
		return err
	}
	if err := m.save(ctx, i, next, r); err != nil {
		if r != nil {
			r.Close()
		}
		return err
	}
	return nil
}

// DeleteCustom 仅删除未生效的上传；撤销候选替换时重新展示原来的自定义文件。
func (m *Manager) DeleteCustom(ctx context.Context, family, revision string) error {
	if !m.op.TryLock() {
		return ErrBusy
	}
	defer m.op.Unlock()
	i, err := m.checkRevision(family, revision)
	if err != nil {
		return err
	}
	next := m.choices[i]
	if next.Custom == nil {
		return ErrInput
	}
	if next.Active != nil && next.Custom.ID == next.Active.ID {
		return ErrActive
	}
	next.Custom = next.Active
	return m.save(ctx, i, next, m.override[i])
}

// 写入临时文件并同步，原子替换成功后调用方才能发布内存中的新配置。
func (m *Manager) writeConfig(ctx context.Context, name string, value any) error {
	if err := os.MkdirAll(m.root, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(m.root, "selection-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	err = json.NewEncoder(tmp).Encode(value)
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close(), ctx.Err()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(m.root, name)); err != nil {
		return err
	}
	return nil
}

// 调用方持有操作锁。先原子替换配置，再短暂持写锁交换查询器，最后释放旧文件。
func (m *Manager) save(ctx context.Context, i int, next selection, r *Resolver) error {
	if err := m.writeConfig(ctx, families[i]+".json", next); err != nil {
		return err
	}
	previous := m.choices[i]
	m.mu.Lock()
	old := m.override[i]
	if old != r {
		m.generation++
	}
	m.override[i], m.choices[i], m.fallback[i] = r, next, false
	m.mu.Unlock()
	if old != nil && old != r {
		old.Close()
	}
	for _, file := range []*databaseFile{previous.Active, previous.Custom} {
		if file == nil || (next.Active != nil && next.Active.ID == file.ID) || (next.Custom != nil && next.Custom.ID == file.ID) {
			continue
		}
		m.removeCustom(file.ID)
	}
	return nil
}

// 仅回收本模块生成且已脱离配置的文件，清理失败不回滚已生效的配置。
func (m *Manager) removeCustom(id string) {
	if validID(id) {
		if err := os.Remove(filepath.Join(m.root, id)); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("remove custom IP database: %v", err)
		}
	}
}
