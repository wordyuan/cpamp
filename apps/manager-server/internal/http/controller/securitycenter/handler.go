package securitycenter

import (
	"encoding/json"
	"io"
	"net"
	"net/http"

	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/app"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/http/middleware"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/http/response"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/service/securitycenter"
)

// New 仅接受管理员密钥。清理接口按预览范围提交，不接受任意 SQL、封禁目标或查询条件。
func New(a *app.Context) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !middleware.AuthorizeAdmin(w, r, a.AdminAuthService) {
			return
		}
		s := a.SecurityCenter
		if s == nil {
			http.Error(w, "security center unavailable", 503)
			return
		}
		decode := func(v any) bool {
			d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
			d.DisallowUnknownFields()
			if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
				http.Error(w, "invalid input", 400)
				return false
			}
			return true
		}
		// 审计记录连接对端，忽略客户端提交的转发头。
		peer, _, _ := net.SplitHostPort(r.RemoteAddr)
		var data any
		var err error
		switch r.Method + " " + r.URL.Path {
		case "GET /usage-service/security-center":
			data, err = s.Board(r.Context(), r.URL.Query())
		case "GET /usage-service/security-center/status":
			data = map[string]string{"State": s.Fail2banStatus(r.Context())}
		case "PUT /usage-service/security-center":
			var c securitycenter.Config
			if !decode(&c) {
				return
			}
			// 只对防护模式执行实时检查，桥接故障不影响关闭或切换为观察。
			if c.Mode == "protect" && s.Fail2banStatus(r.Context()) != "ready" {
				http.Error(w, "Fail2ban unavailable", 503)
				return
			}
			if s.Save(r.Context(), c, peer) != nil {
				http.Error(w, "invalid or unavailable settings", 400)
				return
			}
			data = map[string]bool{"ok": true}
		case "POST /usage-service/security-center/stop":
			err = s.Stop(r.Context(), peer)
			data = map[string]bool{"ok": err == nil}
		case "POST /usage-service/security-center/history/preview":
			var input struct{ Scope string }
			if !decode(&input) {
				return
			}
			data, err = s.PreviewHistory(r.Context(), input.Scope)
		case "POST /usage-service/security-center/history/clear":
			var input securitycenter.HistoryPreview
			if !decode(&input) {
				return
			}
			err = s.ClearHistory(r.Context(), input, peer)
			data = input
		case "POST /usage-service/security-center/proxy/preview":
			var proxy securitycenter.PanelProxy
			if !decode(&proxy) {
				return
			}
			data, err = proxy.Preview(r)
			if err != nil {
				http.Error(w, "invalid panel proxy", 400)
				return
			}
		case "POST /usage-service/security-center/preview":
			var src securitycenter.Source
			if !decode(&src) {
				return
			}
			data, err = s.Preview(r.Context(), src)
		case "POST /usage-service/security-center/ban/preview":
			var input struct {
				IPs  []string
				Jail string
			}
			if !decode(&input) {
				return
			}
			data, err = s.PreviewBans(r.Context(), input.IPs, input.Jail)
			if err == securitycenter.ErrInvalidBatch {
				http.Error(w, "invalid batch", 400)
				return
			}
		case "POST /usage-service/security-center/ban":
			var cmd securitycenter.Command
			if !decode(&cmd) {
				return
			}
			data, err = s.Control(r.Context(), cmd, peer)
		default:
			response.MethodNotAllowed(w)
			return
		}
		if err == securitycenter.ErrInvalidCleanup {
			http.Error(w, "invalid or outdated history preview", 400)
			return
		}
		if err != nil {
			http.Error(w, "security operation failed", 503)
			return
		}
		response.JSON(w, 200, data)
	}
}
