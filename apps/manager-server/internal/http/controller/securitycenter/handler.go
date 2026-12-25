package securitycenter

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"

	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/app"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/http/middleware"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/http/response"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/service/securitycenter"
)

// New 保留管理员鉴权。沿用原清理密码变量，设置读写和手动清理共用同一个会话。
func New(a *app.Context) http.HandlerFunc {
	sessions := newSettingsSessions(os.Getenv("CPAMP_SECURITY_CLEANUP_PASSWORD"))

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
		const root = "/usage-service/security-center"
		action := r.Method + " " + r.URL.Path
		// 仅概览、列表和封禁管理沿用原权限。其他操作默认要求设置会话。
		switch action {
		case "POST " + root + "/settings/session":
			var input struct{ Password string }
			if !decode(&input) {
				return
			}
			token, ok := sessions.unlock(r, input.Password)
			if !ok {
				response.JSON(w, http.StatusForbidden, map[string]string{"code": "invalid_settings_password"})
				return
			}
			response.JSON(w, http.StatusOK, map[string]string{"Token": token})
			return
		case "DELETE " + root + "/settings/session":
			sessions.tokens.Remove(sessionKey(r, r.Header.Get("X-Security-Session")))
			w.WriteHeader(http.StatusNoContent)
			return
		case "GET " + root, "POST " + root + "/ban", "POST " + root + "/ban/preview":
		default:
			if !sessions.allowed(r) {
				response.JSON(w, http.StatusForbidden, map[string]string{"code": "settings_session_required"})
				return
			}
		}
		switch action {
		case "GET " + root:
			var board securitycenter.Dashboard
			board, err = s.Board(r.Context(), r.URL.Query())
			data = board
			if err == nil && sessions.required {
				// 概览只需要当前模式和防护是否生效，隐藏名单、规则、代理和日志路径。
				type summary struct {
					Mode             string
					HasTrustedSource bool
				}
				config := summary{Mode: board.Config.Mode}
				for _, src := range board.Config.Sources {
					if src.Enabled && src.Trusted && src.Kind != "panel" {
						config.HasTrustedSource = true
						break
					}
				}
				data = struct {
					securitycenter.Dashboard
					Config                   summary
					SettingsPasswordRequired bool
				}{Dashboard: board, Config: config, SettingsPasswordRequired: true}
			}
		case "GET " + root + "/settings":
			data = s.Settings()
		case "GET " + root + "/status":
			data = map[string]string{"State": s.Fail2banStatus(r.Context())}
		case "PUT " + root:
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
		case "POST " + root + "/history/preview":
			var input struct{ Scope string }
			if !decode(&input) {
				return
			}
			data, err = s.PreviewHistory(r.Context(), input.Scope)
		case "POST " + root + "/history/clear":
			var input securitycenter.HistoryPreview
			if !decode(&input) {
				return
			}
			err = s.ClearHistory(r.Context(), input, peer)
			data = input
		case "POST " + root + "/proxy/preview":
			var proxy securitycenter.PanelProxy
			if !decode(&proxy) {
				return
			}
			data, err = proxy.Preview(r)
			if err != nil {
				http.Error(w, "invalid panel proxy", 400)
				return
			}
		case "POST " + root + "/preview":
			var src securitycenter.Source
			if !decode(&src) {
				return
			}
			data, err = s.Preview(r.Context(), src)
		case "POST " + root + "/ban/preview":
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
		case "POST " + root + "/ban":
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
