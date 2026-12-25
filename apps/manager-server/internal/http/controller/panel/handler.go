package panel

import (
	"net/http"

	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/app"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/http/response"
)

type Handler struct {
	App *app.Context
}

// ManagementHTML 仅在面板审计启用时请求额外提示。空值撤销先前的请求，不触发浏览器重试。
func (h *Handler) ManagementHTML(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Accept-CH", h.App.SecurityCenter.PanelClientHints())
	h.App.PanelService.ServeManagementHTML(w, r, response.Error)
}

func (h *Handler) Favicon(w http.ResponseWriter, r *http.Request) {
	h.App.PanelService.ServeFavicon(w, r, response.Error)
}

func (h *Handler) AppleTouchIcon(w http.ResponseWriter, r *http.Request) {
	h.App.PanelService.ServeAppleTouchIcon(w, r, response.Error)
}
