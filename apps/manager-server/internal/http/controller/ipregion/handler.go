package ipregion

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"

	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/app"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/http/middleware"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/http/response"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/ipregion"
)

type Handler struct{ App *app.Context }

// Handle 仅允许已登录的管理员检查和安装官方库，不接受下载地址或本地路径。
func (h *Handler) Handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !middleware.AuthorizePanel(w, r, h.App.AdminAuthService) {
		return
	}
	if r.Method != http.MethodPost {
		response.MethodNotAllowed(w)
		return
	}
	if h.App.MonitoringService == nil || h.App.MonitoringService.IPRegions == nil {
		response.Error(w, http.StatusServiceUnavailable, errors.New("IP region service unavailable"))
		return
	}
	manager := h.App.MonitoringService.IPRegions
	var err error
	switch r.URL.Path {
	case "/usage-service/ipregion/check":
		var plan ipregion.Plan
		plan, err = manager.Check(r.Context())
		if err == nil {
			response.JSON(w, http.StatusOK, plan)
			return
		}
	case "/usage-service/ipregion/update":
		var input struct {
			Version string `json:"version"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&input) != nil || input.Version == "" {
			response.Error(w, http.StatusBadRequest, errors.New("missing IP region version"))
			return
		}
		err = manager.Apply(r.Context(), input.Version)
		if err == nil {
			response.JSON(w, http.StatusOK, map[string]bool{"updated": true})
			return
		}
	default:
		http.NotFound(w, r)
		return
	}
	switch {
	case errors.Is(err, ipregion.ErrBusy):
		response.JSON(w, http.StatusConflict, map[string]string{"code": "busy"})
	case errors.Is(err, ipregion.ErrChanged):
		response.JSON(w, http.StatusConflict, map[string]string{"code": "changed"})
	default:
		log.Printf("ip2region %s: %v", r.URL.Path, err)
		response.Error(w, http.StatusBadGateway, errors.New("IP region operation failed"))
	}
}
