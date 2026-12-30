package ipregion

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/app"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/http/middleware"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/http/response"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/ipregion"
)

type Handler struct{ App *app.Context }

// Handle 对查询和写操作统一执行面板鉴权，不接受外部下载地址或本地路径。
func (h *Handler) Handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !middleware.AuthorizePanel(w, r, h.App.AdminAuthService) {
		return
	}
	method := http.MethodPost
	if r.URL.Path == "/usage-service/ipregion/status" || r.URL.Path == "/usage-service/ipregion/test" {
		method = http.MethodGet
	}
	if r.Method != method && !(r.URL.Path == "/usage-service/ipregion/display" && r.Method == http.MethodGet) {
		response.MethodNotAllowed(w)
		return
	}
	if h.App.MonitoringService == nil || h.App.MonitoringService.IPRegions == nil {
		response.Error(w, http.StatusServiceUnavailable, errors.New("IP region service unavailable"))
		return
	}
	manager := h.App.MonitoringService.IPRegions
	var err error
	params := r.URL.Query()
	family, revision := params.Get("family"), params.Get("revision")
	layout := ipregion.Layout{Format: params.Get("format")}
	if mapping := params.Get("mapping"); mapping != "" && json.Unmarshal([]byte(mapping), &layout.Mapping) != nil {
		response.JSON(w, http.StatusBadRequest, map[string]string{"code": "format"})
		return
	}
	switch r.URL.Path {
	case "/usage-service/ipregion/status":
		var status [2]ipregion.DatabaseStatus
		status, err = manager.Status()
		if err == nil {
			response.JSON(w, http.StatusOK, status)
			return
		}
	case "/usage-service/ipregion/display":
		if r.Method == http.MethodGet {
			response.JSON(w, http.StatusOK, manager.Display())
			return
		}
		var input struct {
			Previous ipregion.DisplaySettings `json:"previous"`
			Next     ipregion.DisplaySettings `json:"next"`
		}
		body, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if readErr != nil || json.Unmarshal(body, &input) != nil {
			err = ipregion.ErrInput
			break
		}
		err = manager.SaveDisplay(r.Context(), input.Previous, input.Next)
	case "/usage-service/ipregion/lookup":
		// 仅解析可见行，批次和请求体均有上限。空地址对应未知分组，重复地址只查询一次。
		var ips []string
		body, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if readErr != nil || json.Unmarshal(body, &ips) != nil || len(ips) == 0 || len(ips) > 50 {
			err = ipregion.ErrInput
			break
		}
		locations := make(map[string]ipregion.Location, len(ips))
		for _, ip := range ips {
			if r.Context().Err() != nil {
				return
			}
			if _, exists := locations[ip]; ip != "" && !exists {
				locations[ip], _ = manager.Locate(ip)
			}
		}
		response.JSON(w, http.StatusOK, locations)
		return
	case "/usage-service/ipregion/test":
		var preview ipregion.Preview
		preview, err = manager.TestIP(params.Get("ip"), family, revision, params.Get("target"), layout)
		if err == nil {
			response.JSON(w, http.StatusOK, preview)
			return
		}
	case "/usage-service/ipregion/upload":
		// 流式接收原始文件，限制长度和读取时间，避免大文件占满内存或长期占用操作锁。
		if r.ContentLength > ipregion.MaxUploadSize {
			err = ipregion.ErrTooLarge
			break
		}
		controller := http.NewResponseController(w)
		if controller.SetReadDeadline(time.Now().Add(5*time.Minute)) == nil {
			defer controller.SetReadDeadline(time.Time{})
		}
		err = manager.Upload(r.Context(), family, revision, params.Get("name"), r.Body)
		// 请求体读取超时单独提示，便于区分慢速上传和无效文件。
		if errors.Is(err, os.ErrDeadlineExceeded) {
			response.JSON(w, http.StatusRequestTimeout, map[string]string{"code": "upload_timeout"})
			return
		}
	case "/usage-service/ipregion/select":
		err = manager.Select(r.Context(), family, revision, params.Get("source"), layout)
	case "/usage-service/ipregion/delete":
		err = manager.DeleteCustom(r.Context(), family, revision)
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
	default:
		http.NotFound(w, r)
		return
	}
	switch {
	case err == nil:
		response.JSON(w, http.StatusOK, map[string]bool{"updated": true})
	case errors.Is(err, ipregion.ErrTooLarge):
		response.JSON(w, http.StatusRequestEntityTooLarge, map[string]string{"code": "too_large"})
	case errors.Is(err, ipregion.ErrDatabase):
		response.JSON(w, http.StatusBadRequest, map[string]string{"code": "database"})
	case errors.Is(err, ipregion.ErrInput):
		response.JSON(w, http.StatusBadRequest, map[string]string{"code": "input"})
	case errors.Is(err, ipregion.ErrFormat):
		response.JSON(w, http.StatusBadRequest, map[string]string{"code": "format"})
	case errors.Is(err, ipregion.ErrActive):
		response.JSON(w, http.StatusConflict, map[string]string{"code": "active"})
	case errors.Is(err, ipregion.ErrBusy):
		response.JSON(w, http.StatusConflict, map[string]string{"code": "busy"})
	case errors.Is(err, ipregion.ErrChanged):
		response.JSON(w, http.StatusConflict, map[string]string{"code": "changed"})
	default:
		log.Printf("ip2region %s: %v", r.URL.Path, err)
		response.Error(w, http.StatusBadGateway, errors.New("IP region operation failed"))
	}
}
