package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"lansu/captureengine/internal/wxapp"
	"lansu/captureengine/internal/wxauto"
	"lansu/captureengine/internal/wxhost"
)

// wxAppSurface is the self-hosted mini-program surface served at /api/wxdesk/*.
// It replaces the retired Windows Sandbox relay: the same client contract
// (environment, windows, screenshot, tap, input, key, scroll) now drives a WMPF
// host that capx launches itself and a CDP session into its renderer.
type wxAppSurface interface {
	Available() bool
	Environment() wxapp.Environment
	Windows() ([]wxapp.Window, error)
	Launch(string) (wxhost.Status, error)
	Stop(string) error
	Screenshot(string) ([]byte, error)
	Tap(string, int, int, int, int) error
	Input(string, string) error
	Key(string, string) error
	Scroll(string, int) error
	DevtoolsPort() uint16
}

// SetWxDesktop registers the self-hosted surface. The method name is kept so
// existing wiring keeps compiling while the type changes underneath it.
func (s *Server) SetWxDesktop(surface *wxapp.Manager) {
	if surface == nil {
		s.wxdesk = nil
		return
	}
	s.wxdesk = surface
}

func (s *Server) wxdeskReady(w http.ResponseWriter) bool {
	if s.wxdesk == nil {
		writeErr(w, http.StatusNotImplemented, "自研小程序宿主未启用")
		return false
	}
	if !s.wxdesk.Available() {
		writeErr(w, http.StatusConflict, "自研小程序宿主尚未就绪：先确认 WMPF 运行时并启动宿主实例")
		return false
	}
	return true
}

func (s *Server) wxdeskEnvironment(w http.ResponseWriter, r *http.Request) {
	if s.wxdesk == nil {
		writeErr(w, http.StatusNotImplemented, "自研小程序宿主未启用")
		return
	}
	writeJSON(w, http.StatusOK, s.wxdesk.Environment())
}

func (s *Server) wxdeskWindows(w http.ResponseWriter, r *http.Request) {
	if !s.wxdeskReady(w) {
		return
	}
	windows, err := s.wxdesk.Windows()
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	loginStatus := "cloud-session"
	if s.wxauth != nil && s.wxauth.Status().LoggedIn {
		loginStatus = "pcsdk-qr"
	}
	displayMode := wxapp.DisplayEmbedded
	if dc, ok := s.wxdesk.(wxAppDisplayConfig); ok {
		displayMode = dc.DisplayMode()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"windows":       windows,
		"available":     true,
		"runtime":       wxapp.Mode,
		"display_mode":  displayMode,
		"login_status":  loginStatus,
		"devtools_port": s.wxdesk.DevtoolsPort(),
	})
}

type wxdeskLaunchRequest struct {
	ID          string `json:"window_id"`
	ProductID   int    `json:"product_id"`
	AppID       string `json:"app_id"`
	EntryPath   string `json:"entry_path"`
	RootDir     string `json:"root_dir"`
	UseEnvelope bool   `json:"use_envelope"`
	DisplayMode string `json:"display_mode"`
}

type wxAppOpener interface {
	OpenApplet(context.Context, wxapp.OpenOptions) (map[string]any, error)
}

type wxAppWindowShower interface {
	Show(string) (map[string]any, error)
}

type wxAppProductLauncher interface {
	LaunchWithProduct(string, int) (wxhost.Status, error)
}

type wxAppOptionsLauncher interface {
	LaunchWithOptions(string, int, string) (wxhost.Status, error)
}

type wxAppDisplayLauncher interface {
	LaunchWithDisplayMode(string, int, string, string) (wxhost.Status, error)
}

func (s *Server) wxdeskLaunch(w http.ResponseWriter, r *http.Request) {
	if s.wxdesk == nil {
		writeErr(w, http.StatusNotImplemented, "自研小程序宿主未启用")
		return
	}
	var request wxdeskLaunchRequest
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&request); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid body")
			return
		}
	}
	if strings.TrimSpace(request.AppID) != "" {
		if opener, ok := s.wxdesk.(wxAppOpener); ok {
			res, err := opener.OpenApplet(r.Context(), wxapp.OpenOptions{
				WindowID:    strings.TrimSpace(request.ID),
				AppID:       strings.TrimSpace(request.AppID),
				EntryPath:   strings.TrimSpace(request.EntryPath),
				RootDir:     strings.TrimSpace(request.RootDir),
				ProductID:   request.ProductID,
				UseEnvelope: request.UseEnvelope,
				DisplayMode: strings.TrimSpace(request.DisplayMode),
			})
			if err != nil {
				writeErr(w, http.StatusConflict, err.Error())
				return
			}
			res["launched"] = true
			writeJSON(w, http.StatusOK, res)
			return
		}
	}
	var (
		status wxhost.Status
		err    error
	)
	if strings.TrimSpace(request.DisplayMode) != "" {
		mode, modeErr := wxapp.NormalizeDisplayMode(request.DisplayMode)
		if modeErr != nil {
			writeWxdeskDisplayModeError(w, modeErr)
			return
		}
		launcher, ok := s.wxdesk.(wxAppDisplayLauncher)
		if !ok {
			writeWxdeskDisplayModeError(w, wxapp.ErrUnsupported)
			return
		}
		status, err = launcher.LaunchWithDisplayMode(strings.TrimSpace(request.ID), request.ProductID, strings.TrimSpace(request.RootDir), mode)
	} else if request.ProductID != 0 || strings.TrimSpace(request.RootDir) != "" {
		if ol, ok := s.wxdesk.(wxAppOptionsLauncher); ok {
			status, err = ol.LaunchWithOptions(strings.TrimSpace(request.ID), request.ProductID, strings.TrimSpace(request.RootDir))
		} else if pl, ok := s.wxdesk.(wxAppProductLauncher); ok {
			status, err = pl.LaunchWithProduct(strings.TrimSpace(request.ID), request.ProductID)
		} else {
			status, err = s.wxdesk.Launch(strings.TrimSpace(request.ID))
		}
	} else {
		status, err = s.wxdesk.Launch(strings.TrimSpace(request.ID))
	}
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	// wxhost owns the instance name and falls back to "instN" when the caller
	// omits one, so read the settled id back instead of guessing it.
	id := strings.TrimSpace(request.ID)
	if windows, err := s.wxdesk.Windows(); err == nil {
		for _, window := range windows {
			if window.PID == status.PID {
				id = window.ID
				break
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"launched": true, "window_id": id, "instance": status})
}

func (s *Server) wxdeskOpen(w http.ResponseWriter, r *http.Request) {
	if s.wxdesk == nil {
		writeErr(w, http.StatusNotImplemented, "自研小程序宿主未启用")
		return
	}
	opener, ok := s.wxdesk.(wxAppOpener)
	if !ok {
		writeErr(w, http.StatusNotImplemented, "当前自研宿主后端不支持直接打开小程序")
		return
	}
	var request wxdeskLaunchRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&request); err != nil || strings.TrimSpace(request.AppID) == "" {
		writeErr(w, http.StatusBadRequest, "app_id required")
		return
	}
	res, err := opener.OpenApplet(r.Context(), wxapp.OpenOptions{
		WindowID:    strings.TrimSpace(request.ID),
		AppID:       strings.TrimSpace(request.AppID),
		EntryPath:   strings.TrimSpace(request.EntryPath),
		RootDir:     strings.TrimSpace(request.RootDir),
		ProductID:   request.ProductID,
		UseEnvelope: request.UseEnvelope,
		DisplayMode: strings.TrimSpace(request.DisplayMode),
	})
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) wxdeskStop(w http.ResponseWriter, r *http.Request) {
	if !s.wxdeskReady(w) {
		return
	}
	var request wxdeskLaunchRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&request); err != nil || strings.TrimSpace(request.ID) == "" {
		writeErr(w, http.StatusBadRequest, "window_id required")
		return
	}
	if err := s.wxdesk.Stop(strings.TrimSpace(request.ID)); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"stopped": strings.TrimSpace(request.ID)})
}

func (s *Server) wxdeskScreenshot(w http.ResponseWriter, r *http.Request) {
	if !s.wxdeskReady(w) {
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("window_id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "window_id required")
		return
	}
	png, err := s.wxdesk.Screenshot(id)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(png)
}

type wxdeskActionRequest struct {
	WindowID string `json:"window_id"`
	X        *int   `json:"x"`
	Y        *int   `json:"y"`
	Width    int    `json:"width"`
	Height   int    `json:"height"`
	Value    string `json:"value"`
	Key      string `json:"key"`
	Delta    int    `json:"delta"`
}

func (s *Server) wxdeskAction(w http.ResponseWriter, r *http.Request) {
	if !s.wxdeskReady(w) {
		return
	}
	var request wxdeskActionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&request); err != nil || strings.TrimSpace(request.WindowID) == "" {
		writeErr(w, http.StatusBadRequest, "valid body and window_id required")
		return
	}
	var err error
	switch r.PathValue("action") {
	case "show":
		if shower, ok := s.wxdesk.(wxAppWindowShower); ok {
			res, serr := shower.Show(request.WindowID)
			if serr != nil {
				writeErr(w, http.StatusConflict, serr.Error())
				return
			}
			writeJSON(w, http.StatusOK, res)
			return
		}
		_, err = s.wxdesk.Screenshot(request.WindowID)
	case "tap":
		if request.X == nil || request.Y == nil || request.Width <= 0 || request.Height <= 0 || *request.X < 0 || *request.Y < 0 || *request.X >= request.Width || *request.Y >= request.Height {
			writeErr(w, http.StatusBadRequest, "valid x/y and screenshot width/height required")
			return
		}
		err = s.wxdesk.Tap(request.WindowID, *request.X, *request.Y, request.Width, request.Height)
	case "input":
		err = s.wxdesk.Input(request.WindowID, request.Value)
	case "key":
		err = s.wxdesk.Key(request.WindowID, request.Key)
	case "scroll":
		err = s.wxdesk.Scroll(request.WindowID, request.Delta)
	default:
		writeErr(w, http.StatusNotFound, "unknown desktop action")
		return
	}
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "window_id": request.WindowID, "action": r.PathValue("action")})
}

// wxdeskKeys reports the key names the surface accepts.
func (s *Server) wxdeskKeys(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"keys": wxapp.Keys(), "mode": wxapp.Mode})
}

// ValidateLinkedWXWindow enforces that task automation may only operate a window
// belonging to an explicitly routed PID.
func (s *Server) ValidateLinkedWXWindow(id string, pids []uint32) error {
	_, err := s.linkedWXWindowPID(id, pids)
	return err
}

func (s *Server) linkedWXWindowPID(id string, pids []uint32) (uint32, error) {
	if id == "" || len(pids) == 0 || s.wxdesk == nil {
		return 0, errors.New("require an owned WeChat window and capture PID")
	}
	if s.wxdesk.Environment().PreviewOnly {
		return 0, errors.New("this WMPF backend is available only in the operator console")
	}
	windows, err := s.wxdesk.Windows()
	if err != nil {
		return 0, err
	}
	for _, window := range windows {
		if window.ID == id {
			for _, pid := range pids {
				if pid != 0 && window.PID == pid && window.Running {
					for _, other := range windows {
						if other.ID != id && other.Running && other.PID == pid {
							return 0, errors.New("WeChat window PID is ambiguous")
						}
					}
					return pid, nil
				}
			}
		}
	}
	return 0, errors.New("WeChat window is outside this task's capture PID set")
}

func (s *Server) LinkedWXQAStep(ctx context.Context, id string, pids []uint32, action string, input json.RawMessage) (any, error) {
	pid, err := s.linkedWXWindowPID(id, pids)
	if err != nil {
		return nil, err
	}
	switch action {
	case "screenshot", "snapshot":
	case "tap", "input", "click":
		if !s.ActiveAllowed() {
			return nil, errors.New("此操作需要操作者在工作台开启主动操作")
		}
	default:
		return nil, errors.New("unsupported bound WeChat QA operation")
	}
	var args wxauto.QAInput
	if err := json.Unmarshal(input, &args); err != nil {
		return nil, err
	}
	driver, ok := s.wxdesk.(interface {
		QAStep(context.Context, uint32, string, wxauto.QAInput) (map[string]any, error)
	})
	if !ok {
		return nil, errors.New("bound WeChat QA is unavailable on this platform")
	}
	result, err := driver.QAStep(ctx, pid, action, args)
	if err != nil {
		return nil, err
	}
	result["window_id"] = id
	return result, nil
}
