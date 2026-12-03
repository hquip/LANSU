//go:build windows

package api

// Standalone WMPF host endpoints.
//
// These back the "run mini-programs without the WeChat client" path: the runtime
// is discovered on disk, launched as its own process tree with a private
// --wmpf_root_dir, and observed through the status endpoints. Nothing here
// touches the official client, and the official client does not need to run.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"lansu/captureengine/internal/wxhost"
)

// SetWxHost wires the standalone WMPF host manager: instances launched here run
// without the WeChat client and keep all of their state in a private root dir.
func (s *Server) SetWxHost(m *wxhost.Manager) {
	s.wxhost = m
}

// wxhostReady reports whether the host manager is wired up.
func (s *Server) wxhostReady(w http.ResponseWriter) bool {
	if s.wxhost == nil {
		writeErr(w, http.StatusNotImplemented, "独立小程序宿主未启用")
		return false
	}
	return true
}

// wxhostEnvironment reports runtime discovery and readiness without starting
// anything. It is the first call an operator makes.
func (s *Server) wxhostEnvironment(w http.ResponseWriter, r *http.Request) {
	var m *wxhost.Manager
	if s.wxhost != nil {
		m = s.wxhost
	}
	writeJSON(w, http.StatusOK, wxhost.Inspect(m))
}

// wxhostRuntimes lists discovered WMPF layouts in compact form.
func (s *Server) wxhostRuntimes(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"runtimes": wxhost.Summaries()})
}

// wxhostMarkers reports which calibration markers survive in the installed
// build. Callers use it to decide whether the standalone path is safe.
func (s *Server) wxhostMarkers(w http.ResponseWriter, r *http.Request) {
	dir := strings.TrimSpace(r.URL.Query().Get("runtime_dir"))
	if dir == "" {
		rt, err := wxhost.Probe()
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		dir = rt.RuntimeDir
	}
	rep, err := wxhost.InspectMarkers(dir)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// wxhostShim reports the applet launch surface of the host shim that ships with
// the runtime. The browser cannot start an applet by itself, so this is where a
// caller finds out whether an applet can be launched without a mojo parent.
func (s *Server) wxhostShim(w http.ResponseWriter, r *http.Request) {
	dir := strings.TrimSpace(r.URL.Query().Get("runtime_dir"))
	if dir == "" {
		rt, err := wxhost.Probe()
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		dir = rt.RuntimeDir
	}
	shim := wxhost.FindHostShim(dir)
	if shim == "" {
		writeErr(w, http.StatusNotFound, "运行时目录里没有 "+wxhost.HostShimName)
		return
	}
	rep, err := wxhost.InspectHostShim(shim)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

type wxhostLaunchReq struct {
	ID            string `json:"id"`
	Loader        string `json:"loader"`
	RuntimeDir    string `json:"runtime_dir"`
	RootDir       string `json:"root_dir"`
	FilesPath     string `json:"files_path"`
	InstanceIndex int    `json:"instance_index"`
	ProductID     int    `json:"product_id"`
	ClientVersion string `json:"client_version"`
	Lang          string `json:"lang"`
	DrmPluginPath string `json:"drm_plugin_path"`
	DebugPort     int    `json:"debug_port"`
	NoMojo        bool   `json:"no_mojo"`
	// UIDevtools is a pointer so "absent" can inherit DefaultOptions (which turns
	// it on) while an explicit false still disables the runtime's own listener.
	UIDevtools *bool    `json:"ui_devtools"`
	ExtraArgs  []string `json:"extra_args"`
	// WaitMS waits for browser init before answering, so a caller that wants a
	// ready host does not have to poll.
	WaitMS int `json:"wait_ms"`
	// ReplayInvitation is a hex-encoded platform-channel frame written back the
	// instant the host produces its bootstrap frame. The host blocks in ReadFile
	// after 80 bytes and idles out in about ten seconds, so a replay that waits
	// for an operator is always too late.
	ReplayInvitation string `json:"replay_invitation"`
	// PatchUnpin stages a copy of the runtime with the browser's self-shutdown
	// disabled before launching, so the host survives past the eleven seconds it
	// otherwise lives. A browser with no applet has nothing keeping it alive and
	// runs its quit closure at that point.
	PatchUnpin bool `json:"patch_unpin"`
}

// wxhostLaunch starts one standalone host instance.
func (s *Server) wxhostLaunch(w http.ResponseWriter, r *http.Request) {
	if !s.wxhostReady(w) {
		return
	}
	var req wxhostLaunchReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	opts, err := s.wxhostOptions(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	st, err := s.wxhost.Launch(req.ID, opts)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	out := map[string]any{"instance": st, "root_dir": opts.RootDir}
	if req.WaitMS > 0 {
		if ready, ok := s.wxhost.WaitReady(instanceID(req.ID, opts), time.Duration(req.WaitMS)*time.Millisecond); ok {
			out["instance"] = ready
			out["ready"] = true
		} else {
			out["instance"] = ready
			out["ready"] = false
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func instanceID(id string, opts wxhost.Options) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Sprintf("inst%d", opts.InstanceIndex)
	}
	return id
}

// wxhostOptions resolves a request into launch options, filling anything the
// caller omitted from the discovered runtime.
func (s *Server) wxhostOptions(req wxhostLaunchReq) (wxhost.Options, error) {
	opts := wxhost.Options{
		Loader:           req.Loader,
		RuntimeDir:       req.RuntimeDir,
		RootDir:          req.RootDir,
		FilesPath:        req.FilesPath,
		InstanceIndex:    req.InstanceIndex,
		ProductID:        req.ProductID,
		ClientVersion:    req.ClientVersion,
		Lang:             req.Lang,
		DrmPluginPath:    req.DrmPluginPath,
		DebugPort:        req.DebugPort,
		NoMojo:           req.NoMojo,
		ExtraArgs:        req.ExtraArgs,
		ReplayInvitation: req.ReplayInvitation,
		PatchUnpin:       req.PatchUnpin,
		// The runtime's own listener is on unless the caller turns it off, which
		// matches DefaultOptions; an explicit false still wins.
		UIDevtools: true,
	}
	if req.UIDevtools != nil {
		opts.UIDevtools = *req.UIDevtools
	}
	if opts.Loader != "" && opts.RuntimeDir != "" {
		return opts, nil
	}
	rt, err := wxhost.ProbeLoader()
	if err != nil {
		return opts, err
	}
	def := wxhost.DefaultOptions(rt, req.InstanceIndex)
	// Explicit request fields win over discovered defaults.
	if opts.Loader == "" {
		opts.Loader = def.Loader
	}
	if opts.RuntimeDir == "" {
		opts.RuntimeDir = def.RuntimeDir
	}
	if opts.RootDir == "" {
		opts.RootDir = def.RootDir
	}
	if opts.ProductID == 0 {
		opts.ProductID = def.ProductID
	}
	if opts.Lang == "" {
		opts.Lang = def.Lang
	}
	if opts.ClientVersion == "" {
		opts.ClientVersion = def.ClientVersion
	}
	return opts, nil
}

// wxhostList returns every instance capx has started.
func (s *Server) wxhostList(w http.ResponseWriter, r *http.Request) {
	if !s.wxhostReady(w) {
		return
	}
	instances := s.wxhost.List()
	writeJSON(w, http.StatusOK, map[string]any{"instances": instances, "count": len(instances)})
}

// wxhostStatus returns one instance's status.
func (s *Server) wxhostStatus(w http.ResponseWriter, r *http.Request) {
	if !s.wxhostReady(w) {
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "id required")
		return
	}
	st, ok := s.wxhost.Get(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "unknown instance: "+id)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// wxhostStop terminates one instance and its child tree.
func (s *Server) wxhostStop(w http.ResponseWriter, r *http.Request) {
	if !s.wxhostReady(w) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	if req.ID == "" {
		req.ID = r.URL.Query().Get("id")
	}
	if req.ID == "" {
		writeErr(w, http.StatusBadRequest, "id required")
		return
	}
	if err := s.wxhost.Stop(req.ID); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"stopped": req.ID})
}

// wxhostStopAll terminates every instance.
func (s *Server) wxhostStopAll(w http.ResponseWriter, r *http.Request) {
	if !s.wxhostReady(w) {
		return
	}
	s.wxhost.StopAll()
	writeJSON(w, http.StatusOK, map[string]any{"stopped": "all"})
}

// wxhostReap drops exited sessions from the registry.
func (s *Server) wxhostReap(w http.ResponseWriter, r *http.Request) {
	if !s.wxhostReady(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reaped": s.wxhost.Reap()})
}

// wxhostProcesses lists WeChatAppEx processes with their roles, independent of
// who started them: a relocated runtime and an official one look identical here.
func (s *Server) wxhostProcesses(w http.ResponseWriter, r *http.Request) {
	if s.wxhook == nil {
		writeErr(w, http.StatusNotImplemented, "wxhook disabled")
		return
	}
	procs, err := s.wxhook.Procs()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"processes": procs, "count": len(procs)})
}

// wxhostPorts probes the ports the WMPF debug path would use, so callers can
// tell "debug bridge not listening" apart from "bridge broken".
func (s *Server) wxhostPorts(w http.ResponseWriter, r *http.Request) {
	env := wxhost.Inspect(s.wxhost)
	out := map[string]any{
		"debug_port": 9421,
		"runtimes":   env.Count,
		"can_launch": env.CanLaunch,
		"instances":  env.LiveInstances,
		"note":       "9421 上出现监听说明有调试桥；WMPF 自身不监听该端口，需由 hook 注入。",
	}
	writeJSON(w, http.StatusOK, out)
}

// wxhostChannel returns the platform-channel transcript of one instance: every
// frame either side sent, plus a verdict. This is how a caller confirms the host
// really opened the conversation instead of inferring it from lifespan.
func (s *Server) wxhostChannel(w http.ResponseWriter, r *http.Request) {
	if !s.wxhostReady(w) {
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "id required")
		return
	}
	ch, ok := s.wxhost.Channel(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "unknown instance: "+id)
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

// wxhostSend replays raw bytes into an instance's platform channel. The
// intended use is feeding a frame captured from the official parent, which is
// the only way to advance the handshake past the host's bootstrap: the host
// writes 80 bytes and then blocks on ReadFile.
//
// Body: {"id":"inst0","hex":"10000000..."}  or  {"id":"inst0","frames":["..."]}
func (s *Server) wxhostSend(w http.ResponseWriter, r *http.Request) {
	if !s.wxhostReady(w) {
		return
	}
	var req struct {
		ID     string   `json:"id"`
		Hex    string   `json:"hex"`
		Frames []string `json:"frames"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	if req.ID == "" {
		req.ID = r.URL.Query().Get("id")
	}
	if req.ID == "" {
		writeErr(w, http.StatusBadRequest, "id required")
		return
	}
	payloads := req.Frames
	if req.Hex != "" {
		payloads = append([]string{req.Hex}, payloads...)
	}
	if len(payloads) == 0 {
		writeErr(w, http.StatusBadRequest, "hex or frames required")
		return
	}
	ch, sent, err := s.wxhost.SendFrames(req.ID, payloads)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"channel": ch, "sent": sent})
}

// wxhostChannels lists one instance's named pipes, keeping only the ones whose
// ends belong to different processes.
//
// The filter is what makes this endpoint worth having. A launch writes its
// frames into a CreateMessagePipe pair that lives entirely in the host process,
// so any view that keys off the name alone sees that pair and concludes the
// frame reached the browser. The channel the browser inherited is the only one
// that shows a server end in the host and a client end in the browser, and it is
// the one a parent-side reader has to attach to.
func (s *Server) wxhostChannels(w http.ResponseWriter, r *http.Request) {
	if !s.wxhostReady(w) {
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "id required")
		return
	}
	channels, err := s.wxhost.Channels(id)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":       id,
		"count":    len(channels),
		"channels": channels,
		"note":     wxhost.ChannelScanNote,
	})
}

// wxhostFrames reads frames the browser wrote back to the embedder. It is the
// product-side counterpart to the reader that was built as a CLI first: nothing
// in the relocated runtime consumes these frames, so without this endpoint they
// are written by the browser and read by nobody.
func (s *Server) wxhostFrames(w http.ResponseWriter, r *http.Request) {
	if !s.wxhostReady(w) {
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "id required")
		return
	}
	want := parseIndex(r.URL.Query().Get("want"))
	if want <= 0 {
		want = 10
	}
	timeout := time.Duration(parseIndex(r.URL.Query().Get("timeout_ms"))) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	frames, err := s.wxhost.ReadFrames(id, want, timeout)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	described := make([]string, 0, len(frames))
	for _, f := range frames {
		described = append(described, f.Describe())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":      id,
		"count":   len(frames),
		"frames":  frames,
		"summary": described,
		"note":    wxhost.ParentFramesNote,
	})
}

// parseIndex is a small helper for the launch endpoint's query form.
func parseIndex(raw string) int {
	if raw == "" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0
	}
	return n
}
