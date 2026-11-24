//go:build windows

package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"lansu/captureengine/internal/wxhost"
	"lansu/captureengine/internal/wxshim"
)

// wxshimProbe loads the host shim in this process and reports its browsing
// service object. Loading is safe: only the shim's init *slots* fault, and this
// handler never calls them.
func (s *Server) wxshimProbe(w http.ResponseWriter, r *http.Request) {
	dir := strings.TrimSpace(r.URL.Query().Get("runtime_dir"))
	if dir == "" {
		rt, err := wxhost.Probe()
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		dir = rt.RuntimeDir
	}
	probe, err := wxshim.Inspect(dir)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, probe)
}

// wxshimRun performs one shim call inside a throwaway child process.
//
// Every shim entry point is a one-way door: the call either works or faults the
// calling process, and there is no way to ask which beforehand. Running it out of
// process turns that into an exit code plus whatever the shim printed, which is
// how the argument shape gets discovered without taking the daemon down.
func (s *Server) wxshimRun(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	dir := strings.TrimSpace(query.Get("runtime_dir"))
	if dir == "" {
		rt, err := wxhost.Probe()
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		dir = rt.RuntimeDir
	}
	binary := wxshim.FindBinary(query.Get("binary"))
	if binary == "" {
		writeErr(w, http.StatusNotFound, "未找到 shim 子进程：把 capx-wxshim.exe 放到 daemon 同目录，或设置 CAPX_WXSHIM_BIN")
		return
	}
	mode := strings.TrimSpace(query.Get("mode"))
	args := wxshim.Args{
		RuntimeDir: dir,
		Mode:       mode,
		Config:     strings.TrimSpace(query.Get("config")),
		Arg3:       strings.TrimSpace(query.Get("arg3")),
		Arg4:       strings.TrimSpace(query.Get("arg4")),
		This:       strings.TrimSpace(query.Get("this")),
		AppID:      strings.TrimSpace(query.Get("app_id")),
		Slots:      strings.TrimSpace(query.Get("slots")),
		LoginUin:   strings.TrimSpace(query.Get("login_uin")),
		LoginUser:  strings.TrimSpace(query.Get("login_user")),
		Remote:     query.Get("remote") == "1" || query.Get("remote") == "true",
		ThenLaunch: query.Get("then_launch") == "1" || query.Get("then_launch") == "true",
		Timeout:    30 * time.Second,
	}
	if raw := strings.TrimSpace(query.Get("product_id")); raw != "" {
		if pid, err := strconv.Atoi(raw); err == nil && pid > 0 {
			args.ProductID = pid
		}
	}
	if raw := strings.TrimSpace(query.Get("timeout_ms")); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms > 0 {
			args.Timeout = time.Duration(ms) * time.Millisecond
		}
	}
	result, err := wxshim.RunInChild(binary, args)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}
