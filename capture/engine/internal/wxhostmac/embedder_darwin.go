//go:build darwin && cgo

package wxhostmac

/*
#include "mmmojo_darwin.h"
#include <stdlib.h>
*/
import "C"

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/cgo"
	"sync"
	"time"
	"unsafe"
)

type embedObserver struct {
	mu     sync.Mutex
	start  time.Time
	events []EmbedderEvent
	ready  chan struct{}
}

//export capxMMMojoEvent
func capxMMMojoEvent(observer C.uintptr_t, kind C.int, id C.uint32_t, value C.int, data unsafe.Pointer, size C.uint32_t) {
	if observer == 0 {
		return
	}
	names := [...]string{"", "ReadOnPush", "ReadOnPull", "ReadOnShared", "OnRemoteConnect", "OnRemoteDisConnect", "OnRemoteProcessLaunched", "OnRemoteProcessLaunchFailed", "OnRemoteError"}
	if kind <= 0 || int(kind) >= len(names) {
		return
	}
	log := cgo.Handle(observer).Value().(*embedObserver)
	event := EmbedderEvent{Callback: names[kind], ElapsedMS: time.Since(log.start).Milliseconds()}
	switch kind {
	case 1, 2, 3:
		requestID, method := uint32(id), int(value)
		event.RequestID, event.Method = &requestID, &method
	case 4:
		connected := value != 0
		event.Connected = &connected
	case 7:
		code := int(value)
		event.ErrorCode = &code
	}
	event.Size = uint32(size)
	if data != nil && size > 0 {
		event.HexHead = hex.EncodeToString(C.GoBytes(data, C.int(min(size, 16))))
	}
	log.mu.Lock()
	log.events = append(log.events, event)
	log.mu.Unlock()
	select {
	case log.ready <- struct{}{}:
	default:
	}
}

func runEmbedderAttempt(rt Runtime, timeout time.Duration) (EmbedderAttempt, error) {
	module := embedderModule(rt)
	obs := EmbedderAttempt{ModulePath: module, Callbacks: []EmbedderEvent{}, ChildPIDs: []int{}}
	fmt.Fprintln(os.Stderr, "embedder: verifying libmmmojo and WeChatAppEx")
	for _, path := range []string{rt.Libmmmojo, rt.AppExPath, module} {
		if err := VerifyPublisher(path); err != nil {
			return obs, fmt.Errorf("verify embedder artifact %s: %w", path, err)
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return obs, err
	}
	switches, cleanup, err := prepareEmbedderSwitches(home, filepath.Dir(rt.Libmmmojo), os.Getenv("CAPX_WMPF_ROOT_DIR"), os.Getenv("CAPX_WMPF_MAC_DATA_DIR"), os.Getenv("CAPX_WMPF_MAC_VERBOSE") == "1")
	if err != nil {
		return obs, err
	}
	if cleanup != nil {
		defer cleanup()
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	lib := C.CString(rt.Libmmmojo)
	defer C.free(unsafe.Pointer(lib))
	fmt.Fprintln(os.Stderr, "embedder: loading libmmmojo")
	if msg := C.capx_mmmojo_open(lib); msg != nil {
		return obs, errors.New(C.GoString(msg))
	}

	log := &embedObserver{start: time.Now(), ready: make(chan struct{}, 1)}
	handle := cgo.NewHandle(log)
	mod := C.CString(module)
	defer C.free(unsafe.Pointer(mod))
	fmt.Fprintln(os.Stderr, "embedder: initializing mmmojo and configuring callbacks")
	env := C.capx_mmmojo_create(C.uintptr_t(handle), mod)
	if env == nil {
		handle.Delete()
		return obs, errors.New("CreateMMMojoEnvironment returned NULL")
	}
	for _, sw := range switches {
		name, value := C.CString(sw.name), C.CString(sw.value)
		defer C.free(unsafe.Pointer(name))
		defer C.free(unsafe.Pointer(value))
		C.capx_mmmojo_append_switch(env, name, value)
	}
	fmt.Fprintln(os.Stderr, "embedder: starting mmmojo")
	C.capx_mmmojo_start(env)
	fmt.Fprintln(os.Stderr, "embedder: waiting for launch and connection")
	waitForEmbedder(&obs, log, timeout)
	fmt.Fprintln(os.Stderr, "embedder: stopping mmmojo")
	C.capx_mmmojo_stop(env)
	// Late native callbacks can still reference the observer during worker exit.
	log.mu.Lock()
	obs.Callbacks = append(obs.Callbacks, log.events...)
	log.mu.Unlock()
	for _, event := range obs.Callbacks {
		switch event.Callback {
		case "OnRemoteProcessLaunched":
			obs.ProcessLaunched = true
		case "OnRemoteConnect":
			obs.Connected = obs.Connected || *event.Connected
		}
	}
	return obs, nil
}

func waitForEmbedder(obs *EmbedderAttempt, log *embedObserver, timeout time.Duration) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	poll := time.NewTicker(50 * time.Millisecond)
	defer poll.Stop()
	for {
		sampleChildPIDs(obs)
		log.mu.Lock()
		established, failed := embedderHandshake(log.events)
		log.mu.Unlock()
		obs.Established = established
		if established || failed {
			return
		}
		select {
		case <-deadline.C:
			obs.TimedOut = true
			return
		case <-poll.C:
		case <-log.ready:
		}
	}
}

func embedderHandshake(events []EmbedderEvent) (established, failed bool) {
	launched := false
	for _, event := range events {
		switch event.Callback {
		case "OnRemoteProcessLaunched":
			launched = true
		case "OnRemoteConnect":
			if event.Connected == nil || !*event.Connected {
				failed = true
			} else if launched {
				established = true
			}
		case "ReadOnPush", "ReadOnPull", "ReadOnShared":
			established = established || launched
		case "OnRemoteProcessLaunchFailed", "OnRemoteDisConnect":
			failed = true
		}
	}
	return established && !failed, failed
}
