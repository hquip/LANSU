//go:build windows

package processtree

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"xbai/internal/process"
)

const (
	createSuspended             = 0x00000004
	processTerminate            = 0x0001
	processSetQuota             = 0x0100
	processSuspendResume        = 0x0800
	jobExtendedLimitInformation = 9
	jobLimitKillOnClose         = 0x00002000
)

type basicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount, WriteOperationCount, OtherOperationCount uint64
	ReadTransferCount, WriteTransferCount, OtherTransferCount    uint64
}

type extendedLimitInformation struct {
	BasicLimitInformation basicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	ntdll              = syscall.NewLazyDLL("ntdll.dll")
	createJobObject    = kernel32.NewProc("CreateJobObjectW")
	setJobInformation  = kernel32.NewProc("SetInformationJobObject")
	assignProcessToJob = kernel32.NewProc("AssignProcessToJobObject")
	terminateJob       = kernel32.NewProc("TerminateJobObject")
	openProcess        = kernel32.NewProc("OpenProcess")
	closeHandle        = kernel32.NewProc("CloseHandle")
	ntResumeProcess    = ntdll.NewProc("NtResumeProcess")
)

type windowsHandle struct {
	mu       sync.Mutex
	job      syscall.Handle
	assigned bool
	once     sync.Once
}

func start(cmd *exec.Cmd, limit int64) (Handle, error) {
	backgroundprocess.Hide(cmd)
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= createSuspended
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	handle := &windowsHandle{}
	process, _, callErr := openProcess.Call(processTerminate|processSetQuota|processSuspendResume, 0, uintptr(cmd.Process.Pid))
	if process == 0 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, callErr
	}
	defer closeHandle.Call(process)
	job, _, _ := createJobObject.Call(0, 0)
	if job != 0 {
		info := extendedLimitInformation{}
		info.BasicLimitInformation.LimitFlags = jobLimitKillOnClose
		if limit > 0 {
			info.BasicLimitInformation.LimitFlags |= 0x00000200
			info.JobMemoryLimit = uintptr(limit)
		}
		set, _, _ := setJobInformation.Call(job, jobExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info))
		assigned, _, _ := assignProcessToJob.Call(job, process)
		if set != 0 && assigned != 0 {
			handle.job = syscall.Handle(job)
			handle.assigned = true
		} else {
			closeHandle.Call(job)
		}
	}
	if limit > 0 && !handle.assigned {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		handle.Close()
		return nil, fmt.Errorf("cannot enforce process memory limit: Job Object assignment failed")
	}
	status, _, _ := ntResumeProcess.Call(process)
	if status != 0 {
		handle.Terminate(cmd)
		handle.Close()
		_ = cmd.Wait()
		return nil, syscall.Errno(status)
	}
	return handle, nil
}

func (h *windowsHandle) Terminate(cmd *exec.Cmd) {
	if h != nil {
		h.mu.Lock()
		defer h.mu.Unlock()
	}
	if h != nil && h.assigned && h.job != 0 {
		terminateJob.Call(uintptr(h.job), 1)
	} else if cmd != nil && cmd.Process != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		killer := backgroundprocess.CommandContext(ctx, "taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid))
		killer.Stdout, killer.Stderr = io.Discard, io.Discard
		_ = killer.Run()
		cancel()
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func (h *windowsHandle) Close() {
	if h == nil {
		return
	}
	h.once.Do(func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.job != 0 {
			closeHandle.Call(uintptr(h.job))
			h.job = 0
		}
	})
}
