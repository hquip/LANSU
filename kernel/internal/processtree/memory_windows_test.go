//go:build windows

package processtree

import (
	"os"
	"os/exec"
	"testing"
	"time"
	"unsafe"
)

func TestMemoryWaitHelper(t *testing.T) {
	if os.Getenv("XBAI_MEMORY_WAIT_HELPER") == "1" {
		time.Sleep(10 * time.Second)
		os.Exit(0)
	}
}
func TestMemoryLimitIsInstalledOnWindowsJob(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestMemoryWaitHelper$")
	cmd.Env = append(os.Environ(), "XBAI_MEMORY_WAIT_HELPER=1")
	h, err := Start(cmd, 128<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	defer func() { h.Terminate(cmd); _ = cmd.Wait() }()
	native := h.(*limitedHandle).Handle.(*windowsHandle)
	var info extendedLimitInformation
	var size uint32
	r, _, err := kernel32.NewProc("QueryInformationJobObject").Call(uintptr(native.job), jobExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), uintptr(unsafe.Pointer(&size)))
	if r == 0 {
		t.Fatal(err)
	}
	if info.BasicLimitInformation.LimitFlags&0x200 == 0 || info.JobMemoryLimit != 128<<20 {
		t.Fatalf("memory cap not enforced by job: %+v", info)
	}
}
