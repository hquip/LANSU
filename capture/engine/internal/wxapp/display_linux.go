package wxapp

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type virtualDisplay struct {
	name, authority string
	stop            func()
}

func startVirtualDisplay(dir string) (virtualDisplay, error) {
	bin := os.Getenv("CAPX_WMPF_XVFB")
	if bin == "" {
		bin = "Xvfb"
	}
	cookie := make([]byte, 16)
	if _, err := rand.Read(cookie); err != nil {
		return virtualDisplay{}, err
	}
	var auth bytes.Buffer
	auth.Write([]byte{0xff, 0xff})
	for _, field := range [][]byte{nil, nil, []byte("MIT-MAGIC-COOKIE-1"), cookie} {
		_ = binary.Write(&auth, binary.BigEndian, uint16(len(field)))
		auth.Write(field)
	}
	authority := filepath.Join(dir, "xauthority")
	if err := os.WriteFile(authority, auth.Bytes(), 0600); err != nil {
		return virtualDisplay{}, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return virtualDisplay{}, err
	}
	defer r.Close()
	screen := os.Getenv("CAPX_WMPF_XVFB_SCREEN")
	if screen == "" {
		screen = "1280x800x24"
	}
	cmd := exec.Command(bin, "-displayfd", "3", "-nolisten", "tcp", "-auth", authority, "-screen", "0", screen)
	cmd.ExtraFiles = []*os.File{w}
	err = cmd.Start()
	_ = w.Close()
	if err != nil {
		return virtualDisplay{}, fmt.Errorf("start Xvfb: %w", err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	stop := func() { _ = cmd.Process.Kill(); <-done }
	result := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(r).ReadString('\n')
		result <- strings.TrimSpace(line)
	}()
	select {
	case display := <-result:
		if n, err := strconv.ParseUint(display, 10, 16); err == nil {
			return virtualDisplay{fmt.Sprintf(":%d", n), authority, stop}, nil
		}
	case <-time.After(5 * time.Second):
	}
	stop()
	return virtualDisplay{}, errors.New("Xvfb did not report a usable display")
}
