package wxhost

import (
	"testing"
	"unicode/utf16"
)

func TestWindowsLoaderEnv(t *testing.T) {
	const runtimeDir = `C:\便携\runtime`
	for _, tt := range []struct {
		name string
		env  []string
		want string
	}{
		{"mixed-case PATH", []string{`Path=C:\Windows;C:\Tools`, "OTHER=a=b"}, "Path=" + runtimeDir + `;C:\Windows;C:\Tools` + "\x00OTHER=a=b\x00\x00"},
		{"missing PATH", []string{`=C:=C:\work`}, `=C:=C:\work` + "\x00PATH=" + runtimeDir + "\x00\x00"},
		{"runtime first", []string{`PATH=c:\便携\RUNTIME;C:\Tools`}, `PATH=c:\便携\RUNTIME;C:\Tools` + "\x00\x00"},
		{"empty PATH", []string{"PATH="}, "PATH=" + runtimeDir + "\x00\x00"},
		{"empty parent", nil, "PATH=" + runtimeDir + "\x00\x00"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := string(utf16.Decode(windowsLoaderEnv(tt.env, runtimeDir))); got != tt.want {
				t.Errorf("environment block = %q, want %q", got, tt.want)
			}
		})
	}
}
