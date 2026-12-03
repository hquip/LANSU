package wxhost

import (
	"strings"
	"unicode/utf16"
)

func windowsLoaderEnv(parent []string, runtimeDir string) []uint16 {
	env := make([]string, 0, len(parent)+1)
	foundPath := false
	for _, entry := range parent {
		key, path, ok := strings.Cut(entry, "=")
		if ok && strings.EqualFold(key, "PATH") {
			foundPath = true
			first, _, _ := strings.Cut(path, ";")
			switch {
			case path == "":
				entry = key + "=" + runtimeDir
			case !strings.EqualFold(first, runtimeDir):
				entry = key + "=" + runtimeDir + ";" + path
			}
		}
		env = append(env, entry)
	}
	if !foundPath {
		env = append(env, "PATH="+runtimeDir)
	}
	return utf16.Encode([]rune(strings.Join(env, "\x00") + "\x00\x00"))
}
