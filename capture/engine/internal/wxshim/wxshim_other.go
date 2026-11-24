//go:build !windows

package wxshim

// Inspect is unavailable off Windows: the shim is a PE image that only the
// Windows loader can map.
func Inspect(runtimeDir string) (Probe, error) {
	return Probe{}, ErrUnsupported
}
