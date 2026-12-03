//go:build darwin && !cgo

package wxhostmac

func LoadFramework(path string) LoadResult {
	return LoadResult{Error: "macOS WMPF load requires CGO_ENABLED=1"}
}
