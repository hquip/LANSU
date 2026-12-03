//go:build darwin

package wxhostmac

// LoadResult reports whether the Tencent WMPF framework loads into this process.
type LoadResult struct {
	Loaded             bool   `json:"loaded"`
	GetBrowsingService bool   `json:"get_browsing_service"`
	Handle             string `json:"handle,omitempty"`
	Error              string `json:"error,omitempty"`
}
