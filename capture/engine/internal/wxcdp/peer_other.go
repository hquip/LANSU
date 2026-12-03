//go:build !windows

package wxcdp

import "net/http"

func peerPID(*http.Request) uint32 { return 0 }
