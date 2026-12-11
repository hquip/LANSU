package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"
)

// compatCipherSuites combines Go's default TLS 1.2 suites with legacy RSA/CBC
// suites still used by older enterprise/legacy TLS 1.2 servers.
func compatCipherSuites() []uint16 {
	seen := map[uint16]bool{}
	out := make([]uint16, 0, 32)
	add := func(id uint16) {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, cs := range tls.CipherSuites() {
		add(cs.ID)
	}
	for _, cs := range tls.InsecureCipherSuites() {
		add(cs.ID)
	}
	return out
}

// classicalCurves excludes Go 1.24+'s default post-quantum X25519MLKEM768
// hybrid key share (~1.2 KB) which inflates ClientHello past a single 1460-byte
// TCP MSS segment and causes legacy firewalls/WAFs/SLBs and TUN sniffers to
// silently drop the handshake (manifesting as "net/http: TLS handshake timeout").
var classicalCurves = []tls.CurveID{
	tls.X25519,
	tls.CurveP256,
	tls.CurveP384,
	tls.CurveP521,
}

// A custom test/enterprise CA is explicit; verification is never disabled.
func upstreamTLSConfig(host string, protocols ...string) (*tls.Config, error) {
	config := &tls.Config{
		ServerName:       stripPort(host),
		MinVersion:       tls.VersionTLS12,
		NextProtos:       protocols,
		CipherSuites:     compatCipherSuites(),
		CurvePreferences: classicalCurves,
		Renegotiation:    tls.RenegotiateFreelyAsClient,
	}
	if path := strings.TrimSpace(os.Getenv("CAPX_UPSTREAM_CA_FILE")); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read configured upstream CA: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("configured upstream CA contains no PEM certificates")
		}
		config.RootCAs = pool
	}
	return config, nil
}
