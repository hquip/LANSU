package server

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	xbaicfg "xbai/config"
)

const (
	sandboxAllowCIDRsFile    = "/etc/lansu/sandbox-allow-cidrs.conf"
	sandboxFirewallScriptBin = "/usr/local/sbin/lansu-sandbox-firewall.sh"
)

// syncSandboxFirewall persists validated sandbox allow_cidrs to the host
// firewall allowlist file and reloads lansu-sandbox-firewall.sh on Linux hosts
// running as root so internal/lab target CIDRs take effect immediately and
// survive reboots. Safe no-op on non-Linux, non-root, or hosts without the
// firewall script installed.
func (s *Server) syncSandboxFirewall(ctx context.Context) {
	if s == nil || runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return
	}
	if _, err := os.Stat(sandboxFirewallScriptBin); err != nil {
		return
	}
	cfg, err := s.loadAgentRuntime()
	if err != nil {
		return
	}
	if err := syncSandboxFirewallCIDRs(ctx, cfg.Sandbox.AllowCIDRs); err != nil {
		fmt.Printf("[sandbox] 同步出口防火墙 CIDR 白名单失败: %v\n", err)
	}
}

func syncSandboxFirewallCIDRs(ctx context.Context, cidrs []string) error {
	if err := xbaicfg.ValidateAllowCIDRs(cidrs); err != nil {
		return err
	}
	var lines []string
	seen := map[string]bool{}
	for _, raw := range cidrs {
		c := strings.TrimSpace(raw)
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		lines = append(lines, c)
	}
	if err := os.MkdirAll(filepath.Dir(sandboxAllowCIDRsFile), 0o755); err != nil {
		return err
	}
	content := "# Managed by LANSU (xbai.runtime.v1 sandbox.allow_cidrs)\n"
	if len(lines) > 0 {
		content += strings.Join(lines, "\n") + "\n"
	}
	if err := os.WriteFile(sandboxAllowCIDRsFile, []byte(content), 0o644); err != nil {
		return err
	}
	runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(runCtx, sandboxFirewallScriptBin).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
