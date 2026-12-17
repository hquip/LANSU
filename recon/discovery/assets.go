package discovery

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// AssetDiscoveryRequest configures a deterministic autonomous SRC or explicit
// subdomain asset collection run.
type AssetDiscoveryRequest struct {
	Mode                  string   // "vendor_src" | "subdomains"
	Vendor                string   // [vendor_src] vendor/program name (e.g. "Google")
	Domains               []string // [subdomains] explicit domains/subdomains
	ExcludeDomains        []string // extra out-of-scope rules
	MaxRoots              int      // max root domains to passively enumerate in vendor_src mode (default 5, cap 20)
	MaxHosts              int      // max candidate hosts to DNS-resolve & return (default 60, cap 250)
	ProbeLive             bool     // whether to run low-noise HTTP/HTTPS live probing
	MaxProbe              int      // max resolved hosts to HTTP-probe (default 30, cap 100)
	OPSEC                 bool     // enforce stricter caps & lower concurrency
	CacheDir              string   // optional disk cache directory for bounty feeds
	SkipRemoteBountyFeeds bool     // test helper flag
	SkipPassiveNetwork    bool     // test helper flag
	SkipDNS               bool     // test helper flag

	// Optional pluggable clients & callbacks (nil → sensible defaults).
	PassiveClient *http.Client                // direct HTTP client for CT/public intel APIs (never proxied through target MITM)
	ProbeClient   *http.Client                // target-facing HTTP client (may use recording proxy & CA)
	AssetXLookup  AssetXLookupFunc            // optional server-wired AssetX lookup
	AllowHost     func(host string) (bool, string) // optional scope/asset-intercept gate check
	ResolveFunc   func(ctx context.Context, host string) ([]string, string, error)
}

// DiscoveredHost is one deduplicated, scope-verified host collected from
// passive/intel sources with optional DNS resolution and live HTTP metadata.
type DiscoveredHost struct {
	Host          string   `json:"host"`
	RootDomain    string   `json:"root_domain"`
	Sources       []string `json:"sources"`
	IPs           []string `json:"ips,omitempty"`
	CNAME         string   `json:"cname,omitempty"`
	DNSResolved   bool     `json:"dns_resolved"`
	LiveURL       string   `json:"live_url,omitempty"`
	StatusCode    int      `json:"status_code,omitempty"`
	ContentLength int64    `json:"content_length,omitempty"`
	Title         string   `json:"title,omitempty"`
	Server        string   `json:"server,omitempty"`
	Location      string   `json:"location,omitempty"`
	Technologies  []string `json:"technologies,omitempty"`
	PriorityScore int      `json:"priority_score"`
}

// AssetDiscoveryReport is the structured result of CollectAssets.
type AssetDiscoveryReport struct {
	Mode              string           `json:"mode"`
	Program           *ProgramScope    `json:"program,omitempty"`
	EnumeratedRoots   []string         `json:"enumerated_roots"`
	OutOfScope        []string         `json:"out_of_scope,omitempty"`
	TotalCandidates   int              `json:"total_candidates"`
	ExcludedCount     int              `json:"excluded_count"`
	BlockedCount      int              `json:"blocked_count"`
	ResolvedCount     int              `json:"resolved_count"`
	LiveHTTPCount     int              `json:"live_http_count"`
	Hosts             []DiscoveredHost `json:"hosts"`
	SourceStats       map[string]int   `json:"source_stats"`
	SourceErrors      []string         `json:"source_errors,omitempty"`
	DurationMs        int64            `json:"duration_ms"`
}

const (
	defaultDiscoveryMaxRoots = 5
	hardCapDiscoveryMaxRoots = 20
	defaultDiscoveryMaxHosts = 60
	hardCapDiscoveryMaxHosts = 250
	opsecCapDiscoveryHosts   = 40
	defaultDiscoveryMaxProbe = 30
	hardCapDiscoveryMaxProbe = 100
	opsecCapDiscoveryProbe   = 15
)

// CollectAssets executes the end-to-end deterministic asset collection pipeline:
//   1. Resolve target roots/exclusions (from vendor SRC scope or explicit domains)
//   2. Query passive CT logs & public subdomain sources (crt.sh, CertSpotter, HackerTarget) + AssetX
//   3. Deduplicate, filter out-of-scope & asset-gate blocked hosts, and rank high-value attack surfaces
//   4. Resolve DNS (A/AAAA/CNAME) concurrently
//   5. Run low-noise read-only HTTP/HTTPS live probing (status/title/server/tech/redirect)
func CollectAssets(ctx context.Context, req AssetDiscoveryRequest) (*AssetDiscoveryReport, error) {
	started := time.Now()
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		if strings.TrimSpace(req.Vendor) != "" && len(req.Domains) == 0 {
			mode = "vendor_src"
		} else {
			mode = "subdomains"
		}
	}

	maxRoots := req.MaxRoots
	if maxRoots <= 0 {
		maxRoots = defaultDiscoveryMaxRoots
	}
	if maxRoots > hardCapDiscoveryMaxRoots {
		maxRoots = hardCapDiscoveryMaxRoots
	}
	maxHosts := req.MaxHosts
	if maxHosts <= 0 {
		maxHosts = defaultDiscoveryMaxHosts
	}
	if maxHosts > hardCapDiscoveryMaxHosts {
		maxHosts = hardCapDiscoveryMaxHosts
	}
	maxProbe := req.MaxProbe
	if maxProbe <= 0 {
		maxProbe = defaultDiscoveryMaxProbe
	}
	if maxProbe > hardCapDiscoveryMaxProbe {
		maxProbe = hardCapDiscoveryMaxProbe
	}
	if req.OPSEC {
		if maxHosts > opsecCapDiscoveryHosts {
			maxHosts = opsecCapDiscoveryHosts
		}
		if maxProbe > opsecCapDiscoveryProbe {
			maxProbe = opsecCapDiscoveryProbe
		}
	}

	passiveClient := req.PassiveClient
	if passiveClient == nil {
		passiveClient = &http.Client{Timeout: 12 * time.Second}
	}
	probeClient := req.ProbeClient
	if probeClient == nil {
		probeClient = &http.Client{
			Timeout: 6 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	report := &AssetDiscoveryReport{
		Mode:        mode,
		SourceStats: map[string]int{},
	}

	var targetRoots []string
	var seedHosts []string
	var exclusions []string
	exclusions = append(exclusions, req.ExcludeDomains...)

	switch mode {
	case "vendor_src":
		if strings.TrimSpace(req.Vendor) == "" {
			return nil, fmt.Errorf("vendor_src 模式必须提供 vendor（厂商或 SRC 项目名）")
		}
		prog := ResolveProgramScope(ctx, req.Vendor, req.CacheDir, passiveClient, req.AssetXLookup, req.SkipRemoteBountyFeeds)
		report.Program = prog
		exclusions = append(exclusions, prog.OutOfScope...)
		targetRoots = append(targetRoots, prog.RootDomains...)
		seedHosts = append(seedHosts, prog.SeedHosts...)
	case "subdomains":
		if len(req.Domains) == 0 {
			return nil, fmt.Errorf("subdomains 模式必须提供 domains（至少一个域名或子域名）")
		}
		seen := map[string]bool{}
		for _, raw := range req.Domains {
			h := normalizeHost(raw)
			if h == "" || seen[h] {
				continue
			}
			seen[h] = true
			targetRoots = append(targetRoots, h)
			seedHosts = append(seedHosts, h)
		}
		if len(targetRoots) == 0 {
			return nil, fmt.Errorf("未解析出有效域名（domains 参数无效）")
		}
		// Optional AssetX enrichment strictly scoped to the explicit domains.
		if req.AssetXLookup != nil && ctx.Err() == nil {
			axCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			hit, err := req.AssetXLookup(axCtx, "", targetRoots)
			cancel()
			if err == nil && hit != nil {
				for _, sub := range hit.Subdomains {
					if h := normalizeHost(sub); h != "" && hostWithinRoots(h, targetRoots) {
						seedHosts = append(seedHosts, h)
					}
				}
			}
		}
	default:
		return nil, fmt.Errorf("未知 discover_assets mode：%q（仅支持 vendor_src 或 subdomains）", req.Mode)
	}

	exclusions = dedupStringsLower(exclusions)
	report.OutOfScope = exclusions

	// Cap roots actively enumerated in this round (all roots still stay in report.Program.RootDomains).
	enumRoots := targetRoots
	if len(enumRoots) > maxRoots {
		enumRoots = enumRoots[:maxRoots]
	}
	report.EnumeratedRoots = enumRoots

	// Track candidate host -> source set.
	candMu := sync.Mutex{}
	candSources := map[string]map[string]bool{}
	var sourceErrs []string
	excludedCount := 0
	if report.Program != nil {
		excludedCount = report.Program.FilteredCount
	}
	blockedCount := 0

	addCandidate := func(rawHost, source string) {
		h := normalizeHost(rawHost)
		if h == "" {
			return
		}
		if IsExcludedHost(h, exclusions) {
			candMu.Lock()
			excludedCount++
			candMu.Unlock()
			return
		}
		// Strict boundary check: host MUST fall inside one of targetRoots.
		if !hostWithinRoots(h, targetRoots) {
			return
		}
		if req.AllowHost != nil {
			if ok, _ := req.AllowHost(h); !ok {
				candMu.Lock()
				blockedCount++
				candMu.Unlock()
				return
			}
		}
		candMu.Lock()
		if candSources[h] == nil {
			candSources[h] = map[string]bool{}
		}
		candSources[h][source] = true
		report.SourceStats[source]++
		candMu.Unlock()
	}

	// Add authoritative seeds & roots first.
	for _, s := range seedHosts {
		addCandidate(s, "scope_seed")
	}
	for _, r := range enumRoots {
		addCandidate(r, "scope_root")
	}

	// Passive subdomain enumeration across enumRoots in parallel (bounded concurrency).
	if !req.SkipPassiveNetwork && ctx.Err() == nil && len(enumRoots) > 0 {
		var wg sync.WaitGroup
		sem := make(chan struct{}, 3)
		recordErr := func(msg string) {
			candMu.Lock()
			if len(sourceErrs) < 12 {
				sourceErrs = append(sourceErrs, msg)
			}
			candMu.Unlock()
		}
		for _, root := range enumRoots {
			root := root
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				var inner sync.WaitGroup
				inner.Add(3)
				go func() {
					defer inner.Done()
					hosts, err := queryCrtSh(ctx, passiveClient, root)
					if err != nil {
						recordErr(fmt.Sprintf("crt.sh(%s): %v", root, err))
						return
					}
					for _, h := range hosts {
						addCandidate(h, "crt.sh")
					}
				}()
				go func() {
					defer inner.Done()
					hosts, err := queryCertSpotter(ctx, passiveClient, root)
					if err != nil {
						recordErr(fmt.Sprintf("certspotter(%s): %v", root, err))
						return
					}
					for _, h := range hosts {
						addCandidate(h, "certspotter")
					}
				}()
				go func() {
					defer inner.Done()
					hosts, err := queryHackerTarget(ctx, passiveClient, root)
					if err != nil {
						recordErr(fmt.Sprintf("hackertarget(%s): %v", root, err))
						return
					}
					for _, h := range hosts {
						addCandidate(h, "hackertarget")
					}
				}()
				inner.Wait()
			}()
		}
		wg.Wait()
	}

	report.TotalCandidates = len(candSources)
	report.ExcludedCount = excludedCount
	report.BlockedCount = blockedCount
	report.SourceErrors = sourceErrs

	// Build scored candidate slice so highest-value surfaces win within maxHosts.
	hosts := make([]DiscoveredHost, 0, len(candSources))
	for h, srcs := range candSources {
		srcList := sortedMapKeys(srcs)
		hosts = append(hosts, DiscoveredHost{
			Host:          h,
			RootDomain:    extractRootDomain(h),
			Sources:       srcList,
			PriorityScore: scoreDiscoveredHost(h, srcs),
		})
	}
	sort.Slice(hosts, func(i, j int) bool {
		if hosts[i].PriorityScore != hosts[j].PriorityScore {
			return hosts[i].PriorityScore > hosts[j].PriorityScore
		}
		if len(hosts[i].Host) != len(hosts[j].Host) {
			return len(hosts[i].Host) < len(hosts[j].Host)
		}
		return hosts[i].Host < hosts[j].Host
	})
	if len(hosts) > maxHosts {
		hosts = hosts[:maxHosts]
	}

	// Step 3: Concurrent DNS resolution.
	if !req.SkipDNS && len(hosts) > 0 && ctx.Err() == nil {
		dnsConc := 12
		if req.OPSEC {
			dnsConc = 4
		}
		resolveFn := req.ResolveFunc
		if resolveFn == nil {
			resolveFn = defaultResolveHost
		}
		sem := make(chan struct{}, dnsConc)
		var wg sync.WaitGroup
		for i := range hosts {
			idx := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
				ips, cname, err := resolveFn(rctx, hosts[idx].Host)
				cancel()
				if err == nil && len(ips) > 0 {
					hosts[idx].IPs = ips
					hosts[idx].CNAME = cname
					hosts[idx].DNSResolved = true
				}
			}()
		}
		wg.Wait()
	}

	// Count DNS-resolved hosts and move resolved hosts ahead of unresolved ones.
	resolved := 0
	for i := range hosts {
		if hosts[i].DNSResolved {
			resolved++
		}
	}
	report.ResolvedCount = resolved
	if !req.SkipDNS {
		sort.SliceStable(hosts, func(i, j int) bool {
			if hosts[i].DNSResolved != hosts[j].DNSResolved {
				return hosts[i].DNSResolved
			}
			return hosts[i].PriorityScore > hosts[j].PriorityScore
		})
	}

	// Step 4: Low-noise live HTTP/HTTPS probing on top resolved hosts.
	if req.ProbeLive && len(hosts) > 0 && ctx.Err() == nil {
		probeConc := 6
		if req.OPSEC {
			probeConc = 2
		}
		var probeIdx []int
		for i := range hosts {
			if len(probeIdx) >= maxProbe {
				break
			}
			if !req.SkipDNS && !hosts[i].DNSResolved {
				continue
			}
			probeIdx = append(probeIdx, i)
		}
		sem := make(chan struct{}, probeConc)
		var wg sync.WaitGroup
		for _, idx := range probeIdx {
			idx := idx
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				if req.OPSEC {
					select {
					case <-ctx.Done():
						return
					case <-time.After(150 * time.Millisecond):
					}
				}
				probeHostHTTP(ctx, probeClient, &hosts[idx])
			}()
		}
		wg.Wait()
	}

	liveHTTP := 0
	for i := range hosts {
		if hosts[i].StatusCode > 0 {
			liveHTTP++
		}
	}
	report.LiveHTTPCount = liveHTTP

	// Final ranking: live HTTP (non-5xx) > DNS resolved > priority score.
	sort.SliceStable(hosts, func(i, j int) bool {
		li := hosts[i].StatusCode > 0
		lj := hosts[j].StatusCode > 0
		if li != lj {
			return li
		}
		if hosts[i].DNSResolved != hosts[j].DNSResolved {
			return hosts[i].DNSResolved
		}
		return hosts[i].PriorityScore > hosts[j].PriorityScore
	})

	report.Hosts = hosts
	report.DurationMs = time.Since(started).Milliseconds()
	return report, nil
}

func hostWithinRoots(host string, roots []string) bool {
	for _, r := range roots {
		r = normalizeHost(r)
		if r == "" {
			continue
		}
		if host == r || strings.HasSuffix(host, "."+r) {
			return true
		}
	}
	return false
}

// scoreDiscoveredHost assigns a deterministic attack-surface priority score so
// interactive web apps, APIs, consoles, auth, AI, and admin surfaces rank ahead
// of CDN/mail/noise shards when results are bounded.
func scoreDiscoveredHost(host string, sources map[string]bool) int {
	score := 10
	if sources["scope_seed"] {
		score += 40
	}
	if sources["assetx"] {
		score += 20
	}
	if len(sources) >= 2 {
		score += 10
	}
	low := strings.ToLower(host)
	highSignal := []string{
		"api", "studio", "console", "admin", "manage", "portal", "dashboard",
		"auth", "sso", "oauth", "login", "account", "accounts", "id",
		"cloud", "ai", "gemini", "notebook", "colab", "labs", "deepmind",
		"dev", "developer", "developers", "staging", "stage", "test", "beta", "sandbox",
		"pay", "billing", "wallet", "shop", "store", "workspace", "docs", "drive",
		"graphql", "rpc", "gateway", "internal", "corp", "partner", "open", "firebase",
	}
	for _, kw := range highSignal {
		if hasHostLabel(low, kw) {
			score += 18
			break
		}
	}
	lowNoise := []string{"cdn", "static", "img", "image", "images", "media", "font", "fonts", "ns1", "ns2", "ns3", "ns4", "mx", "smtp", "mail-relay", "autodiscover"}
	for _, kw := range lowNoise {
		if hasHostLabel(low, kw) {
			score -= 20
			break
		}
	}
	// Penalize deep auto-generated hash-like labels (e.g. r4---sn-a5mekn7k...).
	if strings.Contains(low, "---") || len(strings.Split(low, ".")) >= 5 {
		score -= 15
	}
	return score
}

func hasHostLabel(host, kw string) bool {
	for _, label := range strings.Split(host, ".") {
		if label == kw || strings.HasPrefix(label, kw+"-") || strings.HasSuffix(label, "-"+kw) {
			return true
		}
	}
	return false
}

// ---------- Passive CT & Public Subdomain Sources ----------

func queryCrtSh(ctx context.Context, client *http.Client, root string) ([]string, error) {
	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	u := "https://crt.sh/?q=" + url.QueryEscape("%."+root) + "&output=json"
	req, err := http.NewRequestWithContext(qctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "LANSU-AssetDiscovery/1.0")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var rows []struct {
		CommonName string `json:"common_name"`
		NameValue  string `json:"name_value"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		for _, line := range strings.Split(raw, "\n") {
			h := normalizeHost(line)
			if h != "" && (h == root || strings.HasSuffix(h, "."+root)) && !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	for _, r := range rows {
		add(r.CommonName)
		add(r.NameValue)
		if len(out) >= 1500 {
			break
		}
	}
	return out, nil
}

func queryCertSpotter(ctx context.Context, client *http.Client, root string) ([]string, error) {
	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	u := "https://api.certspotter.com/v1/issuances?domain=" + url.QueryEscape(root) + "&include_subdomains=true&expand=dns_names"
	req, err := http.NewRequestWithContext(qctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "LANSU-AssetDiscovery/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var rows []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range rows {
		for _, dn := range r.DNSNames {
			h := normalizeHost(dn)
			if h != "" && (h == root || strings.HasSuffix(h, "."+root)) && !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
		if len(out) >= 1500 {
			break
		}
	}
	return out, nil
}

func queryHackerTarget(ctx context.Context, client *http.Client, root string) ([]string, error) {
	qctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	u := "https://api.hackertarget.com/hostsearch/?q=" + url.QueryEscape(root)
	req, err := http.NewRequestWithContext(qctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "LANSU-AssetDiscovery/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(string(body))
	if strings.HasPrefix(strings.ToLower(text), "error") || strings.Contains(strings.ToLower(text), "api count exceeded") {
		return nil, fmt.Errorf("%s", text)
	}
	seen := map[string]bool{}
	var out []string
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		hostPart, _, ok := strings.Cut(line, ",")
		if !ok {
			continue
		}
		h := normalizeHost(hostPart)
		if h != "" && (h == root || strings.HasSuffix(h, "."+root)) && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out, nil
}

// ---------- DNS & Low-Noise HTTP Probing ----------

func defaultResolveHost(ctx context.Context, host string) ([]string, string, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, "", err
	}
	var v4, v6 []string
	seen := map[string]bool{}
	for _, a := range addrs {
		ip := a.IP.String()
		if seen[ip] {
			continue
		}
		seen[ip] = true
		if a.IP.To4() != nil {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	ips := append(v4, v6...)
	if len(ips) > 8 {
		ips = ips[:8]
	}
	cname, _ := net.DefaultResolver.LookupCNAME(ctx, host)
	cname = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cname)), ".")
	if cname == strings.ToLower(host) {
		cname = ""
	}
	return ips, cname, nil
}

var reHTMLTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func probeHostHTTP(ctx context.Context, client *http.Client, h *DiscoveredHost) {
	for _, scheme := range []string{"https", "http"} {
		targetURL := scheme + "://" + h.Host + "/"
		pctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		req, err := http.NewRequestWithContext(pctx, http.MethodGet, targetURL, nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; LANSU-Recon/1.0)")
		req.Header.Set("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		cancel()

		h.LiveURL = targetURL
		h.StatusCode = resp.StatusCode
		if resp.ContentLength >= 0 {
			h.ContentLength = resp.ContentLength
		} else {
			h.ContentLength = int64(len(body))
		}
		h.Server = strings.TrimSpace(resp.Header.Get("Server"))
		h.Location = strings.TrimSpace(resp.Header.Get("Location"))
		h.Title = extractHTMLTitle(body)
		h.Technologies = detectBasicProbeTech(resp.Header, body)
		return
	}
}

func extractHTMLTitle(body []byte) string {
	m := reHTMLTitle.FindSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	t := strings.Join(strings.Fields(string(m[1])), " ")
	if len(t) > 120 {
		t = t[:120]
	}
	return t
}

func detectBasicProbeTech(hdr http.Header, body []byte) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[strings.ToLower(s)] {
			return
		}
		seen[strings.ToLower(s)] = true
		out = append(out, s)
	}
	if srv := hdr.Get("Server"); srv != "" {
		add(srv)
	}
	if xpb := hdr.Get("X-Powered-By"); xpb != "" {
		add(xpb)
	}
	if hdr.Get("CF-Ray") != "" {
		add("Cloudflare")
	}
	low := strings.ToLower(string(body))
	for cue, tech := range map[string]string{
		"__next_data__": "Next.js",
		"ng-version":    "Angular",
		"wp-content":    "WordPress",
		"graphql":       "GraphQL",
		"swagger-ui":    "Swagger",
	} {
		if strings.Contains(low, cue) {
			add(tech)
		}
	}
	return out
}

func dedupStringsLower(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
