package server

import (
	"fmt"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"lansu/db"
	"lansu/traffic"
)

const (
	defenseWindowDuration     = 60 * time.Second
	defenseBlockBurstThresh   = 3
	defenseMaxCooldown        = 60 * time.Second
	defenseMinCooldown        = 2 * time.Second
	defenseReflectionCooldown = 90 * time.Second
)

var (
	reDefenseBlockBody = regexp.MustCompile(`(?i)(?:attention required|just a moment|cf-browser-verification|cloudflare|access denied|request blocked|too many requests|rate limit|throttl|safeline|雷池|阿里云|长亭|腾讯云.*拦截|waf|mod_security|incapsula|akamai|perimeterx|datadome)`)
)

// DefenseHostSnapshot summarizes current operational rate-limit / block backoff
// state for a single host (strictly passive observation & polite backoff).
type DefenseHostSnapshot struct {
	Host                string   `json:"host"`
	State               string   `json:"state"` // normal | cooling_down | identity_locked
	BlockKind           string   `json:"block_kind,omitempty"` // rate_limited | defense_blocked
	Granularity         string   `json:"granularity,omitempty"` // host | identity
	VendorHint          string   `json:"vendor_hint,omitempty"`
	CooldownRemainingMs int64    `json:"cooldown_remaining_ms"`
	Recent429Count      int      `json:"recent_429_count"`
	RecentBlockCount    int      `json:"recent_block_count"`
	RecentSuccessCount  int      `json:"recent_success_count"`
	PausedIdentityTags  []string `json:"paused_identity_tags,omitempty"`
	LastEventAt         int64    `json:"last_event_at,omitempty"`
	LastNote            string   `json:"last_note,omitempty"`
}

type defenseObs struct {
	at          time.Time
	status      int
	kind        string // ok | rate_limited | defense_blocked
	vendor      string
	identityTag string
}

type defenseHostState struct {
	obs                []defenseObs
	hostCooldownUntil  time.Time
	hostBackoffLevel   int
	idCooldownUntil    map[string]time.Time
	lastKind           string
	lastGranularity    string
	lastVendor         string
	lastNote           string
	lastEventAt        time.Time
	lastReflectionAt   map[string]time.Time // taskID:kind -> last write
	activeRefTasks     map[int64]bool       // tasks with an active defense_guard reflection on this host
}

// isThirdPartyLookupHost returns true for public search/wiki/index sites that
// workers occasionally query for public references; their 429s must still back
// off locally, but must never pollute a target task's Reflexion blackboard.
func isThirdPartyLookupHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if i := strings.IndexByte(h, ':'); i >= 0 {
		h = h[:i]
	}
	for _, suf := range []string{
		"wikipedia.org", "wikimedia.org", "duckduckgo.com", "search.brave.com",
		"brave.com", "grep.app", "commoncrawl.org", "mojeek.com", "archive.org",
		"bing.com", "yahoo.com", "yandex.com", "baidu.com", "ecosia.org",
		"startpage.com", "searx.be", "crt.sh", "certspotter.com", "hackertarget.com",
	} {
		if h == suf || strings.HasSuffix(h, "."+suf) {
			return true
		}
	}
	return false
}

// DefenseGuard observes recorded HTTP traffic responses passively to enforce
// polite host cooldowns on 429/block bursts, protect individual test accounts
// from lockout when blocks are identity-scoped, and share backoff reflections
// across concurrent workers on the task reflection board.
type DefenseGuard struct {
	mu    sync.Mutex
	hosts map[string]*defenseHostState
	nowFn func() time.Time

	onReflection func(taskID int64, host, category, granularity, vendor, note string)
	onRecovered  func(taskID int64, host string)
}

func newDefenseGuard(onReflection func(taskID int64, host, category, granularity, vendor, note string)) *DefenseGuard {
	return &DefenseGuard{
		hosts:        map[string]*defenseHostState{},
		nowFn:        time.Now,
		onReflection: onReflection,
	}
}

func (g *DefenseGuard) now() time.Time {
	if g != nil && g.nowFn != nil {
		return g.nowFn()
	}
	return time.Now()
}

// Observe ingests one passively recorded traffic event and updates sliding-window
// backoff state. It never issues active requests or alters payloads.
func (g *DefenseGuard) Observe(ev traffic.RecordEvent) {
	if g == nil {
		return
	}
	host := strings.ToLower(strings.TrimSpace(ev.Host))
	if host == "" {
		return
	}
	idTag := strings.TrimSpace(ev.IdentityHash)
	if idTag == "" {
		idTag = "anonymous"
	}

	kind, vendor := classifyDefenseResponse(ev)
	now := g.now()

	var notifyTask int64
	var notifyCat, notifyGran, notifyVendor, notifyNote string

	g.mu.Lock()
	st := g.hosts[host]
	if st == nil {
		st = &defenseHostState{
			idCooldownUntil:  map[string]time.Time{},
			lastReflectionAt: map[string]time.Time{},
			activeRefTasks:   map[int64]bool{},
		}
		g.hosts[host] = st
	}

	// Prune observations outside the rolling 60s window.
	cutoff := now.Add(-defenseWindowDuration)
	kept := st.obs[:0]
	for _, o := range st.obs {
		if o.at.After(cutoff) {
			kept = append(kept, o)
		}
	}
	st.obs = append(kept, defenseObs{
		at:          now,
		status:      ev.Status,
		kind:        kind,
		vendor:      vendor,
		identityTag: idTag,
	})
	st.lastEventAt = now

	if kind == "ok" {
		// Gradually decay backoff level on healthy 2xx traffic, and auto-archive
		// any transient defense_guard reflection once the cooldown has elapsed.
		var recoverTasks []int64
		if now.After(st.hostCooldownUntil) {
			if st.hostBackoffLevel > 0 {
				st.hostBackoffLevel--
			}
			if len(st.activeRefTasks) > 0 && g.onRecovered != nil {
				for tid := range st.activeRefTasks {
					recoverTasks = append(recoverTasks, tid)
				}
				st.activeRefTasks = map[int64]bool{}
			}
		}
		g.mu.Unlock()
		for _, tid := range recoverTasks {
			g.onRecovered(tid, host)
		}
		return
	}

	// Count recent blocks and check whether OTHER identities still succeed (2xx) on this host.
	totalBlocks := 0
	sameIDBlocks := 0
	otherIDSuccess := false
	distinctBlockedIDs := map[string]bool{}
	for _, o := range st.obs {
		if o.kind == "rate_limited" || o.kind == "defense_blocked" {
			totalBlocks++
			distinctBlockedIDs[o.identityTag] = true
			if o.identityTag == idTag {
				sameIDBlocks++
			}
		} else if o.kind == "ok" && o.identityTag != idTag {
			otherIDSuccess = true
		}
	}

	triggered := kind == "rate_limited" || totalBlocks >= defenseBlockBurstThresh
	if !triggered {
		g.mu.Unlock()
		return
	}

	// Determine granularity: if only one authenticated identity is blocked while
	// other identities/anonymous requests still get 2xx, classify as identity-scoped
	// to protect that account from lockout without unnecessarily stalling other checks.
	granularity := "host"
	if idTag != "anonymous" && len(distinctBlockedIDs) == 1 && otherIDSuccess && sameIDBlocks >= 2 {
		granularity = "identity"
	}

	cooldown := computeBackoffDuration(st.hostBackoffLevel, ev.RetryAfter)
	if granularity == "identity" {
		st.idCooldownUntil[idTag] = now.Add(cooldown)
		st.lastNote = fmt.Sprintf("检测到账号维度拦截/风控（%s, identity=%s, vendor=%s），已暂停该凭据 %s 以避免锁定测试账号",
			kind, idTag, fallbackVendor(vendor), cooldown.Round(time.Second))
	} else {
		if st.hostBackoffLevel < 4 {
			st.hostBackoffLevel++
		}
		until := now.Add(cooldown)
		if until.After(st.hostCooldownUntil) {
			st.hostCooldownUntil = until
		}
		st.lastNote = fmt.Sprintf("检测到目标限流/风控（%s, HTTP %d, vendor=%s），已自动启用主机退避冷却 %s 并降低并发",
			kind, ev.Status, fallbackVendor(vendor), cooldown.Round(time.Second))
	}
	st.lastKind = kind
	st.lastGranularity = granularity
	st.lastVendor = vendor

	if ev.TaskID > 0 && g.onReflection != nil && !isThirdPartyLookupHost(host) {
		refKey := fmt.Sprintf("%d:%s:%s", ev.TaskID, kind, granularity)
		if last, ok := st.lastReflectionAt[refKey]; !ok || now.Sub(last) >= defenseReflectionCooldown {
			st.lastReflectionAt[refKey] = now
			st.activeRefTasks[ev.TaskID] = true
			notifyTask = ev.TaskID
			notifyCat = "waf_blocked"
			notifyGran = granularity
			notifyVendor = vendor
			notifyNote = st.lastNote
		}
	}
	g.mu.Unlock()

	if notifyTask > 0 && g.onReflection != nil {
		g.onReflection(notifyTask, host, notifyCat, notifyGran, notifyVendor, notifyNote)
	}
}

// HostCooldownRemaining returns the remaining polite backoff duration for host.
func (g *DefenseGuard) HostCooldownRemaining(host string) time.Duration {
	if g == nil {
		return 0
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	st := g.hosts[host]
	if st == nil {
		return 0
	}
	rem := st.hostCooldownUntil.Sub(g.now())
	if rem < 0 {
		return 0
	}
	return rem
}

// Snapshots returns active and recently observed host defense/backoff telemetry.
func (g *DefenseGuard) Snapshots() []DefenseHostSnapshot {
	if g == nil {
		return []DefenseHostSnapshot{}
	}
	now := g.now()
	cutoff := now.Add(-defenseWindowDuration)

	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]DefenseHostSnapshot, 0, len(g.hosts))
	for host, st := range g.hosts {
		var r429, rBlock, rOK int
		for _, o := range st.obs {
			if !o.at.After(cutoff) {
				continue
			}
			switch o.kind {
			case "rate_limited":
				r429++
			case "defense_blocked":
				rBlock++
			case "ok":
				rOK++
			}
		}
		rem := st.hostCooldownUntil.Sub(now)
		if rem < 0 {
			rem = 0
		}
		var pausedIDs []string
		for idTag, until := range st.idCooldownUntil {
			if until.After(now) {
				pausedIDs = append(pausedIDs, idTag)
			}
		}
		sort.Strings(pausedIDs)

		state := "normal"
		if rem > 0 {
			state = "cooling_down"
		} else if len(pausedIDs) > 0 {
			state = "identity_locked"
		}
		out = append(out, DefenseHostSnapshot{
			Host:                host,
			State:               state,
			BlockKind:           st.lastKind,
			Granularity:         st.lastGranularity,
			VendorHint:          st.lastVendor,
			CooldownRemainingMs: rem.Milliseconds(),
			Recent429Count:      r429,
			RecentBlockCount:    rBlock,
			RecentSuccessCount:  rOK,
			PausedIdentityTags:  pausedIDs,
			LastEventAt:         st.lastEventAt.Unix(),
			LastNote:            st.lastNote,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CooldownRemainingMs != out[j].CooldownRemainingMs {
			return out[i].CooldownRemainingMs > out[j].CooldownRemainingMs
		}
		return out[i].Host < out[j].Host
	})
	return out
}

func classifyDefenseResponse(ev traffic.RecordEvent) (kind, vendor string) {
	vendor = detectDefenseVendor(ev.RespHeaders, ev.RespExcerpt)
	if ev.Status >= 200 && ev.Status < 300 {
		return "ok", ""
	}
	if ev.Status == http.StatusTooManyRequests ||
		(ev.Status == http.StatusServiceUnavailable && ev.RetryAfter > 0) ||
		strings.TrimSpace(ev.RateLimitRemaining) == "0" {
		return "rate_limited", vendor
	}
	if ev.Status == http.StatusForbidden || ev.Status == http.StatusMethodNotAllowed || ev.Status == 418 || ev.Status == http.StatusServiceUnavailable {
		if vendor != "" || reDefenseBlockBody.MatchString(ev.RespExcerpt) {
			return "defense_blocked", vendor
		}
	}
	return "ok", ""
}

func detectDefenseVendor(hdrs map[string]string, excerpt string) string {
	lowBody := strings.ToLower(excerpt)
	hasHdr := func(k string) string {
		if hdrs == nil {
			return ""
		}
		return strings.ToLower(hdrs[strings.ToLower(k)])
	}
	srv := hasHdr("server")
	if hasHdr("cf-ray") != "" || strings.Contains(srv, "cloudflare") || strings.Contains(lowBody, "cloudflare") {
		return "cloudflare"
	}
	if hasHdr("x-amzn-errortype") != "" || strings.Contains(srv, "awselb") || strings.Contains(lowBody, "aws waf") {
		return "aws_waf"
	}
	if strings.Contains(srv, "akamaighost") || strings.Contains(lowBody, "akamai") {
		return "akamai"
	}
	if strings.Contains(lowBody, "safeline") || strings.Contains(lowBody, "雷池") || hasHdr("x-safeline") != "" {
		return "safeline"
	}
	if strings.Contains(lowBody, "阿里云") || hasHdr("x-ali-") != "" || strings.Contains(srv, "tengine") && strings.Contains(lowBody, "blocked") {
		return "aliyun_waf"
	}
	if strings.Contains(lowBody, "incapsula") || hasHdr("x-iinfo") != "" {
		return "imperva"
	}
	if strings.Contains(lowBody, "mod_security") || strings.Contains(lowBody, "modsecurity") {
		return "modsecurity"
	}
	return ""
}

func computeBackoffDuration(level int, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		if retryAfter < defenseMinCooldown {
			return defenseMinCooldown
		}
		if retryAfter > defenseMaxCooldown {
			return defenseMaxCooldown
		}
		return retryAfter
	}
	steps := []time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second, 45 * time.Second}
	if level < 0 {
		level = 0
	}
	if level >= len(steps) {
		level = len(steps) - 1
	}
	return steps[level]
}

func fallbackVendor(v string) string {
	if strings.TrimSpace(v) == "" {
		return "generic"
	}
	return v
}

// ── Server Wiring & Read-Only Telemetry API ─────────────────────────────────

func (s *Server) initDefenseGuard() *DefenseGuard {
	if s == nil {
		return nil
	}
	s.defenseGuardOnce.Do(func() {
		s.defenseGuard = newDefenseGuard(func(taskID int64, host, category, granularity, vendor, note string) {
			if s.m == nil {
				return
			}
			t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
			if !ok || t == nil || t.Store == nil {
				return
			}
			failedAction := fmt.Sprintf("defense_guard host=%s scope=%s vendor=%s", host, granularity, fallbackVendor(vendor))
			nextStrategy := "所有并发 Worker 应自动放缓请求节奏、尊重 Retry-After 退避窗口，避免重复发送触发拦截的请求。"
			if granularity == "identity" {
				nextStrategy = "仅暂停该测试账号凭据冷却，防止测试账号被锁定，其他正常身份可继续低频核验。"
			}
			if refID, _, err := t.Store.RecordReflection(db.ReflectionInput{
				Source:       "system",
				Category:     category,
				Severity:     "high",
				Target:       host,
				FailedAction: failedAction,
				RootCause:    note,
				NextStrategy: nextStrategy,
			}); err == nil && refID > 0 {
				log.Printf("[defense_guard] task=%d host=%s 已写入风控退避反思 #%d (%s/%s)", taskID, host, refID, category, granularity)
				t.NotifyReflection(note)
			}
		})
		s.defenseGuard.onRecovered = func(taskID int64, host string) {
			if s.m == nil {
				return
			}
			t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
			if !ok || t == nil || t.Store == nil {
				return
			}
			if n, err := t.Store.DeactivateDefenseReflections(host); err == nil && n > 0 {
				log.Printf("[defense_guard] task=%d host=%s 已恢复正常流量，自动归档 %d 条瞬时风控反思", taskID, host, n)
			}
		}
	})
	return s.defenseGuard
}

func (s *Server) defenseStatusAPI(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "任务ID无效")
		return
	}
	snaps := []DefenseHostSnapshot{}
	if g := s.initDefenseGuard(); g != nil {
		snaps = g.Snapshots()
	}
	writeJSON(w, 200, map[string]any{
		"task_id": taskID,
		"hosts":   snaps,
		"total":   len(snaps),
	})
}
