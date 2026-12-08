// 漏洞情报同步的运行时配置、手动触发与并发控制。
package server

import (
	"context"
	"errors"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"lansu/vulnintel"
)

const (
	settingVulnIntelOn                 = "vulnintel_enabled"
	settingNvdApiKey                   = "nvd_api_key"
	settingVulnIntelGitHubToken        = "vulnintel_github_token"
	settingVulnIntelPocEnabled         = "vulnintel_poc_enabled"
	settingVulnIntelBackfillDays       = "vulnintel_backfill_days"
	settingVulnIntelMaxRuntimeMin      = "vulnintel_max_runtime_minutes"
	settingVulnIntelEPSSEnabled        = "vulnintel_epss_enabled"
	settingVulnIntelProxy              = "vulnintel_proxy"
	settingVulnIntelFastLaneOn         = "vulnintel_fast_lane_enabled"
	settingVulnIntelFastLaneMinutes    = "vulnintel_fast_lane_interval_minutes"
	settingVulnIntelFastLaneWindowDays = "vulnintel_fast_lane_window_days"
	settingVulnIntelGhsaCursor         = "vulnintel_ghsa_cursor"
)

const (
	vulnintelSourceGhsa                = "ghsa"
	defaultVulnIntelMaxRuntimeMin      = 30
	defaultVulnIntelInterval           = 6 * time.Hour
	defaultVulnIntelGhsaMaxPages       = 3
	defaultVulnIntelFastLaneInterval   = 30 * time.Minute
	defaultVulnIntelFastLaneWindowDays = 7
	defaultVulnIntelFastLaneMaxRuntime = 5 * time.Minute
)

var errVulnSyncRunning = errors.New("vulnintel sync already running")

// maintenanceProxy resolves the egress proxy used by maintenance/intel operations:
// host install proxy -> global proxy -> web search proxy -> direct.
func (m *Manager) maintenanceProxy() string {
	if m == nil || m.pg == nil {
		return ""
	}
	for _, key := range []string{settingHostInstallProxy, settingGlobalProxy, settingWebSearchProxy} {
		if v, _, _ := m.pg.GetSetting(key); strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func (m *Manager) vulnIntelProxy() string {
	if m == nil || m.pg == nil {
		return ""
	}
	if v, _, _ := m.pg.GetSetting(settingVulnIntelProxy); strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return m.maintenanceProxy()
}

func (m *Manager) vulnIntelConfig() vulnintel.Config {
	cfg := vulnintel.Config{
		PocEnabled:   m.pg.GetBool(settingVulnIntelPocEnabled, false),
		EPSSEnabled:  m.pg.GetBool(settingVulnIntelEPSSEnabled, false),
		BackfillDays: intSetting(m.pg, settingVulnIntelBackfillDays, 0),
	}
	cfg.ProxyURL = m.vulnIntelProxy()
	cfg.NvdAPIKey = strings.TrimSpace(settingString(m.pg, settingNvdApiKey))
	if cfg.NvdAPIKey == "" {
		cfg.NvdAPIKey = strings.TrimSpace(os.Getenv("NVD_API_KEY"))
	}
	cfg.GitHubToken = strings.TrimSpace(settingString(m.pg, settingVulnIntelGitHubToken))
	if cfg.GitHubToken == "" {
		cfg.GitHubToken = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	}
	if mins := intSetting(m.pg, settingVulnIntelMaxRuntimeMin, defaultVulnIntelMaxRuntimeMin); mins > 0 {
		cfg.MaxRuntime = time.Duration(mins) * time.Minute
	}
	return cfg
}

func (m *Manager) SyncVulnIntelNow() bool {
	if m == nil || m.vulnintel == nil {
		return false
	}
	if !m.vulnSyncMu.TryLock() {
		return false
	}
	m.vulnSyncRunning.Store(true)
	m.vulnSyncStartedAt.Store(time.Now().Unix())
	outerTimeout := 45 * time.Minute
	if cfg := m.vulnIntelConfig(); cfg.MaxRuntime+20*time.Minute > outerTimeout {
		outerTimeout = cfg.MaxRuntime + 20*time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), outerTimeout)
	m.storeSyncCancel(cancel)
	go func() {
		defer m.vulnSyncMu.Unlock()
		defer m.vulnSyncRunning.Store(false)
		defer m.clearSyncCancel()
		if err := m.vulnIntelPassLocked(ctx); err != nil {
			log.Printf("[vulnintel] 手动同步未完整完成: %v", err)
		}
	}()
	return true
}

func (m *Manager) storeSyncCancel(cancel context.CancelFunc) {
	m.vulnSyncCancel.Store(cancel)
}

func (m *Manager) clearSyncCancel() {
	m.vulnSyncCancel.Store(context.CancelFunc(func() {}))
}

func (m *Manager) CancelVulnIntelSync() bool {
	if !m.vulnSyncRunning.Load() {
		return false
	}
	if cancel, ok := m.vulnSyncCancel.Load().(context.CancelFunc); ok {
		cancel()
		log.Printf("[vulnintel] 收到中断请求，当前同步轮将被取消")
		return true
	}
	return false
}

func (m *Manager) SetVulnSyncPhase(f string) {
	if m == nil {
		return
	}
	m.vulnSyncPhase.Store(f)
}

func (m *Manager) SyncPhase() string {
	if m == nil {
		return ""
	}
	if v, ok := m.vulnSyncPhase.Load().(string); ok {
		return v
	}
	return ""
}

func (m *Manager) VulnIntelSyncState() (running bool, startedAt int64) {
	if m == nil {
		return false, 0
	}
	return m.vulnSyncRunning.Load(), m.vulnSyncStartedAt.Load()
}

func (m *Manager) runVulnIntelPass(ctx context.Context) error {
	if !m.vulnSyncMu.TryLock() {
		return errVulnSyncRunning
	}
	defer m.vulnSyncMu.Unlock()
	m.vulnSyncRunning.Store(true)
	m.vulnSyncStartedAt.Store(time.Now().Unix())
	runCtx, runCancel := context.WithCancel(ctx)
	m.storeSyncCancel(runCancel)
	defer m.vulnSyncRunning.Store(false)
	defer m.clearSyncCancel()
	return m.vulnIntelPassLocked(runCtx)
}

func (m *Manager) vulnIntelAutoSyncEnabled() bool {
	return m != nil && m.pg != nil && m.pg.GetBool(settingVulnIntelOn, false)
}

func (m *Manager) runVulnIntelSync(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(90 * time.Second):
	}
	for {
		if m.vulnIntelAutoSyncEnabled() {
			if err := m.runVulnIntelPass(ctx); err != nil && !errors.Is(err, errVulnSyncRunning) {
				log.Printf("[vulnintel] 定时同步未完整完成: %v", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(defaultVulnIntelInterval):
		}
	}
}

func (m *Manager) fastLaneEnabled() bool {
	return m.vulnIntelAutoSyncEnabled() && m.pg.GetBool(settingVulnIntelFastLaneOn, true)
}

func (m *Manager) fastLaneConfig() vulnintel.FastLaneConfig {
	cfg := vulnintel.FastLaneConfig{
		ProxyURL:   m.vulnIntelProxy(),
		NvdAPIKey:  strings.TrimSpace(settingString(m.pg, settingNvdApiKey)),
		WindowDays: intSetting(m.pg, settingVulnIntelFastLaneWindowDays, defaultVulnIntelFastLaneWindowDays),
		MaxRuntime: defaultVulnIntelFastLaneMaxRuntime,
	}
	if cfg.NvdAPIKey == "" {
		cfg.NvdAPIKey = strings.TrimSpace(os.Getenv("NVD_API_KEY"))
	}
	cfg.PageDelay = vulnintel.PageDelayFor(cfg.NvdAPIKey)
	return cfg
}

func (m *Manager) runVulnIntelFastLane(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(7 * time.Minute):
	}
	for {
		if m.fastLaneEnabled() {
			m.fastLaneOnce(ctx)
		}
		interval := defaultVulnIntelFastLaneInterval
		if m.pg != nil {
			if mins := intSetting(m.pg, settingVulnIntelFastLaneMinutes, 0); mins > 0 {
				interval = time.Duration(mins) * time.Minute
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

func (m *Manager) fastLaneOnce(parent context.Context) {
	if m == nil || m.vulnintel == nil {
		return
	}
	if !m.vulnFastLaneMu.TryLock() {
		return
	}
	defer m.vulnFastLaneMu.Unlock()

	ctx, cancel := context.WithTimeout(parent, defaultVulnIntelFastLaneMaxRuntime+time.Minute)
	defer cancel()

	res, err := vulnintel.RunFastLane(ctx, m.vulnintel, m.fastLaneConfig())
	if err != nil {
		log.Printf("[vulnintel] 快通道本轮失败: %v", err)
		return
	}
	if res.Stored > 0 {
		log.Printf("[vulnintel] 快通道: 扫 %d 条，入库 %d 条（其中版本待定 %d 条），游标 %s",
			res.Scanned, res.Stored, res.VersionUndetermined, res.Cursor)
		m.linkVulnIntelAssets()
	}
	if res.Truncated {
		log.Printf("[vulnintel] 快通道本轮未拉完（页数/时间上限），游标 %s 已保留", res.Cursor)
	}
	m.syncGhsaVersions(ctx)
}

func (m *Manager) syncGhsaVersions(ctx context.Context) {
	if m == nil || m.vulnintel == nil {
		return
	}
	token := strings.TrimSpace(settingString(m.pg, settingVulnIntelGitHubToken))
	if token == "" {
		token = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	}
	client, err := vulnintel.NewGhsaClient(token, m.vulnIntelProxy())
	if err != nil {
		log.Printf("[vulnintel] GHSA 客户端初始化失败: %v", err)
		return
	}
	since := time.Now().Add(-7 * 24 * time.Hour)
	if v := strings.TrimSpace(settingString(m.pg, settingVulnIntelGhsaCursor)); v != "" {
		if t, perr := time.Parse(time.RFC3339, v); perr == nil {
			since = t
		}
	}
	res, err := m.vulnintel.SyncGhsa(ctx, client, since, defaultVulnIntelGhsaMaxPages)
	if err != nil {
		log.Printf("[vulnintel] GHSA 同步失败: %v", err)
		m.recordGhsaState(ctx, since, 0, err)
		return
	}
	if res.Upserted > 0 || res.Merged > 0 {
		log.Printf("[vulnintel] GHSA: 拉 %d 条，新增 %d 条，补版本区间 %d 条",
			res.Fetched, res.Upserted, res.Merged)
	}
	if len(res.Errors) > 0 {
		log.Printf("[vulnintel] GHSA 本轮 %d 条出错（首个: %s）", len(res.Errors), res.Errors[0])
	}
	latest := m.latestGhsaUpdated(ctx)
	if latest.After(since) {
		_ = m.pg.SetSetting(settingVulnIntelGhsaCursor, latest.UTC().Format(time.RFC3339))
		since = latest
	}
	m.recordGhsaState(ctx, since, int64(res.Upserted+res.Merged), nil)
}

func (m *Manager) recordGhsaState(ctx context.Context, cursor time.Time, total int64, syncErr error) {
	if m == nil || m.pg == nil || m.vulnintel == nil {
		return
	}
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	st, err := m.vulnintel.GetSyncState(saveCtx, vulnintelSourceGhsa)
	if err != nil {
		return
	}
	st.Source = vulnintelSourceGhsa
	st.Enabled = true
	st.Cursor = cursor.UTC().Format(time.RFC3339)
	st.TotalSynced += total
	if syncErr != nil {
		st.LastError = syncErr.Error()
	} else {
		st.LastError = ""
		now := time.Now().UTC()
		st.LastSyncAt = &now
	}
	_ = m.vulnintel.SaveSyncState(saveCtx, st)
}

func (m *Manager) latestGhsaUpdated(ctx context.Context) time.Time {
	if m == nil || m.pg == nil {
		return time.Time{}
	}
	var v string
	err := m.pg.QueryRowContext(ctx, `SELECT COALESCE(MAX(modified_at)::text,'') FROM vuln_cves WHERE source='ghsa'`).Scan(&v)
	if err != nil || v == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}
	}
	return t
}

func (m *Manager) vulnIntelPassLocked(ctx context.Context) error {
	cfg := m.vulnIntelConfig()
	m.SetVulnSyncPhase("漏洞情报同步中（CVE / KEV / GHSA / EPSS / PoC）")
	err := vulnintel.Run(ctx, m.vulnintel, cfg)
	if ctx.Err() != nil {
		m.SetVulnSyncPhase("已中断")
		log.Printf("[vulnintel] 本轮同步被中断（进度保留，可重新发起）")
		return ctx.Err()
	}
	if err != nil {
		log.Printf("[vulnintel] 本轮同步未完整完成: %v（游标已保留，下轮续跑）", err)
	}
	m.SetVulnSyncPhase("GHSA 版本区间补充")
	m.syncGhsaVersions(ctx)
	m.SetVulnSyncPhase("资产指纹联动")
	m.linkVulnIntelAssets()
	m.SetVulnSyncPhase("nuclei 模板树更新")
	m.refreshNucleiTemplates(ctx, cfg.ProxyURL)
	m.SetVulnSyncPhase("")
	return nil
}

func (m *Manager) refreshNucleiTemplates(parent context.Context, proxyURL string) {
	tplCtx, tplCancel := context.WithTimeout(parent, 15*time.Minute)
	defer tplCancel()
	if err := vulnintel.EnsureTemplates(tplCtx, m.nucleiDir, proxyURL); err != nil {
		log.Printf("[vulnintel] nuclei 模板树更新失败: %v", err)
	}
}

func intSetting(pg interface {
	GetSetting(string) (string, bool, error)
}, key string, def int) int {
	v, ok, err := pg.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

func settingString(pg interface {
	GetSetting(string) (string, bool, error)
}, key string) string {
	v, _, _ := pg.GetSetting(key)
	return v
}
