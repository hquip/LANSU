package embed

import (
	"context"
	"encoding/json"
	"fmt"
	"lansu/captureengine/internal/daemon"
	"lansu/captureengine/internal/mcp"
	"lansu/captureengine/internal/model"
	"lansu/captureengine/internal/proxy"
	"lansu/captureengine/internal/runtimecfg"
	"lansu/captureengine/internal/store"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type Transaction = model.HTTPTx
type HookRecord = model.HookEvent
type LinkedIngress = proxy.LinkedIngress
type EmbeddedOptions struct {
	StateDir string
	OnHTTP   func(*Transaction)
}
type Embedded struct {
	linked     linkedDevices
	stateDir   string
	components *daemon.Components
	release    func()
	once       sync.Once
}

func NewEmbedded(o EmbeddedOptions) (*Embedded, error) {
	if o.StateDir == "" {
		return nil, fmt.Errorf("capture state directory required")
	}
	if err := os.MkdirAll(o.StateDir, 0700); err != nil {
		return nil, err
	}
	release, err := runtimecfg.BindEmbeddedRoot(o.StateDir)
	if err != nil {
		return nil, err
	}
	c := daemon.Build("")
	c.Server.ConfigureEmbeddedGuard()
	c.SetActive(false)
	if err = c.EnablePersistence(o.StateDir); err != nil {
		c.Close()
		release()
		return nil, err
	}
	if err = c.Mobile.SetCaptureJournal(filepath.Join(o.StateDir, "android-recovery.json")); err != nil {
		c.Close()
		release()
		return nil, fmt.Errorf("Android recovery journal: %w", err)
	}
	if err = c.Mobile.RecoverCaptures(); err != nil {
		log.Printf("[capture] pending Android recovery: %v", err)
	}
	c.Store.SetHTTPObserver(o.OnHTTP)
	return &Embedded{components: c, release: release, stateDir: o.StateDir}, nil
}
func (e *Embedded) Handler() http.Handler        { return e.components.Handler() }
func (e *Embedded) Token() string                { return e.components.Server.AuthToken() }
func (e *Embedded) StartProxy(addr string) error { return e.components.StartProxy(addr) }
func (e *Embedded) ProxyStatus() (bool, string) {
	if e.components.Proxy == nil {
		return false, ""
	}
	return e.components.Proxy.Status()
}
func (e *Embedded) CAPath() string { return filepath.Join(runtimecfg.EmbeddedRoot(), "ca", "ca.pem") }
func (e *Embedded) SetUpstream(raw string) error {
	if e.components.Proxy == nil {
		return fmt.Errorf("capture proxy unavailable")
	}
	cfg := proxy.UpstreamConfig{Enabled: raw != "", URL: raw}
	if raw != "" {
		u, err := url.Parse(raw)
		if err != nil {
			return err
		}
		if u.User != nil {
			cfg.Username = u.User.Username()
			cfg.Password, _ = u.User.Password()
			u.User = nil
		}
		cfg.URL = u.String()
	}
	return e.components.Proxy.SetUpstream(cfg)
}
func (e *Embedded) Close() {
	if e != nil {
		e.once.Do(func() { e.closeLinkedDevices(); e.components.Close(); e.release() })
	}
}

type ToolDefinition = mcp.LocalTool

func ToolCatalog() []ToolDefinition { return mcp.LocalCatalog() }
func (e *Embedded) CallTool(ctx context.Context, name string, args json.RawMessage) (any, error) {
	value, err := mcp.CallLocal(ctx, e.Handler(), e.Token(), name, args, e.components.Server.ActiveAllowed())
	if err != nil {
		if strings.Contains(err.Error(), "CAPX_MCP_ACTIVE") {
			return nil, fmt.Errorf("此抓包操作需要操作者在工作台开启主动操作")
		}
		return nil, err
	}
	return mcp.LocalResult(value), nil
}

func (e *Embedded) SetFailureObserver(fn func(error)) {
	if e.components.Proxy != nil {
		e.components.Proxy.SetFailureObserver(fn)
	}
}

func (e *Embedded) RecoverHTTP(accept func(*Transaction) bool, consume func(*Transaction) error) error {
	// Fast path when SQLite HTTP disk history is active: stream only (id, ts)
	// via a single primary-key scan instead of paging with OFFSET + sorting,
	// and fetch full rows only for transactions that actually need recovery.
	if refs, ok, err := e.components.Store.ListHTTPRecoveryRefs(); err != nil {
		return err
	} else if ok {
		for _, ref := range refs {
			meta := &Transaction{ID: ref.ID, TS: ref.TS}
			if !accept(meta) {
				continue
			}
			full, found := e.components.Store.GetHTTPTx(ref.ID)
			if !found {
				return fmt.Errorf("capture history missing %d", ref.ID)
			}
			if err := consume(full); err != nil {
				return err
			}
		}
		return nil
	}
	for offset := 0; ; offset += 128 {
		items, total, _, err := e.components.Store.QueryHTTPPage(store.HTTPQuery{Limit: 128, Offset: offset, Summary: true})
		if err != nil {
			return err
		}
		for _, meta := range items {
			if !accept(meta) {
				continue
			}
			full, ok := e.components.Store.GetHTTPTx(meta.ID)
			if !ok {
				return fmt.Errorf("capture history missing %d", meta.ID)
			}
			if err := consume(full); err != nil {
				return err
			}
		}
		if offset+len(items) >= total || len(items) == 0 {
			return nil
		}
	}
}

func (e *Embedded) OpenLinkedIngress(id string) (*LinkedIngress, error) {
	if e.components.Proxy == nil {
		return nil, fmt.Errorf("capture proxy unavailable")
	}
	return e.components.Proxy.OpenLinkedIngress(id)
}
func (e *Embedded) SetHookObserver(fn func(*HookRecord)) { e.components.Store.SetHookObserver(fn) }

// StartLinkedAndroid reuses Capx's reversible ADB routing and active policy.
// A connected route does not imply that every App uses the proxy or trusts CA.
func (e *Embedded) StartLinkedAndroid(serial string, port int, installCA bool) (any, error) {
	if !e.components.Server.ActiveAllowed() {
		return nil, fmt.Errorf("请先在抓包工作台开启主动操作")
	}
	if e.components.Proxy == nil || serial == "" || !e.components.Proxy.OwnsLinkedPort(port) {
		return nil, fmt.Errorf("需要明确的 ADB serial 和当前任务通道端口")
	}
	var ca []byte
	if installCA {
		ca = e.components.Proxy.CA().CertPEM()
	}
	return e.components.Mobile.ForDevice(serial).StartCapture(port, ca)
}
func (e *Embedded) StopLinkedAndroid(port int) error {
	return e.components.Mobile.StopCapturePort(port)
}
