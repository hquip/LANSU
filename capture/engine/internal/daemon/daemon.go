package daemon

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"lansu/captureengine/internal/api"
	"lansu/captureengine/internal/dnslog"
	"lansu/captureengine/internal/hook"
	"lansu/captureengine/internal/inline"
	"lansu/captureengine/internal/memscan"
	"lansu/captureengine/internal/mobile"
	"lansu/captureengine/internal/mobilevpn"
	"lansu/captureengine/internal/model"
	"lansu/captureengine/internal/mp"
	"lansu/captureengine/internal/proxy"
	"lansu/captureengine/internal/script"
	"lansu/captureengine/internal/setup"
	"lansu/captureengine/internal/sniffer"
	"lansu/captureengine/internal/spoof"
	"lansu/captureengine/internal/store"
	"lansu/captureengine/internal/wxapp"
	"lansu/captureengine/internal/wxauth"
	"lansu/captureengine/internal/wxcdp"
	"lansu/captureengine/internal/wxhook"
	"lansu/captureengine/internal/wxhost"
)

type Components struct {
	Store     *store.Store
	Sniffer   sniffer.Sniffer
	Scanner   memscan.Scanner
	Hook      *hook.Manager
	Inline    *inline.Manager
	Script    *script.Engine
	Proxy     *proxy.Proxy
	DNSLog    *dnslog.Client
	Spoof     *spoof.Manager
	Mobile    *mobile.Controller
	MobileVPN *mobilevpn.Gateway
	Server    *api.Server
	WxHost    *wxhost.Manager
	WxAuth    *wxauth.Manager
	WxApp     *wxapp.Manager
	MPHost    *mp.Manager

	stopPersist func()
	stopPoller  context.CancelFunc
	closeOnce   sync.Once
}

func Build(proxyAddr string) *Components {
	st := store.New(2000)
	snif := sniffer.New()
	scanner := memscan.New()
	hk := hook.New(st)
	il := inline.New(st)
	sc := script.New(st)
	dl := dnslog.New(st, dnslog.DefaultPersistPath())
	dl.UseDefaults(dnslog.DefaultSettingsPath())
	pollContext, stopPoller := context.WithCancel(context.Background())
	dl.StartPoller(pollContext)
	sp := spoof.New()

	px, err := proxy.New(st)
	if err != nil {
		log.Printf("capx: MITM proxy disabled (CA init failed): %v", err)
		px = nil
	} else {
		px.SetMutator(sc)
		px.SetOrigDstLookup(func(c net.Conn) string {
			if c == nil || il == nil {
				return ""
			}
			host, port, err := net.SplitHostPort(c.RemoteAddr().String())
			if err != nil {
				return ""
			}
			n, _ := strconv.Atoi(port)
			dst, ok := il.LookupOrigDst(net.ParseIP(host), n)
			if !ok {
				return ""
			}
			return dst
		})
	}
	if px != nil && proxyAddr != "" {
		if err := px.Start(proxyAddr); err != nil {
			log.Printf("capx: failed to auto-start proxy on %s: %v", proxyAddr, err)
		}
	}

	srv := api.New(st, snif, scanner, px, hk, il, sc, dl, sp)
	wxHook := wxhook.New(hk)
	wxHook.SetNetSink(func(nt wxcdp.NetTx) {
		recordWxCDPHTTP(st, nt)
	})
	srv.SetWxhook(wxHook)
	wxHost := wxhost.NewManager(func(line string) { log.Print(line) })
	srv.SetWxHost(wxHost)
	wxAuth := wxauth.NewManager("")
	srv.SetWxAuth(wxAuth)
	runtime, _ := wxhost.Probe()
	wxApp := wxapp.NewManager(wxHost, wxHook.CDP(), runtime, func(line string) { log.Print(line) })
	wxApp.SetDevTools(wxHook)
	wxApp.SetAuth(wxAuth)
	if setter, ok := any(wxApp).(interface{ SetProxyProvider(func() (string, string)) }); ok && px != nil {
		setter.SetProxyProvider(func() (string, string) {
			if running, addr := px.Status(); running && addr != "" {
				return "http://" + addr, ""
			}
			return "", ""
		})
	}
	srv.SetWxDesktop(wxApp)
	mpHost := mp.NewManager(func(line string) { log.Print(line) })
	srv.SetMPHost(mpHost)
	mob := mobile.New()
	srv.SetMobile(mob)
	var handleHTTP mobilevpn.HTTPHandler
	if px != nil {
		handleHTTP = px.ServeVPNConn
	}
	vpn := mobilevpn.New("", handleHTTP)
	srv.SetMobileVPN(vpn)
	return &Components{
		Store:      st,
		Sniffer:    snif,
		Scanner:    scanner,
		Hook:       hk,
		Spoof:      sp,
		Mobile:     mob,
		MobileVPN:  vpn,
		Inline:     il,
		Script:     sc,
		Proxy:      px,
		DNSLog:     dl,
		Server:     srv,
		WxHost:     wxHost,
		WxAuth:     wxAuth,
		WxApp:      wxApp,
		MPHost:     mpHost,
		stopPoller: stopPoller,
	}
}

func (c *Components) EnablePersistence(dir string) error {
	if dir == "" {
		return nil
	}
	if c.WxAuth != nil {
		c.WxAuth.SetPersistPath(filepath.Join(dir, "wxauth.json"))
	}
	if c.WxApp != nil {
		c.WxApp.SetConfigPath(filepath.Join(dir, "wxdesk_config.json"))
		if setter, ok := any(c.WxApp).(interface{ SetProxyProvider(func() (string, string)) }); ok && c.Proxy != nil {
			caPath := filepath.Join(dir, "ca", "ca.pem")
			px := c.Proxy
			setter.SetProxyProvider(func() (string, string) {
				if running, addr := px.Status(); running && addr != "" {
					return "http://" + addr, caPath
				}
				return "", ""
			})
		}
	}
	if c.MobileVPN != nil {
		if err := c.MobileVPN.SetStateDir(filepath.Join(dir, "mobile-vpn")); err != nil {
			return err
		}
	}
	stop, err := c.Store.EnablePersistence(store.PersistConfig{Dir: dir})
	if err != nil {
		return fmt.Errorf("enable capture persistence: %w", err)
	}
	c.stopPersist = stop
	log.Printf("capx: store persistence enabled at %s", dir)
	if err := c.Store.EnableHTTPDisk(filepath.Join(dir, "http_history.sqlite")); err != nil {
		stop()
		c.stopPersist = nil
		return fmt.Errorf("enable HTTP disk history: %w", err)
	} else {
		log.Printf("capx: HTTP disk history enabled at %s", filepath.Join(dir, "http_history.sqlite"))
	}
	if c.Proxy != nil {
		path := filepath.Join(dir, "proxy_config.json")
		c.Proxy.UseConfigPath(path)
		log.Printf("capx: proxy scope/rules persistence isolated at %s", path)
	}
	if c.Server != nil {
		path := filepath.Join(dir, "ui_state.json")
		c.Server.SetUIStatePath(path)
		log.Printf("capx: UI workbench state persistence enabled at %s", path)
	}
	return nil
}

// StartProxy is called only after state and SQLite high-water restoration.
// Binding earlier can assign live transactions IDs that are already on disk.
func (c *Components) StartProxy(addr string) error {
	if addr == "" {
		return nil
	}
	if c.Proxy == nil {
		return fmt.Errorf("MITM proxy unavailable (CA initialization failed)")
	}
	return c.Proxy.Start(addr)
}

func (c *Components) Close() {
	c.closeOnce.Do(func() {
		if c.MPHost != nil {
			c.MPHost.StopAll()
		}
		if c.WxHost != nil {
			c.WxHost.StopAll()
		}
		if stopper, ok := any(c.WxApp).(interface{ StopAll() }); ok && c.WxApp != nil {
			stopper.StopAll()
		}
		if c.MobileVPN != nil {
			if err := c.MobileVPN.Stop(); err != nil {
				log.Printf("capx: close mobile VPN: %v", err)
			}
		}
		if c.stopPoller != nil {
			c.stopPoller()
		}
		if c.Mobile != nil {
			if err := c.Mobile.Close(); err != nil {
				log.Printf("capx: restore Android capture: %v", err)
			}
		}
		if c.Proxy != nil {
			c.Proxy.CloseLinkedIngresses()
		}
		if c.Server != nil {
			c.Server.CloseOOB()
			c.Server.CloseMobileTools()
			if err := c.Server.CloseCaptureTools(); err != nil {
				log.Printf("capx: close mini-program capture: %v", err)
			}
		}
		if c.Hook != nil {
			if err := c.Hook.Close(); err != nil {
				log.Printf("capx: close hook sessions: %v", err)
			}
		}
		if c.Inline != nil {
			_ = c.Inline.StopRedirect()
			_ = c.Inline.Stop()
		}
		if c.Proxy != nil {
			_ = c.Proxy.StopCaptureBridge()
			_ = c.Proxy.StopTransparent()
			_ = c.Proxy.Stop()
			if err := setup.ReleaseSystemProxyOwned(c.Proxy); err != nil {
				log.Printf("capx: restore system proxy: %v", err)
			}
		}
		if c.stopPersist != nil {
			c.stopPersist()
		}
		_ = c.Store.CloseHTTPDisk()
	})
}

func (c *Components) Handler() http.Handler { return c.Server.Handler() }

func (c *Components) SetActive(on bool) {
	if c != nil && c.Server != nil {
		c.Server.SetActive(on)
	}
}

func (c *Components) LogStartup(addr string) {
	log.Printf("capx captured listening on http://%s (sniffer=%s, memscan_ffi=%v, hook=%s, inline=%s, active=%v)",
		addr, c.Sniffer.Backend(), c.Scanner.Available(), c.Hook.Backend(), c.Inline.Backend(), c.Server.ActiveAllowed())
	if c.Server.AuthEnabled() {
		log.Printf("capx: API authentication enabled; read the token from this instance's private state directory")
	} else {
		log.Printf("capx: API token auth DISABLED (CAPX_AUTH=0) — only safe on a trusted single-user host")
	}
}

func recordWxCDPHTTP(st *store.Store, nt wxcdp.NetTx) {
	if st == nil || strings.TrimSpace(nt.URL) == "" {
		return
	}
	u, err := url.Parse(nt.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return
	}
	method := nt.Method
	if method == "" {
		method = "GET"
	}
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	reqHdr := map[string]string{}
	var reqRaw strings.Builder
	reqRaw.WriteString(method + " " + path + " HTTP/1.1\r\nHost: " + u.Host + "\r\n")
	for k, v := range nt.ReqHeaders {
		s := fmt.Sprint(v)
		reqHdr[k] = s
		reqRaw.WriteString(k + ": " + s + "\r\n")
	}
	reqRaw.WriteString("\r\n" + nt.ReqBody)

	respHdr := map[string]string{}
	var respRaw strings.Builder
	respRaw.WriteString(fmt.Sprintf("HTTP/1.1 %d\r\n", nt.Status))
	for k, v := range nt.RespHeaders {
		s := fmt.Sprint(v)
		respHdr[k] = s
		respRaw.WriteString(k + ": " + s + "\r\n")
	}
	respRaw.WriteString("\r\n" + nt.RespBody)

	st.AddHTTPTx(&model.HTTPTx{
		TS:        nt.At,
		Scheme:    u.Scheme,
		Method:    method,
		Host:      u.Host,
		Path:      path,
		URL:       nt.URL,
		Status:    nt.Status,
		RespLen:   len(nt.RespBody),
		MIME:      nt.MIME,
		ReqHdr:    reqHdr,
		RespHdr:   respHdr,
		ReqRaw:    reqRaw.String(),
		RespRaw:   respRaw.String(),
		Decrypted: true,
	})
}
