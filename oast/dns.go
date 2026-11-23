package oast

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type dnsServer struct {
	srv *dns.Server
}

func (d *dnsServer) Close() {
	if d != nil && d.srv != nil {
		_ = d.srv.Shutdown()
	}
}

func (s *Service) startDNS() error {
	pc, err := net.ListenPacket("udp", s.cfg.DNSAddr)
	if err != nil {
		return err
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", s.handleDNS)
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	s.dns = &dnsServer{srv: srv}
	go func() { _ = srv.ActivateAndServe() }()
	return nil
}

func (s *Service) handleDNS(w dns.ResponseWriter, req *dns.Msg) {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true

	remote := ""
	if addr := w.RemoteAddr(); addr != nil {
		remote = hostOnly(addr.String())
	}

	for _, q := range req.Question {
		name := strings.ToLower(strings.TrimSuffix(q.Name, "."))
		tok, matched := s.reg.matchHost(name)
		if !matched && !s.inScope(name) {
			continue
		}
		// Only a query carrying a live token is persisted; an in-zone query with
		// an unknown token is still answered so the resolver chain completes.
		if matched {
			rec := InteractionRecord{
				Protocol:   "dns",
				RemoteAddr: remote,
				QueryType:  dns.TypeToString[q.Qtype],
				Host:       name,
				TokenID:    tok.ID,
				Token:      tok.Token,
				ReceivedAt: time.Now().UTC(),
				Meta: map[string]any{
					"qclass": dns.ClassToString[q.Qclass],
				},
			}
			rec.Raw = fmt.Sprintf("%s %s from=%s", rec.QueryType, name, remote)
			s.record(context.Background(), rec, tok, true)
		}

		// Answer A/AAAA so the resolver chain completes and a target that only
		// does a hostname lookup still produces an observable interaction.
		if s.cfg.PublicIP != "" {
			if ip := net.ParseIP(s.cfg.PublicIP); ip != nil {
				if v4 := ip.To4(); v4 != nil && q.Qtype == dns.TypeA {
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
						A:   v4,
					})
				} else if v4 == nil && q.Qtype == dns.TypeAAAA {
					resp.Answer = append(resp.Answer, &dns.AAAA{
						Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 30},
						AAAA: ip,
					})
				}
			}
		}
	}
	_ = w.WriteMsg(resp)
}
