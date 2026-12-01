package routing

import (
	"context"
	"net"
	"strings"

	"github.com/miekg/dns"
)

// DNSServer answers A/AAAA queries using Router's health-, latency-, and region-aware selection.
type DNSServer struct {
	router   *Router
	domain   string
	ttlSec   uint32
	udpSrv   *dns.Server
	tcpSrv   *dns.Server
	boundUDP string
}

func NewDNSServer(router *Router, domain string, ttlSec uint32) *DNSServer {
	if ttlSec == 0 {
		ttlSec = 10
	}
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	return &DNSServer{
		router: router,
		domain: domain,
		ttlSec: ttlSec,
	}
}

func (d *DNSServer) Start(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	d.boundUDP = pc.LocalAddr().String()

	mux := dns.NewServeMux()
	mux.HandleFunc(".", d.handleDNS)

	d.udpSrv = &dns.Server{PacketConn: pc, Handler: mux}
	go func() {
		_ = d.udpSrv.ActivateAndServe()
	}()
	return nil
}

func (d *DNSServer) Addr() string { return d.boundUDP }

func (d *DNSServer) Shutdown(_ context.Context) error {
	var err error
	if d.udpSrv != nil {
		err = d.udpSrv.Shutdown()
	}
	if d.tcpSrv != nil {
		_ = d.tcpSrv.Shutdown()
	}
	return err
}

func (d *DNSServer) handleDNS(w dns.ResponseWriter, r *dns.Msg) {
	msg := new(dns.Msg)
	msg.SetReply(r)
	msg.Authoritative = true

	if len(r.Question) == 0 {
		_ = w.WriteMsg(msg)
		return
	}
	q := r.Question[0]
	qname := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	if d.domain != "" && qname != d.domain && !strings.HasSuffix(qname, "."+d.domain) {
		msg.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(msg)
		return
	}

	region := d.extractRegion(r, qname)
	target, ok := d.router.SelectEdge(region)
	if !ok {
		msg.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(msg)
		return
	}

	host, _, err := net.SplitHostPort(target.HTTPAddr)
	if err != nil {
		host = target.HTTPAddr
	}
	host = strings.TrimSpace(host)
	ip := net.ParseIP(host)
	if ip == nil {
		if host == "" {
			msg.Rcode = dns.RcodeServerFailure
			_ = w.WriteMsg(msg)
			return
		}
		fqdn := dns.Fqdn(host)
		if q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA || q.Qtype == dns.TypeCNAME || q.Qtype == dns.TypeANY {
			msg.Answer = append(msg.Answer, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: d.ttlSec},
				Target: fqdn,
			})
		}
		_ = w.WriteMsg(msg)
		return
	}

	switch q.Qtype {
	case dns.TypeA:
		if v4 := ip.To4(); v4 != nil {
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: d.ttlSec},
				A:   v4,
			})
		}
	case dns.TypeAAAA:
		if v4 := ip.To4(); v4 == nil {
			msg.Answer = append(msg.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: d.ttlSec},
				AAAA: ip.To16(),
			})
		}
	case dns.TypeANY:
		if v4 := ip.To4(); v4 != nil {
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: d.ttlSec},
				A:   v4,
			})
		}
	}
	_ = w.WriteMsg(msg)
}

func (d *DNSServer) extractRegion(r *dns.Msg, qname string) string {
	// 1. Check EDNS0 Client Subnet option if supplied.
	for _, rr := range r.Extra {
		opt, ok := rr.(*dns.OPT)
		if !ok {
			continue
		}
		for _, sub := range opt.Option {
			if ecs, ok := sub.(*dns.EDNS0_SUBNET); ok && ecs.Address != nil {
				if reg := d.router.RegionForIP(ecs.Address.String()); reg != "" {
					return reg
				}
			}
		}
	}
	// 2. Check regional subdomain prefix (e.g. tr.cdn.example.local -> "tr").
	if d.domain != "" && strings.HasSuffix(qname, "."+d.domain) {
		sub := strings.TrimSuffix(qname, "."+d.domain)
		if sub != "" && !strings.Contains(sub, ".") {
			return sub
		}
	}
	return ""
}
