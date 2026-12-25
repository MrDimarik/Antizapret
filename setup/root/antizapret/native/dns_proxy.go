package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

type dnsProxy struct {
	upstream       string
	adguardTCP     bool
	local, full    bool
	hostname       string
	clientIP       byte
	legacyGateways bool
	rules          *policyStore
	cache          *dnsCache
	ttl            uint32
	timeout        time.Duration
	allocate       func([]netip.Addr, bool) ([]netip.Addr, error)
	limit          chan struct{}
	logHooks       string
	fakeCIDR       netip.Prefix
	lastError      atomic.Int64
}

func (p *dnsProxy) enabled(hook string) bool {
	enabled := false
	for rest := p.logHooks; rest != ""; {
		var setting string
		setting, rest, _ = strings.Cut(rest, ",")
		switch strings.TrimSpace(setting) {
		case hook, "+" + hook:
			enabled = true
		case "-" + hook:
			enabled = false
		}
	}
	return enabled
}

func (p *dnsProxy) logError(err error) {
	if !p.enabled("error") {
		return
	}
	// Rate-limit repeated upstream failures under load.
	now, last := time.Now().Unix(), p.lastError.Load()
	if now != last && p.lastError.CompareAndSwap(last, now) {
		log.Printf("DNS upstream %s: %v", p.upstream, err)
	}
}

func (p *dnsProxy) ServeDNS(w dns.ResponseWriter, query *dns.Msg) {
	fail := func(code int) {
		if err := w.WriteMsg(new(dns.Msg).SetRcode(query, code)); err != nil {
			p.logError(err)
		}
	}
	if len(query.Question) != 1 || query.Response {
		fail(dns.RcodeFormatError)
		return
	}
	if query.Opcode != dns.OpcodeQuery {
		fail(dns.RcodeNotImplemented)
		return
	}
	if query.Question[0].Qclass != dns.ClassINET {
		fail(dns.RcodeRefused)
		return
	}
	switch query.Question[0].Qtype {
	case dns.TypeAXFR, dns.TypeIXFR, dns.TypeTKEY, dns.TypeTSIG:
		fail(dns.RcodeRefused)
		return
	}
	if p.limit != nil {
		select {
		case p.limit <- struct{}{}:
			defer func() { <-p.limit }()
		default:
			p.logError(errors.New("request limit reached"))
			fail(dns.RcodeServerFailure)
			return
		}
	}

	network := "udp"
	if strings.HasPrefix(w.RemoteAddr().Network(), "tcp") {
		network = "tcp"
	}
	if p.enabled("request") || p.enabled("recv") {
		log.Printf("DNS %s query %s", network, query.Question[0].String())
	}
	reply, err := p.resolve(query, w.RemoteAddr(), network)
	if err != nil {
		p.logError(err)
		fail(dns.RcodeServerFailure)
		return
	}
	if reply == nil {
		return
	} // RPZ DROP
	// EDNS is negotiated separately on each side. Never echo client options
	// or let an unsolicited upstream OPT leak to a different client.
	extras := reply.Extra[:0]
	for _, rr := range reply.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			extras = append(extras, rr)
		}
	}
	reply.Extra = extras
	size := dns.MinMsgSize
	if opt := query.IsEdns0(); opt != nil {
		size = min(4096, int(opt.UDPSize()))
		reply.SetEdns0(4096, false)
	}
	reply.Compress = true
	if network == "udp" {
		reply.Truncate(size)
		if reply.Truncated && p.enabled("truncated") {
			log.Printf("DNS UDP answer truncated for %s", p.upstream)
		}
	}
	if p.enabled("reply") || p.enabled("send") {
		log.Printf("DNS %s response: rcode=%d answers=%d", network, reply.Rcode, len(reply.Answer))
	}
	if p.enabled("data") {
		log.Print(reply.String())
	}
	if err := w.WriteMsg(reply); err != nil {
		p.logError(err)
	}
}

func (p *dnsProxy) forward(query *dns.Msg, network string, local bool) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
	defer cancel()
	req := query.Copy()
	req.Id = dns.Id()
	source := net.IPv4(127, 0, 0, 2)
	if local {
		source = net.IPv4(127, 0, 0, 1)
	}
	// UDP requests from all VPN clients share AdGuard's loopback rate bucket.
	// Keep the source IP that selects the DNS view, even on TCP.
	if p.adguardTCP {
		network = "tcp"
	}
	client := &dns.Client{Net: network, Timeout: p.timeout, UDPSize: 4096, Dialer: &net.Dialer{Timeout: p.timeout}}
	for {
		if client.Net == "tcp" {
			client.Dialer.LocalAddr = &net.TCPAddr{IP: source}
		} else {
			client.Dialer.LocalAddr = &net.UDPAddr{IP: source}
		}
		reply, _, err := client.ExchangeContext(ctx, req, p.upstream)
		if err != nil {
			return nil, err
		}
		if !reply.Response || reply.Id != req.Id || reply.Opcode != req.Opcode || len(reply.Question) != 1 {
			return nil, errors.New("invalid upstream reply")
		}
		q, got := req.Question[0], reply.Question[0]
		if q.Qtype != got.Qtype || q.Qclass != got.Qclass || !strings.EqualFold(q.Name, got.Name) {
			return nil, errors.New("upstream question mismatch")
		}
		if !reply.Truncated {
			reply.Id = query.Id
			reply.Question[0] = q
			return reply, nil
		}
		if client.Net == "tcp" {
			return nil, errors.New("truncated TCP reply")
		}
		// Avoid installing mappings from a partial RRset. Both exchanges share a deadline.
		client.Net = "tcp"
	}
}

func (p *dnsProxy) rewrite(reply *dns.Msg, mode mappingMode, rules *dnsRules) error {
	q := reply.Question[0]
	if mode == plain || (mode != byASN && q.Qtype != dns.TypeA) || q.Qclass != dns.ClassINET || reply.Rcode != dns.RcodeSuccess {
		return nil
	}
	direct := mode == byDirectHost
	explicit := direct || mode == byUpstreamHost
	if !explicit && rules.exclusions.bypass(reply) {
		return nil
	}
	var records []*dns.A
	var addresses []netip.Addr
	for _, rr := range reply.Answer {
		a, ok := rr.(*dns.A)
		if !ok || a.Hdr.Class != dns.ClassINET {
			continue
		}
		addr, ok := netip.AddrFromSlice(a.A.To4())
		if !ok || p.fakeCIDR.Contains(addr) {
			return errors.New("invalid or already mapped IPv4 response")
		}
		if mode == byASN && (!isPublic(addr) || !rules.asn.contains(addr)) {
			continue
		}
		if addr.IsUnspecified() || (explicit && !isPublic(addr)) {
			continue
		}
		records = append(records, a)
		addresses = append(addresses, addr)
	}
	if len(records) == 0 {
		return nil
	}
	mapped, err := p.allocate(addresses, direct)
	if err != nil {
		return err
	}
	if len(mapped) != len(records) {
		return errors.New("incomplete DNS mapping")
	}
	for _, addr := range mapped {
		if !addr.Is4() || (p.fakeCIDR.IsValid() && !p.fakeCIDR.Contains(addr)) {
			return errors.New("invalid DNS mapping")
		}
	}
	owners := make(map[string]bool)
	for index, record := range records {
		if mode == byASN {
			owners[dns.CanonicalName(record.Hdr.Name)] = true
		}
		record.A = net.IP(mapped[index].AsSlice())
	}

	// Rewritten A records cannot retain the upstream authentication assertion.
	reply.AuthenticatedData = false
	answer := reply.Answer[:0]
	for _, rr := range reply.Answer {
		if signature, ok := rr.(*dns.RRSIG); ok && signature.TypeCovered == dns.TypeA {
			continue
		}
		h := rr.Header()
		if mode != byASN {
			h.Ttl = min(h.Ttl, p.ttl)
		} else if h.Rrtype == dns.TypeA && owners[dns.CanonicalName(h.Name)] {
			h.Ttl = min(h.Ttl, p.ttl, 300)
		}
		answer = append(answer, rr)
	}
	reply.Answer = answer
	return nil
}
