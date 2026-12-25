package main

import (
	"net"
	"strings"

	"github.com/miekg/dns"
)

type mappingMode uint8

const (
	plain mappingMode = iota
	byASN
	byDomain
	byDirectHost
	byUpstreamHost
)

type decision struct {
	mode  mappingMode
	reply *dns.Msg
	drop  bool
}

func answer(q *dns.Msg, code int, records ...dns.RR) *dns.Msg {
	r := new(dns.Msg).SetRcode(q, code)
	r.RecursionAvailable = true
	r.Answer = records
	return r
}

func synthetic(q *dns.Msg, rr dns.RR, ttl uint32) *dns.Msg {
	h := rr.Header()
	h.Name = q.Question[0].Name
	h.Rrtype = q.Question[0].Qtype
	h.Class = dns.ClassINET
	h.Ttl = ttl
	return answer(q, dns.RcodeSuccess, rr)
}
func soa(name string) *dns.SOA {
	return &dns.SOA{Hdr: dns.RR_Header{Name: name, Class: dns.ClassINET, Rrtype: dns.TypeSOA, Ttl: 86400},
		Ns: ".", Mbox: ".", Serial: 1, Refresh: 1, Retry: 1, Expire: 1, Minttl: 86400}
}

func emptyAnswer(q *dns.Msg) *dns.Msg {
	r := answer(q, dns.RcodeSuccess)
	r.Ns = []dns.RR{soa(q.Question[0].Name)}
	return r
}

func blocked(q *dns.Msg) *dns.Msg {
	var rr dns.RR
	switch q.Question[0].Qtype {
	case dns.TypeA:
		rr = &dns.A{A: net.IPv4zero}
	case dns.TypeAAAA:
		rr = &dns.AAAA{AAAA: net.IPv6zero}
	case dns.TypeSVCB:
		rr = &dns.SVCB{Priority: 1, Target: "."}
	case dns.TypeSRV:
		rr = &dns.SRV{Target: "."}
	case dns.TypePTR:
		rr = &dns.PTR{Ptr: "."}
	case dns.TypeTXT:
		rr = &dns.TXT{Txt: []string{""}}
	case dns.TypeMX:
		rr = &dns.MX{Mx: "."}
	case dns.TypeNS:
		rr = &dns.NS{Ns: "."}
	case dns.TypeSOA:
		rr = soa(q.Question[0].Name)
	default:
		return emptyAnswer(q)
	}
	return synthetic(q, rr, 86400)
}

func (z *zone) evaluate(name string, q *dns.Msg, tcp bool) (action, *dns.Msg) {
	a, records := z.find(name)
	switch a {
	case static:
		r := answer(q, dns.RcodeSuccess)
		for _, rr := range records {
			typ := rr.Header().Rrtype
			if typ != q.Question[0].Qtype && typ != dns.TypeCNAME && q.Question[0].Qtype != dns.TypeANY {
				continue
			}
			copy := dns.Copy(rr)
			copy.Header().Name = q.Question[0].Name
			r.Answer = append(r.Answer, copy)
		}
		if len(r.Answer) == 0 {
			return a, emptyAnswer(q)
		}
		return a, r
	case nodata:
		return a, emptyAnswer(q)
	case tcpOnly:
		if !tcp {
			r := answer(q, dns.RcodeSuccess)
			r.Truncated = true
			return a, r
		}
	}
	return a, nil
}

func (p *dnsProxy) gateway(client net.Addr) net.IP {
	var ip net.IP
	switch c := client.(type) {
	case *net.UDPAddr:
		ip = c.IP
	case *net.TCPAddr:
		ip = c.IP
	}
	ip = ip.To4()
	second := byte(29)
	if p.full {
		second = 28
	}
	if ip == nil || ip[0] != p.clientIP || ip[1] != second {
		return nil
	}
	if p.legacyGateways {
		// OpenVPN spans .0.0/22 and .4.0/22, WireGuard only .8.0/24.
		if ip[2] > 8 {
			return nil
		}
		return net.IPv4(ip[0], ip[1], ip[2]&0xfc, 1)
	}
	switch block := ip[2] & 0xf8; block {
	case 0, 8, 32:
		return net.IPv4(ip[0], ip[1], block, 1)
	}
	return nil
}

// Prevent internal DNS discovery names and private reverse lookups leaking to upstreams.
func specialAnswer(name string, q *dns.Msg, allowDNSLabel bool) *dns.Msg {
	first, _, _ := strings.Cut(name, ".")
	switch first {
	case "dns":
		if !allowDNSLabel {
			return blocked(q)
		}
	case "wpad", "doh", "dot":
		return blocked(q)
	case "_gc", "_ldap", "_vlmcs", "_kpasswd", "_kerberos", "_radius", "_radsec", "_radiustls":
		return answer(q, dns.RcodeNameError)
	}
	if strings.HasPrefix(first, "_eap") || strings.HasPrefix(first, "_aaplcache") ||
		strings.Contains(name, "_") && strings.HasSuffix(name, ".arpa.") {
		return answer(q, dns.RcodeNameError)
	}
	for _, c := range name {
		if c != '-' && c != '.' && c != '_' && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return answer(q, dns.RcodeNameError)
		}
	}
	for i, end := 0, false; !end; i, end = dns.NextLabel(name, i) {
		suffix := name[i:]
		switch suffix {
		case "localhost.":
			if q.Question[0].Qtype == dns.TypeA {
				return synthetic(q, &dns.A{A: net.IPv4(127, 0, 0, 1)}, 300)
			}
			return emptyAnswer(q)
		case "1.0.0.127.in-addr.arpa.":
			if q.Question[0].Qtype == dns.TypePTR {
				return synthetic(q, &dns.PTR{Ptr: "localhost."}, 300)
			}
			return emptyAnswer(q)
		case "local.", "invalid.", "test.", "onion.", "home.arpa.", "localhost.localdomain.",
			"10.in-addr.arpa.", "127.in-addr.arpa.", "0.in-addr.arpa.", "254.169.in-addr.arpa.", "168.192.in-addr.arpa.",
			"2.0.192.in-addr.arpa.", "100.51.198.in-addr.arpa.", "113.0.203.in-addr.arpa.", "255.255.255.255.in-addr.arpa.",
			"d.f.ip6.arpa.", "8.e.f.ip6.arpa.", "9.e.f.ip6.arpa.", "a.e.f.ip6.arpa.", "b.e.f.ip6.arpa.", "8.b.d.0.1.0.0.2.ip6.arpa.":
			return answer(q, dns.RcodeNameError)
		}
		if strings.HasPrefix(suffix, "_msdcs.") || strings.HasPrefix(suffix, "_sites.") || strings.HasPrefix(suffix, "_dns-sd.") {
			return answer(q, dns.RcodeNameError)
		}
		if octet, tail, ok := strings.Cut(suffix, "."); ok && tail == "172.in-addr.arpa." && len(octet) == 2 && octet >= "16" && octet <= "31" {
			return answer(q, dns.RcodeNameError)
		}
	}
	return nil
}

func (p *dnsProxy) decide(rules *dnsRules, q *dns.Msg, client net.Addr, tcp bool) decision {
	question := q.Question[0]
	name := dns.CanonicalName(question.Name)
	if name == p.hostname && question.Qtype == dns.TypeA {
		if ip := p.gateway(client); ip != nil {
			return decision{reply: synthetic(q, &dns.A{A: ip}, 300)}
		}
	}
	switch question.Qtype {
	case dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB:
		return decision{reply: blocked(q)}
	}
	deny, mode := rules.deny, byASN
	if p.full {
		deny, mode = rules.fullDeny, plain
	}
	a, r := deny.evaluate(name, q, tcp)
	if a == match {
		return decision{reply: blocked(q)}
	}
	if r != nil || a == drop {
		return decision{mode: mode, reply: r, drop: a == drop}
	}
	// Only an exact exception can allow a public dns.* hostname.
	// Wildcards and private discovery names keep their usual protection.
	allowDNSLabel := a == passthru && deny.names[name].exact == passthru && dns.CountLabel(name) > 1
	if r = specialAnswer(name, q, allowDNSLabel); r != nil {
		return decision{reply: r}
	}
	if !p.local {
		a, r = rules.direct.evaluate(name, q, tcp)
		if r != nil || a == drop {
			return decision{mode: mode, reply: r, drop: a == drop}
		}
		switch a {
		case match:
			mode = byDirectHost
		case passthru:
			// A full upstream profile already sends real addresses through the tunnel.
			if !p.full {
				mode = byUpstreamHost
			}
		}
	}
	if mode == byASN {
		a, r = rules.proxy.evaluate(name, q, tcp)
		if r != nil || a == drop {
			return decision{mode: mode, reply: r, drop: a == drop}
		}
		if a == match {
			mode = byDomain
		}
	}
	if mode == byDomain || mode == byDirectHost || mode == byUpstreamHost {
		a, r = rules.mappedDeny.evaluate(name, q, tcp)
		if a == match {
			return decision{reply: blocked(q)}
		}
		if r != nil || a == drop {
			return decision{mode: mode, reply: r, drop: a == drop}
		}
	}
	return decision{mode: mode}
}

func (p *dnsProxy) resolve(query *dns.Msg, client net.Addr, network string) (*dns.Msg, error) {
	rules := p.rules.current.Load()
	d := p.decide(rules, query, client, network == "tcp")
	if d.drop {
		return nil, nil
	}
	reply := d.reply
	if reply == nil {
		// All clients share the same raw AdGuard data within an egress view.
		// Strip EDNS options (including client subnet), CD and other client flags.
		req := new(dns.Msg)
		req.Id = query.Id
		req.Question = []dns.Question{query.Question[0]}
		req.RecursionDesired = true
		local := p.local || d.mode == byDirectHost
		var err error
		reply, err = p.cache.resolve(req, local, func() (*dns.Msg, error) { return p.forward(req, network, local) })
		if err != nil {
			return nil, err
		}
		reply.RecursionDesired = query.RecursionDesired
		reply.RecursionAvailable = true
	}
	return reply, p.rewrite(reply, d.mode, rules)
}
