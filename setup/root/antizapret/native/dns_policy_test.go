package main

import (
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestClientProfilesAndLiveUpdates(t *testing.T) {
	s := fixtureStore(t, map[string]string{
		"proxy.rpz":        "*.proxy.org CNAME .\nlocal.org CNAME .\n",
		"direct-hosts.rpz": "local.org CNAME .\n*.local.org CNAME .\ngemini.local.org CNAME rpz-passthru.\n*.gemini.local.org CNAME rpz-passthru.\n",
		"deny3.rpz":        "blocked.proxy.org CNAME .\nfixed.proxy.org A 8.8.8.8\n",
		"deny.rpz":         "only.org CNAME .\n",
		"deny2.rpz":        "full.org CNAME .\n",
		exclusionFile:      "local.org\n",
	})
	var requests, maps atomic.Int32
	upstream := serveTestDNS(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		requests.Add(1)
		host, _, _ := net.SplitHostPort(w.RemoteAddr().String())
		if q.IsEdns0() != nil || !q.RecursionDesired || q.CheckingDisabled || (host != "127.0.0.1" && host != "127.0.0.2") {
			t.Errorf("unexpected upstream %s: %v", host, q)
		}
		ip := net.IPv4(8, 8, 8, 8)
		if host == "127.0.0.1" {
			ip = net.IPv4(1, 1, 1, 1)
		}
		r := synthetic(q, &dns.A{A: ip}, 900)
		if q.Question[0].Name == "retry.org." && w.RemoteAddr().Network() == "udp" {
			r.Answer = nil
			r.Truncated = true
		}
		if err := w.WriteMsg(r); err != nil {
			t.Error(err)
		}
	}))
	alloc := func(ips []netip.Addr, direct bool) ([]netip.Addr, error) {
		maps.Add(1)
		switch {
		case len(ips) != 1:
			return nil, fmt.Errorf("unexpected allocation %v", ips)
		case direct && ips[0].String() == "1.1.1.1":
			return []netip.Addr{netip.MustParseAddr("198.18.0.3")}, nil
		case !direct && ips[0].String() == "1.1.1.1":
			return []netip.Addr{netip.MustParseAddr("198.18.0.2")}, nil
		case !direct && ips[0].String() == "8.8.8.8":
			return []netip.Addr{netip.MustParseAddr("198.18.0.1")}, nil
		default:
			return nil, fmt.Errorf("unexpected allocation %v direct=%v", ips, direct)
		}
	}
	cache := newDNSCache(50)
	var front [4]string
	for i := range front {
		p := &dnsProxy{local: i >= 2, full: i%2 == 1, rules: s, cache: cache, ttl: 300, timeout: time.Second * 3, upstream: upstream, allocate: alloc, logHooks: "error"}
		front[i] = serveTestDNS(t, p)
	}
	ask := func(profile int, network, name, want string) {
		t.Helper()
		q := new(dns.Msg).SetQuestion(name+".", dns.TypeA)
		q.CheckingDisabled = true
		q.SetEdns0(1232, true)
		c := dns.Client{Net: network, Timeout: 5 * time.Second}
		r, _, err := c.Exchange(q, front[profile])
		if err != nil || r.Id != q.Id || len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != want {
			t.Fatalf("profile %d %s %s want %s, got %v: %v", profile, network, name, want, r, err)
		}
	}
	ask(0, "udp", "www.proxy.org", "198.18.0.1")
	ask(0, "tcp", "www.proxy.org", "198.18.0.1")
	ask(1, "tcp", "www.proxy.org", "8.8.8.8")
	ask(2, "tcp", "www.proxy.org", "198.18.0.2")
	ask(3, "udp", "www.proxy.org", "1.1.1.1")
	if requests.Load() != 2 || maps.Load() != 3 {
		t.Fatalf("expected two cache views, 3 mapping checks, got %d,%d", requests.Load(), maps.Load())
	}
	ask(0, "udp", "blocked.proxy.org", "0.0.0.0")
	ask(0, "udp", "only.org", "0.0.0.0")
	ask(1, "tcp", "full.org", "0.0.0.0")
	ask(0, "tcp", "fixed.proxy.org", "198.18.0.1")
	if requests.Load() != 2 {
		t.Fatal("local data reached AdGuard")
	}
	ask(0, "tcp", "local.org", "198.18.0.3")
	ask(1, "udp", "local.org", "198.18.0.3")
	ask(2, "udp", "local.org", "1.1.1.1")
	ask(3, "udp", "local.org", "1.1.1.1")
	if requests.Load() != 3 {
		t.Fatal("direct host did not use local cache")
	}
	ask(0, "udp", "retry.org", "8.8.8.8")
	if requests.Load() != 5 {
		t.Fatal("no UDP -> TCP retry")
	}
	// No proxy feed entries, no ASN match and a parent exclusion. Both Direct
	// listeners must ignore the exit overrides, including the parent wildcard.
	for _, name := range []string{"gemini.local.org", "api.gemini.local.org"} {
		ask(0, "udp", name, "198.18.0.1")
		ask(1, "tcp", name, "8.8.8.8")
		ask(2, "tcp", name, "1.1.1.1")
		ask(3, "udp", name, "1.1.1.1")
	}
	ask(0, "udp", "youtube.local.org", "198.18.0.3")
	ask(1, "tcp", "youtube.local.org", "198.18.0.3")
	ask(2, "udp", "youtube.local.org", "1.1.1.1")
	ask(3, "tcp", "youtube.local.org", "1.1.1.1")
	beforeReload := requests.Load()
	path := filepath.Join(s.dir, asnFile)
	if err := writeASN(path, asnRanges{{0x08080808, 0x08080808}}); err != nil {
		t.Fatal(err)
	}
	if err := s.reload(false); err != nil {
		t.Fatal(err)
	}
	ask(0, "udp", "retry.org", "198.18.0.1")
	ask(1, "tcp", "retry.org", "8.8.8.8")
	publishExclusions(t, filepath.Join(s.dir, exclusionFile), "proxy.org\nretry.org\n")
	if err := s.reload(false); err != nil {
		t.Fatal(err)
	}
	ask(0, "udp", "www.proxy.org", "8.8.8.8")
	ask(0, "udp", "retry.org", "8.8.8.8")
	if requests.Load() != beforeReload {
		t.Fatal("policy reload should reuse raw cached addresses")
	}
}

func TestDNSLocalPolicies(t *testing.T) {
	s := fixtureStore(t, map[string]string{"deny.rpz": "*.example.net A 1.1.1.1\n*.example.net A 2.2.2.2\nsilent.org CNAME rpz-drop.\nretry.org CNAME rpz-tcp-only.\n"})
	p := &dnsProxy{rules: s, ttl: 300, hostname: "az-gateway.", clientIP: 172}
	for _, tc := range []struct {
		name        string
		typ         uint16
		count, code int
	}{
		{"Wpad.example.org.", dns.TypeA, 1, 0}, {"doh.example.org.", dns.TypeMX, 1, 0}, {"abc.org.", dns.TypeAAAA, 1, 0}, {"abc.org.", dns.TypeSVCB, 1, 0},
		{"abc.org.", dns.TypeHTTPS, 0, 0}, {"_ldap._tcp.example.org.", dns.TypeSRV, 0, 3}, {"_service._dns-sd._udp.org.", dns.TypePTR, 0, 3},
		{"bad!.org.", dns.TypeA, 0, 3}, {"1.100.168.192.in-addr.arpa.", dns.TypePTR, 0, 3}, {"www.example.net.", dns.TypeA, 2, 0},
		{"localhost.", dns.TypeA, 1, 0}, {"az-gateway.", dns.TypeA, 1, 0},
	} {
		q := new(dns.Msg).SetQuestion(tc.name, tc.typ)
		w := &dnsCapture{addr: &net.UDPAddr{IP: net.IPv4(172, 29, 9, 2)}}
		p.ServeDNS(w, q)
		r := w.reply
		if r == nil || len(r.Answer) != tc.count || r.Rcode != tc.code {
			t.Errorf("%v => %v", tc, r)
			continue
		}
		if _, err := r.Pack(); err != nil {
			t.Fatal(err)
		}
		if tc.name == "az-gateway." && r.Answer[0].(*dns.A).A.String() != "172.29.8.1" {
			t.Fatal(r)
		}
	}
	if !p.decide(s.current.Load(), new(dns.Msg).SetQuestion("silent.org.", dns.TypeA), nil, false).drop {
		t.Fatal("drop")
	}
	q := new(dns.Msg).SetQuestion("retry.org.", dns.TypeA)
	if !p.decide(s.current.Load(), q, nil, false).reply.Truncated || p.decide(s.current.Load(), q, nil, true).reply != nil {
		t.Fatal("tcp only")
	}
}

func TestDNSGatewayLayouts(t *testing.T) {
	rules := fixtureStore(t, nil).current.Load()
	q := new(dns.Msg).SetQuestion("az-gateway.", dns.TypeA)
	for _, tc := range []struct {
		legacy, full bool
		first        byte
		client, want string
	}{
		{true, false, 172, "172.29.3.254", "172.29.0.1"},
		{true, false, 172, "172.29.4.2", "172.29.4.1"},
		{true, true, 172, "172.28.7.254", "172.28.4.1"},
		{true, true, 172, "172.28.8.254", "172.28.8.1"},
		{true, true, 172, "172.28.9.2", ""},
		{true, false, 172, "172.29.32.2", ""},
		{true, false, 172, "172.28.4.2", ""},
		{true, false, 172, "10.29.4.2", ""},
		{true, false, 10, "10.29.4.2", "10.29.4.1"},
		{false, false, 172, "172.29.4.2", "172.29.0.1"},
		{false, true, 172, "172.28.9.2", "172.28.8.1"},
		{false, false, 10, "10.29.39.254", "10.29.32.1"},
	} {
		p := &dnsProxy{hostname: "az-gateway.", legacyGateways: tc.legacy, full: tc.full, clientIP: tc.first}
		addr := &net.TCPAddr{IP: net.ParseIP(tc.client)}
		r := p.decide(rules, q, addr, true).reply
		if tc.want == "" {
			if r != nil {
				t.Errorf("%+v: unexpected local reply %v", tc, r)
			}
		} else if r == nil || len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != tc.want {
			t.Errorf("%+v: got %v", tc, r)
		}
	}
}

func TestSelectiveASNRewrite(t *testing.T) {
	s := fixtureStore(t, map[string]string{exclusionFile: "excluded.org\n"})
	rules := s.current.Load()
	rules.asn = &asnRanges{{0x01010101, 0x01010101}}
	p := &dnsProxy{ttl: 300, allocate: func(ips []netip.Addr, direct bool) ([]netip.Addr, error) {
		if len(ips) != 1 || ips[0].String() != "1.1.1.1" || direct {
			t.Fatalf("wrong selection %v", ips)
		}
		return []netip.Addr{netip.MustParseAddr("198.18.0.8")}, nil
	}}
	r := testDNSAnswer("ok.org.", "cdn.org.", "cdn.org.")
	r.Question[0].Qtype = dns.TypeANY
	for _, owner := range []string{"CDN.org.", "alt.org."} {
		r.Answer = append(r.Answer, &dns.A{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 900}, A: net.IPv4(8, 8, 8, 8)})
	}
	if err := p.rewrite(r, byASN, rules); err != nil {
		t.Fatal(err)
	}
	if r.AuthenticatedData || r.Answer[1].(*dns.A).A.String() != "198.18.0.8" || r.Answer[2].(*dns.A).A.String() != "8.8.8.8" {
		t.Fatal(r)
	}
	for i, want := range []uint32{900, 300, 300, 900} {
		if r.Answer[i].Header().Ttl != want {
			t.Fatal(r)
		}
	}
	r = testDNSAnswer("ok.org.", "cdn.org.", "excluded.org.")
	if err := p.rewrite(r, byASN, rules); err != nil || !r.AuthenticatedData {
		t.Fatal("CNAME bypass", r, err)
	}
}

func TestExplicitDNSLabelOverride(t *testing.T) {
	const policy = "dns.google CNAME .\ndns.google CNAME rpz-passthru.\n*.example.com CNAME rpz-passthru.\ndns.local CNAME rpz-passthru.\nwpad.google CNAME rpz-passthru.\n"
	rules := fixtureStore(t, map[string]string{"deny.rpz": policy, "deny2.rpz": policy}).current.Load()
	for _, full := range []bool{false, true} {
		p := &dnsProxy{full: full}
		for _, name := range []string{"DnS.Google.", "dns.example.com.", "dns.local.", "wpad.google.", "dns.", "dns.other.org."} {
			q := new(dns.Msg).SetQuestion(name, dns.TypeA)
			got := p.decide(rules, q, nil, false)
			if (got.reply == nil) != (name == "DnS.Google.") {
				t.Errorf("name=%s full=%v got %v", name, full, got.reply)
			}
		}
	}
}
