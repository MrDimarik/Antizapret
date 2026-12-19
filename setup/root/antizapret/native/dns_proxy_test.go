package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func publishExclusions(t *testing.T, path, body string) {
	t.Helper()
	data := fmt.Sprintf("%x  -\n%s", sha256.Sum256([]byte(body)), body)
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func testDNSAnswer(qname, owner, target string) *dns.Msg {
	query := new(dns.Msg).SetQuestion(qname, dns.TypeA)
	reply := new(dns.Msg).SetReply(query)
	reply.AuthenticatedData = true
	reply.Answer = []dns.RR{
		&dns.CNAME{Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 900}, Target: target},
		&dns.A{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 900}, A: net.ParseIP("1.1.1.1")},
	}
	return reply
}

func TestDNSExclusionSnapshots(t *testing.T) {
	file := filepath.Join(t.TempDir(), "exclude")
	list := newExclusionList(file)
	allowed := testDNSAnswer("ok.test.", "notexcluded.test.", "target.test.")
	denied := []*dns.Msg{
		testDNSAnswer("Sub.eXcluded.test.", "ok.test.", "ok.test."),
		testDNSAnswer("ok.test.", "excluded.test.", "ok.test."),
		testDNSAnswer("ok.test.", "ok.test.", "sub.excluded.test."),
	}
	if list.Refresh() == nil || !list.bypass(allowed) {
		t.Fatal("missing initial snapshot must leave real replies untouched")
	}
	publishExclusions(t, file, "EXCLUDED.test\n")
	if err := list.Refresh(); err != nil {
		t.Fatal(err)
	}
	if list.bypass(allowed) {
		t.Fatal("must match on label boundaries")
	}
	for i, reply := range denied {
		if !list.bypass(reply) {
			t.Fatalf("missed exclusion case %d", i)
		}
	}
	invalid := []byte(strings.Repeat("0", 64) + "  -\nother.test\n")
	if err := os.WriteFile(file, invalid, 0600); err != nil {
		t.Fatal(err)
	}
	if list.Refresh() == nil || !list.bypass(denied[0]) || list.bypass(allowed) {
		t.Fatal("corrupt snapshot must not replace good one")
	}
	publishExclusions(t, file, "")
	if err := list.Refresh(); err != nil || list.bypass(denied[0]) {
		t.Fatalf("valid empty update: %v", err)
	}
}

func TestDNSMappingModes(t *testing.T) {
	list := newExclusionList(filepath.Join(t.TempDir(), "exclude"))
	publishExclusions(t, list.path, "excluded.test\n")
	if err := list.Refresh(); err != nil {
		t.Fatal(err)
	}
	rules := &dnsRules{exclusions: list}
	mode := byDomain
	p := &dnsProxy{ttl: 300, fakeCIDR: netip.MustParsePrefix("198.18.0.0/15")}
	calls := 0
	var seenDirect bool
	p.allocate = func(ips []netip.Addr, direct bool) ([]netip.Addr, error) {
		calls++
		seenDirect = direct
		if len(ips) != 1 || ips[0].String() != "1.1.1.1" {
			t.Fatalf("unexpected request %v", ips)
		}
		return []netip.Addr{netip.MustParseAddr("198.18.0.42")}, nil
	}
	reply := testDNSAnswer("ok.test.", "cdn.test.", "cdn.test.")
	reply.Answer = append(reply.Answer, &dns.RRSIG{Hdr: dns.RR_Header{Name: "cdn.test.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET}, TypeCovered: dns.TypeA})
	if err := p.rewrite(reply, mode, rules); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || seenDirect || reply.AuthenticatedData || len(reply.Answer) != 2 || reply.Answer[0].Header().Ttl != 300 || reply.Answer[1].Header().Ttl != 300 || reply.Answer[1].(*dns.A).A.String() != "198.18.0.42" {
		t.Fatalf("bad regular mapping: %v", reply)
	}
	excluded := testDNSAnswer("excluded.test.", "cdn.test.", "cdn.test.")
	if err := p.rewrite(excluded, mode, rules); err != nil || calls != 1 || !excluded.AuthenticatedData || excluded.Answer[1].Header().Ttl != 900 {
		t.Fatalf("modified excluded reply: %v", err)
	}
	mode = byDirectHost
	private := &dns.A{Hdr: dns.RR_Header{Name: "cdn.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 900}, A: net.ParseIP("10.0.0.1")}
	excluded.Answer = append(excluded.Answer, private)
	if err := p.rewrite(excluded, mode, rules); err != nil || !seenDirect || calls != 2 || private.A.String() != "10.0.0.1" {
		t.Fatalf("direct mapping must skip private IPs and ignore exclusions: %v", err)
	}
	if err := p.rewrite(excluded, mode, rules); err == nil || calls != 2 {
		t.Fatal("nested fake IP")
	}
	other := testDNSAnswer("ok.test.", "cdn.test.", "cdn.test.")
	other.Question[0].Qtype = dns.TypeAAAA
	if err := p.rewrite(other, mode, rules); err != nil || calls != 2 || !other.AuthenticatedData {
		t.Fatal("non-A query must pass through unmodified")
	}
}

type dnsCapture struct {
	dns.ResponseWriter
	addr  net.Addr
	reply *dns.Msg
}

func (w *dnsCapture) RemoteAddr() net.Addr          { return w.addr }
func (w *dnsCapture) WriteMsg(reply *dns.Msg) error { w.reply = reply.Copy(); return nil }

func serveTestDNS(t *testing.T, handler dns.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	conn, err := net.ListenPacket("udp4", addr)
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	for _, srv := range []*dns.Server{{Listener: ln, Handler: handler}, {PacketConn: conn, Handler: handler}} {
		ready := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(ready) }
		done := make(chan error, 1)
		go func() { done <- srv.ActivateAndServe() }()
		select {
		case <-ready:
		case err := <-done:
			t.Fatalf("start resolver: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("start resolver timeout")
		}
		t.Cleanup(func() {
			if err := srv.Shutdown(); err != nil {
				t.Error(err)
			}
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
	}

	return addr
}

func TestDNSClientAndFailureHandling(t *testing.T) {
	// Use a real local DNS responder. UDP always signals truncation to exercise
	// fallback without contacting any external resolver.
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg).SetReply(q)
		if w.RemoteAddr().Network() == "udp" {
			r.Truncated = true
		} else if q.Question[0].Name == "mismatch.example.org." {
			r.Question[0].Name = "wrong.test."
		} else {
			r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Class: dns.ClassINET, Rrtype: dns.TypeA, Ttl: 600}, A: net.IPv4(8, 8, 8, 8)}}
		}
		_ = w.WriteMsg(r)
	})
	addr := serveTestDNS(t, handler)
	store := fixtureStore(t, map[string]string{"direct-hosts.rpz": "*.example.org CNAME .\n"})
	p := &dnsProxy{upstream: addr, rules: store, ttl: 300, timeout: 2 * time.Second, limit: make(chan struct{}, 1)}
	query := new(dns.Msg).SetQuestion("ok.example.org.", dns.TypeA)
	w := &dnsCapture{}
	p.allocate = func(_ []netip.Addr, _ bool) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.18.0.1")}, nil
	}
	for _, client := range []net.Addr{&net.UDPAddr{}, &net.TCPAddr{}} {
		w.addr = client
		p.ServeDNS(w, query)
		if w.reply == nil || w.reply.Id != query.Id || len(w.reply.Answer) != 1 || w.reply.Answer[0].(*dns.A).A.String() != "198.18.0.1" {
			t.Fatalf("%s reply: %v", client.Network(), w.reply)
		}
	}
	p.ServeDNS(w, new(dns.Msg).SetQuestion("mismatch.example.org.", dns.TypeA))
	if w.reply.Rcode != dns.RcodeServerFailure {
		t.Fatal("question mismatch must fail")
	}
	p.limit <- struct{}{}
	p.ServeDNS(w, query)
	if w.reply.Rcode != dns.RcodeServerFailure {
		t.Fatal("overload must fail")
	}
	<-p.limit
	p.allocate = func(_ []netip.Addr, _ bool) ([]netip.Addr, error) { return nil, errors.New("mock nft failure") }
	p.ServeDNS(w, query)
	if w.reply.Rcode != dns.RcodeServerFailure || len(w.reply.Answer) != 0 {
		t.Fatal("mapping error leaked upstream records")
	}
	p.ServeDNS(w, new(dns.Msg))
	if w.reply.Rcode != dns.RcodeFormatError {
		t.Fatal("missing question must fail")
	}
}

func TestDNSConcurrentRefresh(t *testing.T) {
	list := newExclusionList(filepath.Join(t.TempDir(), "exclude"))
	publishExclusions(t, list.path, "alpha.test\n")
	if err := list.Refresh(); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				view := list.snapshot.Load()
				if view.contains("sub.alpha.test.") == view.contains("sub.beta.test.") {
					t.Error("partially published exclusion list")
					return
				}
			}
		}()
	}
	defer func() { close(stop); wg.Wait() }()
	for i := 0; i < 10; i++ {
		body := "alpha.test\n"
		if i%2 == 0 {
			body = "beta.test\n"
		}
		publishExclusions(t, list.path, body)
		if err := list.Refresh(); err != nil {
			t.Fatal(err)
		}
	}
}
