package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestCachedAnswerAfterLeaseExpiry(t *testing.T) {
	// Keep the upstream data for longer than the entire mapping lifetime.
	// A client must never receive a cached fake address after the kernel freed it.
	rules := fixtureStore(t, map[string]string{"proxy.rpz": "service.org CNAME .\n"})
	var upstreamCalls atomic.Int32
	upstream := serveTestDNS(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		upstreamCalls.Add(1)
		_ = w.WriteMsg(synthetic(q, &dns.A{A: net.IPv4(8, 8, 8, 8)}, 7200))
	}))
	pool, kernel, _ := setupPool(t, "198.18.0.0/29")
	now := time.Now()
	cache := newDNSCache(4)
	cache.now = func() time.Time { return now }
	p := &dnsProxy{rules: rules, cache: cache, ttl: 300, timeout: time.Second * 3, upstream: upstream,
		allocate: func(ips []netip.Addr, direct bool) ([]netip.Addr, error) {
			return requireBindings(t, pool, []route{{ips[0], direct}}, now), nil
		}}
	ask := func() netip.Addr {
		t.Helper()
		w := &dnsCapture{addr: &net.UDPAddr{}}
		p.ServeDNS(w, new(dns.Msg).SetQuestion("service.org.", dns.TypeA))
		if w.reply == nil || len(w.reply.Answer) != 1 {
			t.Fatal(w.reply)
		}
		fake := netip.MustParseAddr(w.reply.Answer[0].(*dns.A).A.String())
		if b, ok := kernel.rows[fake]; !ok || b.Real.String() != "8.8.8.8" || b.Direct {
			t.Fatalf("unbacked address %v", fake)
		}
		return fake
	}
	first := ask()
	now = now.Add(61 * time.Minute)
	if n, err := pool.sweep(now, nil); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if second := ask(); second == first || upstreamCalls.Load() != 1 {
		t.Fatal("expected remap on cache hit", first, second, upstreamCalls.Load())
	}
	now = now.Add(50 * time.Minute)
	ask()
	if n, err := pool.sweep(now.Add(15*time.Minute), nil); err != nil || n != 0 {
		t.Fatal("cache hit did not renew lease", n, err)
	}
}

func TestDNSClientEDNS(t *testing.T) {
	var zone strings.Builder
	for i := 1; i <= 40; i++ {
		fmt.Fprintf(&zone, "large.org A 8.8.8.%d\n", i)
	}
	p := &dnsProxy{rules: fixtureStore(t, map[string]string{"deny.rpz": zone.String()})}
	q := new(dns.Msg).SetQuestion("large.org.", dns.TypeA)
	w := &dnsCapture{addr: &net.UDPAddr{}}
	p.ServeDNS(w, q)
	if !w.reply.Truncated || w.reply.Len() > 512 || w.reply.IsEdns0() != nil {
		t.Fatal(w.reply)
	}
	q.SetEdns0(1232, true)
	q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_PADDING{Padding: make([]byte, 128)}}
	for _, addr := range []net.Addr{&net.UDPAddr{}, &net.TCPAddr{}} {
		w.addr = addr
		p.ServeDNS(w, q)
		opt := w.reply.IsEdns0()
		if opt == nil || len(opt.Option) != 0 || w.reply.Truncated || len(w.reply.Answer) != 40 || w.reply.Answer[0].Header().Ttl != 86400 {
			t.Fatal(w.reply)
		}
	}
}

func TestAdGuardTCPForUDPClients(t *testing.T) {
	upstream := serveTestDNS(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		host, _, _ := net.SplitHostPort(w.RemoteAddr().String())
		if w.RemoteAddr().Network() != "tcp" {
			t.Error("expected TCP to AdGuard")
		}
		_ = w.WriteMsg(synthetic(q, &dns.A{A: net.ParseIP(host)}, 300))
	}))
	p := &dnsProxy{adguardTCP: true, upstream: upstream, timeout: 3 * time.Second}
	for local, want := range map[bool]string{true: "127.0.0.1", false: "127.0.0.2"} {
		q := new(dns.Msg).SetQuestion("view.example.", dns.TypeA)
		r, err := p.forward(q, "udp", local)
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != want || r.Id != q.Id {
			t.Fatalf("wrong AdGuard view for local=%v: %v", local, r)
		}
	}
}

func TestTCPWriteTimeout(t *testing.T) {
	sender, receiver := net.Pipe()
	defer sender.Close()
	defer receiver.Close()
	w := &tcpWriter{sender, 20 * time.Millisecond}
	if err := receiver.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	timer := time.AfterFunc(time.Second, func() { receiver.Close() })
	defer timer.Stop()
	_, err := w.Write([]byte("blocked"))
	if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatalf("expected write deadline, got %v", err)
	}
}

func TestASNBackgroundRefresh(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "selectors")
	asnFixture(t, config, "# intentionally disabled\n")
	target := filepath.Join(dir, asnFile)
	if err := writeASN(target, asnRanges{{10, 20}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signals := make(chan os.Signal, 1)
	done := make(chan struct{})
	go func() { defer close(done); watchASN(ctx, signals, config, target) }()
	signals <- os.Interrupt
	deadline := time.Now().Add(3 * time.Second)
	for {
		snapshot, err := loadASN(target)
		if err == nil && len(*snapshot) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ASN worker did not publish", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("worker stuck on shutdown")
	}
}
