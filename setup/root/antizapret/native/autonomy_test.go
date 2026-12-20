package main

import (
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestExpiryDoesNotBlockUnrelatedHits(t *testing.T) {
	p, _, _ := setupPool(t, "198.18.0.0/28")
	now := time.Now()
	keys := []route{{netip.MustParseAddr("1.1.1.1"), false}, {netip.MustParseAddr("8.8.8.8"), false}}
	addrs := requireBindings(t, p, keys, now)
	tx, err := p.db.db.Begin(true)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	done := make(chan error, 1)
	go func() { _, err := p.sweep(now.Add(2*time.Hour), map[netip.Addr]bool{addrs[1]: true}); done <- err }()
	limit := time.Now().Add(time.Second)
	for {
		if p.mu.TryLock() {
			retiring := p.byRoute[keys[0]].Value.(*lease).retiring
			p.mu.Unlock()
			if retiring {
				break
			}
		}
		if time.Now().After(limit) {
			tx.Rollback()
			<-done
			t.Fatal("sweep did not release readers during disk stall")
		}
		time.Sleep(time.Millisecond)
	}
	hits := make(chan bool, 1)
	go func() {
		got, ok := p.lookup(keys[1:], now.Add(2*time.Hour))
		_, expiredVisible := p.lookup(keys[:1], now)
		hits <- ok && got[0] == addrs[1] && !expiredVisible
	}()
	select {
	case ok := <-hits:
		if !ok {
			t.Error("wrong lease visibility during disk stall")
		}
	case <-time.After(1500 * time.Millisecond):
		t.Error("unrelated DNS lookup blocked on expiry fsync")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
func TestCompactACopy(t *testing.T) {
	q := new(dns.Msg).SetQuestion("MiXeD.example.", dns.TypeA)
	r := cacheAnswer(q, 400)
	second := dns.Copy(r.Answer[0]).(*dns.A)
	second.Hdr.Ttl = 800
	second.A[15] = 1
	r.Answer = append(r.Answer, second)
	key := dnsCacheKey{name: "mixed.example.", qtype: dns.TypeA}
	e := buildDNSCacheEntry(key, r, time.Now())
	if e == nil || len(e.addresses) != 2 {
		t.Fatal("not compacted")
	}
	for i := 0; i < 2; i++ {
		q.Id++
		q.Question[0].Name = "Mixed.Example."
		got, err := e.read(q, 200*time.Second)
		if err != nil || got.Id != q.Id || got.Answer[0].Header().Ttl != 200 || got.Answer[1].Header().Ttl != 600 || got.Answer[1].(*dns.A).A.String() != "8.8.4.1" {
			t.Fatal(got, err)
		}
		got.Answer[1].(*dns.A).A[0] = 0
		got.Answer[0].Header().Ttl = 0
		if _, err := got.Pack(); err != nil {
			t.Fatal(err)
		}
	}
}
func BenchmarkHotA(b *testing.B) {
	c := newDNSCache(256)
	q := new(dns.Msg).SetQuestion("www.example.org.", dns.TypeA)
	fetch := func() (*dns.Msg, error) { return cacheAnswer(q, 300), nil }
	if _, err := c.resolve(q, false, fetch); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.resolve(q, false, fetch); err != nil {
			b.Fatal(err)
		}
	}
}
