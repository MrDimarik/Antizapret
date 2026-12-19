package main

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func cacheAnswer(q *dns.Msg, ttl uint32) *dns.Msg {
	r := new(dns.Msg).SetReply(q)
	r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.IPv4(8, 8, 4, 4)}}
	return r
}

func TestDNSCacheLifetimeAndIsolation(t *testing.T) {
	c := newDNSCache(4)
	now := time.Now()
	c.now = func() time.Time { return now }
	q := new(dns.Msg).SetQuestion("MiXeD.test.", dns.TypeA)
	fetches := 0
	get := func(local bool) *dns.Msg {
		t.Helper()
		r, err := c.resolve(q, local, func() (*dns.Msg, error) {
			fetches++
			r := cacheAnswer(q, 10)
			r.Extra = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "ns.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 90000}, A: net.IPv4(1, 1, 1, 1)}}
			return r, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	first := get(false)
	if first.Answer[0].Header().Ttl != 300 || first.Extra[0].Header().Ttl != 86400 {
		t.Fatal("TTL bounds")
	}
	first.Answer[0].(*dns.A).A[0] = 198
	first.Answer[0].Header().Ttl = 1
	q.Id++
	q.Question[0].Name = "mixed.tEst."
	now = now.Add(299 * time.Second)
	got := get(false)
	if fetches != 1 || got.Id != q.Id || got.Question[0] != q.Question[0] ||
		got.Answer[0].(*dns.A).A.String() != "8.8.4.4" || got.Answer[0].Header().Ttl != 1 || got.Extra[0].Header().Ttl != 86101 {
		t.Fatalf("incorrect cached copy: %v", got)
	}
	get(true)
	if fetches != 2 {
		t.Fatal("AdGuard source views shared a cache entry")
	}
	now = now.Add(time.Second)
	if get(false).Answer[0].Header().Ttl != 300 || fetches != 3 {
		t.Fatal("expired entry reused")
	}
	q.CheckingDisabled = true
	get(false)
	if fetches != 4 {
		t.Fatal("checking mode was ignored")
	}
}

func TestDNSCacheNegativeAnswers(t *testing.T) {
	for _, code := range []int{dns.RcodeNameError, dns.RcodeSuccess} {
		c := newDNSCache(2)
		now := time.Now()
		c.now = func() time.Time { return now }
		q := new(dns.Msg).SetQuestion("no.test.", dns.TypeA)
		calls := 0
		fetch := func() (*dns.Msg, error) {
			calls++
			r := new(dns.Msg).SetRcode(q, code)
			r.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "test.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600}, Ns: "ns.test.", Mbox: "root.test.", Minttl: 600}}
			return r, nil
		}
		for _, expected := range []uint32{600, 300, 600} {
			r, err := c.resolve(q, false, fetch)
			if err != nil || r.Rcode != code || r.Ns[0].Header().Ttl != expected {
				t.Fatalf("negative TTL %d: %v %v", expected, r, err)
			}
			now = now.Add(300 * time.Second)
		}
		if calls != 2 {
			t.Fatalf("negative cache fetches: %d", calls)
		}
	}
}

func TestDNSCacheRejectUnsafeAnswers(t *testing.T) {
	for label, modify := range map[string]func(*dns.Msg, *dns.Msg){
		"SERVFAIL":              func(_, r *dns.Msg) { r.Rcode = dns.RcodeServerFailure },
		"TC":                    func(_, r *dns.Msg) { r.Truncated = true },
		"mismatch":              func(_, r *dns.Msg) { r.Question[0].Name = "other.test." },
		"negative without SOA":  func(_, r *dns.Msg) { r.Answer = nil },
		"unsolicited EDNS":      func(_, r *dns.Msg) { r.SetEdns0(1232, true) },
		"request EDNS":          func(q, _ *dns.Msg) { q.SetEdns0(1232, true) },
		"missing answer record": func(_, r *dns.Msg) { r.Answer[0] = nil },
		"not a response":        func(_, r *dns.Msg) { r.Response = false },
	} {
		t.Run(label, func(t *testing.T) {
			c := newDNSCache(8)
			q := new(dns.Msg).SetQuestion("bad.test.", dns.TypeA)
			r := cacheAnswer(q, 300)
			modify(q, r)
			for i := 0; i < 2; i++ {
				_, _ = c.resolve(q, false, func() (*dns.Msg, error) { return r, nil })
			}
			if len(c.index) != 0 || len(c.pending) != 0 {
				t.Fatal("invalid reply retained")
			}
		})
	}
}

func TestDNSCacheBoundedLRU(t *testing.T) {
	c := newDNSCache(2)
	calls := map[string]int{}
	load := func(label string) {
		t.Helper()
		q := new(dns.Msg).SetQuestion(label+".test.", dns.TypeA)
		if _, err := c.resolve(q, false, func() (*dns.Msg, error) { calls[label]++; return cacheAnswer(q, 500), nil }); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []string{"a", "b", "a", "c", "a", "b"} {
		load(s)
	}
	if calls["a"] != 1 || calls["b"] != 2 || calls["c"] != 1 {
		t.Fatalf("LRU order: %v", calls)
	}
	c.maxBytes = c.used / 2
	c.clear()
	for i := 0; i < 100; i++ {
		load(fmt.Sprintf("%d", i%10))
		if c.used > c.maxBytes || len(c.index) != 1 || c.lru.Len() != 1 {
			t.Fatal("memory bound incorrect")
		}
	}
	c.clear()
	c.maxBytes = 1
	load("oversized")
	if c.used != 0 || len(c.index) != 0 {
		t.Fatal("oversized entry cached")
	}
}

func TestDNSCacheClearDuringFetch(t *testing.T) {
	c := newDNSCache(4)
	q := new(dns.Msg).SetQuestion("reload.test.", dns.TypeA)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		_, _ = c.resolve(q, false, func() (*dns.Msg, error) {
			close(entered)
			<-release
			return cacheAnswer(q, 300), nil
		})
	}()
	<-entered
	c.clear()
	_, err := c.resolve(q, false, func() (*dns.Msg, error) { return cacheAnswer(q, 900), nil })
	close(release)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.resolve(q, false, func() (*dns.Msg, error) { return nil, errors.New("fresh entry lost") })
	if err != nil || got.Answer[0].Header().Ttl < 800 {
		t.Fatal("pre-clear fetch replaced fresh value")
	}
}

func TestDNSCacheConcurrentMiss(t *testing.T) {
	c := newDNSCache(8)
	var calls atomic.Int32
	release := make(chan struct{})
	var wg, started sync.WaitGroup
	const clients = 64
	started.Add(clients)
	wg.Add(clients)
	for i := 0; i < clients; i++ {
		go func() {
			defer wg.Done()
			q := new(dns.Msg).SetQuestion("same.test.", dns.TypeA)
			q.Id = uint16(i)
			started.Done()
			r, err := c.resolve(q, true, func() (*dns.Msg, error) {
				calls.Add(1)
				<-release
				return cacheAnswer(q, 300), nil
			})
			if err != nil || r.Id != q.Id || r.Answer[0].(*dns.A).A[0] != 8 {
				t.Errorf("wrong result: %v", err)
				return
			}
			r.Answer[0].(*dns.A).A[0] = 198
		}()
	}
	started.Wait()
	close(release)
	wg.Wait()
	if calls.Load() != 1 {
		t.Errorf("fetched %d times", calls.Load())
	}
}
