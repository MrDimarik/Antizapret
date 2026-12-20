package main

import (
	"container/list"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Only raw upstream answers are retained. The immutable entry never
// contains the proxy's synthetic IPs, and each user gets its own mutable RRs.
type dnsCacheKey struct {
	name              string
	qtype             uint16
	local, rd, cd, ad bool
}

type cachedA struct {
	ip  [4]byte
	ttl uint32
}

type dnsCacheEntry struct {
	header    dns.MsgHdr
	addresses []cachedA
	key       dnsCacheKey
	wire      []byte
	stored    time.Time
	lifetime  time.Duration
}

func (e *dnsCacheEntry) cost() int {
	// Charge the retained allocation, key and an allowance for index and LRU
	// metadata. A separate count limit also bounds small answers.
	return cap(e.wire) + cap(e.addresses)*8 + len(e.key.name) + 384
}

type dnsFlight struct {
	done     chan struct{}
	entry    *dnsCacheEntry
	err      error
	servfail bool
}

type dnsCache struct {
	mu                         sync.Mutex
	index                      map[dnsCacheKey]*list.Element
	lru                        list.List
	pending                    map[dnsCacheKey]*dnsFlight
	used, maxBytes, maxEntries int
	now                        func() time.Time
}

func newDNSCache(maxEntries int) *dnsCache {
	c := &dnsCache{maxEntries: maxEntries, maxBytes: 64 << 20, now: time.Now}
	c.clear()
	return c
}

func (c *dnsCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.index = make(map[dnsCacheKey]*list.Element)
	c.lru.Init()
	c.used = 0
	// Existing callers may finish their own request. Subsequent callers cannot
	// join it and its result cannot repopulate the new cache.
	c.pending = make(map[dnsCacheKey]*dnsFlight)
}

func (c *dnsCache) remove(el *list.Element) {
	e := c.lru.Remove(el).(*dnsCacheEntry)
	delete(c.index, e.key)
	c.used -= e.cost()
}

func (c *dnsCache) store(e *dnsCacheEntry) {
	if e.cost() > c.maxBytes {
		return
	}
	for c.lru.Len() >= c.maxEntries || c.used+e.cost() > c.maxBytes {
		c.remove(c.lru.Back())
	}
	c.index[e.key] = c.lru.PushFront(e)
	c.used += e.cost()
}

func (c *dnsCache) resolve(q *dns.Msg, local bool, fetch func() (*dns.Msg, error)) (*dns.Msg, error) {
	// The caller normally strips EDNS before this point. Never cache or
	// coalesce requests carrying client-specific data (ECS, cookies, TSIG).
	if c == nil || c.maxEntries <= 0 || q.Opcode != dns.OpcodeQuery || q.Response || q.Truncated ||
		len(q.Question) != 1 || q.Question[0].Qclass != dns.ClassINET ||
		len(q.Answer)+len(q.Ns)+len(q.Extra) != 0 {
		return fetch()
	}
	question := q.Question[0]
	switch question.Qtype {
	case dns.TypeANY, dns.TypeAXFR, dns.TypeIXFR, dns.TypeTKEY, dns.TypeTSIG:
		return fetch()
	}
	key := dnsCacheKey{name: dns.CanonicalName(question.Name), qtype: question.Qtype,
		local: local, rd: q.RecursionDesired, cd: q.CheckingDisabled, ad: q.AuthenticatedData}
	c.mu.Lock()
	if el := c.index[key]; el != nil {
		e := el.Value.(*dnsCacheEntry)
		age := c.now().Sub(e.stored)
		if age >= 0 && age < e.lifetime {
			c.lru.MoveToFront(el)
			c.mu.Unlock()
			return e.read(q, age)
		}
		c.remove(el)
	}
	if f := c.pending[key]; f != nil {
		c.mu.Unlock()
		<-f.done
		if f.err != nil {
			return nil, f.err
		}
		if f.servfail {
			return new(dns.Msg).SetRcode(q, dns.RcodeServerFailure), nil
		}
		if f.entry != nil {
			age := c.now().Sub(f.entry.stored)
			if age >= 0 && age < f.entry.lifetime {
				return f.entry.read(q, age)
			}
		}
		// An uncacheable reply may carry client-specific data.
		return fetch()
	}
	f := &dnsFlight{done: make(chan struct{})}
	c.pending[key] = f
	c.mu.Unlock()

	reply, err := fetch()
	if err == nil {
		if reply == nil {
			err = errors.New("missing DNS response")
		} else {
			f.servfail = reply.Rcode == dns.RcodeServerFailure
			f.entry = buildDNSCacheEntry(key, reply, c.now())
		}
	}
	f.err = err
	c.mu.Lock()
	if c.pending[key] == f {
		delete(c.pending, key)
		if f.entry != nil {
			c.store(f.entry)
		}
	}
	close(f.done)
	c.mu.Unlock()
	if f.entry != nil {
		return f.entry.read(q, 0)
	}
	return reply, err
}

// Match the existing resolver's floor and ceiling across all views.
func dnsCacheTTL(rr dns.RR, authority bool) uint32 {
	ttl := rr.Header().Ttl
	if soa, ok := rr.(*dns.SOA); ok && authority {
		ttl = min(ttl, soa.Minttl)
	}
	return min(uint32(86400), max(uint32(300), ttl))
}

func buildDNSCacheEntry(key dnsCacheKey, r *dns.Msg, now time.Time) *dnsCacheEntry {
	if !r.Response || r.Truncated || r.Opcode != dns.OpcodeQuery || len(r.Question) != 1 ||
		(r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError) {
		return nil
	}
	q := r.Question[0]
	if q.Qtype != key.qtype || q.Qclass != dns.ClassINET || !strings.EqualFold(q.Name, key.name) {
		return nil
	}

	// Cache the complete reply until its first RRset expires. Negative replies
	// require SOA and use the smaller of SOA TTL and MINIMUM (RFC 2308).
	ttl := uint32(86400)
	positive, soa := false, false
	for i, section := range [][]dns.RR{r.Answer, r.Ns, r.Extra} {
		for _, rr := range section {
			if rr == nil || rr.Header().Class != dns.ClassINET {
				return nil
			}
			h := rr.Header()
			switch h.Rrtype {
			case dns.TypeOPT, dns.TypeTKEY, dns.TypeTSIG, dns.TypeSIG, dns.TypeRRSIG:
				return nil
			}
			if i == 0 && h.Rrtype == key.qtype {
				positive = true
			}
			if h.Rrtype == dns.TypeSOA && i == 1 {
				soa = true
			}
			ttl = min(ttl, dnsCacheTTL(rr, i == 1))
		}
	}
	if (!positive && !soa) || (r.Rcode == dns.RcodeNameError && positive) {
		return nil
	}
	// The common single-owner IPv4 case needs no wire unpack on hot hits.
	// Keep complex answers on the general path, including CNAME and SOA.
	if q.Qtype == dns.TypeA && len(r.Answer) > 0 && len(r.Answer) <= 64 && len(r.Ns)+len(r.Extra) == 0 {
		addresses := make([]cachedA, len(r.Answer))
		for i, rr := range r.Answer {
			a, ok := rr.(*dns.A)
			if !ok || !strings.EqualFold(a.Hdr.Name, q.Name) || a.A.To4() == nil {
				addresses = nil
				break
			}
			addresses[i] = cachedA{[4]byte(a.A.To4()), dnsCacheTTL(a, false)}
		}
		if addresses != nil {
			return &dnsCacheEntry{key: key, header: r.MsgHdr, addresses: addresses, stored: now, lifetime: time.Duration(ttl) * time.Second}
		}
	}
	// Uncompressed length also bounds unpacking allocations on subsequent hits.
	m := *r
	m.Compress = false
	if m.Len() > dns.MaxMsgSize {
		return nil
	}
	wire, err := m.Pack()
	if err != nil {
		return nil
	}
	return &dnsCacheEntry{key: key, wire: wire, stored: now, lifetime: time.Duration(ttl) * time.Second}
}

func (e *dnsCacheEntry) read(q *dns.Msg, age time.Duration) (*dns.Msg, error) {
	m := new(dns.Msg)
	if len(e.addresses) != 0 {
		m.MsgHdr = e.header
		m.Id = q.Id
		m.Question = []dns.Question{q.Question[0]}
		m.Answer = make([]dns.RR, len(e.addresses))
		// Copy addresses into one allocation privately owned by this reply.
		rows := make([]struct {
			a  dns.A
			ip [4]byte
		}, len(e.addresses))
		for i, item := range e.addresses {
			row := &rows[i]
			row.ip = item.ip
			row.a.Hdr = dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: item.ttl - uint32(age/time.Second), Rdlength: 4}
			row.a.A = row.ip[:]
			m.Answer[i] = &row.a
		}
		return m, nil
	}
	if err := m.Unpack(e.wire); err != nil {
		return nil, err
	}
	m.Id = q.Id
	m.Question[0] = q.Question[0]
	for i, section := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range section {
			rr.Header().Ttl = dnsCacheTTL(rr, i == 1) - uint32(age/time.Second)
		}
	}
	return m, nil
}
