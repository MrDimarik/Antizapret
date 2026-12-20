package main

import (
	"container/list"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
)

const batchSize = 256

var (
	errBusy = errors.New("mapping queue full or timed out")
	errSync = errors.New("nft mapping repair pending")
	errFull = errors.New("no expired or free fake IPv4 addresses")
)

type mapBackend interface {
	Snapshot() ([]Binding, error)
	Apply(remove, add []Binding) error
}
type route struct {
	real   netip.Addr
	direct bool
}
type lease struct {
	Binding
	used     time.Time
	retiring bool
}
type pool struct {
	// writer serializes DB/nft transactions and snapshots. Cached DNS replies
	// take only mu, including during a slow periodic nft listing.
	writer      sync.Mutex
	mu          sync.Mutex
	db          *ledger
	nft         mapBackend
	prefix      netip.Prefix
	expire      time.Duration
	byRoute     map[route]*list.Element
	byFake      map[netip.Addr]Binding
	recent      list.List
	free        []netip.Addr
	head, count int
	dirty       bool
}

func broadcast(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(b[:])|((1<<(32-p.Bits()))-1))
	return netip.AddrFrom4(b)
}
func startPool(prefix netip.Prefix, expire time.Duration, db *ledger, backend mapBackend) (*pool, error) {
	if !prefix.Addr().Is4() || prefix != prefix.Masked() || prefix.Bits() < 15 || prefix.Bits() > 30 || expire <= 0 {
		return nil, errors.New("require aligned IPv4 /15 through /30 and positive expiry")
	}
	rows, err := backend.Snapshot()
	if err != nil {
		return nil, err
	}
	wanted, err := db.load(prefix, rows)
	if err != nil {
		return nil, err
	}
	size := (1 << (32 - prefix.Bits())) - 2
	p := &pool{
		prefix: prefix, expire: expire, db: db, nft: backend,
		byRoute: make(map[route]*list.Element, len(wanted)),
		byFake:  make(map[netip.Addr]Binding, len(wanted)),
		free:    make([]netip.Addr, size),
	}
	// Give restored records a full lease. No disk writes on hot hits and
	// no wall-clock based early expiry after NTP adjustments or restarts.
	now := time.Now()
	for _, r := range wanted {
		p.insert(r, now)
	}
	last := broadcast(prefix)
	for ip := prefix.Addr().Next(); ip != last; ip = ip.Next() {
		if _, ok := p.byFake[ip]; !ok {
			p.release(ip)
		}
	}
	if err := p.repair(rows); err != nil {
		return nil, err
	}
	return p, nil
}
func (p *pool) insert(b Binding, now time.Time) {
	p.byRoute[route{b.Real, b.Direct}] = p.recent.PushBack(&lease{Binding: b, used: now})
	p.byFake[b.Fake] = b
}

// The FIFO keeps a freed IP behind every unused IP, so a client with
// stale clients get as much grace as the remaining pool permits.
func (p *pool) release(a netip.Addr) {
	p.free[(p.head+p.count)%len(p.free)] = a
	p.count++
}
func (p *pool) lookup(keys []route, now time.Time) ([]netip.Addr, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dirty {
		return nil, false
	}
	out := make([]netip.Addr, len(keys))
	for i, k := range keys {
		e := p.byRoute[k]
		if e == nil {
			return nil, false
		}
		l := e.Value.(*lease)
		if l.retiring {
			return nil, false
		}
		out[i] = l.Fake
		if now.After(l.used) {
			l.used = now
		}
		p.recent.MoveToBack(e)
	}
	return out, true
}

// commit is called with writer and mu held. On uncertain nft completion
// we retain the durable intent, and do not publish or reuse until verified.
func (p *pool) commit(remove, add []Binding, now time.Time) error {
	if len(remove)+len(add) == 0 {
		return nil
	}
	// During slow I/O, hot reads of unrelated, already committed routes
	// must keep working. New routes are invisible until Apply returns.
	// Readers may not renew a lease selected for deletion, but a delayed
	// fsync must not serialize hits on every other address. writer remains
	// locked, so the selected lease objects cannot disappear under us.
	for _, r := range remove {
		p.byRoute[route{r.Real, r.Direct}].Value.(*lease).retiring = true
	}
	p.mu.Unlock()
	err := p.db.change(remove, add)
	p.mu.Lock()
	if err != nil {
		for _, r := range remove {
			p.byRoute[route{r.Real, r.Direct}].Value.(*lease).retiring = false
		}
		return fmt.Errorf("persist mapping: %w", err)
	}
	for _, r := range remove {
		k := route{r.Real, r.Direct}
		p.recent.Remove(p.byRoute[k])
		delete(p.byRoute, k)
		delete(p.byFake, r.Fake)
		p.release(r.Fake)
	}
	p.mu.Unlock()
	err = p.nft.Apply(remove, add)
	p.mu.Lock()
	for _, r := range add {
		p.head = (p.head + 1) % len(p.free)
		p.count--
		p.insert(r, now)
	}
	if err != nil {
		p.dirty = true
		return fmt.Errorf("commit nft batch: %w", err)
	}
	return nil
}

func (p *pool) ensure(keys []route, now time.Time) error {
	p.writer.Lock()
	defer p.writer.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dirty {
		return errSync
	}
	if len(keys) > batchSize {
		return errors.New("mapping batch too large")
	}
	seen := make(map[route]bool, len(keys))
	var add []Binding
	for _, k := range keys {
		if !k.real.Is4() || p.prefix.Contains(k.real) || (k.direct && !isPublic(k.real)) {
			return errors.New("invalid mapping destination")
		}
		if seen[k] || p.byRoute[k] != nil {
			continue
		}
		seen[k] = true
		if len(add) >= p.count {
			return errFull
		}
		add = append(add, Binding{p.free[(p.head+len(add))%len(p.free)], k.real, k.direct})
	}
	return p.commit(nil, add, now)
}

// Each pass is bounded even when thousands of entries expire at once.
// Existing conntrack sessions can keep their addresses warm without DNS.
func (p *pool) sweep(now time.Time, active map[netip.Addr]bool) (int, error) {
	p.writer.Lock()
	defer p.writer.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dirty {
		return 0, errSync
	}
	var remove []Binding
	for e, n := p.recent.Front(), 0; e != nil && n < batchSize; n++ {
		l := e.Value.(*lease)
		if now.Sub(l.used) < p.expire {
			break
		}
		next := e.Next()
		if active[l.Fake] {
			l.used = now
			p.recent.MoveToBack(e)
		} else {
			remove = append(remove, l.Binding)
		}
		e = next
	}
	return len(remove), p.commit(remove, nil, now)
}

func (p *pool) syncMaps() error {
	p.writer.Lock()
	defer p.writer.Unlock()
	rows, err := p.nft.Snapshot()
	if err != nil {
		return err
	}
	return p.repair(rows)
}

// Only this process owns the two dedicated maps after first import.
// Compare both directions. Never flush a map to recover one bad entry.
func (p *pool) repair(rows []Binding) error {
	live := make(map[Binding]bool, len(rows))
	var remove, add []Binding
	for _, r := range rows {
		if !r.Fake.Is4() || !r.Real.Is4() || live[r] {
			return errors.New("malformed nft snapshot")
		}
		live[r] = true
		if p.byFake[r.Fake] != r {
			remove = append(remove, r)
		}
	}
	for _, r := range p.byFake {
		if !live[r] {
			add = append(add, r)
		}
	}
	p.mu.Lock()
	p.dirty = len(remove)+len(add) != 0
	p.mu.Unlock()
	for len(remove)+len(add) > 0 {
		n := min(batchSize, len(remove))
		m := min(batchSize-n, len(add))
		if err := p.nft.Apply(remove[:n], add[:m]); err != nil {
			return fmt.Errorf("repair nft maps: %w", err)
		}
		remove = remove[n:]
		add = add[m:]
	}
	p.mu.Lock()
	p.dirty = false
	p.mu.Unlock()
	return nil
}
func (p *pool) status() (int, int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.byFake), p.count, p.dirty
}
