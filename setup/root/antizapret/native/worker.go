package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"strings"
	"time"
)

// Cold DNS misses and ASN requests share a bounded queue. Grouping by
// address instead of query saves both nft process spawns and disk syncs.
type job struct {
	keys   []route
	result chan error
	until  time.Time
}
type allocator struct {
	p     *pool
	queue chan job
}

func newAllocator(p *pool) *allocator { return &allocator{p, make(chan job, 512)} }

func (a *allocator) allocate(ips []netip.Addr, direct bool) ([]netip.Addr, error) {
	if len(ips) == 0 || len(ips) > batchSize {
		return nil, errors.New("invalid mapping request size")
	}
	keys := make([]route, len(ips))
	for i, ip := range ips {
		if !ip.Is4() || a.p.prefix.Contains(ip) || (direct && !isPublic(ip)) {
			return nil, errors.New("invalid mapping address")
		}
		keys[i] = route{ip, direct}
	}
	if out, ok := a.p.lookup(keys, time.Now()); ok {
		return out, nil
	}
	j := job{keys, make(chan error, 1), time.Now().Add(850 * time.Millisecond)}
	select {
	case a.queue <- j:
	default:
		return nil, errBusy
	}
	timer := time.NewTimer(time.Until(j.until))
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil, errBusy
	case err := <-j.result:
		if err != nil {
			return nil, err
		}
		if out, ok := a.p.lookup(keys, time.Now()); ok {
			return out, nil
		}
		return nil, errSync
	}
}

func (a *allocator) run(ctx context.Context) {
	var carry *job
	for {
		var first job
		if carry != nil {
			first = *carry
			carry = nil
		} else {
			select {
			case <-ctx.Done():
				return
			case first = <-a.queue:
			}
		}
		if time.Now().After(first.until) {
			first.result <- errBusy
			continue
		}
		group := []job{first}
		keys := append([]route(nil), first.keys...)
		timer := time.NewTimer(time.Millisecond)
	collect:
		for len(keys) < batchSize {
			select {
			case <-timer.C:
				break collect
			case j := <-a.queue:
				if time.Now().After(j.until) {
					j.result <- errBusy
					continue
				}
				if len(keys)+len(j.keys) > batchSize {
					carry = &j
					break collect
				}
				group = append(group, j)
				keys = append(keys, j.keys...)
			}
		}
		timer.Stop()
		if ctx.Err() != nil {
			return
		}
		err := a.p.ensure(keys, time.Now())
		if errors.Is(err, errFull) && len(group) > 1 {
			// A large RRset must not starve smaller requests near capacity.
			for _, j := range group {
				j.result <- a.p.ensure(j.keys, time.Now())
			}
		} else {
			for _, j := range group {
				j.result <- err
			}
		}
		if err != nil && !errors.Is(err, errSync) && !errors.Is(err, errFull) {
			log.Printf("allocation: %v", err)
		}
	}
}

// Only the first dst= is the original fake destination before DNAT.
func activeDestinations(r io.Reader, prefix netip.Prefix) (map[netip.Addr]bool, error) {
	found := make(map[netip.Addr]bool)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		_, tail, ok := strings.Cut(sc.Text(), " dst=")
		if !ok {
			continue
		}
		text, _, _ := strings.Cut(tail, " ")
		if ip, err := netip.ParseAddr(text); err == nil && prefix.Contains(ip) {
			found[ip] = true
		}
	}
	return found, sc.Err()
}
func readActive(prefix netip.Prefix) (map[netip.Addr]bool, error) {
	f, err := os.Open("/proc/net/nf_conntrack")
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return activeDestinations(f, prefix)
}

func (p *pool) maintain(ctx context.Context, interval time.Duration) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	next := time.Now().Add(interval)
	lastStats := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := time.Now()
		used, free, dirty := p.status()
		if dirty || !now.Before(next) {
			if err := p.syncMaps(); err != nil {
				log.Printf("mapping check failed (no flush): %v", err)
				next = now.Add(4 * time.Second)
				continue
			}
			if dirty {
				log.Print("mapping state recovered")
			}
			next = time.Now().Add(interval)
		}
		if now.Sub(lastStats) >= 5*time.Minute {
			log.Printf("mapping status: used=%d free=%d queued-for-repair=%v", used, free, dirty)
			lastStats = now
		}
		p.mu.Lock()
		oldest := p.recent.Front()
		due := oldest != nil && now.Sub(oldest.Value.(*lease).used) >= p.expire
		p.mu.Unlock()
		if !due {
			continue
		}
		active, err := readActive(p.prefix)
		if err != nil {
			log.Printf("skip expiry: %v", err)
			continue
		}
		for i := 0; i < 8 && ctx.Err() == nil; i++ {
			count, err := p.sweep(time.Now(), active)
			if err != nil {
				log.Printf("expire: %v", err)
				break
			}
			if count < batchSize {
				break
			}
		}
	}
}

func refreshLoop(ctx context.Context, l *exclusionList) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var last string
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if err := l.Refresh(); err != nil {
			if s := fmt.Sprint(err); s != last {
				log.Printf("keeping previous exclusions: %s", s)
				last = s
			}
		} else if last != "" {
			log.Print("exclusion list recovered")
			last = ""
		}
	}
}
