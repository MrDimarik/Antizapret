package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const (
	asnFile       = "antizapret-asn-ranges.txt"
	exclusionFile = "antizapret-exclude-hosts.txt"
)

type action uint8

const (
	absent action = iota
	match
	passthru
	nodata
	static
	drop
	tcpOnly
)

// A generated zone typically contains both example.org and *.example.org.
// Store their two actions against a single suffix; keep rare local data separate.
type rulePair struct{ exact, wildcard action }
type zone struct {
	names   map[string]rulePair
	records map[string][]dns.RR
}

func (z *zone) add(name string, a action, rr dns.RR) {
	name = dns.CanonicalName(name)
	key := strings.TrimPrefix(name, "*.")
	p := z.names[key]
	if key == name {
		p.exact = a
	} else {
		p.wildcard = a
	}
	z.names[key] = p
	if a == static {
		if z.records == nil {
			z.records = make(map[string][]dns.RR)
		}
		z.records[name] = append(z.records[name], rr)
	}
}

func (z *zone) find(name string) (action, []dns.RR) {
	if a := z.names[name].exact; a != absent {
		return a, z.records[name]
	}
	for i, end := dns.NextLabel(name, 0); !end; i, end = dns.NextLabel(name, i) {
		if a := z.names[name[i:]].wildcard; a != absent {
			if a == static {
				return a, z.records["*."+name[i:]]
			}
			return a, nil
		}
	}
	a := z.names[""].wildcard
	return a, z.records["*."]
}

func loadZone(path string) (*zone, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	z := &zone{names: make(map[string]rulePair)}
	scanner := bufio.NewScanner(f)
	for n := 1; scanner.Scan(); n++ {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "$") {
			if strings.EqualFold(line, "$TTL 86400") {
				continue
			}
			return nil, fmt.Errorf("%s:%d: unsupported directive", path, n)
		}
		// Avoid running the full master-file parser for millions of generated records.
		if name, ok := strings.CutSuffix(line, " CNAME ."); ok && !strings.ContainsAny(name, " \t") {
			if _, valid := dns.IsDomainName(name); !valid || name == "" {
				return nil, fmt.Errorf("%s:%d: invalid owner", path, n)
			}
			z.add(name, match, nil)
			continue
		}
		parser := dns.NewZoneParser(strings.NewReader(line+"\n"), ".", path)
		parser.SetDefaultTTL(86400)
		rr, ok := parser.Next()
		if err := parser.Err(); err != nil || !ok || rr == nil || rr.Header().Class != dns.ClassINET {
			return nil, fmt.Errorf("%s:%d: invalid RPZ record: %v", path, n, err)
		}
		a := static
		if _, soa := rr.(*dns.SOA); soa && rr.Header().Name == "." {
			continue
		}
		if c, ok := rr.(*dns.CNAME); ok {
			switch dns.CanonicalName(c.Target) {
			case ".":
				a = match
			case "*.":
				a = nodata
			case "rpz-passthru.":
				a = passthru
			case "rpz-drop.":
				a = drop
			case "rpz-tcp-only.":
				a = tcpOnly
			}
		}
		z.add(rr.Header().Name, a, rr)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return z, nil
}

type dnsRules struct {
	deny, fullDeny, mappedDeny, direct, proxy *zone
	exclusions                                *exclusionList
	asn                                       *asnRanges
}
type policyStore struct {
	dir     string
	current atomic.Pointer[dnsRules]
	// Only the reload goroutine updates files. Readers pin current per query.
	files map[string]os.FileInfo
}

func unchanged(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func (s *policyStore) reload(force bool) error {
	// parse.sh holds an exclusive lock only during rename of a validated batch.
	lock, err := lockRules(s.dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	var next dnsRules
	if old := s.current.Load(); old != nil {
		next = *old
	}
	files := make(map[string]os.FileInfo, 7)
	changed := false
	for _, file := range []struct {
		name string
		zone **zone
	}{
		{"deny.rpz", &next.deny}, {"deny2.rpz", &next.fullDeny}, {"deny3.rpz", &next.mappedDeny},
		{"direct-hosts.rpz", &next.direct}, {"proxy.rpz", &next.proxy}, {exclusionFile, nil}, {asnFile, nil},
	} {
		path := filepath.Join(s.dir, file.name)
		stat, err := os.Stat(path)
		if err != nil {
			return err
		}
		files[file.name] = stat
		if !force && unchanged(stat, s.files[file.name]) {
			continue
		}
		changed = true
		switch file.name {
		case exclusionFile:
			next.exclusions = newExclusionList(path)
			err = next.exclusions.Refresh()
		case asnFile:
			next.asn, err = loadASN(path)
		default:
			*file.zone, err = loadZone(path)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", file.name, err)
		}
	}
	if !changed {
		return nil
	}
	for name, info := range files {
		st, err := os.Stat(filepath.Join(s.dir, name))
		if err != nil {
			return err
		}
		if !unchanged(info, st) {
			return errors.New("rules changed during load")
		}
	}
	s.current.Store(&next)
	s.files = files
	log.Printf("DNS rules loaded: %d proxy names, %d direct names, %d ASN ranges", len(next.proxy.names), len(next.direct.names), len(*next.asn))
	return nil
}

func (s *policyStore) watch(ctx context.Context, hup <-chan os.Signal, cache *dnsCache) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	var last string
	for {
		force := false
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-hup:
			force = true
		}
		if err := s.reload(force); err != nil {
			if last != err.Error() {
				last = err.Error()
				log.Printf("keeping previous DNS rules: %s", last)
			}
			continue
		}
		last = ""
		if force {
			cache.clear()
			log.Print("DNS cache cleared")
		}
	}
}
