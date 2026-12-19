package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/miekg/dns"
)

// parse.sh publishes "sha256sum < file" followed by the exact file contents.
// Keep requests independent of filesystem latency and pin one snapshot per reply.
type exclusionSnapshot struct {
	version string
	hosts   map[string]struct{}
}

type exclusionList struct {
	path     string
	mu       sync.Mutex
	snapshot atomic.Pointer[exclusionSnapshot]
}

func newExclusionList(path string) *exclusionList {
	return &exclusionList{path: path}
}

func (l *exclusionList) Refresh() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.Open(l.path)
	if err != nil {
		return err
	}
	defer f.Close()
	reader := bufio.NewReader(f)
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return err
	}
	fields := strings.Fields(string(line))
	if len(fields) == 0 || len(fields[0]) != 2*sha256.Size {
		return errors.New("invalid exclude-hosts snapshot header")
	}
	version := strings.ToLower(fields[0])
	if old := l.snapshot.Load(); old != nil && old.version == version {
		return nil
	}
	next := &exclusionSnapshot{version: version, hosts: make(map[string]struct{})}
	h := sha256.New()
	scanner := bufio.NewScanner(io.TeeReader(reader, h))
	for scanner.Scan() {
		if name := strings.TrimSpace(scanner.Text()); name != "" {
			next.hosts[dns.CanonicalName(name)] = struct{}{}
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != version {
		return errors.New("exclude-hosts snapshot checksum mismatch")
	}
	l.snapshot.Store(next)
	return nil
}

func (s *exclusionSnapshot) contains(name string) bool {
	name = dns.CanonicalName(name)
	// Split on DNS label boundaries, respecting escaped dots in wire labels.
	for offset, end := 0, false; !end; offset, end = dns.NextLabel(name, offset) {
		if _, ok := s.hosts[name[offset:]]; ok {
			return true
		}
	}
	return false
}

func (l *exclusionList) bypass(reply *dns.Msg) bool {
	if l == nil {
		return true
	}
	snapshot := l.snapshot.Load()
	if snapshot == nil || snapshot.contains(reply.Question[0].Name) {
		return true
	}
	for _, rr := range reply.Answer {
		if snapshot.contains(rr.Header().Name) {
			return true
		}
		if c, ok := rr.(*dns.CNAME); ok && snapshot.contains(c.Target) {
			return true
		}
	}
	return false
}
