package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Simulate *atomic* nft batches, including losing the reply after commit.
type fakeKernel struct {
	rows                         map[netip.Addr]Binding
	failRead, failWrite, loseAck bool
	writes                       int
}

func (f *fakeKernel) Snapshot() ([]Binding, error) {
	if f.failRead {
		return nil, errors.New("read error")
	}
	rows := make([]Binding, 0, len(f.rows))
	for _, r := range f.rows {
		rows = append(rows, r)
	}
	return rows, nil
}
func (f *fakeKernel) Apply(remove, add []Binding) error {
	f.writes++
	if f.failWrite {
		return errors.New("write error")
	}
	if len(remove)+len(add) > batchSize {
		return errors.New("oversized batch")
	}
	for _, r := range remove {
		if f.rows[r.Fake] != r {
			return errors.New("not found")
		}
	}
	for _, r := range remove {
		delete(f.rows, r.Fake)
	}
	for _, r := range add {
		if _, ok := f.rows[r.Fake]; ok {
			return errors.New("duplicate")
		}
		f.rows[r.Fake] = r
	}
	if f.loseAck {
		return errors.New("ack lost")
	}
	return nil
}
func setupPool(t *testing.T, mask string) (*pool, *fakeKernel, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mappings.db")
	k := &fakeKernel{rows: map[netip.Addr]Binding{}}
	return reopen(t, path, mask, k), k, path
}
func reopen(t *testing.T, path, mask string, k *fakeKernel) *pool {
	t.Helper()
	db, err := openLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.db.Close() })
	p, err := startPool(netip.MustParsePrefix(mask), time.Hour, db, k)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func requireBindings(t *testing.T, p *pool, keys []route, now time.Time) []netip.Addr {
	t.Helper()
	if err := p.ensure(keys, now); err != nil {
		t.Fatal(err)
	}
	out, ok := p.lookup(keys, now)
	if !ok {
		t.Fatal("missing bindings")
	}
	return out
}
func TestRoutesAndNoEarlyReuse(t *testing.T) {
	p, k, _ := setupPool(t, "198.18.0.0/29")
	now := time.Now()
	ip := netip.MustParseAddr("8.8.8.8")
	keys := []route{{ip, false}, {ip, true}, {ip, false}}
	out := requireBindings(t, p, keys, now)
	if out[0] == out[1] || out[0] != out[2] || k.writes != 1 || len(k.rows) != 2 {
		t.Fatal(out)
	}
	if v := requireBindings(t, p, keys, now); !slices.Equal(v, out) || k.writes != 1 {
		t.Fatal("rewrote a hot entry")
	}
	p.lookup(keys[:1], now.Add(45*time.Minute))
	if n, err := p.sweep(now.Add(time.Hour), nil); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if _, ok := k.rows[out[0]]; !ok {
		t.Fatal("removed active entry")
	}
	if got := requireBindings(t, p, keys, now.Add(time.Hour)); got[1] == out[1] {
		t.Fatal("immediate reuse")
	}
	if n, free, _ := p.status(); n != 2 || free != 4 {
		t.Fatal(n, free)
	}
}
func TestFullPoolIsAtomic(t *testing.T) {
	p, k, _ := setupPool(t, "10.30.0.0/30")
	now := time.Now()
	a, b := netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1")
	requireBindings(t, p, []route{{a, false}}, now)
	if !errors.Is(p.ensure([]route{{a, true}, {b, false}}, now), errFull) || len(k.rows) != 1 {
		t.Fatal("partial write")
	}
	requireBindings(t, p, []route{{a, true}}, now)
	if len(k.rows) != 2 {
		t.Fatal("last slot lost")
	}
	if err := p.ensure([]route{{netip.MustParseAddr("10.30.0.2"), false}}, now); err == nil {
		t.Fatal("recursive mapping")
	}
}
func TestRestartAndRepair(t *testing.T) {
	const mask = "198.18.0.0/15"
	path := filepath.Join(t.TempDir(), "state")
	r := nftTestEntry("198.19.10.11", "8.8.8.8", true)
	k := &fakeKernel{rows: map[netip.Addr]Binding{r.Fake: r}}
	p := reopen(t, path, mask, k)
	keys := []route{{r.Real, true}, {r.Real, false}}
	got := requireBindings(t, p, keys, time.Now())
	if got[0] != r.Fake {
		t.Fatal("lost legacy map")
	}
	p.db.db.Close()
	clear(k.rows)
	p = reopen(t, path, mask, k)
	if recovered := requireBindings(t, p, keys, time.Now()); !slices.Equal(got, recovered) || len(k.rows) != 2 {
		t.Fatal(recovered)
	}
	k.rows[r.Fake] = Binding{r.Fake, netip.MustParseAddr("1.1.1.1"), false}
	k.failRead = true
	writes := k.writes
	if err := p.syncMaps(); err == nil || k.writes != writes {
		t.Fatal("mutated maps on failed read")
	}
	k.failRead = false
	if err := p.syncMaps(); err != nil || k.rows[r.Fake] != r {
		t.Fatal(err, k.rows)
	}
	if _, err := startPool(netip.MustParsePrefix("10.30.0.0/15"), time.Hour, p.db, k); err == nil {
		t.Fatal("lost prefix guard")
	}
}
func TestFailedCommits(t *testing.T) {
	p, k, path := setupPool(t, "198.18.0.0/28")
	keys := []route{{netip.MustParseAddr("8.8.8.8"), false}}
	now := time.Now()
	k.failWrite = true
	if err := p.ensure(keys, now); err == nil {
		t.Fatal("ignored error")
	}
	if _, ok := p.lookup(keys, now); ok {
		t.Fatal("published absent address")
	}
	k.failWrite = false
	if err := p.syncMaps(); err != nil || len(k.rows) != 1 {
		t.Fatal(err)
	}
	k.loseAck = true
	keys = append(keys, route{keys[0].real, true})
	if err := p.ensure(keys, now); err == nil {
		t.Fatal("missed ambiguous apply")
	}
	k.loseAck = false
	writes := k.writes
	if err := p.syncMaps(); err != nil || k.writes != writes || len(k.rows) != 2 {
		t.Fatal("not idempotent", err)
	}
	p.lookup(keys[:1], now.Add(30*time.Minute))
	k.failWrite = true
	if _, err := p.sweep(now.Add(time.Hour), nil); err == nil || len(k.rows) != 2 {
		t.Fatal("flushed on failed expiry")
	}
	p.db.db.Close()
	k.failWrite = false
	p = reopen(t, path, "198.18.0.0/28", k)
	if _, ok := p.lookup(keys[:1], time.Now()); !ok || len(k.rows) != 1 {
		t.Fatal("repair on restart failed")
	}
	p.db.db.Close()
	if err := p.ensure(keys, time.Now()); err == nil || len(k.rows) != 1 {
		t.Fatal("kernel updated on disk failure")
	}
}
func TestConcurrentRequests(t *testing.T) {
	p, k, _ := setupPool(t, "198.18.0.0/22")
	a := newAllocator(p)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); a.run(ctx) }()
	defer func() { cancel(); <-done }()
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 400; j++ {
				ip := netip.AddrFrom4([4]byte{8, 8, 4, byte((j + i) % 64)})
				v, err := a.allocate([]netip.Addr{ip, ip}, i%2 == 0)
				if err != nil || len(v) != 2 || v[0] != v[1] {
					t.Errorf("inconsistent duplicate: %v %v", v, err)
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 30; i++ {
			if err := p.syncMaps(); err != nil {
				t.Error(err)
			}
			if _, err := p.sweep(time.Now(), nil); err != nil {
				t.Error(err)
			}
		}
	}()
	wg.Wait()
	if len(k.rows) != 128 {
		t.Fatal(len(k.rows))
	}
	t.Logf("25600 lookups, 128 unique bindings, %d nft batches", k.writes)
}
func TestMonthOfChurn(t *testing.T) {
	if testing.Short() {
		t.Skip("churn")
	}
	p, k, _ := setupPool(t, "198.18.0.0/22")
	now := time.Now()
	hot := []route{{netip.MustParseAddr("1.1.1.1"), true}}
	initial := requireBindings(t, p, hot, now)
	for i := 0; i < 30*24*2; i++ {
		now = now.Add(30 * time.Minute)
		if _, err := p.sweep(now, nil); err != nil {
			t.Fatal(err)
		}
		if current, ok := p.lookup(hot, now); !ok || initial[0] != current[0] {
			t.Fatalf("hot route changed on tick %d", i)
		}
		keys := make([]route, 200)
		for j := range keys {
			keys[j] = route{netip.AddrFrom4([4]byte{11, byte(i >> 8), byte(i), byte(j)}), j%2 == 0}
		}
		requireBindings(t, p, keys, now)
		if i%48 == 47 {
			clear(k.rows)
			if err := p.syncMaps(); err != nil {
				t.Fatal(err)
			}
		}
		if n, free, dirty := p.status(); dirty || n > 401 || n+free != 1022 || n != len(k.rows) || p.recent.Len() != n {
			t.Fatalf("tick %d, count=%d free=%d", i, n, free)
		}
	}
	t.Log("30 simulated days, 288000 transient mappings, 30 kernel map losses")
}
func TestConntrack(t *testing.T) {
	p, _, _ := setupPool(t, "198.18.0.0/29")
	now := time.Now()
	ips := requireBindings(t, p, []route{{netip.MustParseAddr("1.1.1.1"), false}, {netip.MustParseAddr("8.8.8.8"), false}}, now)
	active, err := activeDestinations(strings.NewReader(fmt.Sprintf("ipv4 tcp src=10.29.0.1 dst=%s sport=42 src=1.1.1.1 dst=%s\n", ips[0], ips[1])), p.prefix)
	if err != nil || len(active) != 1 || !active[ips[0]] {
		t.Fatal(active, err)
	}
	if n, err := p.sweep(now.Add(2*time.Hour), active); err != nil || n != 1 {
		t.Fatal(n, err)
	}
}
func TestASNProtocol(t *testing.T) {
	for _, valid := range []bool{true, false} {
		client, server := net.Pipe()
		go handleASN(server, func(ips []netip.Addr, direct bool) ([]netip.Addr, error) {
			if len(ips) != 1 || ips[0].String() != "8.8.8.8" || direct {
				return nil, errors.New("invalid request")
			}
			return []netip.Addr{netip.MustParseAddr("198.18.0.9")}, nil
		})
		client.SetDeadline(time.Now().Add(2 * time.Second))
		first := byte(8)
		if !valid {
			first = 10
		}
		client.Write([]byte{0})
		client.Write([]byte{1, first, 8, 8, 8})
		reply, err := io.ReadAll(client)
		client.Close()
		if err != nil || valid != slices.Equal(reply, []byte{198, 18, 0, 9}) || (!valid && len(reply) != 0) {
			t.Fatal(reply, err)
		}
	}
}
