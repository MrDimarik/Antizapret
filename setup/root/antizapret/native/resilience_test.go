package main

import (
	"net/netip"
	"testing"
	"time"
)

// Simulate a slow kernel transaction without slowing unrelated hot lookups.
type pausedBackend struct {
	*fakeKernel
	entered, release chan struct{}
}

func (b *pausedBackend) Apply(remove, add []Binding) error {
	close(b.entered)
	<-b.release
	return b.fakeKernel.Apply(remove, add)
}
func TestSlowNFTDoesNotBlockCache(t *testing.T) {
	p, k, _ := setupPool(t, "198.18.0.0/28")
	old := []route{{netip.MustParseAddr("1.1.1.1"), false}}
	fresh := []route{{netip.MustParseAddr("8.8.8.8"), false}}
	expected := requireBindings(t, p, old, time.Now())
	b := &pausedBackend{k, make(chan struct{}), make(chan struct{})}
	p.nft = b
	result := make(chan error, 1)
	go func() { result <- p.ensure(fresh, time.Now()) }()
	select {
	case <-b.entered:
	case <-time.After(5 * time.Second):
		close(b.release)
		t.Fatal("commit not started")
	}
	visible := make(chan bool, 1)
	go func() {
		v, cached := p.lookup(old, time.Now())
		_, early := p.lookup(fresh, time.Now())
		visible <- cached && v[0] == expected[0] && !early
	}()
	select {
	case ok := <-visible:
		close(b.release)
		if !ok {
			t.Error("uncommitted value visible or hot mapping lost")
		}
	case <-time.After(time.Second):
		close(b.release)
		t.Error("cached request stalled")
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if _, ok := p.lookup(fresh, time.Now()); !ok {
		t.Fatal("missing committed mapping")
	}
}

func TestImportWholePool(t *testing.T) {
	if testing.Short() {
		t.Skip("full /15 import")
	}
	k := &fakeKernel{rows: map[netip.Addr]Binding{}}
	for i := 1; i < 131071; i++ {
		f := netip.AddrFrom4([4]byte{198, 18 + byte(i>>16), byte(i >> 8), byte(i)})
		r := netip.AddrFrom4([4]byte{11, byte(i >> 16), byte(i >> 8), byte(i)})
		k.rows[f] = Binding{f, r, i%2 == 0}
	}
	p := reopen(t, t.TempDir()+"/full.db", "198.18.0.0/15", k)
	if used, free, dirty := p.status(); used != 131070 || free != 0 || dirty || k.writes != 0 {
		t.Fatal(used, free, dirty, k.writes)
	}
	clear(k.rows)
	if err := p.syncMaps(); err != nil || len(k.rows) != 131070 {
		t.Fatal(err, len(k.rows))
	}
	t.Logf("imported 131070 leases, recovered in %d bounded batches", k.writes)
}

func TestRejectAmbiguousImport(t *testing.T) {
	a := nftTestEntry("198.18.0.1", "1.1.1.1", false)
	b := nftTestEntry("198.18.0.2", "1.1.1.1", false)
	k := &fakeKernel{rows: map[netip.Addr]Binding{a.Fake: a, b.Fake: b}}
	db, err := openLedger(t.TempDir() + "/ambiguous.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.db.Close()
	prefix := netip.MustParsePrefix("198.18.0.0/15")
	if _, err := startPool(prefix, time.Hour, db, k); err == nil || k.writes != 0 || len(k.rows) != 2 {
		t.Fatal("ambiguous migration should preserve kernel state")
	}
	delete(k.rows, b.Fake)
	if _, err := startPool(prefix, time.Hour, db, k); err != nil || k.writes != 0 {
		t.Fatal("failed import left partial state", err)
	}
}
