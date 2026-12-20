//go:build linux && nft_integration

package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"testing"
	"time"
)

// TestNFTNetNS runs the test binary a second time in a fresh network namespace.
// No nft command is allowed until we have verified isolation from the parent.
// The kernel destroys this namespace, including the test table, on exit.
func TestNFTNetNS(t *testing.T) {
	const marker = "ANTIZAPRET_TEST_NETNS_PARENT"
	if parent := os.Getenv(marker); parent == "" {
		bin, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "unshare", "--net", "--", bin, "-test.run=^TestNFTNetNS$", "-test.v")
		cmd.Env = append(os.Environ(), marker+"="+strconv.Itoa(os.Getpid()))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated nft test failed (requires unshare and network namespace privileges): %v\n%s", err, out)
		}
		t.Logf("%s", out)
		return
	} else if parent != strconv.Itoa(os.Getppid()) {
		t.Fatal("refusing to run nft: unexpected parent process")
	}

	currentNS, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	parentNS, err := os.Stat(fmt.Sprintf("/proc/%d/ns/net", os.Getppid()))
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(parentNS, currentNS) {
		t.Fatal("refusing to run nft in the parent network namespace")
	}
	path, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	n := newNFTBackend(path, 3*time.Second)
	if _, err := n.run("create table ip antizapret\n", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	assertSnapshot := func(want ...Binding) {
		t.Helper()
		got, err := n.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(want) {
			t.Fatalf("wrong map size: got %v, want %v", got, want)
		}
		for _, row := range want {
			if !slices.Contains(got, row) {
				t.Fatalf("missing binding %v in %v", row, got)
			}
		}
	}
	assertSnapshot() // Creates both maps and checks the empty nft JSON form.
	a := nftTestEntry("198.18.0.1", "1.1.1.1", false)
	b := nftTestEntry("198.18.0.2", "8.8.8.8", true)
	if err := n.Apply(nil, []Binding{a, b}); err != nil {
		t.Fatal(err)
	}
	assertSnapshot(a, b)

	// A conflict in direct_mapping must roll back both changes in mapping.
	c := nftTestEntry("198.18.0.3", "9.9.9.9", false)
	conflict := nftTestEntry("198.18.0.2", "8.8.4.4", true)
	if err := n.Apply([]Binding{a}, []Binding{c, conflict}); err == nil {
		t.Fatal("conflicting create succeeded")
	}
	assertSnapshot(a, b)

	moved := a
	moved.Direct = true
	if err := n.Apply([]Binding{a}, []Binding{moved}); err != nil {
		t.Fatal(err)
	}
	assertSnapshot(moved, b)
	if err := n.Apply([]Binding{b}, []Binding{conflict}); err != nil {
		t.Fatal(err)
	}
	assertSnapshot(moved, conflict)
	if os.Getenv("AZ_TEST_CONNTRACK") != "1" {
		return
	}
	// The child namespace has no uplink. Create a local tracked flow to one
	// fake address, advance the sweep clock and simulate loss of kernel state.
	for _, args := range [][]string{{"link", "set", "lo", "up"}, {"address", "add", moved.Fake.String() + "/32", "dev", "lo"}} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip: %s %v", out, err)
		}
	}
	if _, err := n.run("add chain ip antizapret test_output { type filter hook output priority filter; policy accept; }\nadd rule ip antizapret test_output ct state new counter\n", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: moved.Fake.AsSlice()})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err = client.Write([]byte("test")); err != nil {
		t.Fatal(err)
	}
	prefix := netip.MustParsePrefix("198.18.0.0/15")
	active, err := readNetlinkActive(prefix)
	if err != nil || !active[moved.Fake] || active[conflict.Fake] {
		t.Fatal("unexpected active set", err, active)
	}
	dbPath := t.TempDir() + "/leases.db"
	open := func() *pool {
		db, err := openLedger(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.db.Close() })
		p, err := startPool(prefix, time.Hour, db, n)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := open()
	if count, err := p.sweep(time.Now().Add(2*time.Hour), active); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	assertSnapshot(moved)
	if err := p.db.db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := n.Apply([]Binding{moved}, nil); err != nil {
		t.Fatal(err)
	}
	assertSnapshot()
	open()
	assertSnapshot(moved)
	t.Log("active lease survived expiry and restart, inactive lease expired")
}
