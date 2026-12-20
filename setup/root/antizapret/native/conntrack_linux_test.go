package main

import (
	"encoding/binary"
	"net/netip"
	"os"
	"testing"
)

func TestCTDestination(t *testing.T) {
	attr := func(kind uint16, v []byte) []byte {
		b := make([]byte, 4+len(v))
		binary.NativeEndian.PutUint16(b, uint16(len(b)))
		binary.NativeEndian.PutUint16(b[2:], kind)
		copy(b[4:], v)
		return b
	}
	tuple := func(kind uint16, dst []byte) []byte {
		pair := append(attr(1, []byte{10, 29, 1, 1}), attr(2, dst)...)
		return attr(kind|0x8000, attr(0x8001, pair))
	}
	header := []byte{2, 0, 0, 0}
	row := append(header, tuple(2, []byte{8, 8, 8, 8})...)
	row = append(row, tuple(1, []byte{198, 18, 4, 5})...)
	if addr, err := originalDst(row); err != nil || addr.String() != "198.18.4.5" {
		t.Fatal(addr, err)
	}
	for n := 0; n < len(row); n++ {
		if _, err := originalDst(row[:n]); err == nil {
			t.Fatalf("accepted truncation at %d", n)
		}
	}
}
func TestLiveConntrack(t *testing.T) {
	if os.Getenv("AZ_TEST_CONNTRACK") != "1" {
		t.Skip("requires CAP_NET_ADMIN in test namespace")
	}
	active, err := readNetlinkActive(netip.MustParsePrefix("198.18.0.0/15"))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("active mapped destinations: %d", len(active))
	if want := os.Getenv("AZ_EXPECT_ACTIVE"); want != "" && !active[netip.MustParseAddr(want)] {
		t.Fatal("missing active mapping")
	}
}
