package main

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

const nftTestTable = `{"nftables":[
	{"metainfo":{"json_schema_version":1}},
	{"table":{"family":"ip","name":"antizapret","handle":42}},
	{"map":{"family":"ip","table":"antizapret","name":"other","type":["ipv4_addr","inet_service"],"map":"verdict","elem":[["1.2.3.4",{"drop":null}]]}},
	{"map":{"family":"ip","table":"antizapret","name":"mapping","type":"ipv4_addr","map":"ipv4_addr","elem":[["198.18.0.1","1.1.1.1"],["198.18.0.2","1.1.1.1"]]}},
	{"map":{"family":"ip","table":"antizapret","name":"direct_mapping","type":"ipv4_addr","map":"ipv4_addr","elem":[["198.18.0.3","8.8.8.8"]]}}
]}`

func nftTestEntry(fake, real string, direct bool) Binding {
	return Binding{Fake: netip.MustParseAddr(fake), Real: netip.MustParseAddr(real), Direct: direct}
}

func TestNFTSnapshotPreservesAllEntries(t *testing.T) {
	n := nftBackend{run: func(stdin string, args ...string) ([]byte, error) {
		if stdin != "" || strings.Join(args, " ") != "-j list table ip antizapret" {
			t.Fatalf("unexpected command: %v %q", args, stdin)
		}
		return []byte(nftTestTable), nil
	}}
	rows, err := n.Snapshot()
	want := []Binding{
		nftTestEntry("198.18.0.1", "1.1.1.1", false),
		nftTestEntry("198.18.0.2", "1.1.1.1", false),
		nftTestEntry("198.18.0.3", "8.8.8.8", true),
	}
	if err != nil || !slices.Equal(rows, want) {
		t.Fatalf("Snapshot() = %v, %v", rows, err)
	}
}

func TestNFTSnapshotCreatesOnlyAbsentMapAndRereads(t *testing.T) {
	calls := 0
	n := nftBackend{run: func(stdin string, args ...string) ([]byte, error) {
		calls++
		switch calls {
		case 1:
			return []byte(`{"nftables":[{"table":{"family":"ip","name":"antizapret"}},
				{"map":{"family":"ip","table":"antizapret","name":"mapping","type":"ipv4_addr","map":"ipv4_addr"}}]}`), nil
		case 2:
			if stdin != "add map ip antizapret direct_mapping { type ipv4_addr : ipv4_addr ; size 131072 ; }\n" || strings.Join(args, " ") != "-f -" {
				t.Fatalf("unexpected mutation: %v %q", args, stdin)
			}
			return nil, nil
		case 3:
			return []byte(nftTestTable), nil
		default:
			t.Fatal("too many attempts")
			return nil, nil
		}
	}}
	if rows, err := n.Snapshot(); err != nil || len(rows) != 3 || calls != 3 {
		t.Fatalf("Snapshot() = %v, %v after %d calls", rows, err, calls)
	}
}

func TestNFTSnapshotFailureIsNotAnEmptyMap(t *testing.T) {
	for _, raw := range []string{
		"",
		"{}",
		nftTestTable[:len(nftTestTable)-2],
		strings.Replace(nftTestTable, "198.18.0.1", "::1", 1),
		strings.Replace(nftTestTable, "8.8.8.8", "invalid", 1),
		strings.Replace(nftTestTable, `"direct_mapping"`, `"mapping"`, 1),
		strings.Replace(nftTestTable, `"map":"ipv4_addr"`, `"map":"verdict"`, 1),
		strings.Replace(nftTestTable, `[["198.18.0.3","8.8.8.8"]]`, "null", 1),
		strings.Replace(nftTestTable, `"198.18.0.3","8.8.8.8"`, `"198.18.0.3"`, 1),
		strings.Replace(nftTestTable, `"8.8.8.8"`, `"8.8.8.8","8.8.4.4"`, 1),
	} {
		n := nftBackend{run: func(stdin string, args ...string) ([]byte, error) {
			if stdin != "" {
				t.Fatal("must not mutate a malformed snapshot")
			}
			if raw == "" {
				return nil, errors.New("list failed")
			}
			return []byte(raw), nil
		}}
		if rows, err := n.Snapshot(); err == nil || rows != nil {
			t.Fatalf("accepted malformed snapshot %q", raw)
		}
	}
}

func TestNFTAtomicApply(t *testing.T) {
	a := nftTestEntry("198.18.0.1", "1.1.1.1", false)
	b := nftTestEntry("198.18.0.2", "8.8.8.8", true)
	c := nftTestEntry("198.18.0.3", "9.9.9.9", true)
	calls := 0
	conflict := errors.New("File exists")
	n := nftBackend{run: func(stdin string, args ...string) ([]byte, error) {
		calls++
		want := "delete element ip antizapret mapping { 198.18.0.1 }\n" +
			"delete element ip antizapret direct_mapping { 198.18.0.2 }\n" +
			"create element ip antizapret mapping { 198.18.0.1 : 1.1.1.1 }\n" +
			"create element ip antizapret direct_mapping { 198.18.0.2 : 8.8.8.8, 198.18.0.3 : 9.9.9.9 }\n"
		if strings.Join(args, " ") != "-f -" || stdin != want {
			t.Fatalf("unexpected transaction: %v %q", args, stdin)
		}
		return nil, conflict
	}}
	if err := n.Apply(nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := n.Apply([]Binding{a}, []Binding{{Fake: b.Fake}}); err == nil {
		t.Fatal("missing destination accepted")
	}
	if err := n.Apply([]Binding{a, b}, []Binding{a, b, c}); !errors.Is(err, conflict) || calls != 1 {
		t.Fatalf("err = %v after %d calls", err, calls)
	}
}

func TestNFTExpiredDeadline(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newNFTBackend(path, 0).Snapshot(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline error, got %v", err)
	}
}
