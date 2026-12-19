package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"
)

const (
	nftMapping = "mapping"
	nftDirect  = "direct_mapping"
)

type nftBackend struct {
	run func(stdin string, args ...string) ([]byte, error)
}

func newNFTBackend(path string, timeout time.Duration) *nftBackend {
	return &nftBackend{run: func(stdin string, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.Stdin = strings.NewReader(stdin)
		cmd.WaitDelay = time.Second
		out, err := cmd.Output()
		if err == nil {
			return out, nil
		}
		if ctx.Err() != nil {
			// A timeout is ambiguous: netlink may have committed the batch.
			return nil, fmt.Errorf("nft %s after %s: %w", strings.Join(args, " "), timeout, ctx.Err())
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			// nft may echo thousands of map elements below the diagnostic.
			line, _, _ := strings.Cut(strings.TrimSpace(string(exit.Stderr)), "\n")
			return nil, fmt.Errorf("nft %s: %w: %.512s", strings.Join(args, " "), err, line)
		}
		return nil, fmt.Errorf("nft %s: %w", strings.Join(args, " "), err)
	}}
}

// Snapshot reads both maps in one listing, so a change of destination between
// maps cannot produce two independent views of the same transaction. up.sh
// owns the table and DNAT chains. Never turn a failed listing into an empty map.
func (n *nftBackend) Snapshot() ([]Binding, error) {
	for attempt := 0; ; attempt++ {
		data, err := n.run("", "-j", "list", "table", "ip", "antizapret")
		if err != nil {
			return nil, err
		}
		entries, missing, err := parseNFTSnapshot(data)
		if err != nil {
			return nil, fmt.Errorf("parse nft ip antizapret: %w", err)
		}
		if len(missing) == 0 {
			return entries, nil
		}
		if attempt != 0 {
			return nil, fmt.Errorf("nft maps still missing after creation: %v", missing)
		}
		var create strings.Builder
		for _, name := range missing {
			fmt.Fprintf(&create, "add map ip antizapret %s { type ipv4_addr : ipv4_addr ; size 131072 ; }\n", name)
		}
		if _, err := n.run(create.String(), "-f", "-"); err != nil {
			return nil, fmt.Errorf("create missing maps %v: %w", missing, err)
		}
	}
}

func parseNFTSnapshot(data []byte) ([]Binding, []string, error) {
	var doc struct {
		Nftables []struct {
			Table *struct{ Family, Name string }
			Map   *struct {
				Family, Table, Name string
				Type, Map, Elem     json.RawMessage
			}
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, err
	}
	var entries []Binding
	seen := map[string]bool{}
	foundTable := false
	for _, item := range doc.Nftables {
		if t := item.Table; t != nil && t.Family == "ip" && t.Name == "antizapret" {
			foundTable = true
		}
		m := item.Map
		if m == nil || (m.Name != nftMapping && m.Name != nftDirect) {
			continue
		}
		if m.Family != "ip" || m.Table != "antizapret" || seen[m.Name] {
			return nil, nil, fmt.Errorf("unexpected or repeated map %q", m.Name)
		}
		seen[m.Name] = true
		if string(m.Type) != `"ipv4_addr"` || string(m.Map) != `"ipv4_addr"` {
			return nil, nil, fmt.Errorf("%s must be an ipv4_addr : ipv4_addr map", m.Name)
		}
		// nft omits elem for an empty map. Reject malformed or unknown
		// representations rather than accidentally freeing an occupied IP.
		if len(m.Elem) == 0 {
			continue
		}
		var pairs [][]netip.Addr
		if err := json.Unmarshal(m.Elem, &pairs); err != nil {
			return nil, nil, fmt.Errorf("%s elements: %w", m.Name, err)
		}
		if pairs == nil {
			return nil, nil, fmt.Errorf("%s: null elements", m.Name)
		}
		if entries == nil {
			entries = make([]Binding, 0, len(pairs))
		}
		for i, pair := range pairs {
			if len(pair) != 2 || !pair[0].Is4() || !pair[1].Is4() {
				return nil, nil, fmt.Errorf("%s: invalid IPv4 pair at index %d", m.Name, i)
			}
			entries = append(entries, Binding{Fake: pair[0], Real: pair[1], Direct: m.Name == nftDirect})
		}
	}
	if !foundTable {
		return nil, nil, errors.New("missing ip antizapret table; verify up.sh")
	}
	var missing []string
	for _, name := range []string{nftMapping, nftDirect} {
		if !seen[name] {
			missing = append(missing, name)
		}
	}
	return entries, missing, nil
}

// Apply submits removals and insertions for both maps as one netlink batch.
// Strict create fails if an external writer has already occupied the key.
func (n *nftBackend) Apply(remove, add []Binding) error {
	if len(remove)+len(add) == 0 {
		return nil
	}
	var batch strings.Builder
	for _, op := range []struct {
		verb string
		rows []Binding
	}{{"delete", remove}, {"create", add}} {
		for _, name := range []string{nftMapping, nftDirect} {
			first := true
			for _, row := range op.rows {
				if row.Direct != (name == nftDirect) {
					continue
				}
				if !row.Fake.Is4() || (op.verb == "create" && !row.Real.Is4()) {
					return fmt.Errorf("%s %s: expected IPv4 addresses", op.verb, name)
				}
				if first {
					fmt.Fprintf(&batch, "%s element ip antizapret %s { ", op.verb, name)
					first = false
				} else {
					batch.WriteString(", ")
				}
				batch.WriteString(row.Fake.String())
				if op.verb == "create" {
					batch.WriteString(" : ")
					batch.WriteString(row.Real.String())
				}
			}
			if !first {
				batch.WriteString(" }\n")
			}
		}
	}
	_, err := n.run(batch.String(), "-f", "-")
	if err != nil {
		return fmt.Errorf("nft transaction (%d deletes, %d creates): %w", len(remove), len(add), err)
	}
	return nil
}
