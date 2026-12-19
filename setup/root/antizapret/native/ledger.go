package main

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"
)

// The DB is a write-ahead record of desired bindings. bbolt fsyncs each
// transaction and holds the exclusive instance lock until Close.
type ledger struct{ db *bolt.DB }

var bucket = []byte("bindings-v1")
var prefixKey = []byte("prefix")

func openLedger(path string) (*ledger, error) {
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, fmt.Errorf("open mapping database (is another instance running?): %w", err)
	}
	return &ledger{db}, nil
}

// Import the legacy kernel maps only once. Never interpret a read error
// as an empty map. A real destination is unique within a routing class.
func (l *ledger) load(prefix netip.Prefix, kernel []Binding) ([]Binding, error) {
	var rows []Binding
	err := l.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucket)
		if b == nil {
			var err error
			b, err = tx.CreateBucket(bucket)
			if err != nil {
				return err
			}
			if err = b.Put(prefixKey, []byte(prefix.String())); err != nil {
				return err
			}
			if err = validate(prefix, kernel); err != nil {
				return fmt.Errorf("cannot import nft maps: %w", err)
			}
			// Insert in key order for a large pre-existing /15 pool.
			rows = slices.Clone(kernel)
			slices.SortFunc(rows, func(a, b Binding) int { return a.Fake.Compare(b.Fake) })
			return writeRows(b, nil, rows)
		}
		if string(b.Get(prefixKey)) != prefix.String() {
			return fmt.Errorf("database CIDR does not match %s; refusing to reassign addresses", prefix)
		}
		if err := b.ForEach(func(k, v []byte) error {
			if string(k) == string(prefixKey) {
				return nil
			}
			if len(k) != 4 || len(v) != 5 || v[4] > 1 {
				return errors.New("invalid mapping record")
			}
			rows = append(rows, Binding{netip.AddrFrom4([4]byte(k)), netip.AddrFrom4([4]byte(v)), v[4] == 1})
			return nil
		}); err != nil {
			return err
		}
		return validate(prefix, rows)
	})
	return rows, err
}

func validate(p netip.Prefix, rows []Binding) error {
	seen := make(map[netip.Addr]bool, len(rows))
	keys := make(map[route]bool, len(rows))
	last := broadcast(p)
	for _, r := range rows {
		k := route{r.Real, r.Direct}
		if !p.Contains(r.Fake) || r.Fake == p.Addr() || r.Fake == last || !r.Real.Is4() || p.Contains(r.Real) || seen[r.Fake] || keys[k] {
			return fmt.Errorf("invalid or duplicate binding at %s (maps left intact)", r.Fake)
		}
		seen[r.Fake] = true
		keys[k] = true
	}
	return nil
}

func writeRows(b *bolt.Bucket, remove, add []Binding) error {
	for _, r := range remove {
		key := r.Fake.As4()
		if err := b.Delete(key[:]); err != nil {
			return err
		}
	}
	for _, r := range add {
		key, val := r.Fake.As4(), r.Real.As4()
		if b.Get(key[:]) != nil {
			return fmt.Errorf("duplicate mapping key %s", r.Fake)
		}
		data := append(val[:], 0)
		if r.Direct {
			data[4] = 1
		}
		if err := b.Put(key[:], data); err != nil {
			return err
		}
	}
	return nil
}
func (l *ledger) change(remove, add []Binding) error {
	return l.db.Update(func(tx *bolt.Tx) error { return writeRows(tx.Bucket(bucket), remove, add) })
}
