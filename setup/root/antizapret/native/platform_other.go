//go:build !linux

package main

import (
	"net/netip"
	"os"
)

func readNetlinkActive(prefix netip.Prefix) (map[netip.Addr]bool, error) { return nil, os.ErrNotExist }

// Non-Linux builds are used to verify snapshots and run portable tests.
func lockRules(dir string) (*os.File, error) { return os.Open(dir) }

func asnSignals() chan os.Signal { return nil }
