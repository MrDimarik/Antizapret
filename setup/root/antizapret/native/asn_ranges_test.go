package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func gzipASNFixture(t *testing.T, data string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := io.WriteString(w, data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func asnFixture(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestASNSelectAndReload(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "selectors")
	dest := filepath.Join(dir, "ranges")
	asnFixture(t, config, "\ufeff CloudFlare # edge\r\nCLOUDFLARE\nAS64512; private\n64512\namazon\n12345\nA+B\n")
	feed := gzipASNFixture(t,
		"0\t1\t0\tNone\tCloudflare\n"+
			"2\t3\t64512\tUS\tExample\n"+
			"4\t8\t13335\tUS\tCLOUDFLARENET - Cloudflare, Inc.\n"+
			"9\t9\t555\tUS\tCloudflareNET\n"+
			"10\t11\t555\tUS\tAmazon Technologies Inc.\n"+
			"12\t13\t555\tUS\tAmazon.com, Inc.\n"+
			"14\t15\t555\tUS\tAmazon\n"+
			"16\t17\t555\tUS\tAmazon Web Services\n"+
			"18\t19\t555\tUS\tAmazon Data Services / EU\n"+
			"20\t29\t555\tUS\tAmazon Other\n"+
			"30\t31\t333\tGB\tA+B Inc.\n"+
			"32\t33\t333\tGB\tAAAB\n"+
			"34\t35\t333\tGB\tCLOUDFLARE - Something Else\n"+
			"36\t37\t333\tGB\tCLOUDFLARENET - Cloudflare, Inc.\n"+
			"38\t39\t333\tGB\tnotCloudflare\n"+
			"4294967295\t4294967295\t12345\tDE\tEnd\n")
	fetch := func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(feed)), nil }
	if err := refreshASN(config, dest, fetch); err != nil {
		t.Fatal(err)
	}
	body := "2 8\n10 19\n30 31\n36 37\n4294967295 4294967295\n"
	snapshot, err := os.ReadFile(dest)
	if err != nil || string(snapshot) != fmt.Sprintf("%x\n%s", sha256.Sum256([]byte(body)), body) {
		t.Fatalf("snapshot: %q, %v", snapshot, err)
	}
	ranges, err := loadASN(dest)
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{
		"0.0.0.1": false, "0.0.0.2": true, "0.0.0.8": true,
		"0.0.0.9": false, "0.0.0.11": true, "0.0.0.20": false,
		"0.0.0.31": true, "255.255.255.255": true,
		"::1": false, "::ffff:0.0.0.2": false,
	} {
		if got := ranges.contains(netip.MustParseAddr(addr)); got != want {
			t.Errorf("contains(%s) = %t", addr, got)
		}
	}
	var empty *asnRanges
	if ranges.contains(netip.Addr{}) || empty.contains(netip.MustParseAddr("1.2.3.4")) {
		t.Fatal("invalid lookup matched")
	}
	old := time.Unix(1600000000, 0)
	if err := os.Chtimes(dest, old, old); err != nil {
		t.Fatal(err)
	}
	if err := refreshASN(config, dest, fetch); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(dest); err != nil || !st.ModTime().Equal(old) {
		t.Fatal("identical snapshot rewritten")
	}
}

func TestASNNoSelectors(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "selectors")
	dest := filepath.Join(dir, "ranges")
	asnFixture(t, dest, "old")
	never := func() (io.ReadCloser, error) {
		t.Fatal("unnecessary feed download")
		return nil, nil
	}
	for _, cfg := range []string{"", "# no selectors\n ; blank\n"} {
		asnFixture(t, config, cfg)
		if err := refreshASN(config, dest, never); err != nil {
			t.Fatal(err)
		}
		ranges, err := loadASN(dest)
		if err != nil || len(*ranges) != 0 {
			t.Fatalf("empty snapshot: %v, %v", ranges, err)
		}
	}
	for _, cfg := range []string{"AS0", "4294967296", "\xff"} {
		asnFixture(t, config, cfg)
		if err := refreshASN(config, dest, never); err == nil {
			t.Fatalf("accepted invalid selector %q", cfg)
		}
	}
}

func TestASNFailedRefreshPreservesSnapshot(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "selectors")
	dest := filepath.Join(dir, "ranges")
	asnFixture(t, config, "AS64512\n")
	want := asnRanges{{30, 42}}
	if err := writeASN(dest, want); err != nil {
		t.Fatal(err)
	}
	const row = "1\t2\t64512\tUS\tTest\n"
	valid := gzipASNFixture(t, row)
	corrupt := slices.Clone(valid)
	corrupt[len(corrupt)-8] ^= 1
	for _, data := range [][]byte{
		nil, []byte("not gzip"), valid[:len(valid)-1], corrupt,
		gzipASNFixture(t, ""), gzipASNFixture(t, row+row),
		gzipASNFixture(t, "1\t2\t1234\tUS\tDifferent\n"),
		gzipASNFixture(t, row+"2\t3\t64512\tUS\tTest\n"),
		gzipASNFixture(t, row+"4\t3\t64512\tUS\tTest\n"),
		gzipASNFixture(t, row+"5\t4294967296\t64512\tUS\tTest\n"),
		gzipASNFixture(t, row+"5\t6\tnope\tUS\tTest\n"),
		gzipASNFixture(t, row+"5\t6\t64512\tUS\t\xff\n"),
		gzipASNFixture(t, row+"broken\n"),
	} {
		err := refreshASN(config, dest, func() (io.ReadCloser, error) {
			if data == nil {
				return nil, errors.New("connection failed")
			}
			return io.NopCloser(bytes.NewReader(data)), nil
		})
		if err == nil {
			t.Fatal("failed update was accepted")
		}
		got, err := loadASN(dest)
		if err != nil || !slices.Equal(*got, want) {
			t.Fatalf("previous snapshot changed: %v, %v", got, err)
		}
	}
}

func TestMissingSelectorsKeepASN(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "ranges")
	if err := writeASN(dest, asnRanges{{10, 20}}); err != nil {
		t.Fatal(err)
	}
	err := refreshASN(filepath.Join(dir, "missing"), dest, nil)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	got, err := loadASN(dest)
	if err != nil || len(*got) != 1 {
		t.Fatal(got, err)
	}
}
func TestASNBackgroundRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	updates := make(chan os.Signal, 1)
	updates <- os.Interrupt
	var count atomic.Int32
	success := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		retryASN(ctx, updates, time.Millisecond, 2*time.Millisecond, func() error {
			n := count.Add(1)
			if n <= 2 {
				return errors.New("offline")
			}
			if n == 3 {
				success <- struct{}{}
			}
			return nil
		})
	}()
	select {
	case <-success:
	case <-time.After(2 * time.Second):
		t.Fatal("no retry")
	}
	time.Sleep(15 * time.Millisecond)
	cancel()
	<-done
	if n := count.Load(); n != 3 {
		t.Fatal(n)
	}
}
func TestASNRejectInvalidSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ranges")
	for _, body := range []string{"1 2", "1 2\n2 3\n", "3 4\n1 2\n", "2 1\n", "a 3\n", "1 4294967296\n", "1 2 3\n", "\n"} {
		asnFixture(t, path, fmt.Sprintf("%x\n%s", sha256.Sum256([]byte(body)), body))
		if got, err := loadASN(path); err == nil || got != nil {
			t.Errorf("accepted malformed body %q", body)
		}
	}
	for _, raw := range []string{"", "incomplete", fmt.Sprintf("%x\n1 2\n", sha256.Sum256([]byte("1 2\n3 4\n")))} {
		asnFixture(t, path, raw)
		if got, err := loadASN(path); err == nil || got != nil {
			t.Error("accepted invalid header or truncated snapshot")
		}
	}
}
