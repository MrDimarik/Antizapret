package main

import (
	"os"
	"path/filepath"
	"testing"
)

func fixtureStore(t *testing.T, zones map[string]string) *policyStore {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"deny.rpz", "deny2.rpz", "deny3.rpz", "direct-hosts.rpz", "proxy.rpz"} {
		writeFixture(t, dir, name, "$TTL 86400\n@ SOA . . (1 1 1 1 86400)\n"+zones[name])
	}
	publishExclusions(t, filepath.Join(dir, exclusionFile), zones[exclusionFile])
	if err := writeASN(filepath.Join(dir, asnFile), nil); err != nil {
		t.Fatal(err)
	}
	s := &policyStore{dir: dir}
	if err := s.reload(true); err != nil {
		t.Fatal(err)
	}
	return s
}
func writeFixture(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestReloadKeepsLastCompleteRules(t *testing.T) {
	s := fixtureStore(t, map[string]string{"proxy.rpz": "*. CNAME .\nfoo.org CNAME rpz-passthru.\n*.foo.org CNAME rpz-passthru.\n"})
	old := s.current.Load()
	for name, want := range map[string]action{"example.org.": match, "foo.org.": passthru, "bar.foo.org.": passthru, "otherfoo.org.": match} {
		if a, _ := old.proxy.find(name); a != want {
			t.Fatalf("%s action %v", name, a)
		}
	}
	writeFixture(t, s.dir, "deny.rpz", "first.org A 1.2.3.4\n")
	writeFixture(t, s.dir, "proxy.rpz", "invalid line\n")
	if s.reload(false) == nil || s.current.Load() != old {
		t.Fatal("partially published invalid set")
	}
	writeFixture(t, s.dir, "proxy.rpz", "ok.org CNAME .\n")
	writeFixture(t, s.dir, asnFile, "damaged\n")
	if s.reload(false) == nil || s.current.Load() != old {
		t.Fatal("partially published corrupted ASN snapshot")
	}
	if err := writeASN(filepath.Join(s.dir, asnFile), asnRanges{{10, 20}}); err != nil {
		t.Fatal(err)
	}
	if err := s.reload(false); err != nil {
		t.Fatal(err)
	}
	next := s.current.Load()
	if a, _ := next.deny.find("first.org."); a != static || len(*next.asn) != 1 {
		t.Fatal("failed to publish rules")
	}
	if a, _ := next.proxy.find("any.org."); a != absent || old.direct != next.direct {
		t.Fatal("did not reuse unchanged rule sets")
	}
}
