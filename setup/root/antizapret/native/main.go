// AntiZapret's native DNS and ASN mapping daemon. No shell is used to
// process client data. nft runs with a fixed argv and typed IP literals.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

type endpoint struct {
	listen      string
	local, full bool
}

// miekg/dns handles read deadlines but its server does not apply the
// configured write timeout. Bound a slow client's hold on a shared worker.
type tcpListener struct {
	net.Listener
	timeout time.Duration
}

type tcpWriter struct {
	net.Conn
	timeout time.Duration
}

func (l tcpListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &tcpWriter{c, l.timeout}, nil
}

func (c *tcpWriter) Write(b []byte) (int, error) {
	if err := c.SetWriteDeadline(time.Now().Add(c.timeout)); err != nil {
		return 0, err
	}
	return c.Conn.Write(b)
}

func listenDNS(s *dns.Server) error {
	if s.Net != "tcp4" {
		return s.ListenAndServe()
	}
	l, err := net.Listen(s.Net, s.Addr)
	if err != nil {
		return err
	}
	s.Listener = tcpListener{l, s.WriteTimeout}
	return s.ActivateAndServe()
}

func withPort(s string) string {
	if !strings.Contains(s, ":") {
		return s + ":53"
	}
	return s
}

func run() error {
	adguard := flag.String("adguard", "127.0.0.1:53", "AdGuard Home IPv4 endpoint")
	adguardTCP := flag.Bool("adguard-tcp", true, "use TCP for local AdGuard queries, including UDP client cache misses")
	dir := flag.String("rules-dir", "/etc/antizapret/dns", "published DNS policy directory")
	asnConfig := flag.String("asn-config", "/root/antizapret/config/asn-include-aso.txt", "ASN selectors")
	check := flag.Bool("check-config", false, "validate all DNS rules and exit")
	update := flag.Bool("update-asn", false, "refresh ASN snapshot and exit")
	entries := flag.Int("cache-entries", 32768, "raw DNS cache limit, zero disables cache")
	clientIP := flag.Int("client-ip", 10, "first octet of client subnets")
	legacyGateways := flag.Bool("legacy-gateways", false, "use legacy OpenVPN /22 and WireGuard /24 gateways for hostname answers")
	readyFile := flag.String("ready-file", "/run/antizapret/dns.ready", "listener readiness PID file")
	seconds := flag.Float64("dns-timeout", 5, "upstream timeout in seconds")
	ttl := flag.Int("dns-ttl", 300, "TTL of rewritten answers in seconds")
	expiry := flag.Int("expire", 3600, "idle lease in seconds, greater than rewritten DNS TTL")
	cidr := flag.String("fake-cidr", "198.18.0.0/15", "IPv4 pool (/15 to /30)")
	logHooks := flag.String("log", "truncated,error", "comma-separated log hooks")
	prefix := flag.Bool("log-prefix", false, "timestamp log messages")
	state := flag.String("state-dir", "/var/lib/antizapret", "durable mapping directory")
	reconcile := flag.Duration("reconcile", time.Minute, "period between nft checks")
	nftTimeout := flag.Duration("nft-timeout", 5*time.Second, "timeout for one nft invocation")
	maxQueries := flag.Int("max-queries", 512, "max concurrent DNS handlers")
	flag.Parse()
	if !*prefix {
		log.SetFlags(0)
	}
	if flag.NArg() != 0 || (*check && *update) || *entries < 0 || *clientIP < 1 || *clientIP > 255 || !(*seconds >= 0.001 && *seconds <= 300) ||
		*ttl < 1 || *ttl > 86400 || *expiry <= max(300, *ttl) || *expiry > 31536000 ||
		*maxQueries < 1 || *maxQueries > 65536 || *reconcile < 2*time.Second ||
		*nftTimeout < time.Millisecond {
		return errors.New("invalid parameters: check --help; --expire must exceed both 300s and --dns-ttl")
	}
	if *update {
		return updateASN(context.Background(), *asnConfig, filepath.Join(*dir, asnFile))
	}
	rules := &policyStore{dir: *dir}
	if err := rules.reload(true); err != nil {
		return err
	}
	if *check {
		return nil
	}
	if addr, err := netip.ParseAddrPort(withPort(*adguard)); err != nil || !addr.Addr().Is4() || !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return errors.New("--adguard must be a loopback IPv4 endpoint")
	}
	hostname, err := os.Hostname()
	if err != nil {
		return err
	}
	cache := newDNSCache(*entries)
	poolNet, err := netip.ParsePrefix(*cidr)
	if err != nil {
		return err
	}
	endpoints := []endpoint{
		{"127.1.1.1", false, false}, {"127.2.2.2", false, true},
		{"127.11.11.11", true, false}, {"127.12.12.12", true, true},
	}
	if err = os.MkdirAll(*state, 0700); err != nil {
		return err
	}
	db, err := openLedger(filepath.Join(*state, "mappings.db"))
	if err != nil {
		return err
	}
	defer db.db.Close()
	p, err := startPool(poolNet, time.Duration(*expiry)*time.Second, db, newNFTBackend("/usr/sbin/nft", *nftTimeout))
	if err != nil {
		return err
	}
	a := newAllocator(p)
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var tasks sync.WaitGroup
	// Stop writers before releasing the DB lock. Requests use bounded waits.
	start := func(fn func()) { tasks.Add(1); go func() { defer tasks.Done(); fn() }() }
	defer func() { stop(); tasks.Wait() }()
	start(func() { a.run(ctx) })
	start(func() { p.maintain(ctx, *reconcile) })
	start(func() { rules.watch(ctx, hup, cache) })
	if updates := asnSignals(); updates != nil {
		defer signal.Stop(updates)
		start(func() { watchASN(ctx, updates, *asnConfig, filepath.Join(*dir, asnFile)) })
	}
	workers := make(chan struct{}, *maxQueries)
	failed := make(chan error, len(endpoints)*2+1)
	var servers []*dns.Server
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		for _, s := range servers {
			_ = s.ShutdownContext(shutdown)
		}
	}()
	for _, ep := range endpoints {
		addr := withPort(ep.listen)
		h := &dnsProxy{
			upstream: withPort(*adguard), adguardTCP: *adguardTCP, local: ep.local, full: ep.full, ttl: uint32(*ttl),
			clientIP: byte(*clientIP), legacyGateways: *legacyGateways, hostname: dns.CanonicalName(hostname),
			cache: cache, rules: rules,
			timeout:  time.Duration(*seconds * float64(time.Second)),
			allocate: a.allocate, limit: workers, logHooks: *logHooks, fakeCIDR: poolNet,
		}
		for _, network := range []string{"udp4", "tcp4"} {
			ready := make(chan struct{})
			s := &dns.Server{
				Addr: addr, Net: network, Handler: h, UDPSize: 4096,
				ReadTimeout: 4 * time.Second, WriteTimeout: 4 * time.Second,
				IdleTimeout:       func() time.Duration { return 8 * time.Second },
				NotifyStartedFunc: func() { close(ready) },
			}
			start(func() { failed <- fmt.Errorf("listener %s/%s stopped: %v", addr, network, listenDNS(s)) })
			select {
			case err := <-failed:
				return err
			case <-ready:
				servers = append(servers, s)
			}
		}
		log.Printf("DNS %s -> %s local=%t full=%t (TCP+UDP)", addr, h.upstream, ep.local, ep.full)
	}
	if err := os.WriteFile(*readyFile, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0644); err != nil {
		return err
	}
	defer os.Remove(*readyFile)
	n, free, _ := p.status()
	log.Printf("ready: pool=%s mapped=%d free=%d", poolNet, n, free)
	select {
	case <-ctx.Done():
		return nil
	case err := <-failed:
		return err
	}
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
