// AntiZapret's native DNS and ASN mapping daemon. No shell is used to
// process client data. nft runs with a fixed argv and typed IP literals.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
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
	listen, upstream string
	direct           bool
}

func withPort(s string) string {
	if !strings.Contains(s, ":") {
		return s + ":53"
	}
	return s
}

func run() error {
	normal := flag.String("dns", "127.3.3.3:53", "main upstream")
	local := flag.String("direct-dns", "127.13.13.13:53", "local egress upstream")
	listen := flag.String("proxy", "127.4.4.4:53", "main DNS listener")
	localListen := flag.String("direct-proxy", "127.7.7.7:53", "local upstream with normal mapping")
	directListen := flag.String("direct-hosts-proxy", "127.8.8.8:53", "direct-hosts listener")
	seconds := flag.Float64("dns-timeout", 5, "upstream timeout in seconds")
	ttl := flag.Int("dns-ttl", 300, "TTL of rewritten answers in seconds")
	expiry := flag.Int("expire", 3600, "idle lease in seconds, greater than DNS and Knot TTL")
	cidr := flag.String("fake-cidr", "198.18.0.0/15", "IPv4 pool (/15 to /30)")
	logHooks := flag.String("log", "truncated,error", "comma-separated log hooks")
	prefix := flag.Bool("log-prefix", false, "timestamp log messages")
	state := flag.String("state-dir", "/var/lib/antizapret", "durable mapping directory")
	socket := flag.String("asn-socket", "/run/antizapret/asn-map.sock", "Knot mapping socket")
	excludes := flag.String("exclude-file", "/etc/knot-resolver/antizapret-exclude-hosts.txt", "parse.sh snapshot")
	reconcile := flag.Duration("reconcile", time.Minute, "period between nft checks")
	nftTimeout := flag.Duration("nft-timeout", 5*time.Second, "timeout for one nft invocation")
	maxQueries := flag.Int("max-queries", 512, "max concurrent DNS handlers")
	flag.Parse()
	if !*prefix {
		log.SetFlags(0)
	}
	if flag.NArg() != 0 || !(*seconds >= 0.001 && *seconds <= 300) ||
		*ttl < 1 || *ttl > 86400 || *expiry <= max(300, *ttl) || *expiry > 31536000 ||
		*maxQueries < 1 || *maxQueries > 65536 || *reconcile < 2*time.Second ||
		*nftTimeout < time.Millisecond {
		return errors.New("invalid parameters: check --help; --expire must exceed both 300s and --dns-ttl")
	}
	poolNet, err := netip.ParsePrefix(*cidr)
	if err != nil {
		return err
	}
	endpoints := []endpoint{{*listen, *normal, false}, {*localListen, *local, false}, {*directListen, *local, true}}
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
	list := newExclusionList(*excludes)
	if err := list.Refresh(); err != nil {
		log.Printf("exclusions unavailable; normal DNS will pass through until refresh: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var tasks sync.WaitGroup
	// Stop writers before releasing the DB lock. Requests use bounded waits.
	start := func(fn func()) { tasks.Add(1); go func() { defer tasks.Done(); fn() }() }
	defer func() { stop(); tasks.Wait() }()
	start(func() { a.run(ctx) })
	start(func() { p.maintain(ctx, *reconcile) })
	start(func() { refreshLoop(ctx, list) })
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
			upstream: withPort(ep.upstream), direct: ep.direct, ttl: uint32(*ttl),
			timeout: time.Duration(*seconds * float64(time.Second)), exclusions: list,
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
			start(func() { failed <- fmt.Errorf("listener %s/%s stopped: %v", addr, network, s.ListenAndServe()) })
			select {
			case err := <-failed:
				return err
			case <-ready:
				servers = append(servers, s)
			}
		}
		log.Printf("DNS %s -> %s direct=%t (TCP+UDP)", addr, h.upstream, ep.direct)
	}
	l, err := listenASN(*socket)
	if err != nil {
		return err
	}
	defer l.Close()
	start(func() { failed <- serveASN(l, a) })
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
