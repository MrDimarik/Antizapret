package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const asnFeedURL = "https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz"

type asnRange struct{ first, last uint32 }

// Immutable after publication, ordered by address. Intervals include both ends.
type asnRanges []asnRange

func (r *asnRanges) contains(ip netip.Addr) bool {
	if r == nil || !ip.Is4() {
		return false
	}
	addr := ip.As4()
	x := binary.BigEndian.Uint32(addr[:])
	i := sort.Search(len(*r), func(i int) bool { return (*r)[i].last >= x })
	return i < len(*r) && (*r)[i].first <= x
}

func parseASNInterval(first, last string, previous int64) (asnRange, error) {
	lo, err1 := strconv.ParseUint(first, 10, 32)
	hi, err2 := strconv.ParseUint(last, 10, 32)
	if err1 != nil || err2 != nil || int64(lo) <= previous || lo > hi {
		return asnRange{}, errors.New("invalid, unsorted or overlapping IPv4 range")
	}
	return asnRange{uint32(lo), uint32(hi)}, nil
}

// The existing format is lowercase SHA-256, LF, and decimal "first last\n"
// records. A matching checksum alone does not guarantee a searchable index.
func loadASN(path string) (*asnRanges, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	br := bufio.NewReader(file)
	line, err := br.ReadSlice('\n')
	if err != nil || len(line) != 2*sha256.Size+1 {
		return nil, errors.New("invalid ASN snapshot header")
	}
	header := string(line[:len(line)-1])
	h := sha256.New()
	var ranges asnRanges
	prev := int64(-1)
	for {
		line, err = br.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("incomplete ASN record %d: %w", len(ranges)+1, err)
		}
		h.Write(line)
		first, last, _ := strings.Cut(string(line[:len(line)-1]), " ")
		span, err := parseASNInterval(first, last, prev)
		if err != nil {
			return nil, fmt.Errorf("ASN record %d: %w", len(ranges)+1, err)
		}
		ranges = append(ranges, span)
		prev = int64(span.last)
	}
	if hex.EncodeToString(h.Sum(nil)) != header {
		return nil, errors.New("ASN snapshot checksum mismatch")
	}
	return &ranges, nil
}

func writeASN(path string, ranges asnRanges) error {
	const header = 2*sha256.Size + 1
	data := make([]byte, header, header+22*len(ranges))
	for _, span := range ranges {
		data = strconv.AppendUint(data, uint64(span.first), 10)
		data = append(data, ' ')
		data = strconv.AppendUint(data, uint64(span.last), 10)
		data = append(data, '\n')
	}
	sum := sha256.Sum256(data[header:])
	hex.Encode(data[:header-1], sum[:])
	data[header-1] = '\n'
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(data, old) {
		return nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".asn-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if _, err = temp.Write(data); err == nil {
		err = temp.Chmod(0644)
	}
	if err == nil {
		err = temp.Sync()
	}
	if closeErr := temp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}

type asnSelectors struct {
	numbers       map[uint32][]string
	organizations map[string]*regexp.Regexp
	unmatched     map[string]bool
}

var numericASN = regexp.MustCompile("^(?:as)?([0-9]+)$")

func readASNSelectors(path string) (*asnSelectors, error) {
	s := &asnSelectors{
		numbers:       make(map[uint32][]string),
		organizations: make(map[string]*regexp.Regexp),
		unmatched:     make(map[string]bool),
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(data) {
		return nil, errors.New("invalid UTF-8 in ASN selectors")
	}
	for i, line := range strings.Split(strings.TrimPrefix(string(data), "\ufeff"), "\n") {
		line, _, _ = strings.Cut(line, "#")
		line, _, _ = strings.Cut(line, ";")
		name := strings.ToLower(strings.TrimSpace(line))
		if name == "" || s.unmatched[name] {
			continue
		}
		s.unmatched[name] = true
		if m := numericASN.FindStringSubmatch(name); m != nil {
			number, err := strconv.ParseUint(m[1], 10, 32)
			if err != nil || number == 0 {
				return nil, fmt.Errorf("invalid ASN %q at line %d", name, i+1)
			}
			s.numbers[uint32(number)] = append(s.numbers[uint32(number)], name)
			continue
		}
		pattern := regexp.QuoteMeta(name)
		if name == "amazon" {
			pattern = "amazon\\.com|amazon technologies|amazon data services|amazon web services"
		}
		// Unicode letters, numbers and underscore match the old word boundaries.
		re, err := regexp.Compile("(^|[^\\pL\\pN_])(?:" + pattern + ")([^\\pL\\pN_]|$)")
		if err != nil {
			return nil, fmt.Errorf("invalid organization at line %d: %w", i+1, err)
		}
		s.organizations[name] = re
	}
	return s, nil
}

func (s *asnSelectors) matchOrganization(description string) bool {
	if _, after, ok := strings.Cut(description, " - "); ok && after != "" {
		description = after
	}
	description = strings.ToLower(strings.TrimSpace(description))
	match := false
	for name, pattern := range s.organizations {
		if name == description || pattern.MatchString(description) {
			delete(s.unmatched, name)
			match = true
		}
	}
	return match
}

// Consume gzip through EOF, including its CRC and size trailer. Never publish
// a prefix on interrupted download, failed decompression, or invalid rows.
func selectASNRanges(feed io.Reader, selectors *asnSelectors) (asnRanges, error) {
	compressed := &io.LimitedReader{R: feed, N: 128 << 20}
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	plain := &io.LimitedReader{R: gz, N: 512 << 20}
	scan := bufio.NewScanner(plain)
	descriptions := map[string]bool{}
	prev := int64(-1)
	var ranges asnRanges
	for row := 1; scan.Scan(); row++ {
		// Avoid allocating a split slice and a copy of every line in a multi-million row feed.
		var fields [5][]byte
		rest := scan.Bytes()
		for i := 0; i < 4; i++ {
			var ok bool
			fields[i], rest, ok = bytes.Cut(rest, []byte{'\t'})
			if !ok {
				return nil, fmt.Errorf("invalid ASN feed row %d", row)
			}
		}
		fields[4] = rest
		if !utf8.Valid(scan.Bytes()) {
			return nil, fmt.Errorf("invalid ASN feed row %d", row)
		}
		span, err := parseASNInterval(string(fields[0]), string(fields[1]), prev)
		if err != nil {
			return nil, fmt.Errorf("ASN feed row %d: %w", row, err)
		}
		prev = int64(span.last)
		number, err := strconv.ParseUint(string(fields[2]), 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid AS number at row %d", row)
		}
		if number == 0 {
			continue
		}
		names := selectors.numbers[uint32(number)]
		for _, name := range names {
			delete(selectors.unmatched, name)
		}
		orgMatch, seen := descriptions[string(fields[4])]
		if !seen && len(selectors.organizations) != 0 {
			orgMatch = selectors.matchOrganization(string(fields[4]))
			// Keep the cache bounded even for feeds with many unique labels.
			if len(descriptions) < 131072 && len(fields[4]) <= 512 {
				descriptions[string(fields[4])] = orgMatch
			}
		}
		if len(names) == 0 && !orgMatch {
			continue
		}
		if n := len(ranges); n > 0 && ranges[n-1].last+1 == span.first {
			ranges[n-1].last = span.last
		} else {
			ranges = append(ranges, span)
		}
	}
	if err := scan.Err(); err != nil {
		return nil, err
	}
	if compressed.N == 0 || plain.N == 0 {
		return nil, errors.New("ASN feed exceeds size limit")
	}
	if prev < 0 {
		return nil, errors.New("empty ASN feed")
	}
	return ranges, nil
}

func fetchASN(ctx context.Context) (io.ReadCloser, error) {
	dialer := net.Dialer{Timeout: 10 * time.Second}
	client := http.Client{
		Timeout: 90 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp4", addr)
			},
			Proxy:               http.ProxyFromEnvironment,
			DisableKeepAlives:   true,
			DisableCompression:  true,
			TLSHandshakeTimeout: 10 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || len(via) >= 10 {
				return errors.New("invalid ASN feed redirect")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, asnFeedURL, nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, fmt.Errorf("ASN feed HTTP status %d", response.StatusCode)
	}
	return response.Body, nil
}

func updateASN(ctx context.Context, configPath, snapshotPath string) error {
	return refreshASN(configPath, snapshotPath, func() (io.ReadCloser, error) { return fetchASN(ctx) })
}

// A single worker handles the daily timer, independently of client lookups.
// Extra signals coalesce while a download is in progress.
func watchASN(ctx context.Context, updates <-chan os.Signal, configPath, snapshotPath string) {
	retryASN(ctx, updates, time.Minute, time.Hour, func() error { return updateASN(ctx, configPath, snapshotPath) })
}

// A failed daily update must not leave the snapshot stale for another day.
// One timer per worker, no overlapping fetches and no unbounded retry queue.
func retryASN(ctx context.Context, updates <-chan os.Signal, first, maxDelay time.Duration, refresh func() error) {
	var timer *time.Timer
	var retry <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	delay := first
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-updates:
			if !ok {
				return
			}
			if timer != nil {
				timer.Stop()
			}
			delay = first
		case <-retry:
		}
		retry = nil
		if ctx.Err() != nil {
			return
		}
		if err := refresh(); err != nil {
			log.Printf("keeping previous ASN ranges: %v; retry in %v", err, delay)
			timer = time.NewTimer(delay)
			retry = timer.C
			delay = min(delay*2, maxDelay)
		}
	}
}

func refreshASN(configPath, snapshotPath string, fetch func() (io.ReadCloser, error)) error {
	selectors, err := readASNSelectors(configPath)
	if err != nil {
		return err
	}
	var ranges asnRanges
	if len(selectors.unmatched) > 0 {
		body, err := fetch()
		if err != nil {
			return err
		}
		defer body.Close()
		ranges, err = selectASNRanges(body, selectors)
		if err != nil {
			return err
		}
		if len(selectors.unmatched) > 0 {
			var missing []string
			for name := range selectors.unmatched {
				missing = append(missing, name)
			}
			sort.Strings(missing)
			fmt.Fprintln(os.Stderr, "Unmatched ASN selectors:", strings.Join(missing, ", "))
		}
	}
	if len(selectors.unmatched) > 0 && len(ranges) == 0 {
		return errors.New("no ASN selectors matched; refusing to publish an empty snapshot")
	}
	if err := writeASN(snapshotPath, ranges); err != nil {
		return err
	}
	fmt.Printf("Loaded %d IPv4 ranges for ASN mapping\n", len(ranges))
	return nil
}
