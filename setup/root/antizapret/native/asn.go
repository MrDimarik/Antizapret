package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/user"
	"strconv"
	"time"
)

func listenASN(path string) (*net.UnixListener, error) {
	group, err := user.LookupGroup("knot-resolver")
	if err != nil {
		return nil, err
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("ASN path exists and is not a socket")
		}
		if c, e := net.DialTimeout("unix", path, time.Second); e == nil {
			c.Close()
			return nil, errors.New("another ASN listener is active")
		}
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err = os.Chown(path, -1, gid); err == nil {
		err = os.Chmod(path, 0660)
	}
	if err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func serveASN(l net.Listener, a *allocator) error {
	slots := make(chan struct{}, 128)
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); handleASN(c, a.allocate) }()
		default:
			c.Close()
		}
	}
}

// Match antizapret_asn.lua: uint16 BE count, then packed IPv4 in request
// order. Closing without a full reply tells Knot to return SERVFAIL.
func handleASN(c net.Conn, allocate func([]netip.Addr, bool) ([]netip.Addr, error)) {
	defer c.Close()
	if c.SetDeadline(time.Now().Add(time.Second)) != nil {
		return
	}
	var head [2]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return
	}
	count := int(binary.BigEndian.Uint16(head[:]))
	if count == 0 || count > batchSize {
		return
	}
	buf := make([]byte, count*4)
	if _, err := io.ReadFull(c, buf); err != nil {
		return
	}
	ips := make([]netip.Addr, count)
	for i := range ips {
		ips[i] = netip.AddrFrom4([4]byte(buf[i*4:]))
		if !isPublic(ips[i]) {
			return
		}
	}
	out, err := allocate(ips, false)
	if err != nil || len(out) != count {
		return
	}
	for i, ip := range out {
		if !ip.Is4() {
			return
		}
		v := ip.As4()
		copy(buf[4*i:], v[:])
	}
	_, _ = c.Write(buf)
}
