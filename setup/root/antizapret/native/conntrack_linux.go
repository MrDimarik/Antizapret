package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Linux UAPI nfnetlink_conntrack.h. Only original IPv4 destinations matter.
// A dump is local to this network namespace. No conntrack entries are changed.
const (
	ctNew       = 1 << 8
	ctGet       = ctNew | 1
	ctTupleOrig = 1
	ctTupleIP   = 1
	ctIPv4Dst   = 2
)

func ctAttr(data []byte, want uint16) ([]byte, error) {
	for len(data) >= 4 {
		n := int(binary.NativeEndian.Uint16(data))
		aligned := (n + 3) &^ 3
		if n < 4 || aligned > len(data) {
			return nil, errors.New("invalid conntrack attribute length")
		}
		if binary.NativeEndian.Uint16(data[2:])&0x3fff == want {
			return data[4:n], nil
		}
		data = data[aligned:]
	}
	return nil, fmt.Errorf("missing conntrack attribute %d", want)
}

func originalDst(data []byte) (netip.Addr, error) {
	if len(data) < 4 || data[0] != unix.AF_INET {
		return netip.Addr{}, errors.New("not an IPv4 conntrack event")
	}
	data = data[4:]
	for _, attr := range [...]uint16{ctTupleOrig, ctTupleIP, ctIPv4Dst} {
		var err error
		data, err = ctAttr(data, attr)
		if err != nil {
			return netip.Addr{}, err
		}
	}
	if len(data) != 4 {
		return netip.Addr{}, errors.New("invalid IPv4 destination")
	}
	return netip.AddrFrom4([4]byte(data)), nil
}

// Use a dedicated socket for each dump. Reject partial data rather than
// expiring leases belonging to connections we did not get to see.
func readNetlinkActive(prefix netip.Prefix) (map[netip.Addr]bool, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err = unix.Bind(fd, sa); err != nil {
		return nil, err
	}
	var req [unix.NLMSG_HDRLEN + 4]byte
	binary.NativeEndian.PutUint32(req[:], uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:], ctGet)
	binary.NativeEndian.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(req[8:], 1)
	req[unix.NLMSG_HDRLEN] = unix.AF_INET
	if err = unix.Sendto(fd, req[:], 0, sa); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(3 * time.Second)
	found := make(map[netip.Addr]bool)
	buf := make([]byte, 128<<10)
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, unix.ETIMEDOUT
		}
		n, err := unix.Poll(poll, int(remaining/time.Millisecond)+1)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, unix.ETIMEDOUT
		}
		length, _, flags, from, err := unix.Recvmsg(fd, buf, nil, 0)
		if err == unix.EINTR || err == unix.EAGAIN {
			continue
		}
		if err != nil {
			return nil, err
		}
		addr, ok := from.(*unix.SockaddrNetlink)
		if !ok || addr.Pid != 0 || flags&unix.MSG_TRUNC != 0 || length < unix.NLMSG_HDRLEN {
			return nil, errors.New("incomplete conntrack reply")
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:length])
		if err != nil {
			return nil, err
		}
		for _, msg := range msgs {
			if msg.Header.Seq != 1 || msg.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
				return nil, errors.New("interrupted conntrack dump")
			}
			switch msg.Header.Type {
			case unix.NLMSG_DONE, unix.NLMSG_ERROR:
				if len(msg.Data) >= 4 {
					if code := int32(binary.NativeEndian.Uint32(msg.Data)); code < 0 {
						return nil, syscall.Errno(-code)
					}
				}
				if msg.Header.Type != unix.NLMSG_DONE {
					return nil, errors.New("unexpected conntrack acknowledgement")
				}
				return found, nil
			case ctNew:
				ip, err := originalDst(msg.Data)
				if err != nil {
					return nil, err
				}
				if prefix.Contains(ip) {
					found[ip] = true
				}
			default:
				return nil, fmt.Errorf("unexpected netlink type %d", msg.Header.Type)
			}
		}
	}
}
