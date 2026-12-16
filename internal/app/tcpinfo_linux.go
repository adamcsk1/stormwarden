//go:build linux

package app

import (
	"context"
	"net"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

var heldSockets = make(chan struct{}, 16)

type failedSocket struct {
	fd   int
	held bool
}

func (f *failedSocket) hold(_ context.Context, _, _ string, raw syscall.RawConn) error {
	if f.held {
		return nil
	}
	select {
	case heldSockets <- struct{}{}:
	default:
		return nil
	}
	_ = raw.Control(func(fd uintptr) {
		dup, err := unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
		if err == nil {
			f.fd, f.held = dup, true
		}
	})
	if !f.held {
		<-heldSockets
	}
	return nil
}

func (f *failedSocket) close() {
	if f.held {
		_ = unix.Close(f.fd)
		f.held = false
		<-heldSockets
	}
}

func (f *failedSocket) info() (*tcpSnapshot, string) {
	if !f.held {
		return nil, "unavailable"
	}
	return readSocketInfo(uintptr(f.fd))
}

func socketInfo(c net.Conn) (*tcpSnapshot, string) {
	s, ok := c.(syscall.Conn)
	if !ok {
		return nil, "unsupported"
	}
	raw, err := s.SyscallConn()
	if err != nil {
		return nil, "unavailable"
	}
	var snap *tcpSnapshot
	var status string
	if raw.Control(func(fd uintptr) { snap, status = readSocketInfo(fd) }) != nil {
		return nil, "unavailable"
	}
	return snap, status
}

func readSocketInfo(fd uintptr) (*tcpSnapshot, string) {
	// GetsockoptTCPInfo discards optlen. A short kernel layout must not imply zero retries.
	var info unix.TCPInfo
	n := uint32(unsafe.Sizeof(info))
	_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.IPPROTO_TCP, unix.TCP_INFO, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&n)), 0)
	if errno != 0 {
		return nil, "unavailable"
	}
	return decodeTCPInfo(info, uintptr(n))
}

func decodeTCPInfo(v unix.TCPInfo, n uintptr) (*tcpSnapshot, string) {
	if n < unsafe.Offsetof(v.Snd_cwnd)+4 {
		return nil, "partial"
	}
	s := &tcpSnapshot{At: time.Now(), Source: "linux_tcp_info", State: v.State, Backoff: v.Retransmits, Lost: v.Lost, CWND: v.Snd_cwnd}
	if v.Rtt > 0 {
		s.RTT = new(float64(v.Rtt) / 1000)
		s.Variation = new(float64(v.Rttvar) / 1000)
	}
	if v.Rto > 0 {
		s.RTO = new(float64(v.Rto) / 1000)
	}
	if n < unsafe.Offsetof(v.Total_retrans)+4 {
		return s, "partial"
	}
	s.Total = &v.Total_retrans
	return s, ""
}
