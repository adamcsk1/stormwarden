//go:build linux

package app

import (
	"context"
	"net"
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestTCPInfoRetryOnFailedHandshake(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	raw, err := ln.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	// Linux queues one connection with backlog zero. Leave it unaccepted so
	// the next SYN times out and TCP_INFO must be read after the failed dial.
	if e := raw.Control(func(fd uintptr) { err = unix.Listen(int(fd), 0) }); e != nil || err != nil {
		t.Fatalf("set backlog: %v %v", e, err)
	}
	address := ln.Addr().String()
	queued, err := net.DialTimeout("tcp4", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer queued.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 1800*time.Millisecond)
	defer cancel()
	s := probeTCP(ctx, "loop", address)
	if s.NetworkResult != networkTCPConnectTimeout || s.connectEvidence() != retryConfirmed || len(heldSockets) != 0 {
		t.Fatalf("timeout with retry: %+v %+v", s, s.details)
	}
}

func TestTCPInfoPresenceAndDialLifetime(t *testing.T) {
	v := unix.TCPInfo{Total_retrans: 7}
	short, status := decodeTCPInfo(v, unsafe.Offsetof(v.Total_retrans))
	if short == nil || short.Total != nil || short.RTT != nil || status != "partial" {
		t.Fatal(short, status)
	}
	for _, host := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(host, func(t *testing.T) {
			ln, err := net.Listen("tcp", host)
			if err != nil {
				t.Skip(err)
			}
			addr := ln.Addr().String()
			defer ln.Close()
			before, _ := os.ReadDir("/proc/self/fd")
			for range 24 {
				s := probeTCP(t.Context(), "loop", addr)
				if !s.Success || s.connectEvidence() != retryNone || s.details.Peer != addr || len(s.sockets) != 1 {
					t.Fatalf("%+v %+v", s, s.details)
				}
				conn, err := ln.Accept()
				if err != nil {
					t.Fatal(err)
				}
				conn.Close()
			}
			ln.Close()
			for range 24 {
				s := probeTCP(t.Context(), "loop", addr)
				if s.Success || s.NetworkResult != networkTCPRefused || s.details.ConnectRetries == nil {
					t.Fatalf("%+v %+v", s, s.details)
				}
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				if confirmedNetworkFailure(probeTCP(ctx, "loop", addr)) {
					t.Fatal("cancellation classified as failure")
				}
			}
			after, _ := os.ReadDir("/proc/self/fd")
			if len(heldSockets) != 0 || len(after) > len(before) {
				t.Fatalf("descriptor leak before %d after %d", len(before), len(after))
			}
		})
	}
}
