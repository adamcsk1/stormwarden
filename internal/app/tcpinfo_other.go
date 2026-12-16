//go:build !linux

package app

import (
	"context"
	"net"
	"syscall"
)

type failedSocket struct{}

func (*failedSocket) hold(context.Context, string, string, syscall.RawConn) error { return nil }
func (*failedSocket) close()                                                      {}
func (*failedSocket) info() (*tcpSnapshot, string)                                { return nil, "unsupported" }
func socketInfo(net.Conn) (*tcpSnapshot, string)                                  { return nil, "unsupported" }
