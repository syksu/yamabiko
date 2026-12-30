// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package tproxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

// Dialer is the outbound connection opener for intercepted flows.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Options configures a TPROXY inbound.
type Options struct {
	Listen  string
	LAN     []netip.Prefix
	Exclude []netip.Prefix
	DNS     netip.Addr
	Dialer  Dialer
	Logf    func(format string, args ...any)
}

// Server is a TPROXY inbound; it exists only on Linux.
type Server struct{}

// New reports that TPROXY is Linux-only.
func New(Options) (*Server, error) {
	return nil, errors.New("tproxy: Linux only")
}

// Run reports that TPROXY is Linux-only.
func (*Server) Run(context.Context) error {
	return errors.New("tproxy: Linux only")
}
