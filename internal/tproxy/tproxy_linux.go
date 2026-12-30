// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

// Package tproxy implements a Linux TPROXY inbound for yamabiko: netfilter
// hands it TCP connections and UDP datagrams addressed to other destinations,
// it recovers their original destination, and it carries them through the
// tsubasa dialer.
package tproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/syksu/tsubasa/ferry"
	"golang.org/x/sys/unix"
)

const (
	dnsPort        = 53
	udpIdle        = 2 * time.Minute
	dialTimeout    = 10 * time.Second
	maxUDPFlows    = 2048
	udpQueueLen    = 64
	originalDstOOB = 256
)

// Dialer opens the outbound connection for an intercepted flow. The production
// dialer carries it through tsubasa; tests may inject a fake.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Options configures a TPROXY inbound.
type Options struct {
	// Listen is the local IPv4 address the transparent TCP and UDP sockets bind.
	// It must be 0.0.0.0:PORT (or :PORT).
	Listen string
	// LAN is the set of client IPv4 networks whose traffic may be intercepted.
	LAN []netip.Prefix
	// Exclude are IPv4 networks that are not sent through the tunnel when they
	// are not port 53 (LAN, tunnel subnet and local special ranges are always
	// excluded internally).
	Exclude []netip.Prefix
	// DNS is the resolver that every intercepted port-53 flow is sent to.
	DNS netip.Addr
	// Dialer carries TCP streams and UDP flows.
	Dialer Dialer
	// Logf logs lifecycle messages.
	Logf func(format string, args ...any)
}

// Server is a TPROXY inbound. Run starts its listeners and netfilter rules.
type Server struct {
	listen  string
	port    int
	lans    []netip.Prefix
	exclude []netip.Prefix
	dns     netip.Addr
	dialer  Dialer
	logf    func(string, ...any)

	mu    sync.Mutex
	flows map[udpFlowKey]*udpFlow

	repliesMu sync.Mutex
	replies   map[netip.AddrPort]*replySocket

	handlers sync.WaitGroup
}

type udpFlowKey struct {
	client netip.AddrPort
	dst    netip.AddrPort
}

type udpFlow struct {
	send chan []byte
}

type replySocket struct {
	conn *net.UDPConn
	refs int
}

// New validates the options and builds a TPROXY inbound.
func New(o Options) (*Server, error) {
	listen, port, err := normalizeListen(o.Listen)
	if err != nil {
		return nil, err
	}
	if len(o.LAN) == 0 {
		return nil, errors.New("tproxy: no LAN networks to intercept")
	}
	lans := uniquePrefixes(o.LAN)
	for _, p := range lans {
		if !p.IsValid() || !p.Addr().Is4() {
			return nil, fmt.Errorf("tproxy: LAN %v is not an IPv4 network", p)
		}
	}
	exclude := make([]netip.Prefix, 0, len(o.Exclude)+len(lans)+4)
	exclude = append(exclude, lans...)
	for _, p := range uniquePrefixes(o.Exclude) {
		if p.IsValid() && p.Addr().Is4() {
			exclude = append(exclude, p)
		}
	}
	for _, raw := range []string{"127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32"} {
		exclude = append(exclude, netip.MustParsePrefix(raw))
	}
	exclude = uniquePrefixes(exclude)
	if !o.DNS.Is4() || o.DNS.IsUnspecified() || o.DNS.IsMulticast() {
		return nil, fmt.Errorf("tproxy: DNS %v is not a usable IPv4 resolver", o.DNS)
	}
	if o.Dialer == nil {
		return nil, errors.New("tproxy: dialer required")
	}
	logf := o.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Server{
		listen:  listen,
		port:    port,
		lans:    lans,
		exclude: exclude,
		dns:     o.DNS,
		dialer:  o.Dialer,
		logf:    logf,
		flows:   make(map[udpFlowKey]*udpFlow),
		replies: make(map[netip.AddrPort]*replySocket),
	}, nil
}

func normalizeListen(raw string) (string, int, error) {
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return "", 0, fmt.Errorf("tproxy: listen %q: must be host:port", raw)
	}
	pn, err := strconv.Atoi(port)
	if err != nil || pn < 1 || pn > 65535 {
		return "", 0, fmt.Errorf("tproxy: listen %q: bad port", raw)
	}
	if host != "" && host != "0.0.0.0" {
		return "", 0, fmt.Errorf("tproxy: listen %q: host must be 0.0.0.0:port", raw)
	}
	return net.JoinHostPort("0.0.0.0", strconv.Itoa(pn)), pn, nil
}

func uniquePrefixes(in []netip.Prefix) []netip.Prefix {
	seen := make(map[netip.Prefix]bool, len(in))
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if !p.IsValid() {
			continue
		}
		p = p.Masked()
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// Run starts the transparent listeners and rules, then serves until ctx is
// cancelled or a listener fails. The rules and sockets are removed on return.
func (s *Server) Run(parent context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	cleanupRules()
	tcpLn, err := listenTCP(ctx, s.listen)
	if err != nil {
		return fmt.Errorf("tproxy: TCP listener %s: %w", s.listen, err)
	}
	defer tcpLn.Close()
	udpLn, err := listenUDP(ctx, s.listen)
	if err != nil {
		return fmt.Errorf("tproxy: UDP listener %s: %w", s.listen, err)
	}
	defer udpLn.Close()

	undo, err := setupRules(s.lans, s.exclude, s.port)
	if err != nil {
		return err
	}
	defer undo()

	stopClose := context.AfterFunc(ctx, func() {
		_ = tcpLn.Close()
		_ = udpLn.Close()
	})
	defer stopClose()

	s.logf("listening on %s for %v; DNS -> %s:53 (IPv4 TCP/UDP)", s.listen, s.lans, s.dns)

	var loops sync.WaitGroup
	errCh := make(chan error, 2)
	loops.Add(2)
	go func() {
		defer loops.Done()
		if err := s.acceptLoop(ctx, tcpLn); err != nil {
			select {
			case errCh <- err:
			default:
			}
		}
	}()
	go func() {
		defer loops.Done()
		if err := s.udpLoop(ctx, udpLn); err != nil {
			select {
			case errCh <- err:
			default:
			}
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
		cancel()
	}
	_ = tcpLn.Close()
	_ = udpLn.Close()
	loops.Wait()
	s.handlers.Wait()
	s.closeReplies()
	return runErr
}

func listenTCP(ctx context.Context, addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: transparentControl(false)}
	return lc.Listen(ctx, "tcp4", addr)
}

func listenUDP(ctx context.Context, addr string) (*net.UDPConn, error) {
	return listenUDPWith(ctx, addr, true)
}

func listenUDPWith(ctx context.Context, addr string, receiveOrigDst bool) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: transparentControl(receiveOrigDst)}
	pc, err := lc.ListenPacket(ctx, "udp4", addr)
	if err != nil {
		return nil, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, errors.New("tproxy: listener is not a UDP socket")
	}
	return uc, nil
}

func transparentControl(receiveOrigDst bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			set := func(level, opt, value int) {
				if sockErr != nil {
					return
				}
				if err := unix.SetsockoptInt(int(fd), level, opt, value); err != nil {
					sockErr = err
				}
			}
			set(unix.SOL_IP, unix.IP_TRANSPARENT, 1)
			set(unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
			if receiveOrigDst {
				set(unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1)
			}
		}); err != nil {
			return err
		}
		return sockErr
	}
}

func (s *Server) acceptLoop(ctx context.Context, ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept: %w", err)
		}
		if !s.allowedAddr(c.RemoteAddr()) {
			_ = c.Close()
			continue
		}
		s.handlers.Add(1)
		go func() {
			defer s.handlers.Done()
			s.handleTCP(ctx, c)
		}()
	}
}

func (s *Server) handleTCP(ctx context.Context, c net.Conn) {
	defer c.Close()
	local, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	orig, ok := tcpAddrPort(local)
	if !ok {
		return
	}
	target := s.targetFor(orig)
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()

	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	remote, err := s.dialer.DialContext(dctx, "tcp", target.String())
	cancel()
	if err != nil {
		return
	}
	defer remote.Close()
	stopRemote := context.AfterFunc(ctx, func() { _ = remote.Close() })
	defer stopRemote()
	ferry.Join(c, remote)
}

func (s *Server) udpLoop(ctx context.Context, pc *net.UDPConn) error {
	buf := make([]byte, 65535)
	oob := make([]byte, originalDstOOB)
	for {
		n, oobn, _, src, err := pc.ReadMsgUDPAddrPort(buf, oob)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("UDP read: %w", err)
		}
		if !s.allowedIP(src.Addr()) {
			continue
		}
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		dst, ok := originalDstFromOOB(oob[:oobn])
		if !ok || dst.Port() == 0 {
			continue
		}
		s.forwardUDP(ctx, src, dst, append([]byte(nil), buf[:n]...))
	}
}

func originalDstFromOOB(oob []byte) (netip.AddrPort, bool) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.AddrPort{}, false
	}
	for i := range msgs {
		sa, err := unix.ParseOrigDstAddr(&msgs[i])
		if err != nil {
			continue
		}
		if a, ok := sa.(*unix.SockaddrInet4); ok && a.Port > 0 && a.Port <= 0xffff {
			return netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port)), true
		}
	}
	return netip.AddrPort{}, false
}

func tcpAddrPort(a *net.TCPAddr) (netip.AddrPort, bool) {
	ip, ok := netip.AddrFromSlice(a.IP)
	if !ok {
		return netip.AddrPort{}, false
	}
	ip = ip.Unmap()
	if !ip.Is4() || a.Port <= 0 || a.Port > 0xffff {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip, uint16(a.Port)), true
}

func (s *Server) targetFor(dst netip.AddrPort) netip.AddrPort {
	if dst.Port() == dnsPort {
		return netip.AddrPortFrom(s.dns, dnsPort)
	}
	return dst
}

func (s *Server) allowedAddr(a net.Addr) bool {
	switch v := a.(type) {
	case *net.TCPAddr:
		ip, ok := netip.AddrFromSlice(v.IP)
		return ok && s.allowedIP(ip)
	case *net.UDPAddr:
		ip, ok := netip.AddrFromSlice(v.IP)
		return ok && s.allowedIP(ip)
	}
	return false
}

func (s *Server) allowedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range s.lans {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) forwardUDP(ctx context.Context, client, dst netip.AddrPort, payload []byte) {
	key := udpFlowKey{client: client, dst: dst}
	s.mu.Lock()
	f := s.flows[key]
	if f == nil {
		if len(s.flows) >= maxUDPFlows {
			s.mu.Unlock()
			return
		}
		f = &udpFlow{send: make(chan []byte, udpQueueLen)}
		s.flows[key] = f
		s.handlers.Add(1)
		go func() {
			defer s.handlers.Done()
			s.serveUDP(ctx, key, f)
		}()
	}
	s.mu.Unlock()
	select {
	case f.send <- payload:
	default:
	}
}

func (s *Server) serveUDP(ctx context.Context, key udpFlowKey, f *udpFlow) {
	defer func() {
		s.mu.Lock()
		if s.flows[key] == f {
			delete(s.flows, key)
		}
		s.mu.Unlock()
	}()

	target := s.targetFor(key.dst)
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	remote, err := s.dialer.DialContext(dctx, "udp", target.String())
	cancel()
	if err != nil {
		return
	}
	defer remote.Close()
	stopRemote := context.AfterFunc(ctx, func() { _ = remote.Close() })
	defer stopRemote()

	reply, release, err := s.acquireReply(key.dst)
	if err != nil {
		return
	}
	defer release()

	stop := make(chan struct{})
	var writer sync.WaitGroup
	writer.Add(1)
	var lastMu sync.Mutex
	last := time.Now()
	touch := func() {
		lastMu.Lock()
		last = time.Now()
		lastMu.Unlock()
	}
	go func() {
		defer writer.Done()
		for {
			select {
			case <-stop:
				return
			case <-ctx.Done():
				return
			case p := <-f.send:
				touch()
				if _, err := remote.Write(p); err != nil {
					_ = remote.Close()
					return
				}
			}
		}
	}()
	defer func() {
		close(stop)
		_ = remote.Close()
		writer.Wait()
	}()

	buf := make([]byte, 65535)
	for {
		_ = remote.SetReadDeadline(time.Now().Add(udpIdle))
		n, err := remote.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				lastMu.Lock()
				quiet := time.Since(last) >= udpIdle
				lastMu.Unlock()
				if !quiet {
					continue
				}
			}
			return
		}
		touch()
		if _, err := reply.WriteToUDPAddrPort(buf[:n], key.client); err != nil {
			return
		}
	}
}

func (s *Server) acquireReply(dst netip.AddrPort) (*net.UDPConn, func(), error) {
	s.repliesMu.Lock()
	if r := s.replies[dst]; r != nil {
		r.refs++
		s.repliesMu.Unlock()
		return r.conn, func() { s.releaseReply(dst) }, nil
	}
	s.repliesMu.Unlock()

	conn, err := listenUDPWith(context.Background(), dst.String(), false)
	if err != nil {
		return nil, nil, err
	}
	s.repliesMu.Lock()
	if r := s.replies[dst]; r != nil {
		r.refs++
		s.repliesMu.Unlock()
		_ = conn.Close()
		return r.conn, func() { s.releaseReply(dst) }, nil
	}
	s.replies[dst] = &replySocket{conn: conn, refs: 1}
	s.repliesMu.Unlock()
	return conn, func() { s.releaseReply(dst) }, nil
}

func (s *Server) releaseReply(dst netip.AddrPort) {
	s.repliesMu.Lock()
	r := s.replies[dst]
	if r != nil {
		r.refs--
		if r.refs <= 0 {
			delete(s.replies, dst)
			_ = r.conn.Close()
		}
	}
	s.repliesMu.Unlock()
}

func (s *Server) closeReplies() {
	s.repliesMu.Lock()
	for dst, r := range s.replies {
		_ = r.conn.Close()
		delete(s.replies, dst)
	}
	s.repliesMu.Unlock()
}
